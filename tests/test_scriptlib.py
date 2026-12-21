import json
import tempfile
import unittest
from pathlib import Path

from tests.support import REPO_ROOT

from irisw.monitoring import EventLog
from irisw.scriptlib import (
    MAX_STEPS,
    ScriptEngine,
    ScriptError,
    resolve_templates,
)


class TemplateTests(unittest.TestCase):
    def test_full_and_inline_templates(self):
        variables = {"a": {"b": [10, 20]}, "name": "world", "none": None, "obj": {"x": 1}}
        self.assertEqual(resolve_templates("{{a.b.1}}", variables), 20)
        self.assertEqual(resolve_templates("{{ name }}", variables), "world")
        self.assertEqual(resolve_templates("hi {{name}}!", variables), "hi world!")
        self.assertEqual(resolve_templates("value={{none}}", variables), "value=null")
        self.assertEqual(resolve_templates("{{obj}}", variables), {"x": 1})
        self.assertEqual(resolve_templates("obj={{obj}}", variables), 'obj={"x": 1}')
        self.assertEqual(
            resolve_templates({"k": ["{{a.b.0}}", "x{{name}}"], "n": 5}, variables),
            {"k": [10, "xworld"], "n": 5},
        )
        with self.assertRaises(ScriptError):
            resolve_templates("{{missing.path}}", variables)
        with self.assertRaises(ScriptError):
            resolve_templates("{{a.b.9}}", variables)
        self.assertEqual(resolve_templates("{{missing}}", variables, strict=False), "{{missing}}")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.builtin = self.root / "builtin"
        self.user = self.root / "user"
        self.builtin.mkdir()
        self.user.mkdir()
        self.calls = []
        self.hooks = {}
        self.next_hook = 1
        self.events = EventLog()
        self.engine = self._engine()

    def _engine(self):
        def add_hook(params):
            self.calls.append(("hook.add", params))
            hid = self.next_hook
            self.next_hook += 1
            self.hooks[hid] = params
            return {"hook": {"id": hid, "signature": "sig"}}

        def remove_hook(params):
            self.calls.append(("hook.remove", params))
            hid = params.get("hookId")
            existed = self.hooks.pop(hid, None) is not None
            return {"removed": existed, "id": hid}

        def echo(params):
            self.calls.append(("echo", params))
            if params.get("fail") == "raise":
                raise RuntimeError("read-only guard rejected it")
            return {"echo": params.get("value"), "nested": {"list": [1, 2, 3]}}

        return ScriptEngine(
            providers={"hook.add": add_hook, "hook.remove": remove_hook, "echo": echo},
            builtin_dir=self.builtin,
            user_dir=self.user,
            events=self.events,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_basic_run_and_report(self):
        result = self.engine.run(
            {
                "name": "demo",
                "steps": [
                    {"op": "echo", "value": "x", "as": "first"},
                    {"op": "set", "value": "{{first.echo}}-two", "as": "combined"},
                    {"op": "echo", "value": "{{combined}}", "as": "second"},
                    {"op": "report", "key": "combined", "value": "{{second.echo}}"},
                    {"op": "assert", "equals": ["{{second.echo}}", "x-two"]},
                    {"op": "assert", "notNull": "{{first.nested}}"},
                    {"op": "assert", "truthy": True},
                    {"op": "assert", "contains": {"value": "{{first.nested.list}}", "item": 2, "count": 3}},
                    {"op": "assert", "atLeast": {"value": "{{first.nested.list}}", "min": 3}},
                    {"op": "sleep", "seconds": 0.001},
                ],
            }
        )
        self.assertTrue(result["ok"], result)
        self.assertIsNone(result["error"])
        self.assertEqual(result["report"], {"combined": "x-two"})
        self.assertEqual(result["vars"]["combined"], "x-two")
        self.assertEqual(result["vars"]["first"]["nested"]["list"], [1, 2, 3])
        self.assertEqual(len(result["steps"]), 10)
        self.assertTrue(all(step["ok"] for step in result["steps"]))
        self.assertEqual(result["hooks_created"], [])
        self.assertIn("duration_ms", result)
        self.assertEqual(result["cleanup"], [])
        self.assertEqual(self.events.tail(kind="script.run")[-1]["data"]["script"], "demo")
        with self.assertRaises(ScriptError):
            self.engine.run("demo")  # inline scripts are not saved and cannot be run by id

    def test_unknown_script_id_raises(self):
        with self.assertRaises(ScriptError):
            self.engine.run("does-not-exist")

    def test_hook_cleanup_and_keep_hooks(self):
        script = {
            "name": "hooked",
            "steps": [
                {"op": "hook.add", "className": "A", "methodName": "m", "mode": "observe", "as": "hook"},
                {"op": "echo", "value": "{{hook.hook.id}}", "as": "id"},
            ],
        }
        result = self.engine.run(script)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["hooks_created"], [1])
        self.assertEqual(result["hooks_removed"], [1])
        self.assertEqual(result["cleanup"], [{"hook_id": 1, "removed": True}])
        self.assertEqual(self.hooks, {})

        keep = dict(script, keepHooks=True)
        result = self.engine.run(keep)
        self.assertTrue(result["ok"])
        self.assertEqual(result["cleanup"], [])
        self.assertEqual(result["hooks_removed"], [])
        self.assertEqual(list(self.hooks), [2])

        removed_inside = {
            "steps": [
                {"op": "hook.add", "className": "A", "methodName": "m", "as": "hook"},
                {"op": "hook.remove", "hookId": "{{hook.hook.id}}", "as": "removed"},
            ]
        }
        result = self.engine.run(removed_inside)
        self.assertTrue(result["ok"])
        self.assertEqual(result["hooks_removed"], [3])
        self.assertEqual(result["cleanup"], [])
        self.assertEqual(list(self.hooks), [2])  # keepHooks hook 2 stays installed

    def test_expected_error_and_stop_on_failure(self):
        result = self.engine.run(
            {
                "steps": [
                    {"op": "hook.add", "className": "A", "methodName": "m", "as": "hook"},
                    {"op": "echo", "fail": "raise", "expectError": "read-only", "as": "rejected"},
                    {"op": "report", "key": "err", "value": "{{rejected.error}}"},
                ]
            }
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["vars"]["rejected"]["expected"], True)
        self.assertIn("read-only", result["report"]["err"])
        self.assertEqual(result["hooks_removed"], [1])  # cleaned up even when a step raised and was caught

        failed = self.engine.run(
            {
                "steps": [
                    {"op": "echo", "value": "a", "as": "ok"},
                    {"op": "echo", "fail": "raise"},
                    {"op": "echo", "value": "b", "as": "never"},
                ]
            }
        )
        self.assertFalse(failed["ok"])
        self.assertIn("step 1 (echo)", failed["error"])
        self.assertIn("read-only guard rejected it", failed["error"])
        self.assertEqual(len(failed["steps"]), 2)
        self.assertEqual(failed["steps"][1]["ok"], False)
        self.assertNotIn("never", failed["vars"])
        self.assertEqual(self.events.tail(level="error", kind="script.failed")[-1]["data"]["script"], "inline")

        mismatched = self.engine.run(
            {"steps": [{"op": "echo", "fail": "raise", "expectError": "something else"}]}
        )
        self.assertFalse(mismatched["ok"])
        self.assertIn("expected error containing 'something else'", mismatched["steps"][0]["error"])

        continued = self.engine.run(
            {
                "steps": [
                    {"op": "echo", "fail": "raise", "continueOnError": True},
                    {"op": "echo", "value": "still ran", "as": "after"},
                ]
            }
        )
        self.assertFalse(continued["ok"])
        self.assertEqual(continued["vars"]["after"]["echo"], "still ran")

    def test_assert_failures(self):
        cases = [
            ({"equals": ["a", "b"]}, "assert equals failed"),
            ({"equals": ["a"]}, "assert.equals needs"),
            ({"notNull": None}, "assert notNull failed"),
            ({"truthy": 0}, "assert truthy failed"),
            ({"contains": {"value": "abc", "item": "z"}}, "assert contains failed"),
            ({"contains": {"value": [1, 2], "item": 2, "count": 5}}, "assert contains count failed"),
            ({"contains": {"value": 5, "item": 5}}, "assert contains failed"),
            ({"contains": {"value": "a"}}, "assert.contains needs"),
            ({"atLeast": {"value": [1], "min": 2}}, "assert atLeast failed"),
            ({"atLeast": {"value": None, "min": 1}}, "assert atLeast failed"),
            ({"atLeast": {"value": [1]}}, "assert.atLeast needs"),
        ]
        for params, expected in cases:
            with self.subTest(expected=expected, params=params):
                result = self.engine.run({"steps": [{"op": "assert", **params}]})
                self.assertFalse(result["ok"])
                self.assertIn(expected, result["error"])

    def test_unknown_ops_and_limits(self):
        for op in ("_private", "__proto__", "constructor", "nope"):
            result = self.engine.run({"steps": [{"op": op}]})
            self.assertFalse(result["ok"])
            self.assertIn("unknown op", result["error"])
        bad = self.engine.run({"steps": [{"op": "echo"}, "not-an-object"]})
        self.assertFalse(bad["ok"])
        self.assertIn("no op", bad["error"])
        no_report_key = self.engine.run({"steps": [{"op": "report", "value": 1}]})
        self.assertFalse(no_report_key["ok"])
        self.assertIn("report step needs a key", no_report_key["error"])
        with self.assertRaises(ScriptError):
            self.engine.run({"name": "bad"})
        too_many = {"steps": [{"op": "set", "value": 1}] * (MAX_STEPS + 1)}
        with self.assertRaises(ScriptError):
            self.engine.run(too_many)

    def test_wait_for_poll_and_static_predicates(self):
        calls = {"n": 0}

        def probe(params):
            calls["n"] += 1
            return {"n": calls["n"], "ready": calls["n"] >= 3, "label": params.get("label")}

        engine = ScriptEngine(providers={"probe": probe}, builtin_dir=self.builtin, user_dir=self.user, events=self.events)
        result = engine.run(
            {
                "steps": [
                    {"op": "set", "value": "polled", "as": "tag"},
                    {
                        "op": "wait_for",
                        "poll": {"op": "probe", "label": "{{tag}}"},
                        "until": {"equals": ["{{value.ready}}", True]},
                        "interval": 0.02,
                        "timeout": 1,
                        "as": "waited",
                    },
                    {"op": "wait_for", "value": "done", "until": {"equals": ["{{value}}", "done"], "notNull": "{{value}}"}},
                    {"op": "wait_for", "value": [1, 2, 3], "until": {"contains": {"value": "{{value}}", "item": 2, "count": 3}}},
                ]
            }
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["vars"]["waited"]["attempts"], 3)
        self.assertEqual(result["vars"]["waited"]["value"], {"n": 3, "ready": True, "label": "polled"})

        timeout = engine.run(
            {
                "steps": [
                    {
                        "op": "wait_for",
                        "poll": {"op": "probe"},
                        "until": {"equals": ["{{value.n}}", 99]},
                        "interval": 0.02,
                        "timeout": 0.1,
                    }
                ]
            }
        )
        self.assertFalse(timeout["ok"])
        self.assertIn("wait_for timed out", timeout["error"])
        self.assertIn("assert equals failed", timeout["error"])

        missing = engine.run({"steps": [{"op": "wait_for", "timeout": 0.1}]})
        self.assertFalse(missing["ok"])
        self.assertIn("needs an until predicate", missing["error"])

        bad_poll = engine.run({"steps": [{"op": "wait_for", "poll": {"op": "nope"}, "until": {"truthy": True}}]})
        self.assertFalse(bad_poll["ok"])
        self.assertIn("unknown op: nope", bad_poll["error"])

    def test_storage_list_get_save_delete(self):
        (self.builtin / "alpha.json").write_text(
            json.dumps({"name": "Alpha", "description": "built in", "tags": ["t"], "steps": [{"op": "echo"}]}),
            encoding="utf-8",
        )
        (self.builtin / "broken.json").write_text("{oops", encoding="utf-8")
        (self.builtin / "ignored.txt").write_text("x", encoding="utf-8")
        (self.builtin / "bad name.json").write_text("{}", encoding="utf-8")
        saved = self.engine.save(
            "mine",
            {"name": "Mine", "steps": [{"op": "echo", "value": "v"}], "source": "spoof", "path": "/x", "id": "y"},
        )
        self.assertEqual(saved["id"], "mine")
        self.assertEqual(saved["source"], "user")
        self.assertTrue(saved["path"].endswith("mine.json"))
        on_disk = json.loads((self.user / "mine.json").read_text())
        self.assertNotIn("source", on_disk)
        self.assertNotIn("path", on_disk)
        self.assertNotIn("id", on_disk)
        self.assertEqual(on_disk["name"], "Mine")

        # A user script shadows a built-in with the same id.
        self.engine.save("alpha", {"name": "Alpha override", "steps": [{"op": "echo"}]})
        listing = self.engine.list()
        ids = [item["id"] for item in listing]
        self.assertIn("broken", ids)
        self.assertIn("mine", ids)
        self.assertNotIn("bad name", ids)
        by_id = {item["id"]: item for item in listing}
        self.assertEqual(by_id["alpha"]["source"], "user")
        self.assertEqual(by_id["alpha"]["name"], "Alpha override")
        self.assertIn("error", by_id["broken"])
        self.assertTrue(by_id["broken"]["error"])
        self.assertEqual(by_id["mine"]["step_count"], 1)
        self.assertEqual(by_id["mine"]["tags"], [])
        self.assertEqual(self.engine.get("alpha")["source"], "user")
        self.assertEqual(self.engine.get("mine")["path"], str(self.user / "mine.json"))

        # Built-ins without a user override still come from the built-in directory.
        (self.builtin / "beta.json").write_text(
            json.dumps({"steps": [{"op": "echo"}]}), encoding="utf-8"
        )
        self.assertEqual(self.engine.get("beta")["source"], "builtin")
        self.assertEqual(self.engine.get("beta")["name"], "beta")

        self.assertTrue(self.engine.run("mine")["ok"])
        self.assertEqual(self.engine.delete("mine"), {"deleted": True, "id": "mine"})
        with self.assertRaises(ScriptError):
            self.engine.delete("mine")
        with self.assertRaises(ScriptError):
            self.engine.delete("beta")
        with self.assertRaises(ScriptError):
            self.engine.get("../etc/passwd")
        with self.assertRaises(ScriptError):
            self.engine.save("../bad", {"steps": [{"op": "echo"}]})
        with self.assertRaises(ScriptError):
            self.engine.save("empty", {"steps": []})
        with self.assertRaises(ScriptError):
            self.engine.save("nosteps", {"name": "x"})
        with self.assertRaises(ScriptError):
            self.engine.save("badstep", {"steps": [{"nope": 1}]})
        with self.assertRaises(ScriptError):
            self.engine.save("a" * 70, {"steps": [{"op": "echo"}]})

    def test_builtin_scripts_shipped_with_repo_parse(self):
        # The real built-in directory ships JSON scripts that must list cleanly.
        scripts_dir = REPO_ROOT / "scripts"
        engine = ScriptEngine(providers={}, builtin_dir=scripts_dir, user_dir=self.user)
        listed = engine.list()
        self.assertGreaterEqual(len(listed), 5)
        for item in listed:
            self.assertIsNone(item["error"], item)
            self.assertGreater(item["step_count"], 0)
            self.assertEqual(item["source"], "builtin")


if __name__ == "__main__":
    unittest.main()
