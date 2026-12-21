import json
import tempfile
import unittest
from pathlib import Path

from tests.support import build_sample_apk

from irisw.dex import DexIndex
from irisw.patches import (
    PatchError,
    PatchStore,
    checksum_of,
    diff_patches,
    enabled_units,
    normalize_patch,
    unit_signature,
    validate_patch,
)


def sample_patch(patch_id: str = "sample-v1", name: str = "Sample v1 (2.26.49.97)", extra=None):
    units = [
        {
            "class": "com.example.Foo",
            "method": "helper",
            "params": ["I"],
            "return": "Ljava/lang/String;",
            "static": True,
            "enabled": True,
            "name": "helper hook",
        },
        {
            "class": "com.example.Foo",
            "method": "greet",
            "params": ["java.lang.String", "int"],
            "return": "java.lang.String",
            "static": False,
            "enabled": True,
            "name": "greet hook",
        },
    ]
    if extra:
        units.extend(extra)
    return {"id": patch_id, "name": name, "units": units}


class PatchUnitTests(unittest.TestCase):
    def test_signatures_accept_descriptors_and_java_names(self):
        self.assertEqual(unit_signature(sample_patch()["units"][0]), "helper(int)java.lang.String")
        self.assertEqual(unit_signature(sample_patch()["units"][1]), "greet(java.lang.String,int)java.lang.String")
        self.assertEqual(
            unit_signature({"method": "m", "params": ["[java.lang.String", "Landroid/os/Bundle;"], "return": "V"}),
            "m(java.lang.String[],android.os.Bundle)void",
        )

    def test_normalize_and_checksum(self):
        raw = {
            "id": "p1",
            "name": "Patch v2 (2.26.49.97)",
            "enabled": True,
            "cloudId": "cloud-1",
            "sourceId": "src-1",
            "needsRestart": True,
            "units": [{"class": "a.B", "method": "m"}],
        }
        patch = normalize_patch(raw, source="/tmp/p.json")
        self.assertEqual(patch["id"], "p1")
        self.assertEqual(patch["build"], "2.26.49.97")
        self.assertEqual(patch["cloud_id"], "cloud-1")
        self.assertEqual(patch["source_id"], "src-1")
        self.assertTrue(patch["needs_restart"])
        self.assertEqual(patch["units"][0]["return"], "V")
        self.assertTrue(patch["units"][0]["enabled"])
        self.assertEqual(patch["checksum"], checksum_of(patch))
        changed = dict(patch, enabled=False)
        self.assertNotEqual(checksum_of(changed), patch["checksum"])
        with self.assertRaises(PatchError):
            normalize_patch({"name": "no id", "units": []})
        with self.assertRaises(PatchError):
            normalize_patch({"id": "x", "units": "nope"})
        with self.assertRaises(PatchError):
            normalize_patch({"id": "x", "units": [{"class": "a.B"}]})
        with self.assertRaises(PatchError):
            normalize_patch(["not", "an", "object"])

    def test_enabled_units_respects_patch_and_unit_flags(self):
        patch = normalize_patch(sample_patch())
        self.assertEqual(len(enabled_units(patch)), 2)
        patch["units"][0]["enabled"] = False
        self.assertEqual([u["method"] for u in enabled_units(patch)], ["greet"])
        patch["enabled"] = False
        self.assertEqual(enabled_units(patch), [])


class PatchValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.apk = build_sample_apk(cls.root / "base.apk")
        cls.index = DexIndex(str(cls.apk), cache_dir=str(cls.root / "cache"))
        cls.index.build()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_valid_patch_resolves(self):
        patch = normalize_patch(sample_patch())
        result = validate_patch(patch, self.index)
        self.assertTrue(result["resolvable"])
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["ok"], 2)
        self.assertEqual(result["unresolved"], 0)
        self.assertTrue(all(unit["status"] == "ok" for unit in result["units"]))
        self.assertEqual(result["units"][0]["class_dex"], "classes.dex")
        self.assertEqual(result["provenance"]["artifact_kind"], "apk")
        self.assertEqual(len(result["provenance"]["dex_files"]), 2)

    def test_validation_reports_each_failure_kind(self):
        extra = [
            {"class": "com.example.Foo", "method": "missingMethod", "params": [], "return": "V"},
            {"class": "com.example.Foo", "method": "helper", "params": ["java.lang.String"], "return": "Ljava/lang/String;", "static": True},
            {"class": "com.example.Foo", "method": "helper", "params": ["I"], "return": "Ljava/lang/String;", "static": False},
            {"class": "com.example.Nope", "method": "x", "params": [], "return": "V"},
        ]
        patch = normalize_patch(sample_patch(extra=extra))
        result = validate_patch(patch, self.index)
        statuses = [unit["status"] for unit in result["units"]]
        self.assertEqual(statuses, ["ok", "ok", "missing_method", "signature_mismatch", "static_mismatch", "missing_class"])
        self.assertFalse(result["resolvable"])
        self.assertEqual(result["unresolved"], 4)
        self.assertIn("available:", result["units"][3]["detail"])
        self.assertIn("dex static=True", result["units"][4]["detail"])

    def test_disabled_unit_does_not_make_patch_unresolvable(self):
        patch = normalize_patch(sample_patch(extra=[
            {"class": "com.example.Nope", "method": "x", "params": [], "return": "V", "enabled": False},
        ]))
        result = validate_patch(patch, self.index)
        self.assertTrue(result["resolvable"])
        self.assertEqual(result["disabled"], 1)
        self.assertEqual(result["units"][2]["status"], "missing_class")

    def test_diff_patches(self):
        left = normalize_patch(sample_patch())
        right_raw = sample_patch(patch_id="sample-v2", name="Sample v2 (2.26.49.97)")
        right_raw["units"] = right_raw["units"][:1] + [
            {"class": "com.example.Foo", "method": "run", "params": [], "return": "V"},
        ]
        right_raw["units"][0]["name"] = "renamed"
        right_raw["units"][0]["enabled"] = False
        right = normalize_patch(right_raw)
        diff = diff_patches(left, right)
        self.assertEqual(diff["summary"], {"added": 1, "removed": 1, "changed": 1})
        self.assertEqual(diff["added"][0]["method"], "run")
        self.assertEqual(diff["removed"][0]["method"], "greet")
        self.assertEqual(diff["changed"][0]["fields"], ["enabled", "name"])


class PatchStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = PatchStore(self.dir / "patches.json")
        self.source = self.dir / "sample.json"
        self.source.write_text(json.dumps(sample_patch()), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_import_list_show_toggle_and_remove(self):
        imported = self.store.import_path(self.source)
        self.assertEqual(imported["imported"], ["sample-v1"])
        self.assertEqual(imported["patches"][0]["unit_count"], 2)
        self.assertTrue((self.dir / "patches.json").is_file())
        listing = self.store.list()
        self.assertEqual(len(listing), 1)
        self.assertTrue(listing[0]["checksum_ok"])
        self.assertEqual(listing[0]["enabled_units"], 2)

        again = self.store.import_path(self.source)
        self.assertEqual(again["imported"], [])
        self.assertEqual(again["skipped"], ["sample-v1"])
        replaced = self.store.import_path(self.source, replace=True)
        self.assertEqual(replaced["updated"], ["sample-v1"])

        shown = self.store.show("sample-v1")
        self.assertEqual(len(shown["units"]), 2)
        self.assertEqual(self.store.show("sample-")["id"], "sample-v1")

        disabled = self.store.set_enabled("sample-v1", False)
        self.assertFalse(disabled["enabled"])
        self.assertEqual(disabled["enabled_units"], 0)
        self.assertTrue(disabled["checksum_ok"])

        unit_off = self.store.set_unit_enabled("sample-v1", 1, False)
        self.assertEqual(unit_off["enabled_units"], 0)  # whole patch is disabled
        store_enabled = self.store.set_enabled("sample-v1", True)
        self.assertEqual(store_enabled["enabled_units"], 1)
        self.assertTrue(store_enabled["checksum_ok"])

        output = self.dir / "export.json"
        exported = self.store.export_patch("sample-v1", output)
        self.assertEqual(exported["id"], "sample-v1")
        payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(payload["units"][1]["enabled"], False)
        self.assertEqual(payload["sourceId"], "sample-v1")

        removed = self.store.remove("sample-v1")
        self.assertEqual(removed, {"removed": True, "id": "sample-v1"})
        self.assertEqual(self.store.list(), [])
        with self.assertRaises(PatchError):
            self.store.remove("sample-v1")
        with self.assertRaises(PatchError):
            self.store.set_enabled("sample-v1", True)
        with self.assertRaises(PatchError):
            self.store.set_unit_enabled("sample-v1", 9, True)

    def test_import_array_and_errors(self):
        second = sample_patch(patch_id="other-v2", name="Other v2")
        combined = self.dir / "both.json"
        combined.write_text(json.dumps([sample_patch(), second]), encoding="utf-8")
        result = self.store.import_path(combined)
        self.assertEqual(sorted(result["imported"]), ["other-v2", "sample-v1"])
        self.assertEqual(len(self.store.list()), 2)

        bad = self.dir / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(PatchError):
            self.store.import_path(bad)
        with self.assertRaises(PatchError):
            self.store.import_path(self.dir / "missing.json")
        corrupt = self.dir / "corrupt-store.json"
        corrupt.write_text("{broken", encoding="utf-8")
        with self.assertRaises(PatchError):
            PatchStore(corrupt).list()


if __name__ == "__main__":
    unittest.main()
