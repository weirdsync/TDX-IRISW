import tempfile
import unittest
from pathlib import Path
import json
import io

from tests.support import build_sample_apk, build_sample_dex, build_trace_sample_apk

from irisw.axml import AxmlError, parse_manifest_bytes
from irisw.dex import DexError, DexFile, DexIndex, descriptor_to_name


class DescriptorTests(unittest.TestCase):
    def test_descriptor_to_name(self):
        self.assertEqual(descriptor_to_name("Ljava/lang/String;"), "java.lang.String")
        self.assertEqual(descriptor_to_name("[I"), "int[]")
        self.assertEqual(descriptor_to_name("[[Ljava/lang/Object;"), "java.lang.Object[][]")
        self.assertEqual(descriptor_to_name("V"), "void")


class DexFileTests(unittest.TestCase):
    def test_rejects_non_dex_and_truncated(self):
        with self.assertRaises(DexError):
            DexFile(b"not a dex file at all" * 10)
        header = b"dex\n035\x00" + b"\x00" * 104
        with self.assertRaises(DexError):
            DexFile(b"dex\n035\x00" + b"\x00" * 20)
        with self.assertRaises(DexError):
            DexFile(header[:32] + (9999).to_bytes(4, "little") + header[36:])

    def test_parses_classes_fields_methods(self):
        dex = DexFile(build_sample_dex(), "classes.dex")
        self.assertEqual(sorted(dex.class_names()), ["com.example.Foo", "com.example.widget.Bar"])
        detail = dex.class_detail(dex.types.index("Lcom/example/Foo;"))
        self.assertEqual(detail["name"], "com.example.Foo")
        self.assertEqual(detail["superclass"], "java.lang.Object")
        self.assertEqual(detail["interfaces"], ["java.lang.Runnable"])
        self.assertEqual(detail["source_file"], "Foo.java")
        self.assertIn("public", detail["access"])
        fields = {f["name"]: f for f in detail["fields"]}
        self.assertEqual(fields["count"]["type"], "int")
        self.assertTrue(fields["count"]["static"])
        self.assertEqual(fields["name"]["type"], "java.lang.String")
        self.assertFalse(fields["name"]["static"])
        methods = {m["name"]: m for m in detail["methods"]}
        self.assertEqual(methods["<init>"]["signature"], "<init>()void")
        self.assertTrue(methods["<init>"]["constructor"])
        self.assertEqual(methods["helper"]["signature"], "helper(int)java.lang.String")
        self.assertEqual(methods["greet"]["parameters"], ["java.lang.String", "int"])
        self.assertEqual(methods["run"]["return_type"], "void")


class DexIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.apk = build_sample_apk(self.root / "base.apk")

    def tearDown(self):
        self.tmp.cleanup()

    def test_build_search_inspect_cache(self):
        cache = self.root / "cache"
        index = DexIndex(str(self.apk), cache_dir=str(cache))
        summary = index.build()
        self.assertEqual(summary["class_count"], 3)
        self.assertEqual(summary["dex_files"], ["classes.dex", "classes2.dex"])
        cache_files = list(cache.glob("dex-index-*.json"))
        self.assertEqual(len(cache_files), 1)

        results = index.search("Foo", limit=10)
        self.assertEqual(results[0]["name"], "com.example.Foo")
        self.assertEqual(results[0]["source"], "dex")
        self.assertEqual(results[0]["dex"], "classes.dex")
        self.assertEqual(len(index.search("com.example")), 2)
        self.assertEqual(len(index.search("")), 3)
        self.assertEqual(len(index.search("com.example", limit=1)), 1)
        named = index.search("SendE2E")
        self.assertEqual([r["name"] for r in named], ["com.whatsapp.jobqueue.job.SendE2EMessageJob"])
        self.assertEqual(named[0]["dex"], "classes2.dex")

        detail = index.inspect("com.example.Foo")
        self.assertEqual(detail["source"], "dex")
        self.assertEqual(detail["apk_version"], "base.apk")
        self.assertEqual(detail["superclass"], "java.lang.Object")
        with self.assertRaises(KeyError):
            index.inspect("com.example.Missing")

        # A fresh index loads the cache instead of rebuilding.
        second = DexIndex(str(self.apk), cache_dir=str(cache))
        summary2 = second.build()
        self.assertEqual(summary2["class_count"], 3)
        self.assertEqual(summary2["built_at"], summary["built_at"])

        forced = second.build(force=True)
        self.assertGreaterEqual(forced["built_at"], summary["built_at"])
        self.assertEqual(second.summary()["class_count"], 3)

    def test_corrupt_cache_is_rebuilt(self):
        cache = self.root / "cache"
        index = DexIndex(str(self.apk), cache_dir=str(cache))
        index.build()
        cache_file = next(cache.glob("dex-index-*.json"))
        cache_file.write_text("{not json", encoding="utf-8")
        rebuilt = DexIndex(str(self.apk), cache_dir=str(cache)).build()
        self.assertEqual(rebuilt["class_count"], 3)

    def test_missing_apk(self):
        with self.assertRaises(DexError):
            DexIndex(str(self.root / "missing.apk")).build()

    def test_results_include_stable_artifact_provenance(self):
        index = DexIndex(str(self.apk), cache_dir=str(self.root / "cache"), source="local")
        summary = index.build()
        self.assertEqual(summary["source"], "local")
        self.assertEqual(summary["artifact_kind"], "apk")
        self.assertEqual(len(summary["sha256"]), 64)
        self.assertEqual(summary["dex_files"], ["classes.dex", "classes2.dex"])
        self.assertIn("sha256", index.provenance())
        result = index.search("Foo")
        self.assertEqual(result[0]["dex"], "classes.dex")
        self.assertEqual(result[0]["provenance"]["sha256"], summary["sha256"])

        output = io.StringIO()
        exported = index.export_jsonl(output)
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(records[0]["record"], "header")
        self.assertEqual(records[0]["provenance"]["sha256"], summary["sha256"])
        self.assertEqual(records[-1]["record"], "footer")
        self.assertEqual(exported["classes"], 3)
        self.assertEqual(index.inspect("com.example.Foo")["provenance"]["sha256"], summary["sha256"])

    def test_call_sites_decode_exact_method_and_register_provenance(self):
        index = DexIndex(str(self.apk), source="local")
        index.build()
        calls = index.analyze_calls("com.example.Foo", "greet", "greet(java.lang.String,int)java.lang.String")
        self.assertEqual(calls["method"]["dex"], "classes.dex")
        self.assertEqual(len(calls["call_sites"]), 1)
        site = calls["call_sites"][0]
        self.assertEqual(site["offset"], 0)
        self.assertEqual(site["byte_offset"], 0)
        self.assertEqual(site["callee"]["full"], "com.example.Foo.helper(int)java.lang.String")
        self.assertEqual(site["arguments"][0]["value"], "param1:int")
        self.assertTrue(site["try"]["covered"])
        self.assertEqual(site["try"]["handlers"][0]["type"], "all")
        trace = index.trace("com.example.Foo", "greet", depth=1)
        self.assertEqual(trace["node_count"], 2)
        self.assertEqual(trace["nodes"][0]["edges"][0]["to"], 1)
        self.assertEqual(trace["nodes"][1]["class"], "com.example.Foo")

    def test_trace_follows_known_callee_across_dex_files(self):
        apk = build_trace_sample_apk(self.root / "cross-dex.apk")
        index = DexIndex(str(apk), source="local")
        index.build()
        trace = index.trace("com.example.Caller", "callTarget", depth=1)
        self.assertEqual(trace["node_count"], 2)
        edge = trace["nodes"][0]["edges"][0]
        self.assertEqual(edge["callee"], "com.example.Target.work()void")
        self.assertEqual(trace["nodes"][1]["dex"], "classes2.dex")

    def test_binary_manifest_malformed_input_is_rejected(self):
        with self.assertRaises(AxmlError):
            parse_manifest_bytes(b"\x03\x00\x08\x00\x08\x00\x00\x00")

    def test_local_dex_import(self):
        dex_path = self.root / "classes.dex"
        dex_path.write_bytes(build_sample_dex())
        summary = DexIndex(str(dex_path), source="local").build()
        self.assertEqual(summary["artifact_kind"], "dex")
        self.assertEqual(summary["source"], "local")
        self.assertEqual(summary["dex_files"], ["classes.dex"])
        self.assertEqual(summary["class_count"], 2)

    def test_binary_manifest_rejects_non_axml(self):
        with self.assertRaises(AxmlError):
            parse_manifest_bytes(b"not binary xml")


if __name__ == "__main__":
    unittest.main()
