import tempfile
import unittest
from pathlib import Path

from tests.support import build_sample_apk, build_sample_dex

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


if __name__ == "__main__":
    unittest.main()
