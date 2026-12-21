import json
import tempfile
import unittest
from pathlib import Path

from irisw import tdxlog


LOG_SAMPLE = """\
2026-12-12T04:28:33.556Z sock=open user=6287848061924:3@s.whatsapp.net
2026-12-12T04:28:33.559Z kirim mode=raw tag=deep5000 transport=relay bytes=123569 -> 6287748045776@s.whatsapp.net
1797049713859 antiban body-var n=12 add=12
1797049714000 antiban body-var n=12 add=8
1797049715000 antiban body-var n=12 add=20
1797049716000 antiban crash-guard recovered=true
12-12 04:28:34.490  1234  1234 I tdx     : antiban relay id=TDX1797049713859 hasil="TDX1797049713859"
"""


class TdxLogParserTests(unittest.TestCase):
    def test_parse_line_shapes(self):
        old = tdxlog.parse_line("2026-12-12T04:28:33.559Z kirim mode=raw bytes=123 -> 628@s.whatsapp.net")
        self.assertEqual(old["ts"], "2026-12-12T04:28:33.559Z")
        self.assertIsNone(old["marker"])
        self.assertEqual(old["payload"]["mode"], "raw")
        self.assertEqual(old["payload"]["bytes"], "123")
        self.assertIn("628@s.whatsapp.net", old["text"])

        new = tdxlog.parse_line("1797049713859 antiban body-var n=12 add=12")
        self.assertEqual(new["ts"], "2026-12-12T04:28:33.859Z")
        self.assertEqual(new["marker"], "body-var")
        self.assertEqual(new["payload"], {"n": "12", "add": "12"})

        quoted = tdxlog.parse_line('12-12 04:28:34.490  1234  1234 I tdx     : antiban relay id=TDX1 hasil="ok"')
        self.assertEqual(quoted["marker"], "relay")
        self.assertEqual(quoted["payload"]["hasil"], "ok")
        self.assertTrue(quoted["ts"].endswith("T04:28:34.490"))

        self.assertIsNone(tdxlog.parse_line("   "))
        self.assertEqual(tdxlog.parse_line("plain text line")["payload"], {})

    def test_summary_build_hints(self):
        def hint(adds):
            entries = [{"marker": "body-var", "payload": {"add": str(v)}} for v in adds]
            return tdxlog.summarize(entries)["build"]["hint"]

        self.assertEqual(hint([12]), "v1")
        self.assertEqual(hint([8, 12, 20]), "v2")
        self.assertEqual(hint([8, 20]), "v2")
        self.assertEqual(hint([12, 99]), "mixed")
        self.assertEqual(hint([7, 8]), "unknown")
        self.assertIsNone(hint([]))

    def test_summarize_counts_markers_and_span(self):
        entries = tdxlog.parse_text(LOG_SAMPLE)
        summary = tdxlog.summarize(entries)
        self.assertEqual(summary["markers"]["body-var"], 3)
        self.assertEqual(summary["markers"]["crash-guard"], 1)
        self.assertEqual(summary["markers"]["relay"], 1)
        self.assertEqual(summary["markers"]["(no marker)"], 2)
        self.assertEqual(summary["build"]["hint"], "v2")
        self.assertEqual(summary["build"]["unique"], [8, 12, 20])
        self.assertEqual(summary["first_ts"], "2026-12-12T04:28:33.556Z")
        self.assertEqual(summary["last_ts"], "2026-12-12T04:28:34.490")

    def test_import_filters_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tdx.log"
            path.write_text(LOG_SAMPLE, encoding="utf-8")
            result = tdxlog.import_file(path)
            self.assertEqual(result["line_count"], len(LOG_SAMPLE.splitlines()))
            self.assertEqual(result["shown"], len(result["entries"]))
            self.assertEqual(result["state"], "snapshot")

            only_body = tdxlog.import_file(path, marker="body-var")
            self.assertEqual(len(only_body["entries"]), 3)
            self.assertTrue(all(e["marker"] == "body-var" for e in only_body["entries"]))
            # Summary always covers the whole file, not just the filtered slice.
            self.assertEqual(only_body["summary"]["markers"]["body-var"], 3)
            self.assertEqual(only_body["summary"]["markers"]["relay"], 1)

            limited = tdxlog.import_file(path, limit=2)
            self.assertEqual(len(limited["entries"]), 2)
            self.assertEqual(limited["line_count"], len(LOG_SAMPLE.splitlines()))

            window = tdxlog.import_file(path, since="2026-12-12T04:28:33.800Z", until="2026-12-12T04:28:34.000Z")
            self.assertEqual([e["marker"] for e in window["entries"]], ["body-var", "body-var"])
            self.assertTrue(all("04:28:33.8" <= e["ts"][11:23] <= "04:28:34.000" for e in window["entries"] if e["ts"]))

            with self.assertRaises(FileNotFoundError):
                tdxlog.import_file(Path(tmp) / "missing.log")

    def test_csv_export(self):
        entries = tdxlog.parse_text(LOG_SAMPLE, marker="body-var", limit=1)
        text = tdxlog.to_csv(entries)
        lines = text.strip().splitlines()
        self.assertEqual(lines[0], "ts,marker,payload,text")
        self.assertEqual(len(lines), 2)
        self.assertIn("body-var", lines[1])
        self.assertIn('""add"": ""12""', lines[1])

    def test_import_size_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.log"
            path.write_bytes(b"x" * (tdxlog.MAX_LOG_BYTES + 1))
            with self.assertRaises(ValueError):
                tdxlog.import_file(path)


if __name__ == "__main__":
    unittest.main()
