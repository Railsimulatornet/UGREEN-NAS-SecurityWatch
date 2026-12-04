import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).parents[1] / "securitywatch/securitywatch_report.py"
spec = importlib.util.spec_from_file_location("securitywatch_report_fixture", SRC)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class ScanCoverageTests(unittest.TestCase):
    def test_absent_and_invalid_scan_results_are_reported_separately_from_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / "images_map.tsv").write_text(
                "001_clean\tclean:1\n002_missing\tmissing:1\n003_invalid\tbad:<fixture>\n", encoding="utf-8"
            )
            (run / "image_001_clean.json").write_text(json.dumps({"Results": []}), encoding="utf-8")
            (run / "image_003_invalid.json").write_text("{}", encoding="utf-8")
            findings, sources, raw_total = report.collect_findings(run)
            self.assertEqual(findings, [])
            self.assertEqual(raw_total, 0)
            missing = report.incomplete_scan_sources(run, expect_host=True)
            self.assertEqual(missing, ["Host", "missing:1", "bad:<fixture>"])
            text = report.build_text(findings, sources, raw_total, "en", run, "test", missing)
            rendered = report.build_html(findings, sources, raw_total, "en", run, "test", missing)
            self.assertIn("Incomplete scans", text)
            self.assertIn("missing:1", rendered)
            self.assertIn("bad:&lt;fixture&gt;", rendered)
            self.assertNotIn("bad:<fixture>", rendered)
            self.assertEqual(report.incomplete_scan_sources(run), missing[1:])


if __name__ == '__main__':
    unittest.main()
