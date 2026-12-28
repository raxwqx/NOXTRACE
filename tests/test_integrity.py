from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from noxtrace.cli import main
from noxtrace.drift import compare_report_files, compare_reports
from noxtrace.modules.codeaudit import audit_source
from noxtrace.modules.dnsintel import analyze_dns
from noxtrace.modules.logtriage import triage_log
from noxtrace.modules.osvcheck import check_osv
from noxtrace.modules.tlscheck import inspect_tls
from noxtrace.modules.webaudit import audit_url
from noxtrace.reporting import make_report, write_json
from noxtrace.verify import verify_report_document, verify_report_file
from noxtrace.witness import attach_seal, load_report_file, verify_seal


def sample_report(target: str = "https://example.com/", findings=None, data=None) -> dict:
    return make_report(
        "URL Inspection", target, "warning" if findings else "ok", "sample",
        data if data is not None else {"scheme": "https", "path": "/", "network_request_made": False},
        findings if findings is not None else [],
    )


class WitnessSealTests(unittest.TestCase):
    def test_every_report_has_manifest_and_valid_seal(self):
        report = sample_report()
        self.assertEqual(report["manifest"]["method"], "static URL parsing")
        self.assertIn("page content or JavaScript", report["manifest"]["not_checked"])
        self.assertTrue(report["manifest"]["checked"])
        self.assertTrue(report["manifest"]["not_checked"])
        self.assertIn("seal", report)
        self.assertTrue(verify_seal(report)["valid"])
        self.assertRegex(report["seal"]["fingerprint"], r"^NT-[0-9A-F]{12}$")

    def test_seal_covers_all_report_fields_except_seal_itself(self):
        report = sample_report()
        for key, value in (("summary", "changed"), ("notes", ["changed"]), ("status", "error"), ("manifest", {})):
            tampered = json.loads(json.dumps(report))
            tampered[key] = value
            with self.subTest(key=key):
                self.assertFalse(verify_seal(tampered)["valid"])

    def test_attach_seal_ignores_previous_seal(self):
        report = sample_report()
        resealed = attach_seal(report)
        self.assertTrue(verify_seal(resealed)["valid"])
        tampered = json.loads(json.dumps(report))
        tampered["data"]["path"] = "/changed"
        self.assertTrue(verify_seal(attach_seal(tampered))["valid"])
        self.assertEqual(verify_seal(tampered)["reason"], "Seal digest does not match report contents.")

    def test_missing_and_malformed_seals_fail(self):
        report = sample_report()
        no_seal = {key: value for key, value in report.items() if key != "seal"}
        result = verify_seal(no_seal)
        self.assertFalse(result["seal_present"])
        self.assertFalse(result["valid"])
        cases = {
            "algorithm": {**report["seal"], "algorithm": "md5"},
            "canonicalization": {**report["seal"], "canonicalization": "other"},
            "digest": {**report["seal"], "digest": "abc"},
            "fingerprint": {**report["seal"], "fingerprint": "NT-000000000000"},
        }
        for name, seal in cases.items():
            tampered = {**report, "seal": seal}
            with self.subTest(name=name):
                self.assertFalse(verify_seal(tampered)["valid"])

    def test_non_dict_report_is_invalid(self):
        self.assertFalse(verify_seal([])["valid"])
        report = verify_report_document([], "list.json")
        self.assertFalse(report["data"]["seal_present"])
        self.assertEqual(report["status"], "warning")

    def test_manifest_for_error_has_static_warning(self):
        report = make_report("Source Code Audit", "x", "error", "failed")
        self.assertFalse(report["manifest"]["run_completed"])
        self.assertIn("not necessarily", report["manifest"]["note"])


class VerifyReportTests(unittest.TestCase):
    def test_verify_document_ok_with_out_of_band_fingerprint(self):
        report = sample_report()
        fingerprint = "nt-" + report["seal"]["fingerprint"][3:].lower()
        result = verify_report_document(report, "r.json", fingerprint)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["data"]["seal_valid"])
        self.assertTrue(result["data"]["fingerprint_matches"])
        self.assertEqual(result["findings"], [])

    def test_verify_detects_tamper_and_fingerprint_mismatch(self):
        report = sample_report()
        tampered = json.loads(json.dumps(report))
        tampered["summary"] = "tampered"
        result = verify_report_document(tampered, "r.json")
        self.assertEqual(result["status"], "error")
        self.assertFalse(result["data"]["seal_valid"])
        self.assertTrue(any(item["title"] == "Witness Seal mismatch" for item in result["findings"]))

        mismatch = verify_report_document(report, "r.json", "NT-000000000000")
        self.assertEqual(mismatch["status"], "error")
        self.assertTrue(any(item["title"] == "Fingerprint mismatch" for item in mismatch["findings"]))

    def test_verify_missing_seal_is_warning_with_finding(self):
        report = {key: value for key, value in sample_report().items() if key != "seal"}
        result = verify_report_document(report, "legacy.json")
        self.assertEqual(result["status"], "warning")
        self.assertTrue(any("missing" in item["title"].lower() for item in result["findings"]))

    def test_malformed_fingerprint_and_files_return_error_reports(self):
        report = sample_report()
        self.assertEqual(verify_report_document(report, "r.json", "not-a-fingerprint")["status"], "error")
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(verify_report_file(str(Path(td) / "missing.json"))["status"], "error")
            bad = Path(td) / "bad.json"
            bad.write_text("[1, 2, 3]", encoding="utf-8")
            self.assertEqual(verify_report_file(str(bad))["status"], "error")
            broken = Path(td) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            self.assertEqual(verify_report_file(str(broken))["status"], "error")

    def test_loader_size_cap(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "r.json"
            write_json(sample_report(), path)
            with self.assertRaisesRegex(ValueError, "safety cap"):
                load_report_file(str(path), max_bytes=10)
            self.assertIsInstance(load_report_file(str(path), max_bytes=1024 * 1024), dict)


class DriftLensTests(unittest.TestCase):
    def test_identical_reports_have_no_drift(self):
        old = sample_report()
        new = sample_report()
        self.assertTrue(verify_seal(old)["valid"])
        self.assertTrue(verify_seal(new)["valid"])
        result = compare_reports(old, new)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["data"]["identical"])
        self.assertEqual(result["data"]["drift_count"], 0)
        self.assertEqual(result["findings"], [])

    def test_data_drift_ignores_elapsed_seconds(self):
        old = sample_report(data={"scheme": "https", "elapsed_seconds": 0.2, "headers": ["a"]})
        same = sample_report(data={"scheme": "https", "elapsed_seconds": 9.9, "headers": ["a"]})
        self.assertTrue(compare_reports(old, same)["data"]["identical"])
        changed = sample_report(data={"scheme": "https", "elapsed_seconds": 0.3, "headers": ["b"]})
        result = compare_reports(old, changed)
        self.assertEqual(result["status"], "warning")
        self.assertEqual([c["path"] for c in result["data"]["data_changes"]], ["data.headers", "data.headers"])
        self.assertEqual([c["kind"] for c in result["data"]["data_changes"]], ["added", "removed"])

    def test_findings_added_removed_and_status_change(self):
        old = sample_report(findings=[{"severity": "LOW", "title": "Old", "detail": "old"}])
        new = sample_report(findings=[{"severity": "HIGH", "title": "New", "detail": "new"}], data={"scheme": "https", "path": "/x", "network_request_made": False})
        result = compare_reports(old, new)
        self.assertEqual(result["data"]["drift_count"], 3)
        self.assertEqual(len(result["data"]["findings_added"]), 1)
        self.assertEqual(len(result["data"]["findings_removed"]), 1)
        self.assertIsNone(result["data"]["status_change"])
        new_clean = sample_report(data={"scheme": "https", "path": "/"})
        transition = compare_reports(old, new_clean)
        self.assertEqual(transition["data"]["status_change"], {"from": "warning", "to": "ok"})
        titles = [item["title"] for item in result["findings"]]
        self.assertTrue(any("New finding: New" in title for title in titles))
        self.assertTrue(any("Resolved finding: Old" in title for title in titles))
        self.assertTrue(any("data.path" in title for title in titles))

    def test_reordered_list_detected(self):
        old = sample_report(data={"items": [1, 2]})
        new = sample_report(data={"items": [2, 1]})
        result = compare_reports(old, new)
        change = result["data"]["data_changes"][0]
        self.assertEqual(change["kind"], "reordered")

    def test_target_change_is_flagged(self):
        old = sample_report(target="https://a.example/")
        new = sample_report(target="https://b.example/")
        result = compare_reports(old, new)
        self.assertEqual(result["status"], "warning")
        self.assertTrue(result["data"]["target_change"]["from"].startswith("https://a."))
        self.assertTrue(any("Target changed" in item["title"] for item in result["findings"]))

    def test_invalid_inputs_and_module_mismatch_return_errors(self):
        report = sample_report()
        other = make_report("IP Intelligence", "8.8.8.8", "ok", "x")
        self.assertEqual(compare_reports(report, other)["status"], "error")
        not_noxtrace = {**report, "tool": "OTHER"}
        self.assertEqual(compare_reports(report, not_noxtrace)["status"], "error")
        malformed = {**report}
        malformed["data"] = "not-an-object"
        self.assertEqual(compare_reports(malformed, report)["status"], "error")

    def test_tampered_input_report_is_flagged_before_truncation(self):
        old = sample_report()
        new = json.loads(json.dumps(old))
        new["summary"] = "modified after sealing"
        result = compare_reports(old, new)
        self.assertEqual(result["status"], "warning")
        self.assertEqual(result["findings"][0]["title"], "Input report seal mismatch: new")
        self.assertIn("failed Witness Seal", " ".join(result["notes"]))
        self.assertFalse(result["data"]["identical"])
        self.assertEqual(result["data"]["drift_count"], 1)
        self.assertIn("failed Witness Seal", result["summary"])

    def test_file_comparison(self):
        with tempfile.TemporaryDirectory() as td:
            old_path = Path(td) / "old.json"
            new_path = Path(td) / "new.json"
            write_json(sample_report(), old_path)
            write_json(sample_report(data={"scheme": "http", "path": "/", "network_request_made": False}), new_path)
            result = compare_report_files(str(old_path), str(new_path))
            self.assertEqual(result["status"], "warning")
            self.assertEqual(result["data"]["drift_count"], 1)
            self.assertEqual(compare_report_files(str(old_path), str(Path(td) / "missing.json"))["status"], "error")


class NewCliCommandTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_verify_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "report.json"
            report = sample_report()
            write_json(report, path)
            code, output, _ = self._run(["verify", str(path), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["status"], "ok")
            code, output, _ = self._run(["verify", str(path), "--fingerprint", report["seal"]["fingerprint"], "--json"])
            self.assertEqual(code, 0)
            tampered = json.loads(path.read_text())
            tampered["data"]["path"] = "/tampered"
            tampered_path = Path(td) / "tampered.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            code, output, _ = self._run(["verify", str(tampered_path), "--json", "--fail-on-findings"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output)["status"], "error")
            legacy = {key: value for key, value in report.items() if key != "seal"}
            legacy_path = Path(td) / "legacy.json"
            legacy_path.write_text(json.dumps(legacy), encoding="utf-8")
            code, output, _ = self._run(["verify", str(legacy_path), "--json", "--fail-on-findings"])
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(output)["status"], "warning")

    def test_diff_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            old_path = Path(td) / "old.json"
            new_path = Path(td) / "new.json"
            write_json(sample_report(), old_path)
            write_json(sample_report(data={"scheme": "http", "path": "/", "network_request_made": False}), new_path)
            code, output, _ = self._run(["diff", str(old_path), str(new_path), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["module"], "Report Drift Lens")
            code, _, _ = self._run(["diff", str(old_path), str(new_path), "--json", "--fail-on-findings"])
            self.assertEqual(code, 3)
            code, _, _ = self._run(["diff", str(old_path), str(Path(td) / "missing.json"), "--json"])
            self.assertEqual(code, 2)



class AuditRegressionTests(unittest.TestCase):
    def test_log_triage_bounds_stored_matches_but_counts_all(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "big.log"
            path.write_text("failed password for user\n" * 1005, encoding="utf-8")
            report = triage_log(str(path), max_lines=2000)
        self.assertEqual(report["data"]["match_count"], 1005)
        self.assertEqual(report["data"]["matches_stored"], 1000)
        self.assertEqual(len(report["data"]["matches"]), 1000)
        self.assertEqual(len(report["findings"]), 1000)
        self.assertTrue(any("first 1000 match records" in note for note in report["notes"]))

    def test_log_triage_limit_report_counts_matches(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "big.log"
            path.write_text("failed password for user\n" * 5, encoding="utf-8")
            report = triage_log(str(path), max_lines=2)
        self.assertEqual(report["status"], "warning")
        self.assertEqual(report["data"]["lines_scanned"], 2)
        self.assertEqual(report["data"]["match_count"], 2)
        self.assertTrue(report["data"]["truncated"])
        self.assertEqual(len(report["findings"]), 2)
        self.assertTrue(any("safety limit of 2 lines" in note for note in report["notes"]))

    def test_code_audit_rejects_boolean_limits_and_reports_truncation(self):
        self.assertEqual(audit_source("README.md", max_files=True)["status"], "error")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "many.py"
            path.write_text("eval(x)\n" * 1001, encoding="utf-8")
            report = audit_source(str(path))
        self.assertTrue(report["data"]["matches_truncated"])
        self.assertEqual(report["data"]["matches_count"], 1000)
        self.assertIn("at least 1000", report["summary"])
        self.assertTrue(any("1000-match" in note for note in report["notes"]))

    def test_webaudit_and_tls_reject_non_finite_or_out_of_range_timeouts_before_network(self):
        for value in (float("nan"), float("inf"), 0.0, 99.0, True):
            with self.subTest(module="web", value=value), patch("urllib.request.build_opener") as build:
                self.assertEqual(audit_url("https://example.com", value)["status"], "error")
                build.assert_not_called()
            with self.subTest(module="tls", value=value), patch("noxtrace.modules.tlscheck.socket.create_connection") as connect:
                self.assertEqual(inspect_tls("example.com", timeout=value)["status"], "error")
                connect.assert_not_called()

    def test_osv_rejects_bad_timeout_and_marks_truncated_records(self):
        with patch("urllib.request.urlopen") as open_url:
            self.assertEqual(check_osv("demo", "1.0", "PyPI", timeout=float("nan"))["status"], "error")
            open_url.assert_not_called()
        payload = {"vulns": [{"id": f"OSV-{index}"} for index in range(501)]}
        with patch("urllib.request.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())):
            report = check_osv("demo", "1.0", "PyPI")
        self.assertTrue(report["data"]["records_truncated"])
        self.assertEqual(report["data"]["vulnerability_count"], 501)
        self.assertEqual(report["data"]["parsed_advisories"], 500)
        self.assertTrue(any("first 500" in note for note in report["notes"]))

    def test_dns_rejects_non_string_record_types_before_lookup(self):
        with patch("noxtrace.modules.dnsintel.socket.getaddrinfo") as resolver:
            report = analyze_dns("example.com", [1])
        self.assertEqual(report["status"], "error")
        resolver.assert_not_called()


if __name__ == "__main__":
    unittest.main()
