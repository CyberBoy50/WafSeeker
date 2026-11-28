#!/usr/bin/env python3
"""Tests for WafSeeker — stdlib unittest only.

Run:  python3 -m unittest test_wafseeker -v
      (or: python3 test_wafseeker.py)

Tests use synthetic benign and attack requests only — nothing is sent to
any live system.
"""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import wafseeker
from wafseeker import (
    BUILTIN_RULES,
    PAYLOADS,
    Rule,
    _payload_to_request,
    _safe_text,
    format_rules_text,
    format_score_text,
    format_test_text,
    load_custom_rules,
    load_request_file,
    main,
    normalise_request,
    score_request,
    severity_for_score,
    test_rules,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def req(**kwargs):
    """Build a normalised request from keyword args."""
    base = {"method": "GET", "path": "/", "query": "",
            "headers": [], "body": ""}
    base.update(kwargs)
    return normalise_request(base)


def run_cli(argv):
    """Run main() capturing stdout/stderr; return (exit_code, out, err)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestSeverityBands(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(severity_for_score(0), "Clean")

    def test_low(self):
        self.assertEqual(severity_for_score(1), "Low")
        self.assertEqual(severity_for_score(19), "Low")

    def test_medium(self):
        self.assertEqual(severity_for_score(20), "Medium")
        self.assertEqual(severity_for_score(39), "Medium")

    def test_high(self):
        self.assertEqual(severity_for_score(40), "High")
        self.assertEqual(severity_for_score(69), "High")

    def test_critical(self):
        self.assertEqual(severity_for_score(70), "Critical")
        self.assertEqual(severity_for_score(100), "Critical")


class TestBenignScoring(unittest.TestCase):
    def test_plain_search_is_clean(self):
        result = score_request(req(path="/search",
                                   query="q=wireless+headphones&page=2"))
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["severity"], "Clean")
        self.assertEqual(result["finding_count"], 0)
        self.assertIn("clean", result["verdict"].lower())

    def test_normal_post_login_is_clean(self):
        result = score_request(req(
            method="POST", path="/login",
            body="username=jahanzaib&password=hunter2",
            headers=["Content-Type: application/x-www-form-urlencoded"]))
        self.assertEqual(result["score"], 0)

    def test_benign_fixture_file_scores_clean(self):
        loaded, error = load_request_file(str(FIXTURES / "benign-search.json"))
        self.assertIsNone(error)
        result = score_request(loaded)
        self.assertEqual(result["score"], 0)

    def test_empty_request_is_clean(self):
        result = score_request(req())
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["severity"], "Clean")

    def test_ordinary_punctuation_not_flagged(self):
        # Semicolons and ampersands appear in normal text; a lone one
        # without a command should not trigger command injection.
        result = score_request(req(path="/about",
                                   query="note=hello%3B+world"))
        self.assertEqual(result["score"], 0)


class TestAttackScoring(unittest.TestCase):
    def test_sqli_tautology_is_critical(self):
        result = score_request(req(path="/search", query="q=' OR 1=1--"))
        self.assertGreaterEqual(result["score"], 40)
        self.assertIn(result["severity"], ("High", "Critical"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SQLI-01", ids)

    def test_sqli_union_select(self):
        result = score_request(
            req(path="/products",
                query="id=1 UNION SELECT username,password FROM users"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SQLI-02", ids)
        self.assertGreaterEqual(result["score"], 20)

    def test_sqli_stacked_drop(self):
        result = score_request(req(
            method="POST", path="/login",
            body="username=admin'; DROP TABLE users;--"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SQLI-03", ids)

    def test_xss_script_tag(self):
        result = score_request(req(
            path="/search", query="q=<script>alert(1)</script>"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XSS-01", ids)
        self.assertGreaterEqual(result["score"], 20)

    def test_xss_event_handler(self):
        result = score_request(req(
            path="/profile", query="name=<img src=x onerror=alert(1)>"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XSS-02", ids)

    def test_xss_javascript_uri(self):
        result = score_request(
            req(path="/go", query="next=javascript:alert(document.cookie)"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XSS-02", ids)

    def test_path_traversal(self):
        result = score_request(req(
            path="/download", query="file=../../../../etc/passwd"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-TRAV-01", ids)
        self.assertIn("WS-TRAV-02", ids)

    def test_encoded_traversal(self):
        result = score_request(req(
            path="/static", query="f=%2e%2e%2f%2e%2e%2fetc%2fpasswd"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-TRAV-01", ids)

    def test_command_injection_semicolon(self):
        result = score_request(req(path="/ping", query="host=127.0.0.1;id"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-CMDI-01", ids)
        self.assertIn(result["severity"], ("High", "Critical"))

    def test_command_injection_dollar_paren(self):
        result = score_request(req(method="POST", path="/api/run",
                                   body="cmd=$(whoami)"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-CMDI-01", ids)

    def test_ssrf_metadata(self):
        result = score_request(req(
            path="/fetch",
            query="url=http://169.254.169.254/latest/meta-data/"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SSRF-01", ids)

    def test_ssrf_localhost(self):
        result = score_request(req(
            path="/proxy", query="url=http://localhost:8080/admin"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SSRF-01", ids)

    def test_scanner_user_agent(self):
        result = score_request(req(
            path="/id", query="id=1",
            headers=["User-Agent: sqlmap/1.7.2"]))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SCAN-01", ids)

    def test_probe_path(self):
        result = score_request(req(path="/.git/config"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SCAN-02", ids)

    def test_null_byte_encoding(self):
        result = score_request(req(path="/file",
                                   query="name=report.pdf%00.exe"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-ENC-01", ids)

    def test_double_encoding(self):
        result = score_request(req(path="/a",
                                   query="f=%252e%252e%252fetc%252fpasswd"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-ENC-01", ids)

    def test_lfi_php_wrapper(self):
        result = score_request(req(
            path="/page",
            query="file=php://filter/convert.base64-encode/resource=index"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-LFI-01", ids)

    def test_xxe(self):
        result = score_request(req(
            method="POST", path="/api/xml",
            body='<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
                 '"file:///etc/passwd">]>'))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XXE-01", ids)

    def test_crlf_injection(self):
        result = score_request(req(
            path="/redir", query="u=x%0d%0aSet-Cookie:%20admin=1"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-PROT-01", ids)

    def test_attack_fixture_files(self):
        for name in ("attack-sqli.json", "attack-xss.json"):
            loaded, error = load_request_file(str(FIXTURES / name))
            self.assertIsNone(error, name)
            result = score_request(loaded)
            self.assertGreaterEqual(result["score"], 20, name)
            self.assertGreaterEqual(result["finding_count"], 1, name)

    def test_score_is_capped_at_100(self):
        # A request stuffed with every attack class must not exceed 100.
        body = ("' OR 1=1-- UNION SELECT * FROM users; DROP TABLE users; "
                "<script>alert(1)</script> ../../etc/passwd ;id "
                "http://169.254.169.254/ php://filter")
        result = score_request(req(method="POST", path="/x",
                                   query="q=" + body, body=body))
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["severity"], "Critical")
        self.assertIn("BLOCK", result["verdict"])

    def test_findings_carry_explanation_and_fix(self):
        result = score_request(req(path="/search", query="q=' OR 1=1--"))
        for finding in result["findings"]:
            self.assertTrue(finding["explanation"])
            self.assertTrue(finding["fix"])
            self.assertTrue(finding["category"])
            self.assertTrue(finding["matched"])

    def test_oversized_body_flagged(self):
        result = score_request(req(method="POST", path="/upload",
                                   body="A" * 120 * 1024))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SIZE-01", ids)

    def test_huge_payload_does_not_crash(self):
        result = score_request(req(method="POST", path="/upload",
                                   body="A" * (2 * 1024 * 1024)))
        self.assertLessEqual(result["score"], 100)
        self.assertGreaterEqual(result["finding_count"], 1)


class TestEdgeCases(unittest.TestCase):
    def test_empty_body(self):
        result = score_request(req(method="POST", path="/login", body=""))
        self.assertEqual(result["score"], 0)

    def test_binary_body_bytes(self):
        request = normalise_request({
            "method": "POST", "path": "/upload", "query": "",
            "headers": [],
            "body": b"\x89PNG\r\n\x1a\n\x00\xff\xfe<script>alert(1)</script>",
        })
        result = score_request(request)
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XSS-01", ids)

    def test_none_and_numeric_fields(self):
        request = normalise_request({
            "method": None, "path": None, "query": 123,
            "headers": None, "body": None,
        })
        result = score_request(request)
        self.assertEqual(result["score"], 0)

    def test_non_dict_request(self):
        self.assertEqual(normalise_request(None)["method"], "GET")
        self.assertEqual(normalise_request("junk")["path"], "/")

    def test_headers_as_dict(self):
        request = normalise_request({
            "method": "GET", "path": "/id", "query": "id=1",
            "headers": {"User-Agent": "sqlmap/1.7.2"}, "body": "",
        })
        result = score_request(request)
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-SCAN-01", ids)

    def test_safe_text_handles_anything(self):
        self.assertEqual(_safe_text(None), "")
        self.assertEqual(_safe_text(42), "42")
        self.assertEqual(_safe_text(b"\xff\xfe"), "\ufffd\ufffd")
        self.assertIn("a", _safe_text({"a": 1}))

    def test_case_insensitive_matching(self):
        result = score_request(req(path="/search",
                                   query="q=<SCRIPT>ALERT(1)</SCRIPT>"))
        ids = [f["rule_id"] for f in result["findings"]]
        self.assertIn("WS-XSS-01", ids)

    def test_malformed_request_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write("{not valid json")
            path = handle.name
        loaded, error = load_request_file(path)
        self.assertIsNone(loaded)
        self.assertIn("Invalid JSON", error)

    def test_missing_request_file(self):
        loaded, error = load_request_file("/no/such/file.json")
        self.assertIsNone(loaded)
        self.assertIn("Could not read", error)

    def test_non_object_request_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write('["a", "b"]')
            path = handle.name
        loaded, error = load_request_file(path)
        self.assertIsNone(loaded)
        self.assertIn("JSON object", error)


class TestCustomRules(unittest.TestCase):
    def test_fixture_custom_rules_load(self):
        rules, warnings = load_custom_rules(
            str(FIXTURES / "custom-rules.json"))
        self.assertEqual(warnings, [])
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].id, "CUSTOM-001")
        self.assertEqual(rules[1].id, "CUSTOM-002")

    def test_custom_rule_fires(self):
        rules, _ = load_custom_rules(str(FIXTURES / "custom-rules.json"))
        result = score_request(req(path="/secret-admin-panel"), rules=rules)
        self.assertEqual(result["finding_count"], 1)
        self.assertEqual(result["findings"][0]["rule_id"], "CUSTOM-001")

    def test_custom_rules_replace_builtin(self):
        rules, _ = load_custom_rules(str(FIXTURES / "custom-rules.json"))
        result = score_request(req(path="/search", query="q=' OR 1=1--"),
                               rules=rules)
        self.assertEqual(result["finding_count"], 0)

    def test_bad_pattern_skipped_with_warning(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump({"rules": [
                {"name": "bad", "pattern": "([unclosed", "severity": "High"},
                {"name": "good", "pattern": "hello", "severity": "Low"},
            ]}, handle)
            path = handle.name
        rules, warnings = load_custom_rules(path)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].name, "good")
        self.assertTrue(any("bad" in w for w in warnings))

    def test_missing_name_or_pattern_skipped(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump({"rules": [
                {"name": "no pattern"},
                {"pattern": "x"},
                {"name": "ok", "pattern": "ok-pattern"},
            ]}, handle)
            path = handle.name
        rules, warnings = load_custom_rules(path)
        self.assertEqual(len(rules), 1)
        self.assertEqual(len(warnings), 2)

    def test_unknown_severity_defaults_to_medium(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump({"rules": [
                {"name": "weird", "pattern": "x", "severity": "Extreme"},
            ]}, handle)
            path = handle.name
        rules, warnings = load_custom_rules(path)
        self.assertEqual(rules[0].severity, "Medium")
        self.assertTrue(any("Extreme" in w for w in warnings))

    def test_bare_list_format_accepted(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump([{"name": "list-rule", "pattern": "abc",
                        "severity": "Low"}], handle)
            path = handle.name
        rules, warnings = load_custom_rules(path)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].name, "list-rule")

    def test_invalid_json_rules_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write("not json at all")
            path = handle.name
        rules, warnings = load_custom_rules(path)
        self.assertEqual(rules, [])
        self.assertTrue(any("Invalid JSON" in w for w in warnings))

    def test_missing_rules_file(self):
        rules, warnings = load_custom_rules("/no/such/rules.json")
        self.assertEqual(rules, [])
        self.assertTrue(any("Could not read" in w for w in warnings))


class TestRuleTester(unittest.TestCase):
    def test_payload_suite_covers_all_attack_classes(self):
        categories = {p[0] for p in PAYLOADS}
        for expected in ("SQL Injection", "Cross-Site Scripting",
                         "Path Traversal", "Command Injection",
                         "Server-Side Request Forgery",
                         "Local/Remote File Inclusion",
                         "XML External Entity", "Encoding Evasion",
                         "Protocol Anomaly", "Reconnaissance", "Benign"):
            self.assertIn(expected, categories)

    def test_attack_coverage_is_high(self):
        report = test_rules()
        summary = report["summary"]
        self.assertGreaterEqual(summary["attack_coverage_pct"], 90.0)
        self.assertEqual(summary["false_positives"], 0)

    def test_benign_payloads_allowed(self):
        report = test_rules()
        benign = [r for r in report["results"]
                  if r["category"] == "Benign"]
        self.assertEqual(len(benign), 3)
        self.assertTrue(all(not r["blocked"] for r in benign))

    def test_every_attack_payload_blocked(self):
        report = test_rules()
        missed = [r["label"] for r in report["results"]
                  if r["category"] != "Benign" and not r["blocked"]]
        self.assertEqual(missed, [])

    def test_payload_to_request_parsing(self):
        request = _payload_to_request(
            "POST /login HTTP/1.1\nusername=admin'; DROP TABLE users;--")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["path"], "/login")
        self.assertIn("DROP TABLE", request["body"])

    def test_payload_query_split(self):
        request = _payload_to_request(
            "GET /search?q=' OR 1=1-- HTTP/1.1")
        self.assertEqual(request["path"], "/search")
        self.assertEqual(request["query"], "q=' OR 1=1--")

    def test_test_rules_with_custom_rules(self):
        rules, _ = load_custom_rules(str(FIXTURES / "custom-rules.json"))
        report = test_rules(rules=rules)
        self.assertEqual(report["summary"]["attack_blocked"], 0)
        self.assertEqual(report["summary"]["rules_used"], 2)

    def test_coverage_table_matches_results(self):
        report = test_rules()
        for category, stats in report["coverage"].items():
            items = [r for r in report["results"]
                     if r["category"] == category]
            self.assertEqual(stats["total"], len(items))
            self.assertEqual(stats["blocked"],
                             sum(1 for r in items if r["blocked"]))


class TestBuiltinRules(unittest.TestCase):
    def test_rules_all_compile(self):
        self.assertGreaterEqual(len(BUILTIN_RULES), 15)
        for rule in BUILTIN_RULES:
            self.assertTrue(rule.valid, rule.id)

    def test_rule_ids_unique(self):
        ids = [r.id for r in BUILTIN_RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_severities_valid(self):
        for rule in BUILTIN_RULES:
            self.assertIn(rule.severity,
                          ("Critical", "High", "Medium", "Low"))

    def test_rules_have_description_and_fix(self):
        for rule in BUILTIN_RULES:
            self.assertTrue(rule.description.strip(), rule.id)
            self.assertTrue(rule.fix.strip(), rule.id)

    def test_rule_to_dict_round_trip(self):
        data = BUILTIN_RULES[0].to_dict()
        self.assertEqual(data["id"], BUILTIN_RULES[0].id)
        self.assertIn("pattern", data)
        self.assertIn("fix", data)


class TestCli(unittest.TestCase):
    def test_rules_command_lists_rules(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("WS-SQLI-01", out)
        self.assertIn("WS-XSS-01", out)

    def test_rules_json(self):
        code, out, _ = run_cli(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data), len(BUILTIN_RULES))
        self.assertEqual(data[0]["id"], BUILTIN_RULES[0].id)

    def test_score_cli_attack(self):
        code, out, _ = run_cli(
            ["score", "--path", "/search", "--query", "q=' OR 1=1--"])
        self.assertEqual(code, 0)
        self.assertIn("Score:", out)
        self.assertIn("WS-SQLI-01", out)

    def test_score_cli_json(self):
        code, out, _ = run_cli(
            ["score", "--path", "/search", "--query", "q=hello",
             "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["severity"], "Clean")

    def test_score_cli_file(self):
        code, out, _ = run_cli(
            ["score", "--file", str(FIXTURES / "attack-sqli.json")])
        self.assertEqual(code, 0)
        self.assertIn("WS-SQLI-01", out)

    def test_score_cli_missing_file_errors(self):
        code, out, err = run_cli(["score", "--file", "/no/such.json"])
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_score_cli_custom_rules(self):
        code, out, _ = run_cli(
            ["score", "--path", "/secret-admin-panel",
             "--rules", str(FIXTURES / "custom-rules.json")])
        self.assertEqual(code, 0)
        self.assertIn("CUSTOM-001", out)

    def test_score_cli_bad_rules_file_errors(self):
        code, out, err = run_cli(
            ["score", "--path", "/", "--rules", "/no/such.json"])
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_test_rules_cli(self):
        code, out, _ = run_cli(["test-rules"])
        self.assertEqual(code, 0)
        self.assertIn("Attack blocked:", out)
        self.assertIn("False positives", out)

    def test_test_rules_cli_json(self):
        code, out, _ = run_cli(["test-rules", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertIn("summary", data)
        self.assertIn("results", data)
        self.assertGreaterEqual(data["summary"]["attack_coverage_pct"], 90.0)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_no_subcommand_exits_nonzero(self):
        with self.assertRaises(SystemExit):
            main([])


class TestFormatting(unittest.TestCase):
    def test_score_text_clean(self):
        text = format_score_text(score_request(req()))
        self.assertIn("Score:    0/100", text)
        self.assertIn("clean", text.lower())

    def test_score_text_attack(self):
        text = format_score_text(
            score_request(req(path="/search", query="q=' OR 1=1--")))
        self.assertIn("why:", text)
        self.assertIn("fix:", text)

    def test_rules_text(self):
        text = format_rules_text(BUILTIN_RULES)
        self.assertIn("WS-SQLI-01", text)
        self.assertIn("pattern:", text)

    def test_test_text(self):
        text = format_test_text(test_rules())
        self.assertIn("BLOCKED", text)
        self.assertIn("Coverage by category:", text)


if __name__ == "__main__":
    unittest.main()
