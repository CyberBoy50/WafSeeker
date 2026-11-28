# WafSeeker

**WAF-rule tester / request-risk scorer CLI.**

WafSeeker scores any HTTP request for risk (0–100) and tests a WAF rule
set against a built-in suite of attack payloads, so you can validate a
WAF configuration before it goes live. Pure Python 3.8+, standard library
only, fully offline — no pip installs, no network, no accounts.

> DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
> authorized security testing only. You are using it on your own
> responsibility. The authors are not responsible for how you use it, or
> for anything that happens because of your use. Only test requests,
> systems, and data you own or have explicit written permission to test —
> testing anything else may be illegal (for example, PECA 2016 in
> Pakistan).

## What it does

| Command | What it does |
|---|---|
| `score` | Score one HTTP request 0–100 with severity, verdict and a per-finding breakdown (SQLi, XSS, path traversal, command injection, SSRF, scanner signatures, oversized payloads, suspicious encodings) |
| `test-rules` | Run the built-in suite of 30 attack payloads (27 attack + 3 benign controls) against a rule set and report which payloads are blocked/allowed, with coverage per attack class |
| `rules` | List the built-in rule set with descriptions and severities |
| `--rules <file>` | Use your own rule file (simple JSON: name, pattern, severity) instead of the built-in set |
| `--format json` | Machine-readable JSON output on every command |

Every finding ships with a plain-English explanation of why it matters
and per-rule fix guidance.

## Install

```bash
git clone https://github.com/CyberBoy50/WafSeeker.git
cd WafSeeker
python3 wafseeker.py rules
```

Requires Python 3.8 or newer. No dependencies.

## Usage

Score a suspicious request straight from the command line:

```bash
python3 wafseeker.py score --method GET --path /search --query "q=' OR 1=1--"
```

```
WafSeeker — request risk score
========================================
Request: GET /search?q=' OR 1=1--

Score:    40/100  (High)
Verdict:  BLOCK — high-risk request
Findings: 1
Categories: SQL Injection

[Critical] SQL injection — tautology / comment (WS-SQLI-01) — field: query
  matched: ' OR
  why: The request contains a classic SQL injection fragment: a tautology
  (OR 1=1), a UNION SELECT, or a SQL comment/terminator. An attacker uses
  these to change the meaning of a database query, for example to log in
  without a password or dump table contents.
  fix: Use parameterised queries / prepared statements everywhere; never
  build SQL by concatenating user input. Add a WAF rule that blocks SQL
  keywords and comment markers in parameters.
```

Score a request from a JSON file (see `fixtures/` for samples):

```bash
python3 wafseeker.py score --file fixtures/attack-xss.json
python3 wafseeker.py score --file fixtures/benign-search.json
```

Score with headers and a body:

```bash
python3 wafseeker.py score --method POST --path /login \
    --body "username=admin&password=x" \
    --header "User-Agent: sqlmap/1.7.2"
```

Test your rule set against the attack payload suite:

```bash
python3 wafseeker.py test-rules
```

```
WafSeeker — WAF rule test
========================================

Payloads: 30 (27 attack, 3 benign)
Attack blocked: 27/27 (100.0%)
False positives on benign: 0/3
Rules used: 20

Coverage by category:
  Command Injection            4/4 blocked (100.0%)
  Cross-Site Scripting         4/4 blocked (100.0%)
  Encoding Evasion             2/2 blocked (100.0%)
  Local/Remote File Inclusion  2/2 blocked (100.0%)
  Path Traversal               3/3 blocked (100.0%)
  Protocol Anomaly             1/1 blocked (100.0%)
  Reconnaissance               3/3 blocked (100.0%)
  SQL Injection                4/4 blocked (100.0%)
  Server-Side Request Forgery  3/3 blocked (100.0%)
  XML External Entity          1/1 blocked (100.0%)
```

Test your own rules instead of the built-in set:

```bash
python3 wafseeker.py test-rules --rules my-rules.json
python3 wafseeker.py score --path /secret-admin-panel --rules my-rules.json
```

Custom rule file format (object with a `rules` list, or a bare list):

```json
{
  "rules": [
    {
      "id": "CUSTOM-001",
      "name": "Block admin probe",
      "category": "Reconnaissance",
      "pattern": "/secret-admin-panel",
      "severity": "High",
      "description": "Blocks probes for the hidden admin panel.",
      "fix": "Do not expose admin panels on public paths.",
      "cwe": "CWE-200"
    }
  ]
}
```

JSON output for scripting:

```bash
python3 wafseeker.py score --path /search --query "q=hello" --format json
python3 wafseeker.py test-rules --format json
python3 wafseeker.py rules --format json
```

## Scoring

| Score | Severity | Verdict |
|---|---|---|
| 0 | Clean | ALLOW — clean request |
| 1–19 | Low | ALLOW — looks benign |
| 20–39 | Medium | REVIEW — suspicious request |
| 40–69 | High | BLOCK — high-risk request |
| 70–100 | Critical | BLOCK — high-risk request |

Weights: Critical 40, High 20, Medium 10, Low 5; the total is capped
at 100. A rule firing on several fields (path, query, headers, body)
counts once per field — a payload smeared across the whole request is
worse than one stray match.

## Rule table (20 built-in rules)

| Rule | Check | CWE | Severity |
|---|---|---|---|
| WS-SQLI-01 | SQL injection — tautology / comment | CWE-89 | Critical |
| WS-SQLI-02 | SQL injection — UNION SELECT | CWE-89 | High |
| WS-SQLI-03 | SQL injection — stacked query / destructive keyword | CWE-89 | High |
| WS-XSS-01 | XSS — script / iframe tag | CWE-79 | High |
| WS-XSS-02 | XSS — event handler / javascript: URI | CWE-79 | High |
| WS-XSS-03 | XSS — angle-bracket injection | CWE-79 | Medium |
| WS-TRAV-01 | Path traversal — dot-dot sequences | CWE-22 | High |
| WS-TRAV-02 | Path traversal — sensitive file path | CWE-22 | High |
| WS-CMDI-01 | Command injection — shell metacharacters | CWE-78 | Critical |
| WS-CMDI-02 | Command injection — command separator | CWE-78 | Medium |
| WS-SSRF-01 | SSRF — internal / cloud-metadata address | CWE-918 | High |
| WS-SSRF-02 | SSRF — URL parameter pointing at a host | CWE-918 | Medium |
| WS-SCAN-01 | Scanner / automated-tool User-Agent | CWE-200 | Medium |
| WS-SCAN-02 | Scanner — common probe paths | CWE-200 | Medium |
| WS-ENC-01 | Suspicious encoding — null byte / double encoding | CWE-176 | High |
| WS-ENC-02 | Suspicious encoding — hex / unicode escapes | CWE-176 | Low |
| WS-LFI-01 | File inclusion — wrapper / protocol scheme | CWE-98 | Critical |
| WS-XXE-01 | XML external entity (XXE) | CWE-611 | High |
| WS-PROT-01 | Protocol anomaly — unusual method / CRLF injection | CWE-113 | High |
| WS-SIZE-01 | Oversized payload | CWE-400 | Medium |

## Tests

```bash
python3 -m unittest test_wafseeker -v
```

82 tests, all passing. They cover the scorer on synthetic benign and
attack requests for every attack class, the rule tester on the payload
suite (100% attack coverage, 0 false positives on the benign controls),
custom rule loading, CLI parsing, JSON output, and edge cases (empty
body, binary input, 2 MB payload, malformed JSON, missing files).

## Origin — 100% original code

WafSeeker is **100% original code written from scratch**. It is built
from the public *concept* of a Web Application Firewall as described by
[Check Risk WAF](https://github.com/Check-Risk-WAF) (969 stars, as
verified on 2026-11-28) — an all-in-one WAF with Anti-Bot and Anti-DDoS
protection that inspects HTTP traffic for OWASP Top 10 attacks.

That repository is **README-only: it contains no code and states no
license** — only a `README.md` (plus an `assets` folder) describing the
product. There was therefore nothing to copy, and nothing was copied:
every rule pattern, every payload, and every line of the scorer in this
project was written originally for WafSeeker. The concept source is
credited here because the WAF idea itself inspired the tool.

## License

MIT — see [LICENSE](LICENSE).
