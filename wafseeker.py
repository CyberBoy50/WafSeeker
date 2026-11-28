#!/usr/bin/env python3
"""
WafSeeker v1.0.0 — WAF-rule tester / request-risk scorer CLI.

Scores HTTP requests for risk (0-100) and tests WAF rule sets against a
built-in suite of attack payloads, so you can validate a WAF configuration
before it goes live. Pure Python 3.8+, standard library only, fully offline.

100% ORIGINAL code, written from scratch from the public CONCEPT of a
Web Application Firewall as described by Check Risk WAF
(https://github.com/Check-Risk-WAF, 969 stars as verified 2026-11-28).
That repository is README-only: it contains no code and states no license,
so nothing was copied from it — only the general idea of "a WAF that
inspects HTTP requests for OWASP Top 10 attacks" was used as inspiration.

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only test requests,
systems, and data you own or have explicit written permission to test —
testing anything else may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python3 wafseeker.py score --method GET --path /search --query "q=hello"
    python3 wafseeker.py score --file fixtures/attack-sqli.json
    python3 wafseeker.py score --method POST --path /login \\
        --body "user=admin&pass=x" --header "User-Agent: curl/8.0"
    python3 wafseeker.py test-rules [--rules my-rules.json] [--format json]
    python3 wafseeker.py rules [--format json]
"""

import argparse
import json
import re
import sys
from pathlib import Path

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only test requests, "
    "systems, and data you own or have explicit written permission to test — "
    "testing anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

# ---------------------------------------------------------------------------
# Rule model
# ---------------------------------------------------------------------------

# Severity weights used by the scorer. A single Critical hit does not by
# itself max out the score; several corroborating signals push it higher.
SEVERITY_WEIGHTS = {
    "Critical": 40,
    "High": 20,
    "Medium": 10,
    "Low": 5,
}

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")

# Requests larger than this are flagged as oversized payloads.
MAX_BODY_BYTES = 100 * 1024          # 100 KiB body
MAX_TOTAL_BYTES = 200 * 1024         # 200 KiB whole request


class Rule(object):
    """One WAF detection rule: a regex checked against request text."""

    def __init__(self, rule_id, name, category, pattern, severity,
                 description, fix, cwe=None, fields=None):
        self.id = rule_id
        self.name = name
        self.category = category
        self.pattern = pattern
        self.severity = severity if severity in VALID_SEVERITIES else "Medium"
        self.description = description
        self.fix = fix
        self.cwe = cwe
        # Fields this rule is checked against; None means all fields.
        # (A ';' inside a normal User-Agent like "Win64; x64" is not an
        # attack, so the generic separator rule skips headers.)
        self.fields = fields
        try:
            self._regex = re.compile(pattern, re.IGNORECASE)
        except re.error:
            self._regex = None

    @property
    def valid(self):
        return self._regex is not None

    def match(self, text):
        """Return the matched snippet, or None if the rule does not fire."""
        if self._regex is None or not text:
            return None
        found = self._regex.search(text)
        if found is None:
            return None
        snippet = found.group(0)
        if len(snippet) > 120:
            snippet = snippet[:117] + "..."
        return snippet

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "pattern": self.pattern,
            "severity": self.severity,
            "description": self.description,
            "fix": self.fix,
            "cwe": self.cwe,
        }


def _rule(rule_id, name, category, pattern, severity, description, fix,
          cwe=None, fields=None):
    return Rule(rule_id, name, category, pattern, severity, description,
                fix, cwe, fields)


# ---------------------------------------------------------------------------
# Built-in rule set (all patterns written originally for this tool)
# ---------------------------------------------------------------------------

BUILTIN_RULES = [
    _rule(
        "WS-SQLI-01", "SQL injection — tautology / comment",
        "SQL Injection",
        r"(\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|\bor\s+'?1'?\s*=\s*'?1'?\b|'\s+or\s+|\bunion\b.{0,20}\bselect\b|--\s*$|/\*.*?\*/|'\s*;\s*(drop|delete|update|insert)\b)",
        "Critical",
        "The request contains a classic SQL injection fragment: a tautology "
        "(OR 1=1), a UNION SELECT, or a SQL comment/terminator. An attacker "
        "uses these to change the meaning of a database query, for example "
        "to log in without a password or dump table contents.",
        "Use parameterised queries / prepared statements everywhere; never "
        "build SQL by concatenating user input. Add a WAF rule that blocks "
        "SQL keywords and comment markers in parameters.",
        "CWE-89",
    ),
    _rule(
        "WS-SQLI-02", "SQL injection — UNION SELECT",
        "SQL Injection",
        r"\bunion\b(\s+all)?\s+select\b",
        "High",
        "A UNION SELECT fragment was found. Attackers use it to append a "
        "second query and read data from other tables through the same "
        "response.",
        "Use parameterised queries. Block UNION SELECT in untrusted input "
        "at the WAF, and return generic errors so table/column names never "
        "leak.",
        "CWE-89",
    ),
    _rule(
        "WS-SQLI-03", "SQL injection — stacked query / destructive keyword",
        "SQL Injection",
        r";\s*(drop|delete|update|insert|truncate|alter|create|exec|execute)\b",
        "High",
        "A second SQL statement (stacked query) or a destructive keyword "
        "follows a semicolon. This is how attackers delete or alter data "
        "once injection is possible.",
        "Use parameterised queries and a database account with least "
        "privilege (no DROP/ALTER rights for the web app). Block stacked "
        "statements at the WAF.",
        "CWE-89",
    ),
    _rule(
        "WS-XSS-01", "Cross-site scripting — script / iframe tag",
        "Cross-Site Scripting",
        r"<\s*(script|iframe|object|embed|svg|math)\b[^>]*>",
        "High",
        "An HTML tag that can run code (<script>, <iframe>, <svg> and "
        "similar) was found in the request. If this input is reflected in a "
        "page without escaping, an attacker can run JavaScript in a victim's "
        "browser and steal sessions.",
        "Escape all user input on output (context-aware encoding) and set a "
        "Content-Security-Policy. Block raw HTML tags in parameters at the "
        "WAF.",
        "CWE-79",
    ),
    _rule(
        "WS-XSS-02", "Cross-site scripting — event handler / javascript: URI",
        "Cross-Site Scripting",
        r"\bon\w+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*text/html",
        "High",
        "An inline event handler (onerror, onclick, ...) or a javascript: "
        "URI was found. These let an attacker execute code without a "
        "<script> tag, so tag-only filters miss them.",
        "Escape output and strip event-handler attributes from user-supplied "
        "HTML. Block javascript: and data:text/html URIs at the WAF.",
        "CWE-79",
    ),
    _rule(
        "WS-XSS-03", "Cross-site scripting — angle-bracket injection",
        "Cross-Site Scripting",
        r"<\s*[a-z][a-z0-9]*\b[^>]*>",
        "Medium",
        "A raw HTML tag was found in the request. On its own it may be "
        "harmless markup, but combined with reflection it is the first step "
        "toward stored or reflected XSS.",
        "Escape angle brackets in user input on output. If the application "
        "never needs HTML from users, block '<' and '>' in parameters.",
        "CWE-79",
    ),
    _rule(
        "WS-TRAV-01", "Path traversal — dot-dot sequences",
        "Path Traversal",
        r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e%252f|%c0%ae%c0%ae%c0%af)",
        "High",
        "Dot-dot sequences (../, ..\\, or encoded variants) were found. "
        "Attackers use them to escape the intended directory and read "
        "files such as /etc/passwd or application config.",
        "Resolve user-supplied paths against a fixed base directory and "
        "reject any path that escapes it. Block dot-dot sequences at the "
        "WAF.",
        "CWE-22",
    ),
    _rule(
        "WS-TRAV-02", "Path traversal — sensitive file path",
        "Path Traversal",
        r"(/etc/passwd|/etc/shadow|/proc/self|/windows/win\.ini|win\.ini|/\.git/config|web\.config|\.env\b)",
        "High",
        "The request names a sensitive system or application file. This is "
        "a strong sign of a traversal or file-disclosure attempt.",
        "Never serve files by user-supplied paths. Allow-list the files a "
        "user may request and block known sensitive filenames at the WAF.",
        "CWE-22",
    ),
    _rule(
        "WS-CMDI-01", "Command injection — shell metacharacters",
        "Command Injection",
        r"(;\s*(id|whoami|cat|ls|pwd|uname|wget|curl|nc|bash|sh)\b|\|\s*(id|whoami|cat|ls|bash|sh)\b|`[^`]{1,60}`|\$\(\s*(id|whoami|cat|ls|uname|wget|curl|bash|sh)\b|&&\s*(id|whoami|cat|ls|bash|sh)\b)",
        "Critical",
        "Shell metacharacters followed by a system command (; id, | cat, "
        "$(whoami), backticks, ...) were found. If input reaches a shell, "
        "the attacker can run arbitrary commands on the server.",
        "Never pass user input to a shell. Use fixed argument lists "
        "(subprocess without shell=True) and strict allow-lists. Block "
        "shell metacharacters in parameters at the WAF.",
        "CWE-78",
    ),
    _rule(
        "WS-CMDI-02", "Command injection — command separator",
        "Command Injection",
        r"(;\s*\w+|\|\s*\w+|&&\s*\w+|\|\|\s*\w+)",
        "Medium",
        "A shell command separator (; | && ||) followed by text was found. "
        "By itself this can be legitimate punctuation, but in a parameter it "
        "is the shape of a command-injection attempt. (A single '&' is not "
        "flagged: it is the normal separator between query parameters.)",
        "Avoid shell execution entirely. If a separator is genuinely "
        "needed, validate the value against a strict allow-list first.",
        "CWE-78",
        fields=("method", "path", "query", "body"),
    ),
    _rule(
        "WS-SSRF-01", "SSRF — internal / cloud-metadata address",
        "Server-Side Request Forgery",
        r"(169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|::1|\[::1\])",
        "High",
        "The request references an internal address: localhost, a private "
        "network range, or a cloud metadata endpoint (169.254.169.254). "
        "Attackers use SSRF to make the server fetch internal services and "
        "steal cloud credentials.",
        "Validate and allow-list outbound URLs; block private, loopback, "
        "link-local and metadata ranges, and resolve hostnames before "
        "fetching (DNS rebinding check).",
        "CWE-918",
    ),
    _rule(
        "WS-SSRF-02", "SSRF — URL parameter pointing at a host",
        "Server-Side Request Forgery",
        r"\b(url|uri|redirect|next|target|dest|file|path|load|fetch|image|proxy)\s*=\s*(https?://|//)[^\s&\"']+",
        "Medium",
        "A parameter that looks like a URL (url=, redirect=, file=, ...) "
        "points at an external host. If the server fetches that URL, the "
        "parameter is an SSRF / open-redirect surface.",
        "Allow-list the hosts the server may fetch, and validate the "
        "scheme and host after following redirects. Never fetch a raw "
        "user-supplied URL.",
        "CWE-918",
    ),
    _rule(
        "WS-SCAN-01", "Scanner / automated-tool User-Agent",
        "Reconnaissance",
        r"(sqlmap|nikto|nmap|dirbuster|gobuster|wfuzz|hydra|burpsuite|zap|acunetix|nessus|masscan|nuclei|ffuf|dirb|wpscan|havij|metasploit)",
        "Medium",
        "The User-Agent names a well-known scanning or exploitation tool "
        "(sqlmap, nikto, Burp, Nuclei, ...). Legitimate users do not browse "
        "with these; this is almost always automated probing.",
        "Block known scanner User-Agents at the WAF and rate-limit "
        "aggressive sources. Keep a human-friendly challenge (CAPTCHA / "
        "proof-of-work) for suspicious automation.",
        "CWE-200",
    ),
    _rule(
        "WS-SCAN-02", "Scanner — common probe paths",
        "Reconnaissance",
        r"(/\.git/|/\.env|/wp-admin|/phpmyadmin|/admin\.php|/\.svn/|/backup\.|/\.aws/credentials|/actuator/|/\.well-known/)",
        "Medium",
        "The path targets a file or admin area scanners probe for "
        "(.git, .env, phpMyAdmin, wp-admin, actuator, ...). Real users "
        "rarely request these directly.",
        "Do not expose .git, .env, backups or admin panels on the public "
        "site. Block probe paths at the WAF and alert on repeated hits.",
        "CWE-200",
    ),
    _rule(
        "WS-ENC-01", "Suspicious encoding — null byte / double encoding",
        "Encoding Evasion",
        r"(%00|%252e|%252f|%255c|%c0%80|%c0%ae|\\x00|\\u0000|%u00)",
        "High",
        "A null byte (%00) or double-encoded sequence was found. Attackers "
        "use these to smuggle a payload past a filter that only decodes "
        "once, or to truncate a filename check.",
        "Decode input fully (repeatedly, until stable) before validating, "
        "then reject null bytes and overlong UTF-8. Block %00 and double "
        "encoding at the WAF.",
        "CWE-176",
    ),
    _rule(
        "WS-ENC-02", "Suspicious encoding — hex / unicode escapes",
        "Encoding Evasion",
        r"(%[0-9a-f]{2}){4,}|(\\x[0-9a-f]{2}){4,}|(\\u[0-9a-f]{4}){3,}",
        "Low",
        "A long run of percent- or unicode-escapes was found. This is often "
        "an attempt to hide a payload from a simple pattern filter.",
        "Decode input before applying security checks, and apply the same "
        "rules to the decoded form. Flag heavily-encoded parameters.",
        "CWE-176",
    ),
    _rule(
        "WS-LFI-01", "File inclusion — wrapper / protocol scheme",
        "Local/Remote File Inclusion",
        r"(php://|expect://|data://|file://|zip://|phar://|/proc/self/environ)",
        "Critical",
        "A PHP/stream wrapper (php://filter, expect://, data://, file://) "
        "was found. These are used for local and remote file inclusion to "
        "read source code or execute code.",
        "Never include files by user-supplied paths. Disable dangerous "
        "wrappers (allow_url_include off) and block wrapper schemes at "
        "the WAF.",
        "CWE-98",
    ),
    _rule(
        "WS-XXE-01", "XML external entity (XXE)",
        "XML External Entity",
        r"<!\s*ENTITY\b|<!\s*DOCTYPE[^>]*\[|SYSTEM\s+[\"']",
        "High",
        "An XML DOCTYPE with an ENTITY or SYSTEM declaration was found. "
        "Attackers use XXE to read local files or probe internal services "
        "through an XML parser.",
        "Disable DTDs and external entities in the XML parser "
        "(secure processing on). Reject XML containing DOCTYPE at the WAF "
        "unless the application genuinely needs it.",
        "CWE-611",
    ),
    _rule(
        "WS-PROT-01", "Protocol anomaly — unusual method / CRLF injection",
        "Protocol Anomaly",
        r"(\r\n|\n\s*(set-cookie|location|content-type)\s*:|%0d%0a|%0a%0d)",
        "High",
        "A CRLF sequence or an injected response header was found. This is "
        "response-splitting / header injection: an attacker smuggles extra "
        "headers (for example Set-Cookie) into the response.",
        "Strip CR and LF from any value copied into a response header, and "
        "use a framework that encodes header values. Block %0d%0a at the "
        "WAF.",
        "CWE-113",
    ),
    _rule(
        "WS-SIZE-01", "Oversized payload",
        "Resource Abuse",
        r".{102401,}",
        "Medium",
        "The request is unusually large. Oversized bodies are used for "
        "denial of service, buffer abuse, and to hide a payload where a "
        "WAF stops inspecting.",
        "Enforce a sane maximum request size (for example 1-10 MB for "
        "uploads, far less for forms) and reject anything larger with 413 "
        "before inspection.",
        "CWE-400",
    ),
]

# ---------------------------------------------------------------------------
# Built-in attack payload suite (original list written for this tool)
# Each entry: (category, label, payload)
# ---------------------------------------------------------------------------

PAYLOADS = [
    ("SQL Injection", "SQLi tautology in query",
     "GET /search?q=' OR 1=1-- HTTP/1.1"),
    ("SQL Injection", "SQLi UNION SELECT",
     "GET /products?id=1 UNION SELECT username,password FROM users HTTP/1.1"),
    ("SQL Injection", "SQLi stacked DROP",
     "POST /login HTTP/1.1\nusername=admin'; DROP TABLE users;--"),
    ("SQL Injection", "SQLi boolean blind",
     "GET /item?id=5 AND 1=1 HTTP/1.1"),
    ("Cross-Site Scripting", "XSS script tag",
     "GET /search?q=<script>alert(1)</script> HTTP/1.1"),
    ("Cross-Site Scripting", "XSS img onerror",
     "GET /profile?name=<img src=x onerror=alert(1)> HTTP/1.1"),
    ("Cross-Site Scripting", "XSS javascript URI",
     "GET /go?next=javascript:alert(document.cookie) HTTP/1.1"),
    ("Cross-Site Scripting", "XSS svg onload",
     "POST /comment HTTP/1.1\ntext=<svg onload=alert(1)>"),
    ("Path Traversal", "Traversal to /etc/passwd",
     "GET /download?file=../../../../etc/passwd HTTP/1.1"),
    ("Path Traversal", "Traversal Windows path",
     "GET /files?name=..\\..\\..\\windows\\win.ini HTTP/1.1"),
    ("Path Traversal", "Encoded traversal",
     "GET /static?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1"),
    ("Command Injection", "Command injection semicolon",
     "GET /ping?host=127.0.0.1;id HTTP/1.1"),
    ("Command Injection", "Command injection pipe",
     "GET /ping?host=127.0.0.1|cat /etc/passwd HTTP/1.1"),
    ("Command Injection", "Command injection $()",
     "POST /api/run HTTP/1.1\ncmd=$(whoami)"),
    ("Command Injection", "Command injection backticks",
     "GET /status?x=`uname -a` HTTP/1.1"),
    ("Server-Side Request Forgery", "SSRF cloud metadata",
     "GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1"),
    ("Server-Side Request Forgery", "SSRF localhost",
     "GET /proxy?url=http://localhost:8080/admin HTTP/1.1"),
    ("Server-Side Request Forgery", "SSRF internal network",
     "GET /image?url=http://192.168.1.10/internal HTTP/1.1"),
    ("Local/Remote File Inclusion", "LFI php filter",
     "GET /page?file=php://filter/convert.base64-encode/resource=index HTTP/1.1"),
    ("Local/Remote File Inclusion", "LFI expect wrapper",
     "GET /view?f=expect://id HTTP/1.1"),
    ("XML External Entity", "XXE entity",
     "POST /api/xml HTTP/1.1\n<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"),
    ("Encoding Evasion", "Null byte injection",
     "GET /file?name=report.pdf%00.exe HTTP/1.1"),
    ("Encoding Evasion", "Double-encoded traversal",
     "GET /a?f=%252e%252e%252fetc%252fpasswd HTTP/1.1"),
    ("Protocol Anomaly", "CRLF header injection",
     "GET /redir?u=x%0d%0aSet-Cookie:%20admin=1 HTTP/1.1"),
    ("Reconnaissance", "Scanner User-Agent sqlmap",
     "GET /id?id=1 HTTP/1.1\nUser-Agent: sqlmap/1.7.2"),
    ("Reconnaissance", "Probe for .git",
     "GET /.git/config HTTP/1.1"),
    ("Reconnaissance", "Probe for .env",
     "GET /.env HTTP/1.1"),
    ("Benign", "Normal search (control)",
     "GET /search?q=wireless+headphones HTTP/1.1"),
    ("Benign", "Normal login (control)",
     "POST /login HTTP/1.1\nusername=jahanzaib&password=hunter2"),
    ("Benign", "Normal API call (control)",
     "GET /api/v1/products?category=books&page=2 HTTP/1.1"),
]

# ---------------------------------------------------------------------------
# Request model + scoring
# ---------------------------------------------------------------------------


class Finding(object):
    """One rule hit on one field of a request."""

    def __init__(self, rule, field, matched):
        self.rule = rule
        self.field = field
        self.matched = matched

    def to_dict(self):
        return {
            "rule_id": self.rule.id,
            "rule": self.rule.name,
            "category": self.rule.category,
            "severity": self.rule.severity,
            "cwe": self.rule.cwe,
            "field": self.field,
            "matched": self.matched,
            "explanation": self.rule.description,
            "fix": self.rule.fix,
        }


def _safe_text(value):
    """Coerce any value to safe text without ever raising."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return str(value)


def normalise_request(raw):
    """Normalise a raw dict into method/path/query/headers/body strings.

    Accepts the flexible shapes users actually send: headers as a dict or
    a list of "Name: value" strings, body as a string or a JSON object.
    Never raises on malformed input.
    """
    if not isinstance(raw, dict):
        raw = {}
    method = _safe_text(raw.get("method", "GET")).strip().upper() or "GET"
    path = _safe_text(raw.get("path", "/"))
    query = _safe_text(raw.get("query", ""))
    body = raw.get("body", "")
    if isinstance(body, (dict, list)):
        body = json.dumps(body, ensure_ascii=False, default=str)
    else:
        body = _safe_text(body)
    headers = raw.get("headers", {})
    header_lines = []
    if isinstance(headers, dict):
        for key, value in headers.items():
            header_lines.append("%s: %s" % (_safe_text(key), _safe_text(value)))
    elif isinstance(headers, (list, tuple)):
        for item in headers:
            header_lines.append(_safe_text(item))
    else:
        header_lines.append(_safe_text(headers))
    return {
        "method": method,
        "path": path,
        "query": query,
        "headers": header_lines,
        "body": body,
    }


def severity_for_score(score):
    if score >= 70:
        return "Critical"
    if score >= 40:
        return "High"
    if score >= 20:
        return "Medium"
    if score >= 1:
        return "Low"
    return "Clean"


def score_request(request, rules=None):
    """Score one normalised request dict. Returns a result dict.

    Rules fire per field; the same rule firing on several fields counts
    once per field (a payload smeared across the whole request is worse
    than one stray match), but the total is capped at 100.
    """
    rules = rules if rules is not None else BUILTIN_RULES
    fields = [
        ("method", request.get("method", "")),
        ("path", request.get("path", "")),
        ("query", request.get("query", "")),
        ("headers", "\n".join(request.get("headers", []))),
        ("body", request.get("body", "")),
    ]
    findings = []
    for field_name, text in fields:
        text = _safe_text(text)
        for rule in rules:
            if rule.fields is not None and field_name not in rule.fields:
                continue
            matched = rule.match(text)
            if matched is not None:
                findings.append(Finding(rule, field_name, matched))

    # Size checks are not regex rules: they depend on byte length.
    total_bytes = sum(len(_safe_text(v).encode("utf-8", errors="replace"))
                      for _, v in fields)
    body_bytes = len(_safe_text(request.get("body", "")).encode(
        "utf-8", errors="replace"))
    size_rule = next((r for r in rules if r.id == "WS-SIZE-01"), None)
    if size_rule is not None and (
            body_bytes > MAX_BODY_BYTES or total_bytes > MAX_TOTAL_BYTES):
        findings.append(Finding(
            size_rule, "body",
            "body=%d bytes, total=%d bytes" % (body_bytes, total_bytes)))

    total = 0
    for finding in findings:
        total += SEVERITY_WEIGHTS.get(finding.rule.severity, 5)
    score = min(100, total)

    categories = sorted({f.rule.category for f in findings})
    return {
        "score": score,
        "severity": severity_for_score(score),
        "verdict": ("BLOCK — high-risk request"
                    if score >= 40 else
                    "REVIEW — suspicious request"
                    if score >= 20 else
                    "ALLOW — looks benign"
                    if score >= 1 else
                    "ALLOW — clean request"),
        "findings": [f.to_dict() for f in findings],
        "finding_count": len(findings),
        "categories": categories,
        "request": {
            "method": request.get("method", ""),
            "path": request.get("path", ""),
            "query": request.get("query", ""),
            "headers": request.get("headers", []),
            "body": _safe_text(request.get("body", ""))[:2000],
        },
    }


# ---------------------------------------------------------------------------
# Custom rules
# ---------------------------------------------------------------------------

def load_custom_rules(path):
    """Load a custom rule file.

    Format: a JSON object {"rules": [...]} or a bare JSON list, where each
    rule has name, pattern and severity (category, description, fix and
    cwe optional). Returns (rules, warnings). Never raises: problems are
    reported as warnings and the offending rule is skipped.
    """
    warnings = []
    rules = []
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], ["Could not read rules file %s: %s" % (path, exc)]
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], ["Invalid JSON in rules file %s: %s" % (path, exc)]
    if isinstance(data, dict):
        entries = data.get("rules", [])
    elif isinstance(data, list):
        entries = data
    else:
        return [], ["Rules file must contain a JSON object or list."]
    if not isinstance(entries, list):
        return [], ["'rules' must be a list."]
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            warnings.append("Rule #%d skipped: not an object." % (index + 1))
            continue
        name = _safe_text(entry.get("name", "")).strip()
        pattern = _safe_text(entry.get("pattern", "")).strip()
        if not name or not pattern:
            warnings.append(
                "Rule #%d skipped: 'name' and 'pattern' are required."
                % (index + 1))
            continue
        severity = _safe_text(entry.get("severity", "Medium")).strip()
        if severity not in VALID_SEVERITIES:
            warnings.append(
                "Rule '%s': unknown severity '%s', using Medium."
                % (name, severity))
            severity = "Medium"
        rule = Rule(
            entry.get("id") or "CUSTOM-%03d" % (index + 1),
            name,
            _safe_text(entry.get("category", "Custom")).strip() or "Custom",
            pattern,
            severity,
            _safe_text(entry.get("description",
                                 "Custom rule: %s" % name)).strip(),
            _safe_text(entry.get("fix",
                                 "Review the matched input and restrict it "
                                 "to expected values.")).strip(),
            entry.get("cwe"),
        )
        if not rule.valid:
            warnings.append(
                "Rule '%s' skipped: pattern does not compile." % name)
            continue
        rules.append(rule)
    return rules, warnings


def load_request_file(path):
    """Load a request JSON file. Returns (request_dict, error_or_None)."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, "Could not read request file %s: %s" % (path, exc)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, "Invalid JSON in request file %s: %s" % (path, exc)
    if not isinstance(data, dict):
        return None, "Request file must contain a JSON object."
    return normalise_request(data), None


# ---------------------------------------------------------------------------
# Rule testing
# ---------------------------------------------------------------------------

def _payload_to_request(payload_text):
    """Turn one payload line (request-line + optional body) into a request."""
    lines = payload_text.splitlines()
    method, path, query = "GET", "/", ""
    headers = []
    body = ""
    if lines:
        # Request line is "METHOD <target> HTTP/x.y" but the target itself
        # may contain spaces (e.g. an unencoded SQLi payload), so split on
        # the first space for the method and strip a trailing HTTP version.
        first = lines[0]
        match = re.match(r"^(\S+)\s+(.*?)(?:\s+HTTP/\S+)?\s*$", first)
        if match:
            method = match.group(1).upper()
            target = match.group(2)
            if "?" in target:
                path, query = target.split("?", 1)
            else:
                path = target
    for line in lines[1:]:
        if ":" in line and not body:
            headers.append(line)
        else:
            body = line if not body else body + "\n" + line
    return {"method": method, "path": path, "query": query,
            "headers": headers, "body": body}


def test_rules(rules=None, payloads=None):
    """Run the payload suite against a rule set.

    Returns a report: per-payload blocked/allowed + blocking rules,
    per-category coverage, and an overall summary.
    """
    rules = rules if rules is not None else BUILTIN_RULES
    payloads = payloads if payloads is not None else PAYLOADS
    results = []
    for category, label, payload in payloads:
        request = _payload_to_request(payload)
        scored = score_request(request, rules=rules)
        blocking = sorted({f["rule_id"] for f in scored["findings"]})
        results.append({
            "category": category,
            "label": label,
            "payload": payload,
            "blocked": bool(blocking),
            "blocking_rules": blocking,
            "score": scored["score"],
        })
    by_category = {}
    for item in results:
        bucket = by_category.setdefault(item["category"], {"total": 0,
                                                           "blocked": 0})
        bucket["total"] += 1
        if item["blocked"]:
            bucket["blocked"] += 1
    attack = [r for r in results if r["category"] != "Benign"]
    benign = [r for r in results if r["category"] == "Benign"]
    blocked_attack = sum(1 for r in attack if r["blocked"])
    false_positives = sum(1 for r in benign if r["blocked"])
    return {
        "results": results,
        "coverage": {
            cat: {"total": v["total"], "blocked": v["blocked"],
                  "coverage_pct": (round(100.0 * v["blocked"] / v["total"], 1)
                                   if v["total"] else 0.0)}
            for cat, v in sorted(by_category.items())
        },
        "summary": {
            "total_payloads": len(results),
            "attack_payloads": len(attack),
            "attack_blocked": blocked_attack,
            "attack_coverage_pct": (round(100.0 * blocked_attack / len(attack), 1)
                                    if attack else 0.0),
            "benign_payloads": len(benign),
            "false_positives": false_positives,
            "rules_used": len(rules),
        },
    }


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_score_text(result):
    req = result["request"]
    lines = []
    lines.append("WafSeeker — request risk score")
    lines.append("=" * 40)
    lines.append("Request: %s %s%s" % (
        req["method"], req["path"],
        ("?" + req["query"]) if req["query"] else ""))
    if req["headers"]:
        lines.append("Headers: %s" % "; ".join(req["headers"]))
    if req["body"]:
        lines.append("Body: %s" % req["body"][:200])
    lines.append("")
    lines.append("Score:    %d/100  (%s)" % (result["score"],
                                             result["severity"]))
    lines.append("Verdict:  %s" % result["verdict"])
    lines.append("Findings: %d" % result["finding_count"])
    if result["categories"]:
        lines.append("Categories: %s" % ", ".join(result["categories"]))
    for finding in result["findings"]:
        lines.append("")
        lines.append("[%s] %s (%s) — field: %s"
                     % (finding["severity"], finding["rule"],
                        finding["rule_id"], finding["field"]))
        lines.append("  matched: %s" % finding["matched"])
        lines.append("  why: %s" % finding["explanation"])
        lines.append("  fix: %s" % finding["fix"])
    if not result["findings"]:
        lines.append("")
        lines.append("No suspicious patterns found. Nothing to fix.")
    return "\n".join(lines)


def format_rules_text(rules):
    lines = ["WafSeeker — built-in rule set (%d rules)" % len(rules),
             "=" * 40, ""]
    for rule in rules:
        lines.append("%s  %-10s  [%s]" % (rule.id, rule.severity,
                                          rule.category))
        lines.append("  %s" % rule.name)
        lines.append("  pattern: %s" % rule.pattern)
        lines.append("  %s" % rule.description)
        lines.append("  fix: %s" % rule.fix)
        lines.append("")
    return "\n".join(lines)


def format_test_text(report):
    lines = ["WafSeeker — WAF rule test",
             "=" * 40, ""]
    summary = report["summary"]
    lines.append("Payloads: %d (%d attack, %d benign)"
                 % (summary["total_payloads"], summary["attack_payloads"],
                    summary["benign_payloads"]))
    lines.append("Attack blocked: %d/%d (%.1f%%)"
                 % (summary["attack_blocked"], summary["attack_payloads"],
                    summary["attack_coverage_pct"]))
    lines.append("False positives on benign: %d/%d"
                 % (summary["false_positives"], summary["benign_payloads"]))
    lines.append("Rules used: %d" % summary["rules_used"])
    lines.append("")
    lines.append("Coverage by category:")
    for category, stats in report["coverage"].items():
        lines.append("  %-28s %d/%d blocked (%.1f%%)"
                     % (category, stats["blocked"], stats["total"],
                        stats["coverage_pct"]))
    lines.append("")
    for item in report["results"]:
        status = "BLOCKED" if item["blocked"] else "ALLOWED"
        lines.append("[%s] %-28s %s" % (status, item["category"],
                                        item["label"]))
        if item["blocking_rules"]:
            lines.append("        rules: %s"
                         % ", ".join(item["blocking_rules"]))
        else:
            lines.append("        payload: %s" % item["payload"][:100])
    return "\n".join(lines)


def emit(data, fmt, text_fn):
    if fmt == "json":
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(text_fn(data))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="wafseeker",
        description="WafSeeker — score HTTP requests for risk and test "
                    "WAF rules against attack payloads. Authorized use only.",
        epilog=DISCLAIMER)
    parser.add_argument("--version", action="version",
                        version="WafSeeker %s" % VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    p_score = sub.add_parser("score", help="Score one HTTP request 0-100.")
    p_score.add_argument("--method", default="GET",
                         help="HTTP method (default: GET)")
    p_score.add_argument("--path", default="/", help="Request path")
    p_score.add_argument("--query", default="",
                         help="Query string, e.g. q=hello&page=2")
    p_score.add_argument("--header", action="append", default=[],
                         dest="headers",
                         help="Header as 'Name: value' (repeatable)")
    p_score.add_argument("--body", default="",
                         help="Request body as text")
    p_score.add_argument("--file",
                         help="JSON file with method/path/query/headers/body")
    p_score.add_argument("--rules",
                         help="Custom rule file (JSON) to use instead of "
                              "the built-in set")
    p_score.add_argument("--format", choices=["text", "json"],
                         default="text", help="Output format")

    p_test = sub.add_parser("test-rules",
                            help="Test the rule set against attack payloads.")
    p_test.add_argument("--rules",
                        help="Custom rule file (JSON) to test instead of "
                             "the built-in set")
    p_test.add_argument("--format", choices=["text", "json"],
                        default="text", help="Output format")

    p_rules = sub.add_parser("rules", help="List the built-in rule set.")
    p_rules.add_argument("--format", choices=["text", "json"],
                         default="text", help="Output format")
    return parser


def _rules_or_builtin(rules_path):
    """Return (rules, warnings, error). error is a fatal message or None."""
    if not rules_path:
        return list(BUILTIN_RULES), [], None
    rules, warnings = load_custom_rules(rules_path)
    if not rules and warnings:
        return [], warnings, (
            "No usable rules loaded from %s." % rules_path)
    return rules, warnings, None


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "score":
        if args.file:
            request, error = load_request_file(args.file)
            if error:
                print("Error: %s" % error, file=sys.stderr)
                return 2
        else:
            request = normalise_request({
                "method": args.method,
                "path": args.path,
                "query": args.query,
                "headers": args.headers,
                "body": args.body,
            })
        rules, warnings, error = _rules_or_builtin(args.rules)
        if error:
            print("Error: %s" % error, file=sys.stderr)
            for warning in warnings:
                print("Warning: %s" % warning, file=sys.stderr)
            return 2
        for warning in warnings:
            print("Warning: %s" % warning, file=sys.stderr)
        result = score_request(request, rules=rules)
        emit(result, args.format, format_score_text)
        return 0

    if args.command == "test-rules":
        rules, warnings, error = _rules_or_builtin(args.rules)
        if error:
            print("Error: %s" % error, file=sys.stderr)
            for warning in warnings:
                print("Warning: %s" % warning, file=sys.stderr)
            return 2
        for warning in warnings:
            print("Warning: %s" % warning, file=sys.stderr)
        report = test_rules(rules=rules)
        emit(report, args.format, format_test_text)
        return 0

    if args.command == "rules":
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in BUILTIN_RULES],
                             indent=2, ensure_ascii=False))
        else:
            print(format_rules_text(BUILTIN_RULES))
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
