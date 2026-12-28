import pytest
from parser import SASTParser, redact_sensitive_data
from schemas import NormalizedFinding

def test_redact_sensitive_data():
    sample = "api_key = 'mock_live_key_1234567890abcdef12345678' and email=test@example.com"
    redacted = redact_sensitive_data(sample)
    assert "[REDACTED_SECRET]" in redacted
    assert "[REDACTED_PII]" in redacted
    assert "sk_live_" not in redacted
    assert "test@example.com" not in redacted

def test_parser_normalization_and_prioritization():
    raw_report = {
        "tool": "test-scanner",
        "findings": [
            {
                "rule_id": "RULE-LOW",
                "severity": "LOW",
                "file": "app.js",
                "line": 10,
                "code": "console.log('test');",
                "evidence": "Low finding"
            },
            {
                "rule_id": "RULE-CRIT",
                "severity": "CRITICAL",
                "file": "server.js",
                "line": 20,
                "code": "eval(req.body.code);",
                "evidence": "Critical finding"
            }
        ]
    }
    findings = SASTParser.parse_raw_report(raw_report)
    assert len(findings) == 2
    # Verify prioritization sorting (Critical first)
    assert findings[0].severity == "CRITICAL"
    assert findings[1].severity == "LOW"
    assert findings[0].rule_id == "RULE-CRIT"


def test_parser_normalizes_semgrep_json_and_redacts_evidence():
    raw_report = {
        "version": "1.190.0",
        "results": [
            {
                "check_id": "javascript.express.security.audit.xss",
                "path": "server.js",
                "start": {"line": 42},
                "extra": {
                    "severity": "ERROR",
                    "message": "Possible XSS for user@example.com",
                    "lines": "res.send(req.query.name);"
                }
            }
        ],
        "errors": []
    }

    findings = SASTParser.parse_raw_report(raw_report)

    assert len(findings) == 1
    assert findings[0].source_tool == "semgrep"
    assert findings[0].rule_id == "javascript.express.security.audit.xss"
    assert findings[0].severity == "HIGH"
    assert findings[0].file_path == "server.js"
    assert findings[0].line_number == 42
    assert findings[0].code_snippet == "res.send(req.query.name);"
    assert "[REDACTED_PII]" in findings[0].evidence


def test_parser_handles_empty_semgrep_results():
    assert SASTParser.parse_raw_report({"version": "1.190.0", "results": [], "errors": []}) == []


def test_parser_rejects_malformed_finding_entries():
    with pytest.raises(ValueError, match="must be an object"):
        SASTParser.parse_raw_report({"results": ["invalid"]})
