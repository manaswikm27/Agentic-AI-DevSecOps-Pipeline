from run_ci_triage import build_triage_report


def test_ci_triage_builds_offline_human_review_report():
    report = build_triage_report({
        "version": "1.190.0",
        "scanStatus": "completed",
        "results": [
            {
                "check_id": "rule-xss",
                "path": "server.js",
                "start": {"line": 42},
                "extra": {
                    "severity": "ERROR",
                    "message": "Potential reflected output",
                    "lines": "res.send(input);"
                }
            }
        ],
        "errors": []
    }, offline=True)

    assert report["status"] == "completed"
    assert report["triageMode"] == "human-review-only"
    assert report["findingsCount"] == 1
    assert report["findings"][0]["triage"]["assessment"] == "needs_human_review"
    assert report["findings"][0]["testGeneration"]["is_safe"] is True


def test_ci_triage_does_not_triage_failed_scan_report():
    report = build_triage_report({
        "scanStatus": "failed",
        "results": [],
        "errors": [{"message": "scanner unavailable"}]
    }, offline=True)

    assert report["status"] == "not_run"
    assert report["findings"] == []
