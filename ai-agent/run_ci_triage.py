import argparse
import json
import os
from datetime import datetime, timezone

from parser import SASTParser
from test_generator import TestGenerator
from triage import TriageEngine


def build_triage_report(raw_report, offline=False):
    if not isinstance(raw_report, dict):
        raise ValueError("Semgrep report must be a JSON object")

    scan_status = raw_report.get("scanStatus", "completed")
    if scan_status != "completed":
        return {
            "schemaVersion": 1,
            "status": "not_run",
            "triageMode": "not_run",
            "findings": [],
            "error": "Semgrep did not complete successfully; triage was not run.",
            "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }

    findings = SASTParser.parse_raw_report(raw_report)
    engine = TriageEngine(disable_llm=offline)
    results = []
    for finding in findings:
        triage = engine.triage_finding(finding)
        tests = TestGenerator.generate_tests(finding, pr_diff_summary="Generated from the Semgrep CI report.")
        results.append({
            "finding": finding.model_dump(),
            "triage": triage.model_dump(),
            "testGeneration": tests.model_dump()
        })

    return {
        "schemaVersion": 1,
        "status": "completed",
        "triageMode": "human-review-only" if offline or not engine.api_key else "llm",
        "findingsCount": len(results),
        "findings": results,
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }


def main():
    parser = argparse.ArgumentParser(description="Create an advisory triage report from Semgrep JSON.")
    parser.add_argument("--input", required=True, help="Path to the Semgrep JSON report")
    parser.add_argument("--output", required=True, help="Path to write the AI triage JSON report")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Do not call an external LLM; mark findings for human review."
    )
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as report_file:
        raw_report = json.load(report_file)
    result = build_triage_report(raw_report, offline=args.offline)

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as output_file:
        json.dump(result, output_file, indent=2)
        output_file.write("\n")


if __name__ == "__main__":
    main()
