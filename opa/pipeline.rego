package pipeline

import rego.v1

default allow := false

deny contains "security scan did not complete successfully" if {
	not is_string(input.securityReport.status)
}

deny contains "security scan did not complete successfully" if {
	input.securityReport.status != "completed"
}

deny contains "security report findings must be an array" if {
	not is_array(input.securityReport.findings)
}

deny contains "security report contains a high or critical finding" if {
	some finding in input.securityReport.findings
	finding.severity in {"high", "critical"}
}

deny contains "Semgrep report is missing or invalid" if {
	object.get(input, "semgrepReport", null) == null
}

deny contains "Semgrep scan did not complete successfully" if {
	object.get(input.semgrepReport, "scanStatus", null) != "completed"
}

deny contains "Semgrep report results must be an array" if {
	not is_array(object.get(input.semgrepReport, "results", null))
}

deny contains "Semgrep report contains an invalid finding" if {
	some finding in input.semgrepReport.results
	not is_object(finding)
}

deny contains "Semgrep report contains a high or critical finding" if {
	some finding in input.semgrepReport.results
	is_object(finding)
	extra := object.get(finding, "extra", {})
	severity := upper(object.get(extra, "severity", "INFO"))
	severity in {"ERROR", "HIGH", "CRITICAL"}
}

deny contains "commit SHA is missing or does not match the policy input" if {
	not is_string(input.expectedCommitSha)
}

deny contains "build metadata commit SHA is missing" if {
	not is_string(input.buildMetadata.commitSha)
}

deny contains "build metadata commit SHA does not match the policy input" if {
	input.buildMetadata.commitSha != input.expectedCommitSha
}

deny contains "image tag is missing" if {
	not is_string(input.buildMetadata.image.tag)
}

deny contains "image tag does not match the commit SHA" if {
	input.buildMetadata.image.tag != input.expectedCommitSha
}

deny contains "image reference is missing" if {
	not is_string(input.buildMetadata.image.reference)
}

deny contains "image reference does not use the expected commit tag" if {
	input.buildMetadata.image.reference != sprintf("sentinel-supply-chain:%s", [input.expectedCommitSha])
}

deny contains "release policy requires a verified signature" if {
	input.stage == "release"
	object.get(input.releaseMetadata, "signatureVerified", false) != true
}

deny contains "release metadata is missing or invalid" if {
	input.stage == "release"
	object.get(input, "releaseMetadata", null) == null
}

deny contains "release metadata commit SHA is missing" if {
	input.stage == "release"
	not is_string(input.releaseMetadata.commitSha)
}

deny contains "release metadata commit SHA does not match the policy input" if {
	input.stage == "release"
	is_string(input.releaseMetadata.commitSha)
	input.releaseMetadata.commitSha != input.expectedCommitSha
}

deny contains "release image digest is missing or invalid" if {
	input.stage == "release"
	not is_string(input.releaseMetadata.image.digest)
}

deny contains "release image digest is missing or invalid" if {
	input.stage == "release"
	is_string(input.releaseMetadata.image.digest)
	not regex.match("^sha256:[0-9a-f]{64}$", input.releaseMetadata.image.digest)
}

deny contains "release image reference is missing" if {
	input.stage == "release"
	not is_string(input.releaseMetadata.image.reference)
}

deny contains "build metadata repository is missing" if {
	input.stage == "release"
	not is_string(input.buildMetadata.repository)
}

deny contains "release image reference does not match the expected registry digest" if {
	input.stage == "release"
	is_string(input.releaseMetadata.image.reference)
	is_string(input.releaseMetadata.image.digest)
	is_string(input.buildMetadata.repository)
	input.releaseMetadata.image.reference != sprintf(
		"ghcr.io/%s/sentinel-supply-chain@%s",
		[lower(input.buildMetadata.repository), input.releaseMetadata.image.digest],
	)
}

allow if {
	count(deny) == 0
}
