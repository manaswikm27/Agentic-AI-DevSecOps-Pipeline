package pipeline

import rego.v1

valid_input := {
	"expectedCommitSha": "abc123",
	"repository": "test-owner/test-repo",
	"securityReport": {
		"status": "completed",
		"findings": [],
	},
	"semgrepReport": {
		"scanStatus": "completed",
		"results": [],
	},
	"buildMetadata": {
		"commitSha": "abc123",
		"image": {
			"tag": "abc123",
			"reference": "sentinel-supply-chain:abc123",
		},
	},
}

test_allows_safe_verified_build if {
	allow with input as valid_input
}

test_denies_high_severity_finding if {
	not allow with input as object.union(valid_input, {
		"securityReport": {
			"status": "completed",
			"findings": [{"severity": "high"}],
		},
	})
}

test_denies_failed_scan if {
	not allow with input as object.union(valid_input, {
		"securityReport": {
			"status": "failed",
			"findings": [],
		},
	})
}

test_denies_commit_mismatch if {
	not allow with input as object.union(valid_input, {
		"buildMetadata": {
			"commitSha": "different",
			"image": {
				"tag": "different",
				"reference": "sentinel-supply-chain:different",
			},
		},
	})
}

test_allows_release_with_verified_signature if {
	allow with input as object.union(valid_input, {
		"stage": "release",
		"releaseMetadata": {
			"commitSha": "abc123",
			"signatureVerified": true,
			"image": {
				"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"reference": "ghcr.io/test-owner/test-repo/sentinel-supply-chain@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
	})
}

test_denies_release_without_verified_signature if {
	not allow with input as object.union(valid_input, {
		"stage": "release",
		"releaseMetadata": {
			"commitSha": "abc123",
			"signatureVerified": false,
			"image": {
				"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"reference": "ghcr.io/test-owner/test-repo/sentinel-supply-chain@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
	})
}

test_denies_release_without_signature_metadata if {
	not allow with input as object.union(valid_input, {
		"stage": "release",
		"releaseMetadata": {
			"commitSha": "abc123",
			"image": {
				"digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"reference": "ghcr.io/test-owner/test-repo/sentinel-supply-chain@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
	})
}

test_denies_release_without_metadata if {
	not allow with input as object.union(valid_input, {
		"stage": "release",
	})
}

test_denies_failed_semgrep_scan if {
	not allow with input as object.union(valid_input, {
		"semgrepReport": {
			"scanStatus": "failed",
			"results": [],
		},
	})
}

test_denies_missing_semgrep_report if {
	not allow with input as object.union(valid_input, {
		"semgrepReport": null,
	})
}

test_denies_high_severity_semgrep_finding if {
	not allow with input as object.union(valid_input, {
		"semgrepReport": {
			"scanStatus": "completed",
			"results": [{"extra": {"severity": "ERROR"}}],
		},
	})
}
