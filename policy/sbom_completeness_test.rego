package sbom.completeness

healthy := {
	"generated_on": "2026-12-31",
	"total_components": 4,
	"ecosystems": {"cargo": 2, "npm": 2},
	"unknowns": [],
	"lockfiles": [
		{"path": "Cargo.lock", "ecosystem": "cargo"},
		{"path": "package-lock.json", "ecosystem": "npm"},
	],
	"expected_ecosystems": ["cargo", "npm"],
	"baseline": {"total_components": 4, "ecosystems": {"cargo": 2, "npm": 2}},
	"max_drop_percent": 20,
	"exceptions": [],
}

broken := {
	"generated_on": "2026-12-31",
	"total_components": 2,
	"ecosystems": {"npm": 2},
	"unknowns": ["rust-cargo-lock-cataloger: unable to load Cargo.lock"],
	"lockfiles": [{"path": "Cargo.lock", "ecosystem": "cargo"}],
	"expected_ecosystems": ["cargo"],
	"baseline": {"total_components": 4, "ecosystems": {"cargo": 2, "npm": 2}},
	"max_drop_percent": 20,
	"exceptions": [],
}

test_healthy_summary_passes if {
	count(deny) == 0 with input as healthy
}

# unknown + lockfile-missing + expected-missing + total drop + cargo drop
test_broken_summary_denied if {
	count(deny) == 5 with input as broken
}
