# Canonical decision layer for the SBOM completeness gate.
# Python (sbom_gate.py) extracts the summary; this policy decides over it:
#
#   python3 sbom_gate.py --sbom syft.json --repo . --expect cargo \
#       --baseline sbom-baseline.json --exceptions exceptions.json \
#       --summary-out summary.json
#   conftest test summary.json --policy policy/
#
# sbom_gate.py also evaluates the same rules itself for CI without
# Conftest. The two must agree; disagreement is a bug.
package sbom.completeness

# An unknown is excepted only by an exact match with owner, reason and an
# expiry date that has not passed as of the summary's generated_on date.
excepted(unknown) if {
	some exc in input.exceptions
	exc.unknown == unknown
	trim_space(exc.owner) != ""
	trim_space(exc.reason) != ""
	exc.expires >= input.generated_on
}

deny contains msg if {
	some unknown in input.unknowns
	not excepted(unknown)
	msg := sprintf("scanner reported an unexcepted unknown: %s", [unknown])
}

deny contains msg if {
	some exc in input.exceptions
	exc.expires < input.generated_on
	msg := sprintf("exception expired on %s (owner: %s); renew deliberately or fix the cataloger failure", [exc.expires, exc.owner])
}

deny contains msg if {
	some lock in input.lockfiles
	object.get(input.ecosystems, lock.ecosystem, 0) == 0
	msg := sprintf("%s exists but the SBOM has 0 %s components", [lock.path, lock.ecosystem])
}

deny contains msg if {
	some eco in input.expected_ecosystems
	object.get(input.ecosystems, eco, 0) == 0
	msg := sprintf("declared expected ecosystem '%s' has 0 components in the SBOM", [eco])
}

deny contains msg if {
	input.total_components == 0
	msg := "SBOM contains 0 components"
}

deny contains msg if {
	base := input.baseline.total_components
	base > 0
	drop := (base - input.total_components) / base * 100
	drop > input.max_drop_percent
	msg := sprintf("total component count dropped %.1f%% vs baseline (%d -> %d)", [drop, base, input.total_components])
}

deny contains msg if {
	some eco, base in input.baseline.ecosystems
	base > 0
	now := object.get(input.ecosystems, eco, 0)
	drop := (base - now) / base * 100
	drop > input.max_drop_percent
	msg := sprintf("ecosystem '%s' dropped %.1f%% vs baseline (%d -> %d)", [eco, drop, base, now])
}
