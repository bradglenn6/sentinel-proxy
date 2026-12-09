package main

import rego.v1

# Enforce LTO and panic=abort on release builds in root Cargo.toml
deny contains msg if {
    input.profile.release
    input.profile.release["panic"] != "abort"
    msg := "Cargo.toml [profile.release] must set panic = 'abort' for deterministic fault containment."
}

deny contains msg if {
    input.profile.release
    input.profile.release["lto"] != "fat"
    msg := "Cargo.toml [profile.release] must enable lto = 'fat' for cross-crate optimization."
}

# Verify CycloneDX 1.7 CBOM spec version when evaluating sentinel-cbom.cdx.json
deny contains msg if {
    input.bomFormat == "CycloneDX"
    input.specVersion != "1.7"
    msg := sprintf("CBOM must target CycloneDX 1.7, found %v", [input.specVersion])
}