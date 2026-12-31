// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the repository promises beyond its code: every source file names its author and its
//! license, and the fuzz targets, a Cargo workspace of their own, follow the same rules as
//! the crate.

use std::fs;
use std::path::{Path, PathBuf};

use bitcoin2050_p2p::message::MessageKind;

/// The first two lines of every source file.
const SOURCE_HEADER: &str = "\
// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0
";

/// Where the sources are; what a build writes is elsewhere.
const SOURCE_DIRECTORIES: [&str; 5] = ["src", "tests", "benches", "examples", "fuzz/fuzz_targets"];

fn crate_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative_path)
}

fn crate_file(relative_path: &str) -> String {
    fs::read_to_string(crate_path(relative_path)).unwrap()
}

/// Every `.rs` file under `directory`, however deep; none when it does not exist.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !directory.exists() {
        return files;
    }
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of one `[section]` of a TOML file, comments and blank lines left out.
fn toml_section_lines(toml_text: &str, section_header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside_section = false;
    for line in toml_text.lines() {
        let trimmed = line.trim();
        let is_section_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section_header {
            is_inside_section = trimmed == section_header;
            continue;
        }
        let is_meaningful = !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_inside_section && is_meaningful {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}
/// These crates hold keys, or what comes from them, in memory of their own: without `zeroize`, some of
/// it stays after a session.
#[test]
fn derived_every_crate_that_holds_a_secret_is_told_to_wipe_it() {
    let manifest = crate_file("Cargo.toml");
    let dependencies = toml_section_lines(&manifest, "[dependencies]");
    for name in ["chacha20", "cipher", "hmac", "poly1305", "sha2"] {
        let start = format!("{name} = ");
        let dependency = dependencies.iter().find(|line| line.starts_with(&start));
        assert!(dependency.unwrap().contains("\"zeroize\""), "{name}");
    }
}

/// Secrets chosen by the caller open the session to whoever knows them: they need an option whose
/// name says so, which no other option turns on.
#[test]
fn breaking_fixed_secrets_are_out_of_reach_without_the_insecure_option() {
    let source = crate_file("src/v2_transport/secrets.rs");
    let guard = "    #[cfg(any(test, feature = \"insecure-fixed-secrets\"))]\n";
    for constructor in ["from_parts", "from_seed"] {
        let guarded_constructor = format!("{guard}    pub fn {constructor}(");
        assert!(source.contains(&guarded_constructor), "{constructor}");
    }

    let features = toml_section_lines(&crate_file("Cargo.toml"), "[features]");
    let insecure_option = "insecure-fixed-secrets";
    let options_that_name_it: Vec<&String> = features
        .iter()
        .filter(|line| line.contains(insecure_option))
        .collect();
    assert_eq!(
        options_that_name_it,
        ["insecure-fixed-secrets = [\"test-support\"]"]
    );
}

/// A library that asks for one exact version of another stops whoever needs a later one.
#[test]
fn derived_no_dependency_is_held_at_one_version() {
    let manifest = crate_file("Cargo.toml");
    for dependency in toml_section_lines(&manifest, "[dependencies]") {
        assert!(!dependency.contains("\"="), "{dependency}");
    }
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let mut file_count = 0;
    for directory in SOURCE_DIRECTORIES {
        for path in rust_files_under(&crate_path(directory)) {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
            file_count += 1;
        }
    }
    assert_ne!(file_count, 0);
}

#[test]
fn derived_the_fuzz_targets_are_under_the_lints_of_the_crate() {
    let crate_manifest = crate_file("Cargo.toml");
    let fuzz_manifest = crate_file("fuzz/Cargo.toml");
    for section_header in ["[lints.rust]", "[lints.clippy]"] {
        let crate_lints = toml_section_lines(&crate_manifest, section_header);
        assert_ne!(crate_lints.len(), 0, "{section_header}");
        assert_eq!(
            toml_section_lines(&fuzz_manifest, section_header),
            crate_lints,
            "{section_header}"
        );
    }
}

/// `cargo deny check` runs in both workspaces, each with the policy beside its manifest.
#[test]
fn derived_the_fuzz_targets_have_the_dependency_policy_of_the_crate() {
    let crate_policy = crate_file("deny.toml");
    let fuzz_policy = crate_file("fuzz/deny.toml");
    for section_header in ["[graph]", "[advisories]", "[sources]"] {
        let crate_rules = toml_section_lines(&crate_policy, section_header);
        assert_ne!(crate_rules.len(), 0, "{section_header}");
        assert_eq!(
            toml_section_lines(&fuzz_policy, section_header),
            crate_rules,
            "{section_header}"
        );
    }
    // What one of the two meets twice is allowed there only: the rules are compared.
    let denials = |policy: &str| {
        let mut lines = toml_section_lines(policy, "[bans]");
        lines.retain(|line| line.ends_with("\"deny\""));
        lines
    };
    assert_ne!(denials(&crate_policy).len(), 0);
    assert_eq!(denials(&fuzz_policy), denials(&crate_policy));
}

/// A target its manifest does not declare is never built, and nothing says so.
#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = crate_file("fuzz/Cargo.toml");
    for target in rust_files_under(&crate_path("fuzz/fuzz_targets")) {
        let file_name = target.file_name().unwrap().to_str().unwrap();
        let declaration = format!("path = \"fuzz_targets/{file_name}\"");
        assert!(manifest.contains(&declaration), "{file_name}");
    }
}

/// The other names of Bitcoin are taken too, and come as they are.
#[test]
fn derived_the_readme_counts_the_messages_that_are_read() {
    assert_eq!(MessageKind::ALL.len(), 16);
    assert!(crate_file("README.md").contains("the crate reads sixteen of them"));
}
