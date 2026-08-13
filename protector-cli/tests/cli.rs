//! End-to-end tests for the `protector` binary.
//!
//! Only covers subcommands that do not prompt: `rpassword` reads the console
//! device directly (`CONIN$` on Windows, `/dev/tty` on Unix), so piped stdin
//! cannot drive the interactive paths. Those are covered by `protector-core`
//! unit tests instead.

use std::path::Path;
use std::process::Command;

use protector_core::{Entry, EntryKind, KdfParams, Vault};
use tempfile::tempdir;

const PW: &str = "brisk-antler-vacuum-pillar-tundra-oxide-mellow";

fn protector() -> Command {
    Command::new(env!("CARGO_BIN_EXE_protector"))
}

/// Create a one-entry vault and release its session lock.
///
/// Uses minimum KDF costs deliberately: these tests exercise the CLI, not
/// Argon2id, and the shipped 256 MiB default would add seconds per case.
fn seed_vault(path: &Path) {
    let mut v =
        Vault::create_with_kdf(path, PW, "Test", KdfParams::with_costs(8 * 1024, 1, 1)).unwrap();
    v.add_entry(Entry::new(
        "GitHub",
        EntryKind::SecureNote {
            body: "top secret".into(),
        },
    ));
    v.save().unwrap();
}

#[test]
fn export_onto_the_vault_itself_fails_without_destroying_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    seed_vault(&path);

    let before = std::fs::read(&path).unwrap();
    assert!(!before.is_empty());

    let out = protector()
        .args(["export", "-p"])
        .arg(&path)
        .arg("-d")
        .arg(&path)
        .output()
        .unwrap();

    assert!(!out.status.success(), "export onto itself must fail");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "vault must be byte-identical after the refused export"
    );
    assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 1);
}

#[test]
fn export_to_a_distinct_path_produces_an_openable_vault() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    let dest = dir.path().join("backup.protector");
    seed_vault(&path);

    let out = protector()
        .args(["export", "-p"])
        .arg(&path)
        .arg("-d")
        .arg(&dest)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Vault::open(&dest, PW).unwrap().entries().len(), 1);
}

#[test]
fn export_rejects_a_file_that_is_not_a_vault() {
    let dir = tempdir().unwrap();
    let junk = dir.path().join("notes.txt");
    let dest = dir.path().join("out.protector");
    std::fs::write(&junk, b"just some text").unwrap();

    let out = protector()
        .args(["export", "-p"])
        .arg(&junk)
        .arg("-d")
        .arg(&dest)
        .output()
        .unwrap();

    assert!(!out.status.success());
    assert!(!dest.exists(), "must not write a destination on failure");
}

#[test]
fn import_parses_a_csv_export_warns_and_asks_before_touching_the_vault() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    let export = dir.path().join("chrome.csv");
    seed_vault(&path);
    std::fs::write(
        &export,
        b"name,url,username,password\n\
          GitHub,https://github.com,alice,s3cret\n\
          Bank,https://bank.example,bob,hunter2\n",
    )
    .unwrap();

    // Decline at the confirmation prompt. That exercises parse + warn + confirm
    // and stops before the unlock, which reads the console device and therefore
    // cannot be driven from a piped test.
    let mut child = protector()
        .args(["import", "-p"])
        .arg(&path)
        .arg("--from")
        .arg(&export)
        .arg("--shred")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(b"n\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("unencrypted export"),
        "must warn about the plaintext source; got: {stderr}"
    );
    assert!(stdout.contains("2 entries imported"), "got: {stdout}");
    assert!(stdout.contains("Cancelled"), "got: {stdout}");
    assert!(
        export.exists(),
        "--shred must not run when the user declines"
    );
    // Declining must leave the vault exactly as it was.
    assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 1);
}

#[test]
fn import_rejects_an_unknown_format() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    let export = dir.path().join("vault.1pux");
    seed_vault(&path);
    std::fs::write(&export, b"not really a 1pux").unwrap();

    let out = protector()
        .args(["import", "-p"])
        .arg(&path)
        .arg("--from")
        .arg(&export)
        .output()
        .unwrap();

    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot tell the format"));
}

#[test]
fn new_subcommands_are_wired_up() {
    // Cheap guard that the CLI surface actually exists and parses; the
    // behaviour behind each is covered by protector-core unit tests.
    for args in [
        vec!["set", "--help"],
        vec!["trash", "--help"],
        vec!["restore", "--help"],
        vec!["empty-trash", "--help"],
        vec!["history", "--help"],
        vec!["health", "--help"],
        vec!["import", "--help"],
        vec!["keyfile", "--help"],
    ] {
        let out = protector().args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "`protector {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn secrets_are_not_accepted_as_command_line_arguments() {
    // Regression guard: shares and TOTP seeds used to be plain flags, which put
    // them in shell history and the process table. They must stay off argv.
    for args in [
        vec!["shamir-recover", "-p", "v.protector", "--share", "01-aabb"],
        vec!["shamir-combine", "--share", "01-aabb"],
        vec!["totp", "--secret", "JBSWY3DPEHPK3PXP"],
    ] {
        let out = protector().args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "`{}` must be rejected, but it succeeded",
            args.join(" ")
        );
        assert!(
            stderr.contains("unexpected argument") || stderr.contains("--shares-file"),
            "`{}` should fail as an unknown flag; got: {stderr}",
            args.join(" ")
        );
    }
}

#[test]
fn info_reports_the_header_without_a_password() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    seed_vault(&path);

    let out = protector()
        .args(["info", "-p"])
        .arg(&path)
        .output()
        .unwrap();

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("AES-256-GCM"));
    assert!(stdout.contains("argon2id"));
    // The header must never leak entry contents.
    assert!(!stdout.contains("top secret"));
    assert!(!stdout.contains("GitHub"));
}

#[test]
fn a_freshly_created_vault_is_format_v3_with_identity_and_commitment() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v.protector");
    seed_vault(&path);

    let file = protector_core::inspect_vault(&path).unwrap();
    assert_eq!(file.version, protector_core::VAULT_VERSION);
    assert!(file.vault_id.is_some(), "v3 must carry a vault identity");
    assert!(
        !file.kek_commitment_b64.is_empty(),
        "v3 must carry a KEK commitment"
    );
    assert!(file.epoch >= 1, "epoch must advance on save");

    // The plaintext header must not disclose the vault's contents or name.
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("top secret"));
    assert!(!raw.contains("GitHub"));
}
