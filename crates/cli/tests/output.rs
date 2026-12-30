#![cfg(unix)]

use std::process::{Command, Stdio};

/// A reader such as `head` can stop reading before the command prints. The command then ends
/// quietly, as other command-line tools do, instead of panicking.
#[test]
fn ends_quietly_when_its_reader_has_stopped() {
    let mut suffix = [0_u8; 16];
    getrandom::fill(&mut suffix).unwrap();
    let key = std::env::temp_dir().join(format!("stogas-output-test-{}", hex::encode(suffix)));
    // A pipe without a reader fails every write with a broken pipe.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_stogas"))
        .args(["encryption-key", "create", "--output"])
        .arg(&key)
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    std::fs::remove_file(&key).unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

/// A key file gives the same identifier later as when the key was created, so its owner can
/// register it without the first command's output.
#[test]
fn prints_the_identifier_of_a_key_file() {
    let mut suffix = [0_u8; 16];
    getrandom::fill(&mut suffix).unwrap();
    let key = std::env::temp_dir().join(format!("stogas-id-test-{}", hex::encode(suffix)));
    let run = |arguments: [&str; 2]| {
        Command::new(env!("CARGO_BIN_EXE_stogas"))
            .args(["encryption-key", arguments[0], arguments[1]])
            .arg(&key)
            .output()
            .unwrap()
    };
    let created = run(["create", "--output"]);
    let printed = run(["id", "--key-file"]);
    std::fs::remove_file(&key).unwrap();
    assert!(created.status.success(), "{created:?}");
    assert!(printed.status.success(), "{printed:?}");
    assert_eq!(created.stdout.len(), 129, "{created:?}");
    assert_eq!(printed.stdout, created.stdout);
}

/// A mistake in how a command is called exits with 2 and shows that command's usage, as the
/// argument errors that clap finds do, so a script can tell it from a failed check or request,
/// which exits with 1.
#[test]
fn a_usage_mistake_exits_with_2_and_shows_the_usage_of_its_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_stogas"))
        .args(["api", "-X", "POST", "/api/account", "--paginate"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.starts_with("error: --paginate follows the pages of a GET request\n"),
        "{error}"
    );
    assert!(error.contains("Usage: stogas api "), "{error}");
}

/// clap's sentence about an unknown option ends in "found", which says nothing.
#[test]
fn an_unknown_option_is_named_without_a_needless_word() {
    let output = Command::new(env!("CARGO_BIN_EXE_stogas"))
        .args([
            "verify",
            "receipt",
            "response.json",
            "--reqest",
            "request.json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.starts_with("error: unexpected argument '--reqest'\n"),
        "{error}"
    );
    assert!(error.contains("'--request'"), "{error}");
    assert!(error.contains("Usage: stogas verify receipt "), "{error}");
}

/// Whatever fails after that reads like the errors that clap finds.
#[test]
fn a_command_that_fails_exits_with_1_and_says_why_in_the_same_form() {
    let output = Command::new(env!("CARGO_BIN_EXE_stogas"))
        .args(["encryption-key", "id", "--key-file", "/nonexistent/key"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.starts_with("error: "), "{error}");
    assert!(error.contains("/nonexistent/key"), "{error}");
    assert_eq!(error.trim_end().lines().count(), 1, "{error}");
    assert!(error.ends_with('\n'), "{error}");
}

/// A saved card charges at once under an agreement and a price that a person reads, so --json,
/// which prints neither, refuses it before anything is sent.
#[test]
fn json_output_refuses_a_saved_card() {
    let output = Command::new(env!("CARGO_BIN_EXE_stogas"))
        .args(["topup", "25", "card", "--saved", "4242", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--json"),
        "{output:?}"
    );
    assert_eq!(output.stdout, b"");
}
