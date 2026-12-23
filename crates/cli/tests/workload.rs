//! `--api-key-id` in `stogas token` and `stogas serve`, up to the exchange: where the ID and the
//! platform's token come from, and what the CLI says when one is missing or wrong.

use std::{
    io::Write as _,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const KEY: &str = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f2a3b4c5d";
/// What the platform or the person can set, which a test sets itself.
const VARIABLES: [&str; 5] = [
    "STOGAS_API_KEY_ID",
    "STOGAS_IDENTITY_TOKEN_FILE",
    "STOGAS_IDENTITY_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
];

/// The arguments, the variables, the standard input and the message.
type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a str, &'a str);

/// Runs the CLI with the variables of a platform and `input` on its standard input.
fn stogas(arguments: &[&str], variables: &[(&str, &str)], input: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stogas"));
    for variable in VARIABLES {
        command.env_remove(variable);
    }
    let mut child = command
        .args(arguments)
        .envs(variables.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that refuses its options reads no input.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

/// Asserts that the command ends with `code`, prints nothing for a script to take as a token, and
/// says `message`.
fn refuses(output: &Output, code: i32, message: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{error}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "", "{error}");
    assert!(error.contains(message), "{error}");
}

#[test]
fn the_id_comes_from_the_option_or_its_variable_and_is_no_secret() {
    let id = "STOGAS_API_KEY_ID";
    refuses(
        &stogas(&["token"], &[], ""),
        2,
        "name the API key with --api-key-id or STOGAS_API_KEY_ID",
    );
    // A variable that the job left empty stops both commands: a proxy without the workload's
    // identity would send every request without a key.
    for command in ["token", "serve"] {
        refuses(
            &stogas(&[command], &[(id, "")], ""),
            2,
            "--api-key-id (STOGAS_API_KEY_ID) is empty",
        );
        let secret = "sk_stogas_v1_c2VjcmV0";
        let output = stogas(&[command, "--api-key-id", secret], &[(id, KEY)], "");
        refuses(&output, 2, "takes the ID of an API key, a UUID");
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
    // The option wins, and an ID is fine in capitals.
    refuses(
        &stogas(
            &["token", "--api-key-id", &KEY.to_uppercase()],
            &[(id, "production")],
            "",
        ),
        1,
        "the workload identity needs the platform's token",
    );
}

#[test]
fn the_platform_s_token_comes_from_a_file_the_variable_or_github() {
    let mut name = [0_u8; 8];
    getrandom::fill(&mut name).unwrap();
    let file = std::env::temp_dir().join(format!("stogas-token-test-{}", hex::encode(name)));
    std::fs::write(&file, "\n").unwrap();
    let path = file.to_str().unwrap();
    let id = ("STOGAS_API_KEY_ID", KEY);
    let long = "a".repeat(16 * 1024 + 1);
    let cases: [Case<'_>; 7] = [
        // The file, which its variable can name too, comes before the token's own variable.
        (
            &["--identity-token-file", path],
            &[id, ("STOGAS_IDENTITY_TOKEN", &long)],
            "",
            "holds no token",
        ),
        (
            &[],
            &[id, ("STOGAS_IDENTITY_TOKEN_FILE", path)],
            "",
            "holds no token",
        ),
        (
            &["--identity-token-file", "/missing/token"],
            &[id],
            "",
            "could not read /missing/token",
        ),
        // Standard input holds the token once, which is enough here.
        (
            &["--identity-token-file", "-"],
            &[id],
            " \n",
            "standard input holds no token",
        ),
        (
            &[],
            &[
                id,
                ("STOGAS_IDENTITY_TOKEN", &long),
                ("ACTIONS_ID_TOKEN_REQUEST_URL", "nonsense"),
                ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "x"),
            ],
            "",
            "the token in STOGAS_IDENTITY_TOKEN is longer than 16 KiB",
        ),
        (
            &[],
            &[
                id,
                ("STOGAS_IDENTITY_TOKEN", ""),
                ("ACTIONS_ID_TOKEN_REQUEST_URL", "nonsense"),
                ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "x"),
            ],
            "",
            "GitHub's token request URL is not a URL",
        ),
        // A job without the permission has no request token.
        (
            &[],
            &[id, ("ACTIONS_ID_TOKEN_REQUEST_URL", "https://example.com")],
            "",
            "give the job the `id-token: write` permission",
        ),
    ];
    for (arguments, variables, input, message) in cases {
        let arguments = [&["token"], arguments].concat();
        refuses(&stogas(&arguments, variables, input), 1, message);
    }
    std::fs::remove_file(&file).unwrap();
}

#[test]
fn options_that_need_an_api_key_or_exclude_one_say_so() {
    let missing: PathBuf = ["missing", "token"].iter().collect();
    for (arguments, message) in [
        (
            &["--identity-token-file", missing.to_str().unwrap()][..],
            "--api-key-id <KEY_ID>",
        ),
        (&["--audience", "example"], "--api-key-id <KEY_ID>"),
        (
            &["--api-key-id", KEY, "--audience", ""],
            "a value is required for '--audience <AUDIENCE>'",
        ),
        (
            &["--api-key-id", KEY, "--identity-token-file", ""],
            "a value is required for '--identity-token-file <FILE>'",
        ),
        // Each renewal reads the token again, which standard input cannot give twice.
        (
            &["--api-key-id", KEY, "--identity-token-file", "-"],
            "must name a file, not -",
        ),
        (
            &["--api-key-id", KEY, "--encryption-key", "main"],
            "give the keys with --encryption-key-file",
        ),
    ] {
        let arguments = [&["serve", "--listen", "127.0.0.1:0"], arguments].concat();
        refuses(&stogas(&arguments, &[], ""), 2, message);
    }
}
