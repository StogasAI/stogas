//! The CLI with the keychain of the system that runs it: Keychain on macOS, Credential Manager on
//! Windows, or a Secret Service such as GNOME Keyring on Linux. The unit tests keep secrets in
//! memory.

use std::process::{Command, Output};

/// Every command reads the keychain again, in a process of its own.
#[test]
#[ignore = "changes the system's keychain; CI runs it"]
fn a_key_stays_in_the_system_keychain_until_it_is_deleted() {
    let mut random = [0_u8; 6];
    getrandom::fill(&mut random).unwrap();
    let random = hex::encode(random);
    // A new organization each time, so that nobody's saved key is touched.
    let organization = format!("019a0000-0000-7000-8000-{random}");
    let directory = std::env::temp_dir().join(format!("stogas-keychain-test-{random}"));
    std::fs::create_dir(&directory).unwrap();
    let path = |name| directory.join(name).to_str().unwrap().to_owned();
    let (first, other, exported) = (path("first"), path("other"), path("exported"));

    let run = |arguments: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_stogas"))
            .arg("encryption-key")
            .args(arguments)
            .output()
            .unwrap()
    };
    let saved = |command: &str, more: &[&str]| {
        let name = [command, "--organization", &organization, "--label", "prod"];
        run(&[&name, more].concat())
    };
    let identifier = |output: Output| {
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    let created = identifier(run(&["create", "--output", &first]));
    identifier(run(&["create", "--output", &other]));
    assert_eq!(saved("id", &[]).status.code(), Some(1));
    assert_eq!(
        identifier(saved("import", &["--key-file", &first])),
        created
    );
    assert_eq!(identifier(saved("id", &[])), created);
    // Another key never replaces a saved one.
    let refused = saved("import", &["--key-file", &other]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert_eq!(
        identifier(saved("export", &["--output", &exported])),
        created
    );
    assert_eq!(
        std::fs::read(&exported).unwrap(),
        std::fs::read(&first).unwrap()
    );
    assert_eq!(identifier(saved("delete", &[])), created);
    assert_eq!(saved("id", &[]).status.code(), Some(1));
    std::fs::remove_dir_all(directory).unwrap();
}
