#![no_main]

#[path = "shared/edit.rs"]
mod edit;

use libfuzzer_sys::fuzz_target;

const TARGETS: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/14.targets.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/trusted_root.json");
const SNAPSHOT: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/166.snapshot.json");
const TIMESTAMP: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/timestamp.json");
/// The first root after the compiled one, which root 15's keys signed.
const ROOT_16: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/16.root.json");
/// 2026-10-13, when the timestamp fixture was current.
const FETCHED_MS: i64 = 1_791_849_600_000;

// Sigstore's TUF files reach the verifier with evidence before any Stogas signature confirms
// them, so the metadata parser, the canonical form and the digest checks take any bytes. The first
// byte chooses which file of Sigstore's repository the rest edits, or makes the rest the root
// after the compiled one.
fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let mut files = [TARGETS, TRUSTED_ROOT, SNAPSHOT, TIMESTAMP, ROOT_16].map(<[u8]>::to_vec);
    let choice = usize::from(choice) % (files.len() + 1);
    if let Some(file) = files.get_mut(choice) {
        edit::apply(file, rest);
    }
    let [targets, trusted_root, snapshot, timestamp, root] = &files;
    let roots = [if choice == files.len() {
        rest
    } else {
        root.as_slice()
    }];
    // Only publishers read the timestamp and snapshot, and an edit to any other file fails their
    // checks before it reaches the code that the update without them runs.
    if matches!(choice, 2 | 3) {
        let _ = stogas_sigstore::verify_current_trust_update(
            &roots,
            targets,
            trusted_root,
            snapshot,
            timestamp,
            FETCHED_MS,
        );
    } else {
        let _ = stogas_sigstore::verify_trust_update(&roots, targets, trusted_root);
    }
});
