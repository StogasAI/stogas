#![no_main]

use libfuzzer_sys::fuzz_target;

const TARGETS: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/14.targets.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/trusted_root.json");
const SNAPSHOT: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/166.snapshot.json");
const TIMESTAMP: &[u8] = include_bytes!("../../tests/fixtures/sigstore-tuf/timestamp.json");
/// 2026-10-13, when the timestamp fixture was current.
const FETCHED_MS: i64 = 1_791_849_600_000;

// Sigstore's TUF files reach the verifier with evidence before any Stogas signature confirms
// them, so the metadata parser, the canonical form and the digest checks take any bytes. The first
// byte chooses which current file the rest changes, or makes the rest a root after the compiled one.
fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let mut files = [TARGETS, TRUSTED_ROOT, SNAPSHOT, TIMESTAMP].map(<[u8]>::to_vec);
    let next_root = [rest];
    let roots: &[&[u8]] = match choice % 5 {
        4 => &next_root,
        file => {
            mutate(&mut files[usize::from(file)], rest);
            &[]
        }
    };
    let [targets, trusted_root, snapshot, timestamp] = &files;
    let _ = stogas_sigstore::verify_trust_update(roots, targets, trusted_root);
    let _ = stogas_sigstore::verify_current_trust_update(
        roots,
        targets,
        trusted_root,
        snapshot,
        timestamp,
        FETCHED_MS,
    );
});

fn mutate(file: &mut [u8], data: &[u8]) {
    for &[high, low, value] in data.as_chunks::<3>().0 {
        let offset = usize::from(u16::from_be_bytes([high, low])) % file.len();
        file[offset] = value;
    }
}
