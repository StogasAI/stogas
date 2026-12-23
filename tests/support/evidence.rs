//! Synthetic, unsigned session evidence for transport tests. The report has no
//! hardware signature and the boot signature is a placeholder, so every genuine appraisal path
//! rejects it.
use sha2::{Digest as _, Sha512};

/// The length-prefixed evidence that follows a production E2EE setup prefix.
pub fn framed(boot: &[u8], transcript: &[u8]) -> Vec<u8> {
    let boot_digest = Sha512::digest(boot);
    let leaf = Sha512::digest(
        [
            b"\x00stogas.e2ee-session.v1\0\x01".as_slice(),
            &boot_digest,
            transcript,
        ]
        .concat(),
    );
    let report_data = Sha512::digest(
        [
            b"stogas.quote-batch.v1\0".as_slice(),
            &1_u16.to_be_bytes(),
            &leaf,
        ]
        .concat(),
    );
    let mut report = vec![0_u8; 1184];
    report[0x50..0x90].copy_from_slice(&report_data);
    let mut evidence = b"\x07sev_snp\0\0\x04\xa0".to_vec();
    evidence.extend_from_slice(&report);
    // The shape of a boot key's signature: ML-DSA-87, then `r` and `s` of ECDSA, both 1 here, then
    // Ed448, whose point is the curve's neutral one.
    let mut signature = [0; 4627 + 96 + 114];
    signature[4627 + 47] = 1;
    signature[4627 + 95] = 1;
    signature[4627 + 96] = 1;
    evidence.extend_from_slice(&signature);
    evidence.extend_from_slice(&[0, 4, 0, 1, 0, 0]);
    for field in [boot, b"test inclusion"] {
        evidence.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        evidence.extend_from_slice(field);
    }
    [
        u32::try_from(evidence.len())
            .unwrap()
            .to_be_bytes()
            .as_slice(),
        &evidence,
    ]
    .concat()
}
