//! Synthetic session evidence for transport tests. No hardware signed the report and the boot
//! signature is a placeholder, so every genuine appraisal path rejects it.
#![allow(dead_code, reason = "Each test uses a part.")]
use sha2::{Digest as _, Sha512};

/// The report data of a batch that holds one channel alone.
fn report_data(channel: &[&[u8]]) -> [u8; 64] {
    let leaf = Sha512::digest([&[0], channel.concat().as_slice()].concat());
    let domain = b"stogas.quote-batch.v1\0".as_slice();
    Sha512::digest([domain, &1_u16.to_be_bytes(), &leaf].concat()).into()
}

/// The evidence that ends the answer to an encrypted setup in production.
pub fn synthetic(boot_sha512: &[u8; 64], transcript: &[u8; 64]) -> Vec<u8> {
    of_channel(b"stogas.e2ee-session.v1\0\x01", boot_sha512, transcript)
}

/// The evidence for a TLS connection with staging that exports these bytes.
pub fn of_tls(boot_sha512: &[u8; 64], exported: &[u8; 64]) -> Vec<u8> {
    of_channel(b"stogas.attested-tls.v1\0\x02", boot_sha512, exported)
}

fn of_channel(domain: &[u8], boot_sha512: &[u8; 64], channel: &[u8; 64]) -> Vec<u8> {
    let mut report = vec![0_u8; 1184];
    report[0x50..0x90].copy_from_slice(&report_data(&[domain, boot_sha512, channel]));
    // The shape of a boot key's signature: ML-DSA-87, then `r` and `s` of ECDSA, both 1 here, then
    // HSS/LMS.
    let mut signature = [0; 4627 + 96 + 5688];
    signature[4627 + 47] = 1;
    signature[4627 + 95] = 1;
    [
        b"\x07sev_snp\0\0\x04\xa0".as_slice(),
        &report,
        boot_sha512,
        &signature,
        // The proof of a batch with one leaf.
        &[0, 1, 0, 0],
    ]
    .concat()
}
