#![no_main]

use libfuzzer_sys::fuzz_target;
use stogas_core::{
    attestation::{BatchProof, certificate::ParsedNativeCertificate, evidence::SessionEvidence},
    evidence::BootArchive,
    inspect_snp_report,
};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_snp_report(data);
    let _ = BatchProof::from_bytes(data);
    let _ = SessionEvidence::from_bytes(data);
    let _ = SessionEvidence::from_extension(data);
    let _ = ParsedNativeCertificate::parse(data);
    // The file that the session's evidence names, which a host serves.
    let _ = BootArchive::parse(data);
});
