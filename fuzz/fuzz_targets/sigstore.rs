#![no_main]

#[path = "shared/document.rs"]
mod document;
#[path = "shared/edit.rs"]
mod edit;

use document::Document;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use stogas_sigstore::{
    BuildPolicy, IdentityPolicy, Subject, TrustedRoot, verify_build_attestation,
    verify_dsse_attestation,
};

static TRUST: LazyLock<TrustedRoot> = LazyLock::new(|| {
    TrustedRoot::from_json(include_str!(
        "../../tests/fixtures/sigstore-tuf/trusted_root.json"
    ))
    .unwrap()
});
static GITHUB: LazyLock<Document> = LazyLock::new(|| {
    Document::new(include_bytes!(
        "../../tests/fixtures/gateway-v0.0.1-attestation.jsonl"
    ))
});
/// Bundle, artifact and designated submitter of the Rekor document seed.
static DOCUMENT: LazyLock<(Document, Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/rekor-document-v2.json")).unwrap();
    let submitter = fixture["submission_key_spki"].as_str().unwrap();
    (
        Document::new(&serde_json::to_vec(&fixture["bundle"]).unwrap()),
        fixture["artifact"].as_str().unwrap().as_bytes().to_vec(),
        (0..submitter.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&submitter[at..at + 2], 16).unwrap())
            .collect(),
    )
});
/// Sigstore's conformance attestation that its staging Rekor v2 logged and its staging timestamp
/// authority dated, and the trusted root that its staging services publish.
const CONFORMANCE_BUNDLE: &[u8] = include_bytes!(
    "../../tests/fixtures/sigstore-conformance/rekor2-dsse-happy-path/bundle.sigstore.json"
);
const CONFORMANCE_ROOT: &[u8] = include_bytes!(
    "../../tests/fixtures/sigstore-conformance/rekor2-dsse-happy-path/trusted_root.json"
);
static CONFORMANCE: LazyLock<(Document, Document, TrustedRoot)> = LazyLock::new(|| {
    (
        Document::new(CONFORMANCE_BUNDLE),
        Document::new(CONFORMANCE_ROOT),
        TrustedRoot::from_json(std::str::from_utf8(CONFORMANCE_ROOT).unwrap()).unwrap(),
    )
});

// The first byte chooses the file that the rest edits: `H` a Rekor document submission, `R`
// the Rekor v2 attestation, `T` the trusted root that verifies it, and `S` GitHub's attestation.
// Any other input is a bundle as it stands.
fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        // The GitHub DSSE seed cannot reach hashedrekord's key and digest parser. Start with a
        // valid submission instead; its test log must never establish trust.
        Some((b'H', edits)) => {
            let (bundle, artifact, submitter) = &*DOCUMENT;
            let _ = stogas_sigstore::verify_rekor_document_inclusion(
                &TRUST,
                &bundle.edited(edits),
                artifact,
                submitter,
            );
        }
        // GitHub's attestations reach Rekor v1 alone, so the RFC 3161 timestamps, checkpoints
        // and Rekor v2 entries need Sigstore's conformance attestation.
        Some((b'R', edits)) => {
            let (bundle, _, trust) = &*CONFORMANCE;
            let _ = verify_conformance(trust, &bundle.edited(edits));
        }
        // Trusted roots reach verifiers as files that only TUF signatures vouch for.
        Some((b'T', edits)) => {
            let edited = CONFORMANCE.1.edited(edits);
            if let Ok(trust) = TrustedRoot::from_json(&String::from_utf8_lossy(&edited)) {
                let _ = verify_conformance(&trust, CONFORMANCE_BUNDLE);
            }
        }
        Some((b'S', edits)) => verify_github(&GITHUB.edited(edits), data),
        _ => verify_github(data, data),
    }
});

fn verify_github(bundle: &[u8], artifact: &[u8]) {
    let subjects = [
        Subject {
            name: "gateway.igvm",
            sha256: "1b75d0ea7f94bc5f5a21080dd30e21370e14278a5b90eb19858c90dcc83a1bc6",
        },
        Subject {
            name: "gateway-launch-policy.json",
            sha256: "8cc8926592b179283c8cab267a27dfb3df4d1086dff2504e51df5fa12b8ff008",
        },
    ];
    let policy = BuildPolicy {
        repository: "https://github.com/StogasAI/gateway".into(),
        workflow_identity: "https://github.com/StogasAI/gateway/.github/workflows/gateway-igvm-release.yml@refs/tags/v0.0.1".into(),
        source_ref: "refs/tags/v0.0.1".into(),
        source_commit: "27eb4b954a372975c9e7c5dbc77fbf0d0ca53b3f".into(),
        predicate_type: "https://slsa.dev/provenance/v1".into(),
    };
    let _ = verify_build_attestation(&TRUST, bundle, &subjects, &policy);
    let _ = stogas_sigstore::verify_rekor_document_inclusion(&TRUST, bundle, artifact, &DOCUMENT.2);
}

fn verify_conformance(trust: &TrustedRoot, bundle: &[u8]) -> Result<(), stogas_sigstore::Error> {
    verify_dsse_attestation(
        trust,
        bundle,
        &[Subject {
            name: "a.txt",
            sha256: "a0cfc71271d6e278e57cd332ff957c3f7043fdda354c4cbb190a30d56efa01bf",
        }],
        &IdentityPolicy {
            certificate_identity: "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main".into(),
            certificate_oidc_issuer: "https://token.actions.githubusercontent.com".into(),
            predicate_type: "https://slsa.dev/provenance/v1".into(),
        },
    )
    .map(drop)
}
