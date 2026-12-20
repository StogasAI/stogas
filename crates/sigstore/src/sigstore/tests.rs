use super::*;
use serde_json::json;

// A synthetic chain: a root, an intermediate whose usage is code signing, and a ten-minute leaf
// from 2027-01-01T00:00:00Z. Each variant shares its counterpart's key and name, so every
// signature still verifies and only the named property differs.
fn certificate(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../tests/fixtures/fulcio-chain/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// 2027-01-01T00:05:00Z, inside the leaf's ten minutes.
const TIME: i64 = 1_798_761_900;

fn trusted_root(authorities: &[&[&str]]) -> TrustedRoot {
    let authorities: Vec<_> = authorities
        .iter()
        .map(|chain| {
            let certificates: Vec<_> = chain
                .iter()
                .map(|name| json!({"rawBytes": STANDARD.encode(certificate(name))}))
                .collect();
            json!({
                "subject": {}, "validFor": {"start": "2026-01-01T00:00:00Z"},
                "certChain": {"certificates": certificates}
            })
        })
        .collect();
    TrustedRoot::from_json(
        &json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "certificateAuthorities": authorities,
            "tlogs": [], "ctlogs": [], "timestampAuthorities": []
        })
        .to_string(),
    )
    .unwrap()
}

fn issuer_key(authorities: &[&[&str]]) -> Result<Vec<u8>, String> {
    verify_certificate_chain(&certificate("leaf"), TIME, &trusted_root(authorities))
}

#[test]
fn each_authority_verifies_its_own_chain() {
    assert!(issuer_key(&[&["intermediate", "root"]]).is_ok());
    // This intermediate's issuer is the other root. Listed under the first root, it would
    // complete a path only with the other authority's root, which sigstore-go never builds.
    assert!(issuer_key(&[&["intermediate-other", "root"], &["root-other"]]).is_err());
    assert!(issuer_key(&[&["intermediate-other", "root-other"]]).is_ok());
    // A failing authority leaves the next one to try.
    assert!(issuer_key(&[&["intermediate-server", "root"], &["intermediate", "root"]]).is_ok());
}

// A leaf signed by the root itself gets the root's key back for its SCT, and a certificate
// authority is no leaf.
#[test]
fn the_leaf_is_an_end_entity_under_its_root() {
    let root = trusted_root(&[&["root"]]);
    let spki = Certificate::from_der(&certificate("root"))
        .unwrap()
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    assert_eq!(
        verify_certificate_chain(&certificate("leaf-under-root"), TIME, &root).unwrap(),
        spki
    );
    let root = trusted_root(&[&["intermediate", "root"]]);
    assert!(verify_certificate_chain(&certificate("leaf-ca"), TIME, &root).is_err());
}

#[test]
fn the_leaf_is_for_code_signing_and_names_one_issuer() {
    let parse = |name: &str| parse_certificate(certificate(name));
    assert_eq!(
        parse("leaf").unwrap().issuer,
        "https://token.actions.githubusercontent.com"
    );
    // Fulcio's newer issuer extension alone, or its deprecated one alone, names the issuer.
    for name in ["leaf-issuer-v1", "leaf-issuer-v2"] {
        assert_eq!(
            parse(name).unwrap().issuer,
            "https://token.actions.githubusercontent.com",
            "{name}"
        );
    }
    for refused in [
        "leaf-issuer-mismatch",
        // Its newer issuer extension holds raw text instead of a DER string.
        "leaf-issuer-raw",
        "leaf-no-issuer",
        "leaf-key-encipherment",
        "leaf-cert-sign",
        "leaf-no-key-usage",
        "leaf-server",
        "leaf-no-eku",
        "leaf-any-eku",
    ] {
        assert!(parse(refused).is_err(), "{refused}");
    }
    assert!(matches!(parse("leaf-p384").unwrap().key, SigningKey::P384));
}

// A second timestamp, or Rekor's time, after the leaf expired must fail the bundle, even
// though the earliest time falls inside it.
#[test]
fn the_certificate_holds_at_every_authenticated_time() {
    let leaf = parse_certificate(certificate("leaf")).unwrap();
    let root = trusted_root(&[&["intermediate", "root"]]);
    assert!(verify_at_times(&leaf, &[TIME, TIME + 60], &root).is_ok());
    assert!(verify_at_times(&leaf, &[TIME, TIME + 3_600], &root).is_err());
    assert!(verify_at_times(&leaf, &[TIME - 3_600, TIME], &root).is_err());
    assert!(verify_at_times(&leaf, &[], &root).is_err());
    // This intermediate ends at 00:06, while the leaf still holds.
    let root = trusted_root(&[&["intermediate-short", "root"]]);
    assert!(verify_at_times(&leaf, &[TIME - 120, TIME], &root).is_ok());
    assert!(verify_at_times(&leaf, &[TIME - 120, TIME + 120], &root).is_err());
}

// From sigstore/sigstore-conformance at c1624868f2fc2ad15a67159304d70e8d74703294
// (test/assets/bundle-verify), licensed under the Apache License 2.0. Their identities are
// email addresses, which this profile refuses, so only the key's part is checked here.
#[test]
fn a_p384_key_signs_and_logs_with_sha384() {
    for (case, rekor_v2) in [
        ("dsse-sha256-subject-ephemeral-p384-key", false),
        ("rekor2-dsse-sha256-subject-ephemeral-p384-key", true),
    ] {
        let bundle: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!(
                "{}/../../tests/fixtures/sigstore-conformance/{case}/bundle.sigstore.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap(),
        )
        .unwrap();
        let der = STANDARD
            .decode(
                bundle["verificationMaterial"]["certificate"]["rawBytes"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let spki = Certificate::from_der(&der)
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        let certificate = CertificateInfo {
            key: signing_key(&spki).unwrap(),
            der,
            spki,
            identity: String::new(),
            issuer: String::new(),
            extensions: Vec::new(),
            not_before: 0,
            not_after: 0,
        };
        let envelope = DsseEnvelope::deserialize(&bundle["dsseEnvelope"]).unwrap();
        verify_dsse_signature(&envelope, &certificate).unwrap();
        let mut changed = bundle["dsseEnvelope"].clone();
        let mut payload = STANDARD
            .decode(changed["payload"].as_str().unwrap())
            .unwrap();
        payload[0] ^= 1;
        changed["payload"] = STANDARD.encode(payload).into();
        let changed = DsseEnvelope::deserialize(&changed).unwrap();
        assert!(verify_dsse_signature(&changed, &certificate).is_err());
        if rekor_v2 {
            let signature = STANDARD.decode(&envelope.signatures[0].sig).unwrap();
            let logged = STANDARD
                .decode(
                    bundle["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(
                dsse_v2_body(&envelope, &signature, &certificate).unwrap(),
                logged
            );
        }
    }
}
