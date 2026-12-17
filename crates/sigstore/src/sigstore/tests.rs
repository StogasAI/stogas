use super::*;
use serde_json::json;

macro_rules! certificate {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../tests/fixtures/fulcio-chain/",
            $name,
            ".der"
        ))
        .as_slice()
    };
}

// A synthetic chain: the root, an intermediate whose usage is code signing, and a leaf. The other
// certificates share the intermediate's or the root's key and name, so each signature still
// verifies and only the named property differs.
const ROOT: &[u8] = certificate!("root");
const INTERMEDIATE: &[u8] = certificate!("intermediate");
const LEAF: &[u8] = certificate!("leaf");
/// 2027-01-01, after the expired intermediate's last day and inside every other validity.
const TIME: i64 = 1_798_761_600;

fn issuer_key(chain: &[&[u8]]) -> Result<Vec<u8>, String> {
    let certificates: Vec<_> = chain
        .iter()
        .map(|certificate| json!({"rawBytes": STANDARD.encode(certificate)}))
        .collect();
    let root = TrustedRoot::from_json(
        &json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "certificateAuthorities": [{
                "subject": {}, "validFor": {"start": "2026-01-01T00:00:00Z"},
                "certChain": {"certificates": certificates}
            }],
            "tlogs": [], "ctlogs": [], "timestampAuthorities": []
        })
        .to_string(),
    )
    .unwrap();
    verify_certificate_chain(LEAF, TIME, &root)
}

#[test]
fn a_fulcio_intermediate_meets_the_checks_of_a_certificate_authority() {
    // The leaf's issuer key comes back for the leaf's SCT.
    let intermediate = Certificate::from_der(INTERMEDIATE).unwrap();
    let spki = intermediate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    assert_eq!(issuer_key(&[INTERMEDIATE, ROOT]).unwrap(), spki);
    // An intermediate whose usage leaves out code signing, or that has expired, issues nothing,
    // and nor does a root whose usage leaves out code signing.
    assert!(issuer_key(&[certificate!("intermediate-server"), ROOT]).is_err());
    assert!(issuer_key(&[certificate!("intermediate-expired"), ROOT]).is_err());
    assert!(issuer_key(&[INTERMEDIATE, certificate!("root-server")]).is_err());
}
