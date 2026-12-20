use super::*;
use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;
use x509_cert::der::Tagged as _;

// A synthetic chain: a root, an intermediate whose usage is code signing, and a ten-minute leaf
// from 2027-01-01T00:00:00Z. Each variant shares its counterpart's key and name, so every
// signature still verifies and only the named property differs.
fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../tests/fixtures/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// 2027-01-01T00:05:00Z: inside the leaf's validity, after the expired certificates' last day.
const TIME: i64 = 1_798_761_900;

fn chain(intermediate: &str, root: &str, time: i64) -> Result<Vec<u8>, String> {
    let certificates = [
        fixture(&format!("fulcio-chain/{intermediate}")),
        fixture(&format!("fulcio-chain/{root}")),
    ];
    let listed = Listed::new(&certificates, false)?;
    verify(
        &fixture("fulcio-chain/leaf"),
        &listed,
        time,
        ID_KP_CODE_SIGNING,
    )
}

#[test]
fn an_intermediate_meets_every_check_of_a_certificate_authority() {
    // The intermediate's key comes back for the leaf's SCT.
    let intermediate = fixture("fulcio-chain/intermediate");
    let spki = Certificate::from_der(&intermediate)
        .unwrap()
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    assert_eq!(chain("intermediate", "root", TIME).unwrap(), spki);
    // RFC 5280 lets a certificate authority leave out extended key usage or allow any purpose.
    assert!(chain("intermediate-no-eku", "root", TIME).is_ok());
    assert!(chain("intermediate-any-eku", "root", TIME).is_ok());
    for refused in [
        "intermediate-server",
        "intermediate-expired",
        "intermediate-crl-only",
        "intermediate-not-ca",
    ] {
        assert!(chain(refused, "root", TIME).is_err(), "{refused}");
    }
}

// webpki reads only a root's name, key and name constraints; the rest must hold too.
#[test]
fn the_root_meets_every_check_of_a_certificate_authority() {
    for refused in [
        "root-server",
        "root-expired",
        "root-not-ca",
        "root-crl-only",
        "root-critical",
        // Its path length of 0 allows no intermediate below it.
        "root-pathlen-0",
    ] {
        assert!(chain("intermediate", refused, TIME).is_err(), "{refused}");
    }
}

// Go's x509 refuses a certificate that repeats an extension, and a root holds only while it is
// valid, from its first second.
#[test]
fn a_root_is_valid_at_the_time_and_states_each_extension_once() {
    let root = Certificate::from_der(&fixture("fulcio-chain/root")).unwrap();
    let not_before = i64::try_from(
        root.tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs(),
    )
    .unwrap();
    assert!(check_root(&root, not_before, ID_KP_CODE_SIGNING).is_ok());
    assert!(check_root(&root, not_before - 1, ID_KP_CODE_SIGNING).is_err());
    // The root's extensions with the first one again; a root's own signature is never checked.
    let tag = Tag::ContextSpecific {
        constructed: true,
        number: der::TagNumber(3),
    };
    let mut outer = Vec::<Any>::from_der(&fixture("fulcio-chain/root")).unwrap();
    let mut fields = Vec::<Any>::from_der(&outer[0].to_der().unwrap()).unwrap();
    let field = fields.iter_mut().find(|field| field.tag() == tag).unwrap();
    let mut extensions = x509_cert::ext::Extensions::from_der(field.value()).unwrap();
    extensions.push(extensions[0].clone());
    *field = Any::new(tag, extensions.to_der().unwrap()).unwrap();
    outer[0] = Any::from_der(&fields.to_der().unwrap()).unwrap();
    let repeated = Certificate::from_der(&outer.to_der().unwrap()).unwrap();
    assert!(check_root(&repeated, not_before, ID_KP_CODE_SIGNING).is_err());
}

#[test]
fn the_leaf_must_be_valid_at_the_time() {
    assert!(chain("intermediate", "root", TIME - 600).is_err());
    assert!(chain("intermediate", "root", TIME + 600).is_err());
    assert!(chain("intermediate", "root", TIME + 300).is_ok());
}

// sigstore-go's reading of a trusted root: only a timestamp authority's first certificate may
// be its signing certificate, and only when it is no certificate authority.
#[test]
fn only_a_timestamp_authority_lists_its_signing_certificate() {
    let tsa = [fixture("tsa-chain/leaf"), fixture("tsa-chain/root")];
    let listed = Listed::new(&tsa, true).unwrap();
    assert_eq!(listed.leaf, Some(tsa[0].as_slice()));
    assert_eq!(listed.intermediates, [] as [Vec<u8>; 0]);
    assert!(Listed::new(&tsa, false).unwrap().leaf.is_none());
    let fulcio = [
        fixture("fulcio-chain/intermediate"),
        fixture("fulcio-chain/root"),
    ];
    let listed = Listed::new(&fulcio, true).unwrap();
    assert!(listed.leaf.is_none());
    assert_eq!(listed.intermediates, &fulcio[..1]);
    assert!(Listed::new(&[], true).is_err());
}
