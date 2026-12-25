//! ECDH on P-384 and X448, for sessions and for sealed boot secrets. Both refuse a peer's key that
//! could fix or leak a part of the secret.

use p384::{
    NonZeroScalar, PublicKey as Point, ecdh::diffie_hellman, elliptic_curve::sec1::ToSec1Point as _,
};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::x448;

/// An uncompressed P-384 point: `0x04`, then both coordinates.
pub const POINT_BYTES: usize = 97;
pub const SCALAR_BYTES: usize = 48;
pub const X448_BYTES: usize = x448::BYTES;

/// Parse an uncompressed point on the curve, whose points all have the full order. SEC 1 also has
/// a compressed form and an encoding of the point at infinity, which are refused.
pub fn point(bytes: &[u8]) -> Option<Point> {
    (bytes.len() == POINT_BYTES && bytes[0] == 4)
        .then(|| Point::from_sec1_bytes(bytes).ok())
        .flatten()
}

/// A private scalar from 48 uniform bytes, by the method of testing candidates (FIPS 186-5,
/// appendix A.2.2). A value that is zero or not below the order has a chance below 2^-190. The
/// crate's own type does not erase itself.
pub fn scalar(bytes: &[u8]) -> Option<Zeroizing<NonZeroScalar>> {
    let mut repr = p384::FieldBytes::default();
    (bytes.len() == repr.len()).then(|| repr.copy_from_slice(bytes))?;
    let scalar = NonZeroScalar::from_repr(repr).into_option();
    repr.zeroize();
    scalar.map(Zeroizing::new)
}

pub fn encode_point(scalar: &NonZeroScalar) -> [u8; POINT_BYTES] {
    let mut output = [0; POINT_BYTES];
    output.copy_from_slice(
        Point::from_secret_scalar(scalar)
            .to_sec1_point(false)
            .as_bytes(),
    );
    output
}

/// The X coordinate of the shared point, or nothing for a key that [`point`] refuses.
pub fn ecdh(secret: &NonZeroScalar, peer: &[u8]) -> Option<Zeroizing<[u8; SCALAR_BYTES]>> {
    let peer = point(peer)?;
    let mut shared = Zeroizing::new([0; SCALAR_BYTES]);
    shared.copy_from_slice(diffie_hellman(secret, peer.as_affine()).raw_secret_bytes());
    Some(shared)
}

/// The public key of 56 uniform bytes, the product with the base point 5.
pub fn x448_public(secret: &[u8; X448_BYTES]) -> [u8; X448_BYTES] {
    let mut base = [0; X448_BYTES];
    base[0] = 5;
    *x448::multiply(secret, &base)
}

/// Whether X448 takes a peer's key, which is little-endian: a value from 2 to p - 2, where p is
/// 2^448 - 2^224 - 1. 0, 1 and p - 1 are the points of small order, for which every secret gives
/// zero. RFC 7748 asks receivers to reduce values from p on, which would let one point have two
/// encodings.
pub fn x448_valid(key: &[u8]) -> bool {
    let mut one = [0; X448_BYTES];
    one[0] = 1;
    let mut last = [0xff; X448_BYTES];
    (last[0], last[28]) = (0xfe, 0xfe);
    key.len() == X448_BYTES
        && key.iter().rev().gt(one.iter().rev())
        && key.iter().rev().lt(last.iter().rev())
}

/// The shared secret, or nothing for a key that [`x448_valid`] refuses. Other keys never give
/// zero; an all-zero result is refused all the same, so no peer can fix this part of a secret.
pub fn x448(secret: &[u8; X448_BYTES], peer: &[u8]) -> Option<Zeroizing<[u8; X448_BYTES]>> {
    let peer = peer.try_into().ok().filter(|_| x448_valid(peer))?;
    let shared = x448::multiply(secret, peer);
    (!bool::from(shared.ct_eq(&[0; X448_BYTES]))).then_some(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(case: &serde_json::Value, name: &str) -> Vec<u8> {
        hex::decode(case[name].as_str().unwrap()).unwrap()
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn wycheproof_p384_agreement_and_refused_points() {
        let value: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/wycheproof/ecdh_secp384r1_ecpoint_test.json"
        ))
        .unwrap();
        let (mut agreed, mut refused) = (0, 0);
        for case in value["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|group| group["tests"].as_array().unwrap())
        {
            // Wycheproof writes the private key as an integer, at times with a sign byte or
            // without leading zeros.
            let private = bytes(case, "private");
            let private = &private[private.len().saturating_sub(SCALAR_BYTES)..];
            let mut padded = [0; SCALAR_BYTES];
            padded[SCALAR_BYTES - private.len()..].copy_from_slice(private);
            let secret = scalar(&padded).unwrap();
            // The compressed form, the point at infinity and truncated encodings are refused,
            // though the suite accepts some of them.
            let public = bytes(case, "public");
            if case["result"] == "invalid" || public.len() != POINT_BYTES {
                assert!(point(&public).is_none(), "{}", case["tcId"]);
                assert!(ecdh(&secret, &public).is_none(), "{}", case["tcId"]);
                refused += 1;
            } else {
                assert_eq!(
                    ecdh(&secret, &public).unwrap().as_slice(),
                    bytes(case, "shared"),
                    "{}",
                    case["tcId"]
                );
                agreed += 1;
            }
        }
        assert_eq!(agreed + refused, 790);
        assert!(agreed > 700 && refused >= 18, "{agreed} {refused}");
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn a_scalar_is_below_the_order_and_not_zero() {
        let order = hex::decode(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
             581a0db248b0a77aecec196accc52973",
        )
        .unwrap();
        let mut below = order.clone();
        below[47] -= 1;
        assert!(scalar(&below).is_some());
        for refused in [order, vec![0; 48], vec![0xff; 48], vec![1; 47], vec![1; 49]] {
            assert!(scalar(&refused).is_none());
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn x448_matches_the_vector_of_rfc_7748() {
        let secret = |hex: &str| <[u8; 56]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let alice = secret(
            "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
             d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        );
        let bob = secret(
            "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
             6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        );
        assert_eq!(
            hex::encode(x448_public(&alice)),
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
             22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
        );
        assert_eq!(
            hex::encode(x448_public(&bob)),
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
             27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
        );
        for shared in [
            x448(&alice, &x448_public(&bob)),
            x448(&bob, &x448_public(&alice)),
        ] {
            assert_eq!(
                hex::encode(*shared.unwrap()),
                "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
                 b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
            );
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn wycheproof_x448_agreement_and_refused_points() {
        let suite: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/wycheproof/x448_test.json"
        ))
        .unwrap();
        let (mut agreed, mut refused) = (0, 0);
        for case in suite["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|group| group["tests"].as_array().unwrap())
        {
            let secret = bytes(case, "private").try_into().unwrap();
            let public = bytes(case, "public");
            let has = |flag: &str| case["flags"].as_array().unwrap().contains(&flag.into());
            let shared = x448(&secret, &public);
            // Implementations may refuse points of small order and values from the prime on, and ours
            // does. It takes points on the curve's twist, where X448 is as safe.
            if case["result"] == "invalid" || has("NonCanonicalPublic") || has("ZeroSharedSecret") {
                assert!(shared.is_none() && !x448_valid(&public), "{}", case["tcId"]);
                refused += 1;
            } else {
                assert!(x448_valid(&public), "{}", case["tcId"]);
                assert_eq!(
                    shared.unwrap().as_slice(),
                    bytes(case, "shared"),
                    "{}",
                    case["tcId"]
                );
                agreed += 1;
            }
        }
        assert_eq!((agreed, refused), (483, 27));
    }

    // The points of small order are 0, 1 and p - 1, and p and p + 1 encode the first two again.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn x448_refuses_small_order_and_values_from_the_prime_on() {
        let secret = [3; X448_BYTES];
        let mut p = [0xff; X448_BYTES];
        p[28] = 0xfe;
        let mut p_minus_one = p;
        p_minus_one[0] = 0xfe;
        let mut p_plus_one = [0xff; X448_BYTES];
        p_plus_one[..28].fill(0);
        let mut one_point = [0; X448_BYTES];
        one_point[0] = 1;
        for refused in [
            [0; X448_BYTES],
            one_point,
            p_minus_one,
            p,
            p_plus_one,
            [0xff; X448_BYTES],
        ] {
            assert!(!x448_valid(&refused));
            assert!(x448(&secret, &refused).is_none());
        }
        // The next values inside, and the largest whose highest byte alone reaches the prime's.
        let mut two = [0; X448_BYTES];
        two[0] = 2;
        let mut p_minus_two = p;
        p_minus_two[0] = 0xfd;
        let mut high = [0; X448_BYTES];
        high[55] = 0xff;
        for taken in [two, p_minus_two, high] {
            assert!(x448_valid(&taken));
            assert!(x448(&secret, &taken).is_some());
        }
        for length in [0, 55, 57] {
            assert!(!x448_valid(&vec![9; length]));
            assert!(x448(&secret, &vec![9; length]).is_none());
        }
    }
}
