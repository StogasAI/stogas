use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha512};
use stogas_core::{
    attestation::{
        BatchProof, Binding,
        evidence::{MAX_EVIDENCE_BYTES, SessionEvidence},
    },
    authority::Environment,
    secret_release,
    signing::{PublicKey, SIGNATURE_BYTES, Signature},
};

fn take(buffer: StogasBuffer) -> Vec<u8> {
    // SAFETY: the buffer was returned by this library and is released once.
    unsafe { buffer.take() }.unwrap().into_vec()
}

struct Boot {
    keys: *mut StogasNodeKeys,
    sha512: [u8; 64],
    report_data: serde_json::Value,
}

impl Drop for Boot {
    fn drop(&mut self) {
        // SAFETY: the test owns these keys and releases them once.
        unsafe { stogas_node_keys_free(self.keys) };
    }
}

impl Boot {
    fn signing_key(&self) -> PublicKey {
        serde_json::from_value(self.report_data["signing_public_key"].clone()).unwrap()
    }
}

// The document commits the keys through report data copied into a synthetic report.
fn boot() -> Boot {
    let mut keys = ptr::null_mut();
    let (p256, p384, challenge, digest) = ([1; 64], [4; 64], [2; 32], [3; 64]);
    let mut report = vec![0; 0x4a0];
    let mut document = StogasBuffer::EMPTY;
    // SAFETY: every pointer addresses live storage of the documented size.
    unsafe {
        let mut signing = [7; signing::SECRET_BYTES];
        let mut provisioning = [9; 32];
        assert_eq!(
            stogas_node_keys_new(
                signing.as_mut_ptr(),
                provisioning.as_mut_ptr(),
                &raw mut keys
            ),
            0
        );
        assert_eq!(
            (signing, provisioning),
            ([0; signing::SECRET_BYTES], [0; 32])
        );
        // An ECDSA secret outside the curve's order makes no keys, and is erased too.
        let mut invalid = [0xff; signing::SECRET_BYTES];
        let mut refused = ptr::null_mut();
        assert_ne!(
            stogas_node_keys_new(
                invalid.as_mut_ptr(),
                provisioning.as_mut_ptr(),
                &raw mut refused
            ),
            0
        );
        assert!(refused.is_null() && invalid == [0; signing::SECRET_BYTES]);
        let data = report[0x50..].as_mut_ptr();
        assert_eq!(
            stogas_node_report_data(
                keys,
                3,
                p256.as_ptr(),
                p384.as_ptr(),
                challenge.as_ptr(),
                data
            ),
            1
        );
        assert_eq!(
            stogas_node_report_data(
                keys,
                1,
                p256.as_ptr(),
                p384.as_ptr(),
                challenge.as_ptr(),
                data
            ),
            0
        );
        let status = stogas_node_boot_document(
            keys,
            1,
            p256.as_ptr(),
            p384.as_ptr(),
            challenge.as_ptr(),
            report.as_ptr(),
            report.len(),
            digest.as_ptr(),
            &raw mut document,
        );
        assert_eq!(status, 0);
    }
    let document = take(document);
    let record: serde_json::Value = serde_json::from_slice(&document).unwrap();
    Boot {
        keys,
        sha512: Sha512::digest(&document).into(),
        report_data: record["report_data"].clone(),
    }
}

// One test, because Valgrind takes minutes to make a boot's keys.
#[test]
#[cfg_attr(miri, ignore = "too slow under Miri; CI runs it under Valgrind")]
fn a_boots_keys_sign_and_open_what_belongs_to_it() {
    let boot = boot();
    signs_requests_and_receipts(&boot);
    seals_the_shared_log_vectors(&boot);
    opens_its_provisioning_into_an_erasable_buffer(&boot);
    signs_quote_batches(&boot);
}

fn signs_requests_and_receipts(boot: &Boot) {
    let node = b"amber-anchor-00";
    let metadata = br#"{"node_id":"amber-anchor-00"}"#;
    let mut signature = StogasBuffer::EMPTY;
    let mut receipt = StogasBuffer::EMPTY;
    // SAFETY: inputs address their declared lengths; outputs are writable.
    unsafe {
        let request = |purpose, output: &mut StogasBuffer| {
            stogas_node_sign_boot_request(boot.keys, purpose, node.as_ptr(), node.len(), 1, output)
        };
        assert_eq!(request(3, &mut signature), 1);
        assert!(signature.data.is_null());
        assert_eq!(request(2, &mut signature), 0);
        let status = stogas_node_sign_receipt(
            boot.keys,
            boot.sha512.as_ptr(),
            [5; 64].as_ptr(),
            [6; 64].as_ptr(),
            64,
            std::ptr::null(),
            metadata.as_ptr(),
            metadata.len(),
            &raw mut receipt,
        );
        assert_eq!(status, 0);
        // A proof key's salts sign in place of fresh ones and come back unchanged. A Responses
        // stream's digest is twice as long, and its receipt commits the events too.
        let salts = [[3; 32], [4; 32]];
        let digest = [6; 128];
        let keyed = |digest_len| {
            let mut keyed = StogasBuffer::EMPTY;
            let status = stogas_node_sign_receipt(
                boot.keys,
                boot.sha512.as_ptr(),
                [5; 64].as_ptr(),
                digest.as_ptr(),
                digest_len,
                salts.as_flattened().as_ptr(),
                metadata.as_ptr(),
                metadata.len(),
                &raw mut keyed,
            );
            if status == 0 {
                Ok(take(keyed))
            } else {
                assert!(keyed.data.is_null());
                Err(status)
            }
        };
        for (digest_len, events) in [(64, false), (128, true)] {
            let signed: serde_json::Value =
                serde_json::from_slice(&keyed(digest_len).unwrap()).unwrap();
            assert_eq!(signed["salts"]["request"], hex::encode([3; 32]));
            assert_eq!(signed["salts"]["response"], hex::encode([4; 32]));
            assert_eq!(signed["receipt"]["events_commitment"].is_string(), events);
        }
        for digest_len in [0, 63, 127, 129] {
            assert_eq!(keyed(digest_len), Err(1), "{digest_len}");
        }
    }
    let message = [
        &b"stogas.registration-complete.v1\0"[..],
        node,
        b"\0",
        &1i64.to_be_bytes(),
    ]
    .concat();
    let signature: Signature = serde_json::from_slice(&take(signature)).unwrap();
    assert!(boot.signing_key().verify(&message, &signature).is_ok());
    let signed: serde_json::Value = serde_json::from_slice(&take(receipt)).unwrap();
    assert_eq!(signed["receipt"]["boot_sha512"], hex::encode(boot.sha512));
    for side in ["request", "response"] {
        assert_eq!(signed["salts"][side].as_str().unwrap().len(), 64, "{side}");
    }
}

// The shared vectors' rows hash to their leaves, and their batch signs under this boot's key.
fn seals_the_shared_log_vectors(boot: &Boot) {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/log-batch-v1.json")).unwrap();
    let expected: log_batch::Batch = serde_json::from_value(vectors["batch"].clone()).unwrap();
    let leaves = vectors["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let row = serde_json::to_vec(row).unwrap();
            let mut leaf = [0; 64];
            // SAFETY: the row addresses its length and the leaf 64 writable bytes.
            assert_eq!(
                unsafe { stogas_log_row_leaf(row.as_ptr(), row.len(), leaf.as_mut_ptr()) },
                0
            );
            leaf
        })
        .collect::<Vec<_>>();
    let hex_leaves = leaves.iter().map(hex::encode).collect::<Vec<_>>();
    assert_eq!(vectors["leaves"], serde_json::json!(hex_leaves));
    let boot_sha512: [u8; 64] = hex::decode(&expected.boot_sha512)
        .unwrap()
        .try_into()
        .unwrap();
    let sign = |node: &[u8], sequence, [opened, sealed]: [i64; 2], count| {
        let mut batch = StogasBuffer::EMPTY;
        // SAFETY: inputs address their declared lengths and the output is writable.
        let status = unsafe {
            stogas_node_sign_log_batch(
                boot.keys,
                boot_sha512.as_ptr(),
                node.as_ptr(),
                node.len(),
                sequence,
                opened,
                sealed,
                leaves.as_flattened().as_ptr(),
                count,
                &raw mut batch,
            )
        };
        (status, (status == 0).then(|| take(batch)))
    };
    let times = [1_793_694_840_000, 1_793_694_900_004];
    let node = expected.node_id.as_bytes();
    let (status, batch) = sign(node, 12, times, leaves.len());
    assert_eq!(status, 0);
    let signed: log_batch::Batch = serde_json::from_slice(&batch.unwrap()).unwrap();
    assert_eq!(
        log_batch::Batch {
            signature: expected.signature.clone(),
            ..signed.clone()
        },
        expected
    );
    signed.verify_key(&boot.signing_key()).unwrap();
    for (case, (status, _)) in [
        ("empty", sign(node, 12, times, 0)),
        ("unnumbered", sign(node, 0, times, 5)),
        ("reversed", sign(node, 12, [times[1], times[0]], 5)),
        ("unnamed", sign(b"", 12, times, 5)),
        ("uppercase", sign(b"Quiet-harbor", 12, times, 5)),
        ("too large", sign(node, 12, times, 8_193)),
    ] {
        assert_eq!(status, 1, "{case}");
    }
    let mut leaf = [0; 64];
    for row in [
        &b"[]"[..],
        br#"{"a":1,"a":2}"#,
        br#"{"a":9007199254740993}"#,
        b"{",
    ] {
        // SAFETY: the row addresses its length and the leaf 64 writable bytes.
        let status = unsafe { stogas_log_row_leaf(row.as_ptr(), row.len(), leaf.as_mut_ptr()) };
        assert_eq!(status, 1, "{}", String::from_utf8_lossy(row));
    }
}

fn opens_its_provisioning_into_an_erasable_buffer(boot: &Boot) {
    let recipient = URL_SAFE_NO_PAD
        .decode(
            boot.report_data["provisioning_public_key"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let sealed = secret_release::seal_provisioning(&recipient, &boot.sha512, b"{}").unwrap();
    let envelope = serde_json::to_vec(&sealed).unwrap();
    let mut tampered = envelope.clone();
    let at = tampered.len() - 4;
    tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
    let mut plaintext = StogasBuffer::EMPTY;
    // SAFETY: inputs address their declared lengths; the opened buffer is
    // erased and released once.
    unsafe {
        let open = |digest: &[u8; 64], envelope: &[u8], output: &mut StogasBuffer| {
            stogas_node_open_provisioning(
                boot.keys,
                digest.as_ptr(),
                envelope.as_ptr(),
                envelope.len(),
                output,
            )
        };
        assert_eq!(open(&[9; 64], &envelope, &mut plaintext), 1);
        assert!(plaintext.data.is_null());
        assert_eq!(open(&boot.sha512, &tampered, &mut plaintext), 2);
        assert_eq!(open(&boot.sha512, &envelope, &mut plaintext), 0);
        assert_eq!(slice::from_raw_parts(plaintext.data, plaintext.len), b"{}");
        stogas_secret_buffer_free(plaintext);
    }
}

#[test]
fn quote_batches_frame_each_proof_for_session_evidence() {
    let leaves: Vec<[u8; 64]> = (0..3u8)
        .map(|index| {
            let mut leaf = [0; 64];
            // SAFETY: both inputs and the leaf output address 64 bytes.
            let status = unsafe {
                stogas_e2ee_leaf(1, [index; 64].as_ptr(), [7; 64].as_ptr(), leaf.as_mut_ptr())
            };
            assert_eq!(status, 0);
            leaf
        })
        .collect();
    let mut report = vec![0; 0x4a0];
    let mut proofs = StogasBuffer::EMPTY;
    // SAFETY: leaves are contiguous 64-byte hashes; outputs are writable.
    unsafe {
        let data = report[0x50..].as_mut_ptr();
        assert_eq!(
            stogas_quote_batch(leaves.as_ptr().cast(), 0, data, &raw mut proofs),
            1
        );
        assert_eq!(
            stogas_quote_batch(leaves.as_ptr().cast(), 3, data, &raw mut proofs),
            0
        );
    }
    let framed = take(proofs);
    let report_data: [u8; 64] = report[0x50..0x90].try_into().unwrap();
    // Framing reads a signature without checking it, so that of another message does.
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/log-batch-v1.json")).unwrap();
    let signature: Signature =
        serde_json::from_value(vectors["batch"]["signature"].clone()).unwrap();
    let signature = signature.to_bytes();
    let evidence = |proof: &[u8], report_len| {
        let mut output = StogasBuffer::EMPTY;
        // SAFETY: inputs address their declared lengths or fail before any read.
        let status = unsafe {
            stogas_session_evidence(
                report.as_ptr(),
                report_len,
                [3; 64].as_ptr(),
                signature.as_ptr(),
                proof.as_ptr(),
                proof.len(),
                0,
                &raw mut output,
            )
        };
        (status, output)
    };
    let mut rest = framed.as_slice();
    for index in 0..3u8 {
        let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let (proof, next) = rest[2..].split_at(length);
        rest = next;
        let (status, output) = evidence(proof, report.len());
        assert_eq!(status, 0);
        let payload = take(output);
        let parsed = SessionEvidence::from_bytes(&payload).unwrap();
        assert_eq!(parsed.proof.to_bytes(), proof);
        assert_eq!(parsed.boot_sha512, [3; 64]);
        let binding = Binding::E2eeSession {
            environment: Environment::Production,
            boot_sha512: [index; 64],
            transcript_sha512: [7; 64],
        };
        assert!(
            BatchProof::from_bytes(proof)
                .unwrap()
                .verify(&binding, &report_data)
                .is_ok()
        );
    }
    assert_eq!(rest, b"");
    let (status, output) = evidence(&framed[2..], MAX_EVIDENCE_BYTES + 1);
    assert_eq!(status, 1);
    assert!(output.data.is_null());
}

fn signs_quote_batches(boot: &Boot) {
    let report_data = [6; 64];
    let mut signature = [0; SIGNATURE_BYTES];
    // SAFETY: the keys are live, report data addresses 64 bytes and the output 10,411.
    unsafe {
        assert_eq!(
            stogas_node_sign_quote_batch(boot.keys, report_data.as_ptr(), signature.as_mut_ptr()),
            0
        );
        assert_eq!(
            stogas_node_sign_quote_batch(boot.keys, report_data.as_ptr(), ptr::null_mut()),
            1
        );
    }
    let message = [&b"stogas.quote-batch-signature.v1\0"[..], &report_data].concat();
    let signature = Signature::from_bytes(&signature).unwrap();
    assert!(boot.signing_key().verify(&message, &signature).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "too slow under Miri; CI runs it under Valgrind")]
fn native_tls_keys_sign_only_through_a_live_owner() {
    let (mut key, mut public) = (ptr::null_mut(), [0; mldsa::PUBLIC_KEY_BYTES]);
    let mut signature = [0; mldsa::SIGNATURE_BYTES];
    // SAFETY: outputs address their documented sizes; the key is freed once.
    unsafe {
        assert_eq!(
            stogas_tls_key_generate(&raw mut key, public.as_mut_ptr()),
            0
        );
        assert_eq!(
            stogas_tls_key_sign(key, b"hello".as_ptr(), 5, signature.as_mut_ptr()),
            0
        );
        assert_eq!(
            stogas_tls_key_sign(ptr::null(), b"hello".as_ptr(), 5, signature.as_mut_ptr()),
            1
        );
        stogas_tls_key_free(key);
    }
    assert!(mldsa::verify(&public, b"hello", &signature).is_ok());
}
