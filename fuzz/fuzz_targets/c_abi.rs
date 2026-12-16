#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use stogas_ffi::{
    StogasBuffer, stogas_buffer_free, stogas_channel_session_free, stogas_channel_setup,
    stogas_evidence_free, stogas_evidence_new, stogas_evidence_refresh,
    stogas_evidence_snapshot_free, stogas_string_free,
};

/// The fixture authority and the time at which its evidence sample verifies, so that a seed of
/// that sample reaches the checks behind parsing.
static FIXTURE: LazyLock<(Vec<u8>, i64)> = LazyLock::new(|| {
    let session: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap();
    let configuration = serde_json::json!({"environment": "prod", "root": session["root"]});
    (
        serde_json::to_vec(&configuration).unwrap(),
        session["verified_at_ms"].as_i64().unwrap(),
    )
});

fuzz_target!(|data: &[u8]| {
    let mut owner = std::ptr::null_mut();
    let mut snapshot = std::ptr::null_mut();
    // SAFETY: input slices and output pointers are live for each synchronous call.
    // Every returned string and handle is freed exactly once, including rejected candidates.
    unsafe {
        let mut session = std::ptr::null_mut();
        let mut response = StogasBuffer {
            data: std::ptr::null_mut(),
            len: 0,
        };
        let (mut id, mut transcript) = ([0; 32], [0; 64]);
        let status = stogas_channel_setup(
            1,
            600,
            120,
            data.as_ptr(),
            data.len(),
            [0; 64].as_ptr(),
            &raw mut session,
            id.as_mut_ptr(),
            transcript.as_mut_ptr(),
            &raw mut response,
        );
        if status != 0 {
            assert!(session.is_null() && response.data.is_null());
            assert_eq!(response.len, 0);
        }
        stogas_channel_session_free(session);
        stogas_buffer_free(response);
        let (configuration, now) = &*FIXTURE;
        stogas_string_free(stogas_evidence_new(
            configuration.as_ptr(),
            configuration.len(),
            &raw mut owner,
        ));
        assert!(!owner.is_null(), "the fixture root was refused");
        stogas_string_free(stogas_evidence_refresh(
            owner,
            data.as_ptr(),
            data.len(),
            *now,
            &raw mut snapshot,
        ));
        stogas_evidence_snapshot_free(snapshot);
        stogas_evidence_free(owner);
    }
});
