use super::{Error, KeyManifest, invalid};
use std::sync::Mutex;
use stogas_sev_snp::PlatformRule;

#[derive(Clone, Debug)]
pub struct VerifiedKeys {
    pub(super) document: KeyManifest,
    pub(super) digest: String,
    /// The document's hardware policies, as rules that reports must meet.
    pub(super) platform_rules: Vec<PlatformRule>,
    /// When Rekor logged the manifest, in Unix milliseconds.
    pub(super) published_unix_ms: i64,
}

impl VerifiedKeys {
    /// The root's deadline for live use, in Unix milliseconds.
    pub(crate) fn valid_until(&self, now_unix_ms: i64) -> Result<i64, Error> {
        let expires_unix_ms = self.document.expiry_unix_ms()?;
        if now_unix_ms >= expires_unix_ms {
            return Err(Error::Expired);
        }
        Ok(expires_unix_ms)
    }

    /// When Rekor logged the manifest, in Unix milliseconds.
    pub(crate) const fn logged_unix_ms(&self) -> i64 {
        self.published_unix_ms
    }
}

#[derive(Debug)]
struct Learned {
    keys: VerifiedKeys,
    conflicting: bool,
}

/// Root decisions remain authoritative even when unrelated delivery is incomplete.
#[derive(Debug, Default)]
pub struct KeyState(Mutex<Option<Learned>>);

impl KeyState {
    pub(super) fn learn(&self, keys: VerifiedKeys) -> Result<(), Error> {
        let mut state = self.0.lock().map_err(invalid)?;
        if let Some(previous) = state.as_mut() {
            if keys.document.generation == previous.keys.document.generation
                && keys.digest != previous.keys.digest
            {
                previous.conflicting = true;
                return Err(Error::Equivocation);
            }
            check(previous, &keys.document, &keys.digest)?;
        }
        *state = Some(Learned {
            keys,
            conflicting: false,
        });
        drop(state);
        Ok(())
    }

    pub(super) fn check(&self, keys: &KeyManifest, digest: &str) -> Result<(), Error> {
        if let Some(previous) = self.0.lock().map_err(invalid)?.as_ref() {
            check(previous, keys, digest)?;
        }
        Ok(())
    }

    pub(crate) fn require_current(&self, keys: &KeyManifest) -> Result<(), Error> {
        let state = self.0.lock().map_err(invalid)?;
        let learned = state.as_ref().ok_or(Error::InactiveKey)?;
        if learned.conflicting {
            return Err(Error::Equivocation);
        }
        if keys.generation != learned.keys.document.generation {
            let current = &learned.keys.document;
            // A root renewal with unchanged keys may arrive before complete evidence
            // that carries it. Keep existing work eligible until its original
            // deadline; never accept the older document as a new candidate. A renewal
            // that omits a retired key is a retirement, which takes effect at once: the
            // older document would still accept that key's boot proofs. So is one that
            // stops approving a chip or changes what its policy requires.
            if keys.generation > current.generation
                || !keys.active_key.same_signer(&current.active_key)
                || keys.expires_at > current.expires_at
                || !keys.retired_keys.iter().all(|retired| {
                    current
                        .retired_keys
                        .iter()
                        .any(|kept| kept.same_signer(retired))
                })
                || !keys.platforms.kept_by(&current.platforms)
            {
                return Err(Error::Rollback);
            }
        }
        drop(state);
        Ok(())
    }
}

fn check(previous: &Learned, keys: &KeyManifest, digest: &str) -> Result<(), Error> {
    let old = &previous.keys.document;
    if keys.generation < old.generation {
        return Err(Error::Rollback);
    }
    if keys.generation == old.generation && (previous.conflicting || digest != previous.keys.digest)
    {
        return Err(Error::Equivocation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::tests::stored;

    fn sample_keys() -> VerifiedKeys {
        let session: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        // Key state compares generations, digests and deadlines, so a production build can use
        // the staging sample under the production environment name.
        let mut document = session["evidence"]["document"]["keys"]["document"].clone();
        document["environment"] = "prod".into();
        let digest = crate::authority::payload_sha512(&document).unwrap();
        let document: KeyManifest = serde_json::from_value(document).unwrap();
        VerifiedKeys {
            digest,
            platform_rules: document.platforms.rules().unwrap(),
            document,
            published_unix_ms: 0,
        }
    }

    #[test]
    fn renewal_keeps_old_snapshots_usable_but_cannot_restore_them_as_current() {
        let original = sample_keys();
        let state = KeyState::default();
        state.learn(original.clone()).unwrap();
        let mut renewal = original.clone();
        renewal.document.generation += 1;
        renewal.document.expires_at = "2100-02-01T00:00:00Z".into();
        renewal.document.active_key.rekor_public_key = "different publisher metadata".into();
        renewal.digest = "authenticated renewal".into();
        state.learn(renewal.clone()).unwrap();
        state.require_current(&original.document).unwrap();
        assert_eq!(state.learn(original.clone()).unwrap_err(), Error::Rollback);

        let mut shortened = renewal;
        shortened.document.generation += 1;
        shortened.document.expires_at = "2099-12-31T00:00:00Z".into();
        shortened.digest = "authenticated earlier deadline".into();
        state.learn(shortened).unwrap();
        assert_eq!(
            state.require_current(&original.document).unwrap_err(),
            Error::Rollback
        );
    }

    #[test]
    fn renewal_that_omits_a_retired_key_ends_old_snapshots() {
        let mut original = sample_keys();
        let mut retired = original.document.active_key.clone();
        retired.key_id = "retired".into();
        retired.public_key = stored(5).public_key().clone();
        original.document.retired_keys = vec![retired];
        let state = KeyState::default();
        state.learn(original.clone()).unwrap();

        let mut kept = original.clone();
        kept.document.generation += 1;
        kept.digest = "renewal that keeps the retired key".into();
        state.learn(kept.clone()).unwrap();
        state.require_current(&original.document).unwrap();

        let mut replaced = kept.clone();
        replaced.document.generation += 1;
        // Another key under the same name.
        replaced.document.retired_keys[0].public_key = stored(6).public_key().clone();
        replaced.digest = "renewal that replaces the retired key".into();
        let replaced_state = KeyState::default();
        replaced_state.learn(original.clone()).unwrap();
        replaced_state.learn(replaced).unwrap();
        assert_eq!(
            replaced_state
                .require_current(&original.document)
                .unwrap_err(),
            Error::Rollback
        );

        let mut removed = kept;
        removed.document.generation += 1;
        removed.document.retired_keys.clear();
        removed.digest = "renewal that omits the retired key".into();
        state.learn(removed.clone()).unwrap();
        assert_eq!(
            state.require_current(&original.document).unwrap_err(),
            Error::Rollback
        );
        state.require_current(&removed.document).unwrap();
    }

    #[test]
    fn a_renewal_ends_old_snapshots_when_it_withdraws_hardware_and_not_when_it_adds_some() {
        type Edit = fn(&mut crate::AmdSevSnpPolicy);
        fn policies(keys: &mut VerifiedKeys) -> &mut Vec<crate::AmdSevSnpPolicy> {
            let sev_snp = keys.document.platforms.sev_snp.as_mut().unwrap();
            &mut sev_snp.hardware_policies
        }
        let mut original = sample_keys();
        let (first, second, third) = ("11".repeat(64), "22".repeat(64), "33".repeat(64));
        let mut elsewhere = policies(&mut original)[0].clone();
        policies(&mut original)[0].chip_ids = vec![first, second];
        elsewhere.chip_ids = vec![third];
        elsewhere.region = "US-OR".into();
        policies(&mut original).push(elsewhere);

        let after = |edit: &dyn Fn(&mut Vec<crate::AmdSevSnpPolicy>)| {
            let state = KeyState::default();
            state.learn(original.clone()).unwrap();
            let mut renewal = original.clone();
            renewal.document.generation += 1;
            renewal.digest = "a later root decision".into();
            edit(policies(&mut renewal));
            state.learn(renewal).unwrap();
            state.require_current(&original.document)
        };
        assert_eq!(after(&|_| {}), Ok(()));
        assert_eq!(after(&|policies| policies.reverse()), Ok(()));
        // More chips under the same policy, and more policies.
        assert_eq!(
            after(&|policies| policies[0].chip_ids.insert(1, "12".repeat(64))),
            Ok(())
        );
        assert_eq!(
            after(&|policies| {
                let mut more = policies[1].clone();
                more.chip_ids = vec!["44".repeat(64)];
                policies.push(more);
            }),
            Ok(())
        );

        let edits: [Edit; 12] = [
            |policy| drop(policy.chip_ids.remove(0)),
            |policy| policy.chip_ids[0] = "10".repeat(64),
            |policy| policy.provider = "Another provider".into(),
            |policy| policy.region = "US-CA".into(),
            |policy| policy.cpuid_family += 1,
            |policy| policy.cpuid_model += 1,
            |policy| policy.cpuid_stepping += 1,
            |policy| policy.minimum_tcb.snp += 1,
            |policy| policy.required_platform_info_mask = "0xffffffffffffffff".into(),
            |policy| policy.forbidden_platform_info_mask = "0xffffffffffffffff".into(),
            |policy| policy.required_launch_mitigation_mask = "0xffffffffffffffff".into(),
            |policy| policy.required_current_mitigation_mask = "0xffffffffffffffff".into(),
        ];
        for (index, edit) in edits.into_iter().enumerate() {
            assert_eq!(
                after(&|policies| edit(&mut policies[0])),
                Err(Error::Rollback),
                "edit {index}"
            );
        }
        assert_eq!(
            after(&|policies| drop(policies.remove(1))),
            Err(Error::Rollback)
        );
        // A chip that moved to another policy is no longer approved under its own.
        assert_eq!(
            after(&|policies| {
                let moved = policies[0].chip_ids.remove(1);
                policies[1].chip_ids.insert(0, moved);
            }),
            Err(Error::Rollback)
        );

        let state = KeyState::default();
        state.learn(original.clone()).unwrap();
        let mut none = original.clone();
        none.document.generation += 1;
        none.document.platforms.sev_snp = None;
        none.digest = "a root decision without AMD SEV-SNP".into();
        state.learn(none.clone()).unwrap();
        assert_eq!(
            state.require_current(&original.document),
            Err(Error::Rollback)
        );
        state.require_current(&none.document).unwrap();
    }

    #[test]
    fn authenticated_conflict_blocks_old_snapshots_until_a_later_root_decision() {
        let original = sample_keys();
        let state = KeyState::default();
        state.learn(original.clone()).unwrap();
        let mut conflicting = original.clone();
        conflicting.digest = "different authenticated decision".into();
        assert_eq!(state.learn(conflicting).unwrap_err(), Error::Equivocation);
        assert_eq!(
            state.require_current(&original.document).unwrap_err(),
            Error::Equivocation
        );
        assert_eq!(
            state.learn(original.clone()).unwrap_err(),
            Error::Equivocation
        );
        let mut recovery = original.clone();
        recovery.document.generation += 1;
        recovery.digest = "later authenticated root decision".into();
        state.learn(recovery.clone()).unwrap();
        state.require_current(&recovery.document).unwrap();
        state.require_current(&original.document).unwrap();
        assert_eq!(state.learn(original).unwrap_err(), Error::Rollback);
    }
}
