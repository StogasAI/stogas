use super::*;
use serde_json::Value;
use std::{collections::BTreeMap, sync::Mutex};
use stogas_core::evidence::Verifier;

const HOSTS: [&str; 2] = [
    "https://one.test/evidence/latest.json",
    "https://two.test/evidence/latest.json",
];

struct Session {
    boot_sha512: String,
    evidence_sha512: String,
    archive: Archive,
    verifier: Verifier,
    now: i64,
}

impl Session {
    fn new() -> Self {
        let session: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        let part = |name: &str| serde_json::to_vec(&session[name]).unwrap();
        let boot = BootArchive::parse(&part("boot_archive")).unwrap();
        Self {
            boot_sha512: hex::encode(boot.boot_sha512()),
            evidence_sha512: boot.evidence_sha512().into(),
            archive: Archive {
                boot: part("boot_archive"),
                evidence: part("evidence"),
            },
            verifier: Verifier::new(
                Environment::Staging,
                serde_json::from_value(session["root"].clone()).unwrap(),
            )
            .unwrap(),
            now: session["verified_at_ms"].as_i64().unwrap(),
        }
    }

    /// Both files, as one host serves them.
    fn files(&self, host: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            (
                format!("https://{host}/ledger/boots/{}.json", self.boot_sha512),
                self.archive.boot.clone(),
            ),
            (
                format!(
                    "https://{host}/ledger/evidence/{}.json",
                    self.evidence_sha512
                ),
                self.archive.evidence.clone(),
            ),
        ])
    }

    /// What the hosts' files prove, and the addresses that were asked for.
    async fn download(&self, files: &BTreeMap<String, Vec<u8>>) -> (Result<Archive>, Vec<String>) {
        let asked = Mutex::new(Vec::new());
        let get = |url: Url, max_bytes: usize| {
            asked.lock().unwrap().push(url.to_string());
            let file = files
                .get(url.as_str())
                .filter(|file| file.len() <= max_bytes)
                .cloned();
            std::future::ready(file.with_context(|| format!("{url}: HTTP 404 Not Found")))
        };
        let check = |archive: &Archive| {
            let boot = BootArchive::parse(&archive.boot)?;
            self.verifier
                .verify_boot_archive(&boot, &archive.evidence, self.now)?;
            Ok(())
        };
        let verified = first_complete(
            &HOSTS,
            &self.boot_sha512,
            Duration::from_secs(1),
            get,
            check,
        )
        .await;
        (
            verified.map(|((), archive)| archive),
            asked.into_inner().unwrap(),
        )
    }
}

#[tokio::test]
async fn reads_a_boot_and_the_evidence_that_it_names_from_one_host() {
    let session = Session::new();
    let files = session.files("one.test");
    let (archive, asked) = session.download(&files).await;
    let archive = archive.unwrap();
    assert_eq!(archive.boot, session.archive.boot);
    assert_eq!(archive.evidence, session.archive.evidence);
    assert_eq!(
        asked,
        [
            format!("https://one.test/ledger/boots/{}.json", session.boot_sha512),
            format!(
                "https://one.test/ledger/evidence/{}.json",
                session.evidence_sha512
            ),
        ]
    );
}

/// One host that lacks a file, or serves another one in its place, hides nothing that the other
/// host has.
#[tokio::test]
async fn either_host_is_enough() {
    let session = Session::new();
    let complete = session.files("two.test");
    let changes: [fn(&mut Value); 3] = [
        |file| file["document"]["schema"] = "stogas.other.v1".into(),
        |file| file["signature"]["key_id"] = "other".into(),
        |file| file["inclusion"] = Value::Null,
    ];
    let good = session.files("one.test");
    for path in good.keys() {
        let mut broken = vec![None, Some(b"{".to_vec()), Some(b"{}".to_vec())];
        broken.extend(changes.map(|change| {
            let mut file = serde_json::from_slice(&good[path]).unwrap();
            change(&mut file);
            Some(serde_json::to_vec(&file).unwrap())
        }));
        // The host's own other file, in place of the one that was asked for.
        broken.push(
            good.iter()
                .find(|(other, _)| *other != path)
                .map(|(_, file)| file.clone()),
        );
        for file in broken {
            let mut files = good.clone();
            match file {
                Some(file) => files.insert(path.clone(), file),
                None => files.remove(path),
            };
            let (alone, _) = session.download(&files).await;
            let error = alone.unwrap_err().to_string();
            assert!(error.starts_with("archived evidence is unavailable (one.test: "));
            assert!(error.contains("; two.test: https://two.test/ledger/boots/"));
            files.extend(complete.clone());
            session.download(&files).await.0.unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_that_does_not_answer_gives_way_to_the_other() {
    let session = Session::new();
    let files = session.files("two.test");
    let files = &files;
    let get = |url: Url, _: usize| async move {
        if url.host_str() == Some("one.test") {
            std::future::pending::<()>().await;
        }
        Ok(files[url.as_str()].clone())
    };
    let ((), archive) = first_complete(
        &HOSTS,
        &session.boot_sha512,
        Duration::from_secs(30),
        get,
        |_| Ok(()),
    )
    .await
    .unwrap();
    assert_eq!(archive.evidence, session.archive.evidence);
}

/// What names the file is part of an address, so nothing but a hash may.
#[tokio::test]
async fn refuses_a_name_that_is_no_hash_before_it_connects() {
    for name in [
        "",
        "..",
        &"A".repeat(128),
        &"a".repeat(127),
        &"a/".repeat(64),
    ] {
        let error = download(Environment::Staging, Network::direct(), name, |_| Ok(()))
            .await
            .unwrap_err();
        assert!(error.to_string().starts_with("boot_sha512 must be 128"));
    }
}
