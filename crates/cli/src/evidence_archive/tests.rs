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

    /// What the hosts' files prove of a hash, and the addresses that were asked for.
    async fn download(
        &self,
        sha512: &str,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> (Result<Entry>, Vec<String>) {
        let asked = Mutex::new(Vec::new());
        let get = |url: Url, max_bytes: usize| {
            asked.lock().unwrap().push(url.to_string());
            let file = files
                .get(url.as_str())
                .filter(|file| file.len() <= max_bytes)
                .cloned();
            std::future::ready(anyhow::Ok(file))
        };
        let check = |entry: Entry| {
            match &entry {
                Entry::Boot(archive) => {
                    let boot = BootArchive::parse(&archive.boot)?;
                    self.verifier
                        .verify_boot_archive(&boot, &archive.evidence, self.now)?;
                }
                Entry::Revision(evidence) => {
                    self.verifier.verify_evidence_archive(evidence, self.now)?;
                }
            }
            Ok(entry)
        };
        let verified = first_complete(&HOSTS, sha512, Duration::from_secs(1), get, check).await;
        (verified, asked.into_inner().unwrap())
    }

    /// What the hosts' files prove of the boot.
    async fn boot(&self, files: &BTreeMap<String, Vec<u8>>) -> (Result<Archive>, Vec<String>) {
        let (record, asked) = self.download(&self.boot_sha512, files).await;
        let archive = record.map(|record| match record {
            Entry::Boot(archive) => archive,
            Entry::Revision(_) => panic!("a boot's hash names no revision"),
        });
        (archive, asked)
    }
}

#[tokio::test]
async fn reads_a_boot_and_the_evidence_that_it_names_from_one_host() {
    let session = Session::new();
    let files = session.files("one.test");
    let (archive, asked) = session.boot(&files).await;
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

/// A revision has no boot's file, and every other hash names nothing here.
#[tokio::test]
async fn finds_a_revision_by_its_hash_and_says_when_there_is_none() {
    let session = Session::new();
    let files = session.files("one.test");
    let (record, asked) = session.download(&session.evidence_sha512, &files).await;
    let Entry::Revision(evidence) = record.unwrap() else {
        panic!("a revision's hash names no boot");
    };
    assert_eq!(evidence, session.archive.evidence);
    let addresses = |host: &str, sha512: &str| {
        ["boots", "evidence"].map(|kind| format!("https://{host}/ledger/{kind}/{sha512}.json"))
    };
    assert_eq!(asked, addresses("one.test", &session.evidence_sha512));

    let unknown = "0".repeat(128);
    let (record, asked) = session.download(&unknown, &files).await;
    assert_eq!(
        record.unwrap_err().to_string(),
        "one.test: no boot or revision has this hash; two.test: no boot or revision has this hash"
    );
    assert_eq!(
        asked,
        [
            addresses("one.test", &unknown),
            addresses("two.test", &unknown)
        ]
        .concat()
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
            let (alone, _) = session.boot(&files).await;
            let error = alone.unwrap_err().to_string();
            assert!(error.starts_with("one.test: "), "{error}");
            assert!(
                error.ends_with("; two.test: no boot or revision has this hash"),
                "{error}"
            );
            files.extend(complete.clone());
            session.boot(&files).await.0.unwrap();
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
        Ok(files.get(url.as_str()).cloned())
    };
    let record = first_complete(
        &HOSTS,
        &session.evidence_sha512,
        Duration::from_secs(30),
        get,
        Ok,
    )
    .await
    .unwrap();
    assert!(matches!(record, Entry::Revision(evidence) if evidence == session.archive.evidence));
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
        assert!(error.to_string().starts_with("a hash has 128"));
    }
}
