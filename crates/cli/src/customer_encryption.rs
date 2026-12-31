use crate::byok::{PROVIDERS, provider_name};
use anyhow::{Context, Result, bail};
use aws_lc_rs::{aead, hkdf};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha512};
use std::{
    fs::OpenOptions,
    io::{self, IsTerminal as _, Read, Write as _},
    path::Path,
};
use zeroize::Zeroizing;

pub fn read_private(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    let file =
        std::fs::File::open(path).with_context(|| format!("could not read {}", path.display()))?;
    read_limited(file, maximum).with_context(|| format!("could not read {}", path.display()))
}

fn read_limited(reader: impl Read, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take((maximum + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        bail!("{}", exceeds(maximum));
    }
    Ok(bytes)
}

fn exceeds(maximum: usize) -> String {
    format!("the input exceeds {maximum} bytes")
}

fn exists(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{} already exists, and the CLI never overwrites a file",
        path.display()
    )
}

/// Refuses an output file that already exists, before any work that the file would wait for.
/// Writing it refuses again, should the file appear in the meantime.
pub fn refuse_existing(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(exists(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(anyhow::Error::new(error).context(format!("could not check {}", path.display())))
        }
    }
}

pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            exists(path)
        } else {
            anyhow::Error::new(error).context(format!("could not create {}", path.display()))
        }
    })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// The 32 bytes of an AES-256 key, which HKDF-SHA512 would otherwise give as 64.
struct ContentKeyLength;

impl hkdf::KeyType for ContentKeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn key_id(root: &[u8]) -> String {
    let mut hash = Sha512::new();
    hash.update(b"stogas.customer-key.v1\0");
    hash.update(root);
    hex::encode(hash.finalize())
}

/// An organization key: the unpadded base64url text that its file holds, and its public identifier,
/// which the organization registers under a label.
pub struct OrganizationKey {
    pub encoded: Zeroizing<String>,
    pub id: String,
    root: Zeroizing<Vec<u8>>,
}

const NO_KEY: &str = "an organization key is 32 bytes in unpadded base64url, as `stogas encryption-key create` makes it";

/// Reads a key as `stogas encryption-key` saves or writes it, ignoring surrounding whitespace.
pub fn parse_key(text: &str) -> Result<OrganizationKey> {
    let text = text.trim();
    let root = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok().context(NO_KEY)?);
    if root.len() != 32 || URL_SAFE_NO_PAD.encode(root.as_slice()) != text {
        bail!(NO_KEY);
    }
    Ok(OrganizationKey {
        encoded: Zeroizing::new(text.to_owned()),
        id: key_id(&root),
        root,
    })
}

pub fn read_key(path: &Path) -> Result<OrganizationKey> {
    let encoded = read_private(path, 128)?;
    std::str::from_utf8(&encoded)
        .ok()
        .context(NO_KEY)
        .and_then(parse_key)
        .with_context(|| format!("{} holds no organization key", path.display()))
}

/// A new organization key from this system's random number generator.
pub fn generate() -> Result<OrganizationKey> {
    let mut root = Zeroizing::new(vec![0_u8; 32]);
    getrandom::fill(&mut root).context("could not generate a key")?;
    Ok(OrganizationKey {
        encoded: Zeroizing::new(URL_SAFE_NO_PAD.encode(&*root)),
        id: key_id(&root),
        root,
    })
}

/// Writes the key to a new file readable only by you, as `read_key` reads it.
pub fn write_key(path: &Path, key: &OrganizationKey) -> Result<()> {
    write_new(path, key.encoded.as_bytes())
}

/// The sections whose values a customer key can encrypt: the whole section or any value inside it.
const ENCRYPTABLE_SECTIONS: [&str; 4] = ["export", "instructions", "redaction", "screening"];

/// The purposes of the headers that go to an address the policy chooses, which the gateway opens
/// only with their URL: an encrypted header map beside a readable URL could be copied beside
/// another URL.
const RECEIVER_HEADERS: [&str; 2] = [
    "policy/export/destinations/headers",
    "policy/screening/services/headers",
];

/// The largest policy file that the CLI reads: a policy holds at most 256 KiB of settings, and its
/// file can add whitespace.
const MAX_POLICY_FILE: usize = 1 << 20;

/// The largest value that one encrypted part can hold, as the gateway opens it.
const MAX_SEALED_PART: usize = 262_144;

/// Encrypted parts are padded to a multiple of this many bytes, so that the ciphertext's length
/// shows only roughly how long a URL, token or pattern is.
const PAD_TO: usize = 256;

/// The key of one ciphertext and the context that it authenticates: the organization, the purpose
/// and the organization key's identifier.
fn content_key(
    root: &[u8],
    organization: &str,
    purpose: &str,
    id: &str,
    salt: &[u8],
) -> Result<(aead::LessSafeKey, String)> {
    let context = ["stogas.customer-content.v1", organization, purpose, id].join("\0");
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA512, salt).extract(root);
    let info = [context.as_bytes()];
    let okm = prk
        .expand(&info, ContentKeyLength)
        .map_err(|_| anyhow::anyhow!("could not derive the encryption key"))?;
    let mut material = Zeroizing::new([0_u8; 32]);
    okm.fill(material.as_mut())
        .map_err(|_| anyhow::anyhow!("could not derive the encryption key"))?;
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, material.as_ref())
            .map_err(|_| anyhow::anyhow!("could not start the encryption"))?,
    );
    Ok((key, context))
}

fn seal(
    root: &[u8],
    organization: &str,
    purpose: &str,
    plaintext: &[u8],
    salt: &[u8; 32],
    nonce: [u8; 12],
) -> Result<serde_json::Value> {
    let part = ENCRYPTABLE_SECTIONS.iter().any(|section| {
        let prefix = format!("policy/{section}");
        purpose == prefix || purpose.starts_with(&format!("{prefix}/"))
    });
    let maximum = match purpose {
        _ if part => MAX_SEALED_PART,
        _ if purpose
            .strip_prefix("byok/")
            .is_some_and(|provider| PROVIDERS.iter().any(|(id, _)| *id == provider)) =>
        {
            4096
        }
        _ => bail!("nothing encrypts {purpose}"),
    };
    if root.len() != 32
        || organization.is_empty()
        || organization.contains('\0')
        || purpose.contains('\0')
        || plaintext.is_empty()
        || plaintext.len() > maximum
    {
        bail!("an encrypted value holds 1 to {maximum} bytes");
    }
    if part {
        serde_json::from_slice::<serde_json::Value>(plaintext)
            .map_err(|_| anyhow::anyhow!("the value is not JSON"))?;
    } else if plaintext.iter().any(|b| !(0x21..=0x7e).contains(b)) {
        bail!("a credential holds printable ASCII without spaces");
    }
    let id = key_id(root);
    let (key, context) = content_key(root, organization, purpose, &id, salt)?;
    let mut encrypted = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(context.as_bytes()),
        &mut *encrypted,
    )
    .map_err(|_| anyhow::anyhow!("could not encrypt the value"))?;
    Ok(
        serde_json::json!({"version":1,"keyId":id,"salt":URL_SAFE_NO_PAD.encode(salt),"nonce":URL_SAFE_NO_PAD.encode(nonce),"blob":URL_SAFE_NO_PAD.encode(encrypted.as_slice())}),
    )
}

/// Whether a value is encrypted in place of a setting: an object whose only member is `encrypted`.
fn is_sealed(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == 1
            && object
                .get("encrypted")
                .is_some_and(serde_json::Value::is_object)
    })
}

/// Whether a value holds an encrypted value anywhere inside it.
fn holds_sealed(value: &serde_json::Value) -> bool {
    is_sealed(value)
        || match value {
            serde_json::Value::Array(items) => items.iter().any(holds_sealed),
            serde_json::Value::Object(members) => members.values().any(holds_sealed),
            _ => false,
        }
}

const DAMAGED: &str = "the encrypted value is damaged";

/// The plaintext of an encrypted value, which opens only for its organization, purpose and key.
fn open(
    key: &OrganizationKey,
    organization: &str,
    purpose: &str,
    envelope: &serde_json::Value,
) -> Result<Zeroizing<Vec<u8>>> {
    let field = |name: &str| {
        envelope[name]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .context(DAMAGED)
    };
    let salt = field("salt")?;
    let nonce: [u8; 12] = field("nonce")?
        .try_into()
        .map_err(|_| anyhow::anyhow!(DAMAGED))?;
    let mut blob = Zeroizing::new(field("blob")?);
    if envelope["version"] != 1 || salt.len() != 32 {
        bail!(DAMAGED);
    }
    let (cipher, context) = content_key(&key.root, organization, purpose, &key.id, &salt)?;
    let length = cipher
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(context.as_bytes()),
            &mut blob,
        )
        .map_err(|_| anyhow::anyhow!("it was not encrypted as this setting of this organization"))?
        .len();
    blob.truncate(length);
    Ok(blob)
}

/// The member that marks a value to encrypt in a policy that `stogas policy edit` opens with a
/// key: `{"encrypt": value}` is saved as `{"encrypted": envelope}`.
pub const MARK: &str = "encrypt";

/// Whether a version of a policy's section holds one encrypted value in place of its settings:
/// an envelope, or the mark of one that a key opened.
pub fn hides_section(section: &str, value: &serde_json::Value) -> bool {
    ENCRYPTABLE_SECTIONS.contains(&section)
        && (is_sealed(value)
            || value
                .as_object()
                .is_some_and(|members| members.len() == 1 && members.contains_key(MARK)))
}

/// An encrypted value that the key opened: saving keeps its envelope while its author leaves the
/// value as it is, so that an edit changes only what it changed.
pub struct Opened {
    purpose: String,
    value: serde_json::Value,
    envelope: serde_json::Value,
}

impl Opened {
    /// Whether `key` encrypted the value, so that saving with it can keep the envelope.
    pub fn sealed_by(&self, key: &OrganizationKey) -> bool {
        self.envelope["keyId"] == key.id.as_str()
    }
}

/// The policy with each value that one of the keys encrypts in plaintext, marked
/// `{"encrypt": value}`. Values that other keys encrypt stay as they are.
pub fn open_policy(
    keys: &[OrganizationKey],
    organization: &str,
    mut policy: serde_json::Value,
) -> Result<(serde_json::Value, Vec<Opened>)> {
    fn visit(
        keys: &[OrganizationKey],
        organization: &str,
        value: &mut serde_json::Value,
        purpose: &str,
        at: &str,
        opened: &mut Vec<Opened>,
    ) -> Result<()> {
        if is_sealed(value) {
            let envelope = value["encrypted"].take();
            let key = keys.iter().find(|key| envelope["keyId"] == key.id.as_str());
            if let Some(key) = key {
                let plaintext = open(key, organization, purpose, &envelope)
                    .with_context(|| format!("could not decrypt {at}"))?;
                let plain: serde_json::Value = serde_json::from_slice(&plaintext)
                    .with_context(|| format!("could not decrypt {at}"))?;
                opened.push(Opened {
                    purpose: purpose.to_owned(),
                    value: plain.clone(),
                    envelope,
                });
                *value = serde_json::json!({ MARK: plain });
            } else {
                value["encrypted"] = envelope;
            }
            return Ok(());
        }
        match value {
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    visit(
                        keys,
                        organization,
                        item,
                        purpose,
                        &format!("{at}/{index}"),
                        opened,
                    )?;
                }
            }
            serde_json::Value::Object(members) => {
                for (name, member) in members {
                    let at = format!("{at}{}", pointer(std::slice::from_ref(name)));
                    visit(
                        keys,
                        organization,
                        member,
                        &format!("{purpose}/{name}"),
                        &at,
                        opened,
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut opened = Vec::new();
    for tokens in encryptable_sections(&policy, section_holders(&policy)) {
        let at = pointer(&tokens);
        if let Some(value) = policy.pointer_mut(&at) {
            visit(
                keys,
                organization,
                value,
                &section_purpose(&tokens),
                &at,
                &mut opened,
            )?;
        }
    }
    Ok((policy, opened))
}

/// The parts that an edited policy marks `{"encrypt": value}` in its encryptable sections, and the
/// policy with each value in its mark's place, as the gateway checks it. A header named `encrypt`
/// holds text, so only an object there is a mark.
pub fn marked_parts(mut policy: serde_json::Value) -> Result<(serde_json::Value, Vec<PolicyPart>)> {
    fn visit(
        value: &mut serde_json::Value,
        purpose: &str,
        tokens: &mut Vec<String>,
        marked: &mut Vec<Vec<String>>,
    ) {
        let mark = value
            .as_object_mut()
            .filter(|object| {
                object.len() == 1
                    && (!RECEIVER_HEADERS.contains(&purpose)
                        || object.get(MARK).is_some_and(serde_json::Value::is_object))
            })
            .and_then(|object| object.remove(MARK));
        if let Some(plain) = mark {
            *value = plain;
            marked.push(tokens.clone());
        }
        match value {
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    tokens.push(index.to_string());
                    visit(item, purpose, tokens, marked);
                    tokens.pop();
                }
            }
            serde_json::Value::Object(members) => {
                for (name, member) in members {
                    tokens.push(name.clone());
                    visit(member, &format!("{purpose}/{name}"), tokens, marked);
                    tokens.pop();
                }
            }
            _ => {}
        }
    }
    let mut marked = Vec::new();
    for mut tokens in encryptable_sections(&policy, section_holders(&policy)) {
        let purpose = section_purpose(&tokens);
        if let Some(value) = policy.pointer_mut(&pointer(&tokens)) {
            visit(value, &purpose, &mut tokens, &mut marked);
        }
    }
    let mut parts = Vec::new();
    for tokens in &marked {
        if let Some(outer) = marked
            .iter()
            .find(|outer| outer.len() < tokens.len() && tokens.starts_with(outer))
        {
            bail!(
                "{} is inside {}, which is encrypted as a whole",
                pointer(tokens),
                pointer(outer)
            );
        }
        let part = policy_part(&policy, tokens)?;
        if holds_sealed(policy.pointer(&pointer(&part.section)).unwrap_or(&policy)) {
            bail!(
                "{} also holds values that another key encrypts, so the gateway cannot check it",
                pointer(&part.section)
            );
        }
        parts.push(part);
    }
    Ok((policy, parts))
}

/// The tokens of a JSON Pointer (RFC 6901), such as `/export/destinations/0/url`.
fn pointer_tokens(pointer: &str) -> Result<Vec<String>> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        usage!("write the path as a JSON Pointer that starts with /, such as /export");
    };
    Ok(rest
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect())
}

fn pointer(tokens: &[String]) -> String {
    tokens.iter().fold(String::new(), |mut pointer, token| {
        pointer.push('/');
        pointer.push_str(&token.replace('~', "~0").replace('/', "~1"));
        pointer
    })
}

/// One part of a policy to encrypt: where it is, the section that holds it, and the purpose that
/// binds its ciphertext to that setting.
#[derive(Debug)]
pub struct PolicyPart {
    pub pointer: String,
    /// The tokens up to and including the section's name.
    section: Vec<String>,
    purpose: String,
}

/// The parts of the policy that the paths name. A rule's path names each encryptable section in it,
/// and no path names every one in the policy. A part inside another part is left to the outer one.
pub fn policy_parts(policy: &serde_json::Value, paths: &[String]) -> Result<Vec<PolicyPart>> {
    let all = [String::new()];
    let mut parts: Vec<PolicyPart> = Vec::new();
    for path in if paths.is_empty() { &all[..] } else { paths } {
        let tokens = pointer_tokens(path)?;
        if policy.pointer(path).is_none() {
            bail!("the policy has nothing at {path}");
        }
        let holders = match tokens.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            [] => section_holders(policy),
            ["rules"] => rules(policy).collect(),
            ["rules", _] => vec![tokens.clone()],
            _ => Vec::new(),
        };
        let targets = if holders.is_empty() {
            vec![tokens]
        } else {
            let sections = encryptable_sections(policy, holders);
            if sections.is_empty() {
                bail!(
                    "the policy has no export, instructions, redaction or screening{}",
                    if path.is_empty() {
                        String::new()
                    } else {
                        format!(" at {path}")
                    }
                );
            }
            sections
        };
        for target in targets {
            let part = policy_part(policy, &target)?;
            if holds_sealed(policy.pointer(&pointer(&part.section)).unwrap_or(policy)) {
                bail!(
                    "{} holds values encrypted before: edit them with `stogas policy edit \
                     --key-file`, or encrypt from the policy without them",
                    pointer(&part.section)
                );
            }
            parts.push(part);
        }
    }
    parts.sort_by(|a, b| a.pointer.cmp(&b.pointer));
    parts.dedup_by(|later, earlier| {
        later.pointer == earlier.pointer
            || later.pointer.starts_with(&format!("{}/", earlier.pointer))
    });
    Ok(parts)
}

/// The objects that hold sections: the policy itself and each of its rules.
fn section_holders(policy: &serde_json::Value) -> Vec<Vec<String>> {
    std::iter::once(Vec::new()).chain(rules(policy)).collect()
}

fn rules(policy: &serde_json::Value) -> impl Iterator<Item = Vec<String>> + '_ {
    policy
        .get("rules")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|rules| rules.keys().map(|name| vec!["rules".into(), name.clone()]))
}

/// The encryptable sections that the holders have.
fn encryptable_sections(policy: &serde_json::Value, holders: Vec<Vec<String>>) -> Vec<Vec<String>> {
    holders
        .into_iter()
        .flat_map(|holder| {
            ENCRYPTABLE_SECTIONS.map(|section| [&holder[..], &[section.into()]].concat())
        })
        .filter(|section| policy.pointer(&pointer(section)).is_some())
        .collect()
}

/// The purpose of a whole section, which is the same in the policy and in a rule.
fn section_purpose(section: &[String]) -> String {
    format!("policy/{}", section[section.len() - 1])
}

/// The part at tokens, which must lie in an encryptable section.
fn policy_part(policy: &serde_json::Value, tokens: &[String]) -> Result<PolicyPart> {
    let at = pointer(tokens);
    let start = match tokens.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [section, ..] if ENCRYPTABLE_SECTIONS.contains(&section) => 0,
        ["rules", _, section, ..] if ENCRYPTABLE_SECTIONS.contains(&section) => 2,
        _ => bail!(
            "{at} cannot be encrypted. Name export, instructions, redaction, screening or a value in one of them, such as /export or /rules/night/redaction"
        ),
    };
    let mut purpose = String::from("policy");
    let mut value = policy;
    for (index, token) in tokens.iter().enumerate() {
        if index >= start && !value.is_array() {
            purpose.push('/');
            purpose.push_str(token);
        }
        value = match value {
            serde_json::Value::Array(items) => token
                .parse::<usize>()
                .ok()
                .and_then(|index| items.get(index)),
            serde_json::Value::Object(members) => members.get(token),
            _ => None,
        }
        .with_context(|| format!("the policy has nothing at {at}"))?;
    }
    if RECEIVER_HEADERS
        .iter()
        .any(|headers| purpose == *headers || purpose.starts_with(&format!("{headers}/")))
    {
        let receiver = tokens
            .iter()
            .position(|token| token == "headers")
            .unwrap_or(tokens.len());
        bail!(
            "headers can only be encrypted together with their URL, so encrypt {}",
            pointer(&tokens[..receiver])
        );
    }
    if is_sealed(value) {
        bail!("{at} is already encrypted");
    }
    Ok(PolicyPart {
        pointer: at,
        section: tokens[..=start].to_vec(),
        purpose,
    })
}

/// The policy check that the gateway runs before the parts are encrypted: an organization policy
/// with each section that holds a part, as the encrypted policy will hold it once opened.
pub fn policy_check_source(policy: &serde_json::Value, parts: &[PolicyPart]) -> serde_json::Value {
    let mut source = serde_json::json!({});
    for part in parts {
        let settings = policy.pointer(&pointer(&part.section)).cloned();
        *part
            .section
            .iter()
            .fold(&mut source, |place, token| &mut place[token.as_str()]) =
            settings.unwrap_or_default();
    }
    source
}

/// Encrypts each part in place, padded with spaces to a multiple of 256 bytes. A part that holds
/// the value of an opened one keeps that envelope, each envelope once.
pub fn seal_policy(
    key: &OrganizationKey,
    organization: &str,
    mut policy: serde_json::Value,
    parts: &[PolicyPart],
    opened: &[Opened],
) -> Result<serde_json::Value> {
    let mut kept = vec![false; opened.len()];
    for part in parts {
        let target = policy
            .pointer_mut(&part.pointer)
            .with_context(|| format!("the policy has nothing at {}", part.pointer))?;
        let unchanged = opened.iter().enumerate().position(|(index, before)| {
            !kept[index]
                && before.sealed_by(key)
                && before.purpose == part.purpose
                && before.value == *target
        });
        if let Some(index) = unchanged {
            kept[index] = true;
            *target = serde_json::json!({ "encrypted": opened[index].envelope.clone() });
            continue;
        }
        let mut plaintext = Zeroizing::new(serde_json::to_vec(target)?);
        let padded = plaintext.len().div_ceil(PAD_TO) * PAD_TO;
        plaintext.resize(padded, b' ');
        let mut salt = [0_u8; 32];
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut salt)?;
        getrandom::fill(&mut nonce)?;
        let envelope = seal(
            &key.root,
            organization,
            &part.purpose,
            &plaintext,
            &salt,
            nonce,
        )
        .with_context(|| format!("could not encrypt {}", part.pointer))?;
        *target = serde_json::json!({ "encrypted": envelope });
    }
    Ok(policy)
}

/// Reads a policy file as JSON.
pub fn read_policy(path: &Path) -> Result<serde_json::Value> {
    let bytes = read_private(path, MAX_POLICY_FILE)?;
    serde_json::from_slice(&bytes).with_context(|| format!("{} holds no JSON", path.display()))
}

/// Reads the credential to encrypt for the provider: the file, or without one what is piped in. On
/// a terminal an API key is typed without echo; a document has lines that a prompt cannot take.
pub fn read_credential(provider: &str, input: Option<&Path>) -> Result<Zeroizing<Vec<u8>>> {
    let document = matches!(provider, "aws" | "azure" | "google-cloud");
    // A document can be larger than the credential that it becomes: Google's key file, and a
    // file that Windows PowerShell saved in UTF-16.
    let maximum = if document { 16_384 } else { 4096 };
    if let Some(path) = input {
        return read_private(path, maximum);
    }
    if !io::stdin().is_terminal() {
        return read_limited(io::stdin(), maximum);
    }
    if document {
        usage!("pass the file to encrypt with --input, or pipe it in");
    }
    let typed = Zeroizing::new(rpassword::prompt_password(format!(
        "The {} API key (hidden): ",
        provider_name(provider)
    ))?);
    if typed.len() > maximum {
        bail!("{}", exceeds(maximum));
    }
    Ok(Zeroizing::new(typed.as_bytes().to_vec()))
}

/// Encrypts a provider credential and writes what the dashboard registers to a new file, or
/// without one prints it: the envelope, a preview except for Azure, and for AWS and Google Cloud
/// the target that routing reads instead of the secret. It holds no more of the credential than
/// its preview.
pub fn encrypt_credential(
    key: &OrganizationKey,
    organization: &str,
    provider: &str,
    input: &[u8],
    output: Option<&Path>,
) -> Result<()> {
    let purpose = format!("byok/{provider}");
    let mut salt = [0_u8; 32];
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut salt)?;
    getrandom::fill(&mut nonce)?;
    let registration = crate::cloud_credentials::prepare(&purpose, input)?;
    let envelope = seal(
        &key.root,
        organization,
        &purpose,
        &registration.plaintext,
        &salt,
        nonce,
    )?;
    let mut document = serde_json::json!({ "encryptedSecret": envelope });
    if let Some(preview) = registration.preview {
        document["preview"] = preview.into();
    }
    if let Some(target) = registration.target {
        document["target"] = target;
    }
    write_output(output, &serde_json::to_vec_pretty(&document)?)
}

/// Writes the policy with its parts encrypted to a new file, or without one prints it.
pub fn write_policy(output: Option<&Path>, policy: &serde_json::Value) -> Result<()> {
    write_output(output, &serde_json::to_vec_pretty(policy)?)
}

fn write_output(output: Option<&Path>, bytes: &[u8]) -> Result<()> {
    if let Some(path) = output {
        return write_new(path, bytes);
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes)?;
    stdout.write_all(b"\n")?;
    Ok(stdout.flush()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_independent_webcrypto_vector_and_binds_context() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("customer_encryption_vector.json")).unwrap();
        let root = URL_SAFE_NO_PAD
            .decode(vector["root"].as_str().unwrap())
            .unwrap();
        let expected = &vector["envelope"];
        let salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(expected["salt"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = URL_SAFE_NO_PAD
            .decode(expected["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let plaintext = vector["plaintext"].as_str().unwrap().as_bytes();
        let organization = vector["organizationId"].as_str().unwrap();
        let purpose = vector["purpose"].as_str().unwrap();
        assert_eq!(purpose, "policy/redaction");
        assert_eq!(
            &seal(&root, organization, purpose, plaintext, &salt, nonce).unwrap(),
            expected
        );
        // Another organization or section gets other ciphertext.
        for (organization, purpose) in [("other-org", purpose), (organization, "policy/export")] {
            assert_ne!(
                seal(&root, organization, purpose, plaintext, &salt, nonce).unwrap()["blob"],
                expected["blob"]
            );
        }
        for (purpose, body) in [
            ("unknown", b"secret".as_slice()),
            ("policy", br#"{"redaction":{}}"#),
            ("policy/textExtraction", b"{}"),
            ("policy/exports", b"{}"),
            ("policy/redaction", b"not json"),
            ("policy/redaction", b""),
            ("byok/unknown", b"secret"),
            ("byok/openai", b"secret\n"),
            ("byok/openai", b""),
        ] {
            assert!(seal(&root, organization, purpose, body, &salt, nonce).is_err());
        }
        assert!(
            seal(
                &root,
                organization,
                "byok/openai",
                &vec![b'x'; 4097],
                &salt,
                nonce
            )
            .is_err()
        );
    }

    fn policy() -> serde_json::Value {
        serde_json::json!({
            "routing": { "filter": "model.id != 'x'" },
            "textExtraction": { "text": "always" },
            "export": { "destinations": [
                { "url": "https://logs.example.com/a", "headers": { "Authorization": "Bearer s" } },
                { "url": "https://audit.example.com/b?token=t", "content": false }
            ] },
            "instructions": { "text": "Never name Falcon." },
            "redaction": { "presets": ["email_address"], "literals": [{ "values": ["Falcon"] }] },
            "screening": { "services": [
                { "url": "https://check.example.com/", "headers": { "Authorization": "Bearer c" } }
            ] },
            "rules": { "eu/west": { "export": { "destinations": [] } } }
        })
    }

    fn named(policy: &serde_json::Value, paths: &[&str]) -> Result<Vec<(String, String)>> {
        let paths: Vec<String> = paths.iter().map(|path| (*path).to_owned()).collect();
        Ok(policy_parts(policy, &paths)?
            .into_iter()
            .map(|part| (part.pointer, part.purpose))
            .collect())
    }

    #[test]
    fn policy_paths_name_their_parts_and_purposes() {
        let policy = policy();
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(a, b)| ((*a).into(), (*b).into()))
                .collect()
        };
        // Without a path, every encryptable section, in the policy and its rules.
        assert_eq!(
            named(&policy, &[]).unwrap(),
            pairs(&[
                ("/export", "policy/export"),
                ("/instructions", "policy/instructions"),
                ("/redaction", "policy/redaction"),
                ("/rules/eu~1west/export", "policy/export"),
                ("/screening", "policy/screening"),
            ])
        );
        // Purposes leave out array indexes, and a part inside another is left to the outer one.
        assert_eq!(
            named(
                &policy,
                &[
                    "/export/destinations/1/url",
                    "/instructions/text",
                    "/redaction/literals/0",
                    "/redaction/literals/0/values",
                    "/screening/services/0/url"
                ]
            )
            .unwrap(),
            pairs(&[
                (
                    "/export/destinations/1/url",
                    "policy/export/destinations/url"
                ),
                ("/instructions/text", "policy/instructions/text"),
                ("/redaction/literals/0", "policy/redaction/literals"),
                ("/screening/services/0/url", "policy/screening/services/url"),
            ])
        );
        assert_eq!(
            named(&policy, &["/rules/eu~1west"]).unwrap(),
            pairs(&[("/rules/eu~1west/export", "policy/export")])
        );
        for (path, message) in [
            (
                "/routing",
                "cannot be encrypted. Name export, instructions, redaction, screening",
            ),
            (
                "/textExtraction",
                "cannot be encrypted. Name export, instructions, redaction, screening",
            ),
            (
                "/export/destinations/0/headers",
                "encrypt /export/destinations/0",
            ),
            (
                "/export/destinations/0/headers/Authorization",
                "encrypt /export/destinations/0",
            ),
            (
                "/screening/services/0/headers",
                "encrypt /screening/services/0",
            ),
            (
                "/screening/services/0/headers/Authorization",
                "encrypt /screening/services/0",
            ),
            ("/export/destinations/7", "nothing at"),
            ("policy/export", "JSON Pointer"),
        ] {
            let error = named(&policy, &[path]).unwrap_err().to_string();
            assert!(error.contains(message), "{path}: {error}");
        }
    }

    #[test]
    fn sealed_parts_are_padded_bound_to_their_place_and_checked_as_plaintext() {
        let key = generate().unwrap();
        let policy = policy();
        let parts = policy_parts(&policy, &["/export/destinations/1".into()]).unwrap();
        // The check sees the whole export in plaintext, and nothing else.
        assert_eq!(
            policy_check_source(&policy, &parts),
            serde_json::json!({ "export": policy["export"].clone() })
        );
        let sealed = seal_policy(&key, "org", policy.clone(), &parts, &[]).unwrap();
        let envelope = &sealed["export"]["destinations"][1]["encrypted"];
        assert_eq!(envelope["keyId"], key.id.as_str());
        let blob = URL_SAFE_NO_PAD
            .decode(envelope["blob"].as_str().unwrap())
            .unwrap();
        assert_eq!((blob.len() - 16) % PAD_TO, 0);
        // Everything else stays as it was, in its order.
        assert_eq!(
            sealed["export"]["destinations"][0],
            policy["export"]["destinations"][0]
        );
        assert_eq!(sealed["routing"], policy["routing"]);
        // A section that holds values encrypted before is encrypted again only from its plaintext.
        let error = policy_parts(&sealed, &["/export/destinations/0/url".into()]).unwrap_err();
        assert!(error.to_string().contains("holds values encrypted before"));
        let error = policy_parts(&sealed, &["/export/destinations/1".into()]).unwrap_err();
        assert!(error.to_string().contains("already encrypted"));
        // The redaction is still free to encrypt.
        assert!(policy_parts(&sealed, &["/redaction".into()]).is_ok());
    }

    #[test]
    fn a_key_opens_what_it_sealed_and_marks_name_the_parts_to_seal() {
        let key = generate().unwrap();
        let other = generate().unwrap();
        let policy = policy();
        let mine = policy_parts(
            &policy,
            &["/export/destinations/1/url".into(), "/redaction".into()],
        )
        .unwrap();
        let sealed = seal_policy(&key, "org", policy.clone(), &mine, &[]).unwrap();
        let keys = [key, other];
        let [key, other] = &keys;
        let (shown, opened) = open_policy(&keys[..1], "org", sealed.clone()).unwrap();
        assert_eq!(
            shown["export"]["destinations"][1]["url"],
            serde_json::json!({ "encrypt": "https://audit.example.com/b?token=t" })
        );
        assert_eq!(
            shown["redaction"],
            serde_json::json!({ "encrypt": policy["redaction"].clone() })
        );
        // The marks name the same parts, and unchanged values keep their envelopes.
        let (plain, parts) = marked_parts(shown.clone()).unwrap();
        assert_eq!(plain, policy);
        assert_eq!(
            parts.iter().map(|part| &part.pointer).collect::<Vec<_>>(),
            mine.iter().map(|part| &part.pointer).collect::<Vec<_>>()
        );
        assert_eq!(
            seal_policy(key, "org", plain.clone(), &parts, &opened).unwrap(),
            sealed
        );
        // Another key encrypts the same values again, and then opens them.
        let moved = seal_policy(other, "org", plain, &parts, &opened).unwrap();
        assert_eq!(moved["redaction"]["encrypted"]["keyId"], *other.id);
        assert_eq!(open_policy(&keys, "org", moved).unwrap().0, shown);
        // Another organization, another key or a moved envelope opens nothing.
        assert!(open_policy(&keys, "other-org", sealed.clone()).is_err());
        assert_eq!(
            open_policy(&keys[1..], "org", sealed.clone()).unwrap().0,
            sealed
        );
        let mut moved = sealed.clone();
        moved["export"]["destinations"][0] = sealed["export"]["destinations"][1]["url"].clone();
        assert!(open_policy(&keys, "org", moved).is_err());
        // A header named `encrypt` is a header, a mark outside these sections is left to the
        // dashboard, and a mark inside headers, inside another mark or beside another key's
        // values is refused.
        let header = serde_json::json!({ "export": { "destinations": [
                { "url": "https://a.example", "headers": { "encrypt": "x" } }
            ] },
            "screening": { "services": [
                { "url": "https://b.example", "headers": { "encrypt": "y" } }
            ] }, "limits": { "encrypt": { "requests": 1 } } });
        let (plain, parts) = marked_parts(header.clone()).unwrap();
        assert!(parts.is_empty());
        assert_eq!(plain, header);
        // The other key opens nothing, so the export still holds the first key's URL.
        let (mut foreign, _) = open_policy(&keys[1..], "org", sealed).unwrap();
        foreign["export"]["destinations"][0]["url"] =
            serde_json::json!({ "encrypt": "https://logs.example.com/a" });
        for (policy, message) in [
            (
                serde_json::json!({ "export": { "destinations": [
                    { "url": "https://a.example", "headers": { "A": { "encrypt": "x" } } }
                ] } }),
                "encrypt /export/destinations/0",
            ),
            (
                serde_json::json!({ "screening": { "services": [
                    { "url": "https://b.example", "headers": { "encrypt": { "A": "x" } } }
                ] } }),
                "encrypt /screening/services/0",
            ),
            (
                serde_json::json!({ "redaction": { "encrypt": {
                    "literals": { "encrypt": [{ "values": ["Falcon"] }] }
                } } }),
                "/redaction/literals is inside /redaction",
            ),
            (foreign, "also holds values that another key encrypts"),
        ] {
            let error = marked_parts(policy).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn generated_key_is_private_and_never_overwrites() {
        let mut suffix = [0_u8; 16];
        getrandom::fill(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!("stogas-key-test-{}", hex::encode(suffix)));
        let key = generate().unwrap();
        write_key(&path, &key).unwrap();
        let first = std::fs::read(&path).unwrap();
        assert_eq!(read_key(&path).unwrap().id, key.id);
        assert_eq!(URL_SAFE_NO_PAD.decode(&first).unwrap().len(), 32);
        assert_ne!(generate().unwrap().id, key.id);
        assert_eq!(
            write_key(&path, &key).unwrap_err().to_string(),
            format!(
                "{} already exists, and the CLI never overwrites a file",
                path.display()
            )
        );
        assert_eq!(std::fs::read(&path).unwrap(), first);
        // `stogas encrypt` refuses the file before it asks the gateway to check anything.
        assert_eq!(
            refuse_existing(&path).unwrap_err().to_string(),
            format!(
                "{} already exists, and the CLI never overwrites a file",
                path.display()
            )
        );
        refuse_existing(&path.with_extension("missing")).unwrap();
        // A file's path cannot be a directory. Each system words the error its own way.
        let missing = path.join("key");
        let refused = std::fs::File::create(&missing).unwrap_err();
        assert_eq!(
            format!("{:#}", write_key(&missing, &key).unwrap_err()),
            format!("could not create {}: {refused}", missing.display())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}
