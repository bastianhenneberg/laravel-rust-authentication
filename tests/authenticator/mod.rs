//! A passkey for the tests: a P-256 key that answers the options of the package as a browser's authenticator would, and
//! that can be told to answer wrongly, as a phishing page or a copied key would.

#![cfg(test)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Flags of the authenticator data (WebAuthn Level 3 §6.1).
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKUP_STATE: u8 = 0x10;
const ATTESTED: u8 = 0x40;

/// A passkey on a device of the tests.
#[derive(Clone)]
pub struct Authenticator {
    key: SigningKey,
    /// Its credential ID.
    pub credential_id: Vec<u8>,
    /// The user handle it was made with.
    user_handle: Option<String>,
    /// The signature counter; 0 for a synced passkey, which counts nothing.
    pub counter: u32,
    /// Whether each answer counts up first.
    pub counting: bool,
    /// The origin the browser puts into its answer: the page that asked.
    pub origin: String,
    /// The RP ID it signs for.
    pub rp_id: String,
    /// Whether the person unlocked it with fingerprint, face or PIN.
    pub verified: bool,
    /// Whether it is synced to other devices.
    pub synced: bool,
    /// The site whose frame holds the page that asked, if another one does.
    pub top_origin: Option<String>,
}

impl Authenticator {
    /// A passkey of its own for each `seed`, for the test application at `http://localhost`, that counts nothing, as
    /// many do.
    pub fn new(seed: u8) -> Self {
        let key = SigningKey::from_slice(&[seed.max(1); 32]).expect("a P-256 key");
        Self {
            key,
            credential_id: format!("test-passkey-{seed}").into_bytes(),
            user_handle: None,
            counter: 0,
            counting: false,
            origin: "http://localhost".to_owned(),
            rp_id: "localhost".to_owned(),
            verified: true,
            synced: false,
            top_origin: None,
        }
    }

    /// A passkey of a security key, which counts up with each use.
    pub fn counting(seed: u8) -> Self {
        Self {
            counting: true,
            ..Self::new(seed)
        }
    }

    /// A synced passkey, as those of the big password managers.
    pub fn synced(seed: u8) -> Self {
        Self {
            synced: true,
            ..Self::new(seed)
        }
    }

    /// Its credential ID in base64url.
    pub fn credential_id(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    /// Signs as another account's user handle, `handle` in base64url, from now on.
    pub fn claim_handle(&mut self, handle: &str) {
        self.user_handle = Some(handle.to_owned());
    }

    /// The user handle it was made with, in base64url.
    pub fn user_handle(&self) -> Option<&str> {
        self.user_handle.as_deref()
    }

    /// The answer to creation `options`, as `PublicKeyCredential.toJSON()` gives it.
    pub fn register(&mut self, options: &Value) -> Value {
        let public_key = &options["publicKey"];
        self.user_handle = public_key["user"]["id"].as_str().map(str::to_owned);
        let client_data = self.client_data("webauthn.create", public_key["challenge"].as_str().unwrap_or_default());

        let point = self.key.verifying_key().to_sec1_point(false);
        let cose_key = map(&[
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), bytes(point.x().expect("x"))),
            (int(-3), bytes(point.y().expect("y"))),
        ]);
        let mut attested = vec![0_u8; 16];
        attested.extend_from_slice(
            &u16::try_from(self.credential_id.len())
                .unwrap_or_default()
                .to_be_bytes(),
        );
        attested.extend_from_slice(&self.credential_id);
        attested.extend_from_slice(&cose_key);
        let auth_data = self.auth_data(ATTESTED, &attested);
        let attestation = map(&[
            (text("fmt"), text("none")),
            (text("attStmt"), map(&[])),
            (text("authData"), bytes(&auth_data)),
        ]);

        json!({
            "id": self.credential_id(),
            "rawId": self.credential_id(),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "transports": ["internal"],
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        })
    }

    /// The answer to request `options`, as `PublicKeyCredential.toJSON()` gives it.
    pub fn sign(&mut self, options: &Value) -> Value {
        if self.counting {
            self.counter += 1;
        }
        let client_data = self.client_data(
            "webauthn.get",
            options["publicKey"]["challenge"].as_str().unwrap_or_default(),
        );
        let auth_data = self.auth_data(0, &[]);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&signed);

        json!({
            "id": self.credential_id(),
            "rawId": self.credential_id(),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": self.user_handle,
            },
            "clientExtensionResults": {},
        })
    }

    fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": self.top_origin.is_some(),
            "topOrigin": self.top_origin,
        }))
        .unwrap_or_default()
    }

    fn auth_data(&self, extra_flags: u8, attested: &[u8]) -> Vec<u8> {
        let mut flags = USER_PRESENT | extra_flags;
        if self.verified {
            flags |= USER_VERIFIED;
        }
        if self.synced {
            flags |= BACKUP_ELIGIBLE | BACKUP_STATE;
        }
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data.extend_from_slice(attested);
        data
    }
}

/// The head of a CBOR item (RFC 8949 §3).
fn head(major: u8, length: u64) -> Vec<u8> {
    let major = major << 5;
    match length {
        0..=23 => vec![major | u8::try_from(length).unwrap_or_default()],
        24..=0xff => vec![major | 0x18, u8::try_from(length).unwrap_or_default()],
        0x100..=0xffff => {
            let mut head = vec![major | 0x19];
            head.extend_from_slice(&u16::try_from(length).unwrap_or_default().to_be_bytes());
            head
        }
        _ => {
            let mut head = vec![major | 0x1a];
            head.extend_from_slice(&u32::try_from(length).unwrap_or_default().to_be_bytes());
            head
        }
    }
}

fn int(value: i64) -> Vec<u8> {
    if value >= 0 {
        head(0, value.unsigned_abs())
    } else {
        head(1, (-1 - value).unsigned_abs())
    }
}

fn bytes(value: &[u8]) -> Vec<u8> {
    let mut item = head(2, value.len() as u64);
    item.extend_from_slice(value);
    item
}

fn text(value: &str) -> Vec<u8> {
    let mut item = head(3, value.len() as u64);
    item.extend_from_slice(value.as_bytes());
    item
}

fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut item = head(5, entries.len() as u64);
    for (key, value) in entries {
        item.extend_from_slice(key);
        item.extend_from_slice(value);
    }
    item
}
