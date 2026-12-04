//! Host CLI harness exposing `veltrix-federation-sdk`'s exact `#![no_std]` HPKE (RFC 9180)
//! and Ed25519 signing code over line-delimited JSON on stdin/stdout for live bidirectional
//! cross-implementation testing against `veltrix-federation/vault-sidecar`.

use std::io::{self, BufRead, Read, Write};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use veltrix_federation_sdk::hpke::{
    HpkePublicKey32, HpkeSealedBox, HpkeSecretKey, NativeHpkeEndpoint,
};
use veltrix_federation_sdk::json::JsonValue;
use veltrix_federation_sdk::{hex_lower, SdkError};

fn host_os_entropy(out: &mut [u8]) -> Result<(), SdkError> {
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| SdkError::EntropyUnavailable)?;
    f.read_exact(out).map_err(|_| SdkError::EntropyUnavailable)
}

fn json_ok(fields: &[(&str, JsonValue)]) -> String {
    let mut map = alloc::collections::BTreeMap::new();
    map.insert("ok".to_string(), JsonValue::Bool(true));
    for (k, v) in fields {
        map.insert((*k).to_string(), v.clone());
    }
    JsonValue::Object(map).to_canonical_json()
}

fn json_err(code: &str, msg: &str) -> String {
    let mut map = alloc::collections::BTreeMap::new();
    map.insert("ok".to_string(), JsonValue::Bool(false));
    map.insert("error".to_string(), JsonValue::Str(code.to_string()));
    map.insert("message".to_string(), JsonValue::Str(msg.to_string()));
    JsonValue::Object(map).to_canonical_json()
}

fn get_str<'a>(obj: &'a JsonValue, key: &str) -> Option<&'a str> {
    obj.as_object()
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
}

fn req_str<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    get_str(obj, key).ok_or_else(|| format!("missing string field: {key}"))
}

extern crate alloc;

fn handle_line(line: &str) -> String {
    let parsed = match JsonValue::parse(line) {
        Ok(v) => v,
        Err(e) => return json_err("invalid_json", &format!("{e}")),
    };
    let op = match req_str(&parsed, "op") {
        Ok(s) => s,
        Err(e) => return json_err("missing_op", &e),
    };

    match op {
        "hpke.keygen" => match NativeHpkeEndpoint::generate_keypair(host_os_entropy) {
            Ok((sk, pk)) => json_ok(&[
                ("secret_key", JsonValue::Str(Base64::encode_string(&sk.0))),
                ("public_key", JsonValue::Str(Base64::encode_string(&pk.0))),
                ("algorithm", JsonValue::Str("X25519".to_string())),
                (
                    "suite",
                    JsonValue::Str("HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305".to_string()),
                ),
            ]),
            Err(e) => json_err("keygen_failed", &format!("{e}")),
        },
        "hpke.seal" => {
            let pk_b64 = match req_str(&parsed, "recipient_public_key") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let aad_b64 = get_str(&parsed, "aad").unwrap_or("");
            let pt_b64 = match req_str(&parsed, "plaintext") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let pk = match HpkePublicKey32::from_base64(pk_b64) {
                Ok(k) => k,
                Err(e) => return json_err("invalid_pk", &format!("{e}")),
            };
            let aad = match Base64::decode_vec(aad_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_aad_b64", "bad base64"),
            };
            let pt = match Base64::decode_vec(pt_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_pt_b64", "bad base64"),
            };
            match NativeHpkeEndpoint::seal(host_os_entropy, &pk, &aad, &pt) {
                Ok(boxed) => json_ok(&[
                    (
                        "encapsulated_key",
                        JsonValue::Str(Base64::encode_string(&boxed.encapsulated_key)),
                    ),
                    (
                        "ciphertext",
                        JsonValue::Str(Base64::encode_string(&boxed.ciphertext)),
                    ),
                ]),
                Err(e) => json_err("seal_failed", &format!("{e}")),
            }
        }
        "hpke.open" => {
            let sk_b64 = match req_str(&parsed, "secret_key") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let enc_b64 = match req_str(&parsed, "encapsulated_key") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let aad_b64 = get_str(&parsed, "aad").unwrap_or("");
            let ct_b64 = match req_str(&parsed, "ciphertext") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let sk_vec = match Base64::decode_vec(sk_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_sk_b64", "bad base64"),
            };
            let sk_arr: [u8; 32] = match sk_vec.try_into() {
                Ok(a) => a,
                Err(_) => return json_err("invalid_sk_len", "expected 32 bytes"),
            };
            let sk = HpkeSecretKey(sk_arr);
            let enc_vec = match Base64::decode_vec(enc_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_enc_b64", "bad base64"),
            };
            let enc_arr: [u8; 32] = match enc_vec.try_into() {
                Ok(a) => a,
                Err(_) => return json_err("invalid_enc_len", "expected 32 bytes"),
            };
            let aad = match Base64::decode_vec(aad_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_aad_b64", "bad base64"),
            };
            let ct = match Base64::decode_vec(ct_b64) {
                Ok(b) => b,
                Err(_) => return json_err("invalid_ct_b64", "bad base64"),
            };
            let boxed = HpkeSealedBox {
                encapsulated_key: enc_arr,
                ciphertext: ct,
            };
            match NativeHpkeEndpoint::open(&sk, &aad, &boxed) {
                Ok(pt) => json_ok(&[("plaintext", JsonValue::Str(Base64::encode_string(&pt)))]),
                Err(e) => json_err("open_failed", &format!("{e}")),
            }
        }
        "ed25519.keygen" => {
            let mut seed = [0u8; 32];
            if let Err(e) = host_os_entropy(&mut seed) {
                return json_err("entropy_failed", &format!("{e}"));
            }
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key();
            json_ok(&[
                ("secret_key_hex", JsonValue::Str(hex_lower(&seed))),
                (
                    "public_key_b64url",
                    JsonValue::Str(Base64UrlUnpadded::encode_string(pk.as_bytes())),
                ),
            ])
        }
        "ed25519.sign" => {
            let sk_hex = match req_str(&parsed, "secret_key_hex") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let msg_b64 = match req_str(&parsed, "message_b64") {
                Ok(s) => s,
                Err(e) => return json_err("invalid_arg", &e),
            };
            let seed = match veltrix_federation_sdk::hex_decode_32(sk_hex) {
                Ok(s) => s,
                Err(e) => return json_err("invalid_sk_hex", &format!("{e}")),
            };
            let msg = match Base64::decode_vec(msg_b64) {
                Ok(m) => m,
                Err(_) => return json_err("invalid_msg_b64", "bad base64"),
            };
            let sk = SigningKey::from_bytes(&seed);
            let sig = sk.sign(&msg);
            json_ok(&[(
                "signature_b64url",
                JsonValue::Str(Base64UrlUnpadded::encode_string(&sig.to_bytes())),
            )])
        }
        other => json_err("unknown_op", other),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_line(trimmed);
        if writeln!(stdout, "{resp}").is_err() {
            break;
        }
        let _ = stdout.flush();
    }
}
