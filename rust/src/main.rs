//! Post-Quantum JWT (Rust)
//! ลายเซ็น: ML-DSA-65 (FIPS 204, เดิมชื่อ CRYSTALS-Dilithium3)
//! header.alg = "ML-DSA-65" ตาม draft-ietf-cose-dilithium (JOSE)
//!
//! Cargo.toml:
//!   ml-dsa = "0.1"        base64 = "0.23"     getrandom = "0.4"
//!   serde = { version = "1", features = ["derive"] }   serde_json = "1"
//!
//! รัน: cargo run --release

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};
use serde_json::{Map, Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ALG: &str = "ML-DSA-65";

#[derive(Debug)]
pub enum JwtError {
    Malformed,
    BadHeader,
    UnexpectedAlg(String),
    InvalidSignature,
    BadPayload,
    Expired,
    NotYetValid,
    BadIssuer,
    BadAudience,
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for JwtError {}

#[derive(Default)]
pub struct VerifyOptions<'a> {
    pub issuer: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub leeway_sec: i64,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn random_jti() -> String {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS RNG failure");
    B64.encode(buf)
}

// ---------- keys ----------
/// สร้าง keypair ใหม่จาก OS RNG
/// เก็บ secret เป็น seed 32 ไบต์ได้: `sk.to_bytes()` / `SigningKey::<MlDsa65>::from_seed(&seed)`
pub fn generate_keypair() -> (SigningKey<MlDsa65>, VerifyingKey<MlDsa65>) {
    let sk = SigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key();
    (sk, vk)
}

/// โหลด public key จาก bytes (1952 ไบต์ สำหรับ ML-DSA-65)
pub fn verifying_key_from_bytes(bytes: &[u8]) -> Option<VerifyingKey<MlDsa65>> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
    Some(VerifyingKey::<MlDsa65>::decode(&enc))
}

// ---------- sign ----------
pub fn sign(
    claims: Map<String, Value>,
    sk: &SigningKey<MlDsa65>,
    expires_in_sec: Option<i64>,
    kid: Option<&str>,
) -> String {
    let iat = now();
    let mut payload = Map::new();
    payload.insert("iat".into(), json!(iat));
    payload.insert("jti".into(), json!(random_jti()));
    payload.extend(claims);
    if let Some(ttl) = expires_in_sec {
        payload.insert("exp".into(), json!(iat + ttl));
    }

    let mut header = json!({ "alg": ALG, "typ": "JWT" });
    if let Some(k) = kid {
        header["kid"] = json!(k);
    }

    let signing_input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(serde_json::to_vec(&payload).unwrap())
    );
    let sig: Signature<MlDsa65> = sk.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", B64.encode(sig.encode()))
}

// ---------- verify ----------
pub fn verify(
    token: &str,
    vk: &VerifyingKey<MlDsa65>,
    opts: &VerifyOptions,
) -> Result<Map<String, Value>, JwtError> {
    let mut it = token.split('.');
    let (h, p, s) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err(JwtError::Malformed),
    };

    let header: Value = B64
        .decode(h)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(JwtError::BadHeader)?;
    // ล็อก alg ไว้ตายตัว — กัน alg confusion / "none"
    match header.get("alg").and_then(Value::as_str) {
        Some(ALG) => {}
        other => return Err(JwtError::UnexpectedAlg(format!("{other:?}"))),
    }

    let sig_bytes = B64.decode(s).map_err(|_| JwtError::InvalidSignature)?;
    let sig = Signature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| JwtError::InvalidSignature)?;
    vk.verify(format!("{h}.{p}").as_bytes(), &sig)
        .map_err(|_| JwtError::InvalidSignature)?;

    let claims: Map<String, Value> = B64
        .decode(p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(JwtError::BadPayload)?;

    let t = now();
    if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
        if t > exp + opts.leeway_sec {
            return Err(JwtError::Expired);
        }
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64) {
        if t + opts.leeway_sec < nbf {
            return Err(JwtError::NotYetValid);
        }
    }
    if let Some(iss) = opts.issuer {
        if claims.get("iss").and_then(Value::as_str) != Some(iss) {
            return Err(JwtError::BadIssuer);
        }
    }
    if let Some(aud) = opts.audience {
        let ok = match claims.get("aud") {
            Some(Value::String(a)) => a == aud,
            Some(Value::Array(v)) => v.iter().any(|a| a.as_str() == Some(aud)),
            _ => false,
        };
        if !ok {
            return Err(JwtError::BadAudience);
        }
    }
    Ok(claims)
}

// ---------- demo ----------
fn main() {
    let (sk, vk) = generate_keypair();
    let vk_bytes = vk.to_bytes();
    println!("public key: {} B, secret seed: {} B", vk_bytes.len(), sk.to_bytes().len());

    let claims = json!({ "sub": "user-123", "iss": "auth.example.com", "aud": "api", "role": "admin" });
    let token = sign(claims.as_object().unwrap().clone(), &sk, Some(3600), Some("pq-key-1"));
    println!("token length: {} chars", token.len());

    // จำลองฝั่ง server ที่มีแค่ public key bytes
    let vk2 = verifying_key_from_bytes(&vk_bytes).unwrap();
    let opts = VerifyOptions { issuer: Some("auth.example.com"), audience: Some("api"), leeway_sec: 30 };
    println!("verified: {}", Value::Object(verify(&token, &vk2, &opts).unwrap()));

    let mut parts = token.split('.');
    let (h, _, s) = (parts.next().unwrap(), parts.next(), parts.next().unwrap());
    let forged_payload = B64.encode(br#"{"sub":"user-123","role":"superadmin"}"#);
    let forged = format!("{h}.{forged_payload}.{s}");
    match verify(&forged, &vk2, &VerifyOptions::default()) {
        Ok(_) => println!("❌ forged accepted"),
        Err(e) => println!("✅ forged rejected: {e}"),
    }
}
