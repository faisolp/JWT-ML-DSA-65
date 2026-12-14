"""
Post-Quantum JWT (Python)
ลายเซ็น: ML-DSA-65 (FIPS 204, เดิมชื่อ CRYSTALS-Dilithium3)
header.alg = "ML-DSA-65" ตาม draft-ietf-cose-dilithium (JOSE)

ติดตั้ง:  pip install dilithium-py
รัน:      python pq_jwt.py

หมายเหตุ: dilithium-py เป็น pure-Python (อ่านง่าย แต่ช้าและไม่ constant-time)
สำหรับ production แนะนำ liboqs-python (`pip install liboqs-python`)
  -> oqs.Signature("ML-DSA-65") มี API sign/verify แทนกันได้ตรง ๆ
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from typing import Any

from dilithium_py.ml_dsa import ML_DSA_65

ALG = "ML-DSA-65"


class JwtError(Exception):
    pass


# ---------- base64url ----------
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _from_b64u(s: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception as e:
        raise JwtError("invalid base64url") from e


def _json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


# ---------- keys ----------
def generate_keypair() -> tuple[bytes, bytes]:
    """คืนค่า (public_key, secret_key)"""
    return ML_DSA_65.keygen()


# ---------- sign ----------
def sign(
    claims: dict[str, Any],
    secret_key: bytes,
    *,
    expires_in: int | None = None,
    kid: str | None = None,
) -> str:
    now = int(time.time())
    payload = {"iat": now, "jti": secrets.token_urlsafe(16), **claims}
    if expires_in is not None:
        payload["exp"] = now + expires_in

    header = {"alg": ALG, "typ": "JWT"}
    if kid:
        header["kid"] = kid

    signing_input = f"{_b64u(_json(header))}.{_b64u(_json(payload))}"
    sig = ML_DSA_65.sign(secret_key, signing_input.encode())
    return f"{signing_input}.{_b64u(sig)}"


# ---------- verify ----------
def verify(
    token: str,
    public_key: bytes,
    *,
    issuer: str | None = None,
    audience: str | None = None,
    leeway: int = 30,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise JwtError("malformed token")
    h, p, s = parts

    try:
        header = json.loads(_from_b64u(h))
    except ValueError as e:
        raise JwtError("bad header") from e
    # ล็อก alg ไว้ตายตัว — กัน alg confusion / "none"
    if not isinstance(header, dict) or header.get("alg") != ALG:
        raise JwtError(f"unexpected alg: {header.get('alg') if isinstance(header, dict) else None}")

    if not ML_DSA_65.verify(public_key, f"{h}.{p}".encode(), _from_b64u(s)):
        raise JwtError("invalid signature")

    try:
        claims = json.loads(_from_b64u(p))
    except ValueError as e:
        raise JwtError("bad payload") from e

    now = int(time.time())
    if isinstance(claims.get("exp"), (int, float)) and now > claims["exp"] + leeway:
        raise JwtError("token expired")
    if isinstance(claims.get("nbf"), (int, float)) and now + leeway < claims["nbf"]:
        raise JwtError("token not yet valid")
    if issuer is not None and claims.get("iss") != issuer:
        raise JwtError("bad issuer")
    if audience is not None:
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if audience not in auds:
            raise JwtError("bad audience")
    return claims


# ---------- demo ----------
if __name__ == "__main__":
    pk, sk = generate_keypair()
    print(f"public key: {len(pk)} B, secret key: {len(sk)} B")

    token = sign(
        {"sub": "user-123", "iss": "auth.example.com", "aud": "api", "role": "admin"},
        sk, expires_in=3600, kid="pq-key-1",
    )
    print(f"token length: {len(token)} chars")
    print("verified:", verify(token, pk, issuer="auth.example.com", audience="api"))

    h, _, s = token.split(".")
    forged = f"{h}.{_b64u(_json({'sub': 'user-123', 'role': 'superadmin'}))}.{s}"
    try:
        verify(forged, pk)
        print("❌ forged accepted")
    except JwtError as e:
        print("✅ forged rejected:", e)
