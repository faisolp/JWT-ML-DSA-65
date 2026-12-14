# Post-Quantum JWT (ML-DSA-65)

ตัวอย่าง JWT ที่ทนต่อการโจมตีด้วยคอมพิวเตอร์ควอนตัม ใช้ลายเซ็น **ML-DSA-65** (NIST FIPS 204 ชื่อเดิม CRYSTALS-Dilithium) มี 5 เวอร์ชัน คือ TypeScript, Python, Rust, C# .NET Framework 4.8 และ C# .NET 10 ทุกเวอร์ชันทำงานเหมือนกันทุกขั้นตอน

---

## สารบัญ

1. [ทำไมต้องเปลี่ยนอัลกอริทึม](#1-ทำไมต้องเปลี่ยนอัลกอริทึม)
2. [โครงสร้างโปรเจกต์](#2-โครงสร้างโปรเจกต์)
3. [การทำงานของโค้ด](#3-การทำงานของโค้ด)
4. [วิธีติดตั้งและรัน](#4-วิธีติดตั้งและรัน)
5. [ตัวอย่างการใช้งาน](#5-ตัวอย่างการใช้งาน)
6. [ผลการทดสอบ](#6-ผลการทดสอบ)
7. [ข้อควรรู้ก่อนใช้งานจริง](#7-ข้อควรรู้ก่อนใช้งานจริง)
8. [ขั้นต่อไป](#8-ขั้นต่อไป)

---

## 1. ทำไมต้องเปลี่ยนอัลกอริทึม

| | JWT ทั่วไป (RS256 / ES256) | JWT ในโปรเจกต์นี้ (ML-DSA-65) |
|---|---|---|
| ความปลอดภัยอาศัย | การแยกตัวประกอบ และ discrete log | โจทย์ lattice (Module-LWE) |
| คอมพิวเตอร์ควอนตัม | แก้ได้ด้วยอัลกอริทึมของ Shor ทำให้ปลอม token ได้ | ยังไม่มีวิธีใช้ควอนตัมแก้ได้เร็ว |
| สถานะมาตรฐาน | มาตรฐานเดิม | NIST FIPS 204 |

ส่วนที่เปลี่ยนจาก JWT ปกติมี **เฉพาะขั้นเซ็นและขั้นตรวจลายเซ็น** รูปแบบ token และการเช็ก claims เหมือนเดิมทุกอย่าง

---

## 2. โครงสร้างโปรเจกต์

```
pq-jwt/
├── README.md
├── ts/
│   ├── pq-jwt.ts                  # TypeScript (@noble/post-quantum)
│   └── package.json
├── python/
│   └── pq_jwt.py                  # Python (dilithium-py)
├── rust/
│   ├── Cargo.toml
│   └── src/main.rs                # Rust (ml-dsa จาก RustCrypto)
└── csharp/
    ├── NetFramework48/
    │   ├── PqJwt.csproj
    │   └── PqJwt.cs               # .NET Framework 4.8 (BouncyCastle + Newtonsoft.Json)
    └── NetCore/
        ├── PqJwt.csproj
        └── PqJwt.cs               # .NET 10 (System.Security.Cryptography.MLDsa)
```

ไฟล์อื่นที่ทำไว้ด้วยกัน: `PQ-JWT-ML-DSA.pptx` สไลด์ 11 หน้าภาษาไทย อธิบายเนื้อหาเดียวกันนี้ พร้อมโน้ตผู้บรรยาย

---

## 3. การทำงานของโค้ด

### 3.1 โครงสร้าง token

```
base64url(header) . base64url(payload) . base64url(signature)
```

| ส่วน | เนื้อหา |
|---|---|
| Header | `{"alg":"ML-DSA-65","typ":"JWT","kid":"..."}` |
| Payload | `sub`, `iss`, `aud`, `exp`, `iat`, `jti` และ claims อื่น ๆ |
| Signature | ลายเซ็น ML-DSA-65 ขนาด 3,309 ไบต์ |

ชื่อ `alg` ว่า `"ML-DSA-65"` มาจาก IETF draft `draft-ietf-cose-dilithium`

**base64url** ใช้ `-` กับ `_` แทน `+` กับ `/` และตัด `=` ท้ายออก จึงส่งผ่าน URL หรือ header ได้โดยไม่ต้อง escape

### 3.2 กุญแจ: `generateKeyPair()`

| กุญแจ | ขนาด | ใช้ที่ไหน |
|---|---|---|
| Public key | 1,952 ไบต์ | แจกให้ทุก service ที่ต้องตรวจ token |
| Secret key | 4,032 ไบต์ | เก็บไว้ที่ auth server เท่านั้น |
| Seed | 32 ไบต์ | ใช้สร้าง secret key กลับมาได้ (Rust และ .NET 10 เก็บแค่ seed) |

- seed สุ่มจาก CSPRNG ของระบบปฏิบัติการ
- เป็นกุญแจแบบอสมมาตร service ปลายทางตรวจ token ได้แต่ปลอมไม่ได้ ต่างจาก HS256 ที่ทุกฝ่ายถือความลับตัวเดียวกัน

### 3.3 ออก token: `sign()`

1. **เติม claims มาตรฐาน:** `iat` (เวลาที่ออก) และ `jti` (ID สุ่ม 16 ไบต์ ใช้ทำ blacklist หรือกัน replay) ถ้ากำหนดอายุ จะเติม `exp = iat + อายุ` ด้วย
2. **สร้าง header:** `alg`, `typ` และ `kid` (บอกว่าเซ็นด้วยกุญแจดอกไหน ใช้ตอนหมุนเวียนกุญแจ)
3. **ต่อ signing input:** `b64url(header) + "." + b64url(payload)`
4. **เซ็นด้วย secret key** แล้วต่อท้ายด้วย `"." + b64url(signature)`

ลายเซ็นครอบข้อความที่ encode แล้ว ไม่ใช่ JSON ดิบ เพราะ JSON ตัวเดียวกันเขียนได้หลายแบบ (ลำดับ key หรือช่องว่างต่างกัน) ถ้าเซ็นตัว JSON ดิบ ฝั่งตรวจอาจได้ bytes ไม่ตรงกับตอนเซ็น

```ts
const payload = { iat: now, jti: random, ...claims };
const header  = { alg: 'ML-DSA-65', typ: 'JWT', kid };
const input   = b64u(header) + '.' + b64u(payload);
const sig     = ml_dsa65.sign(input, secretKey);
return input + '.' + b64u(sig);
```

### 3.4 ตรวจ token: `verify()`

ตรวจตามลำดับ ถ้าขั้นใดไม่ผ่านจะ throw `JwtError` (ใน Rust คืนค่า `Err`) ทันที

| ขั้น | ตรวจอะไร | ข้อความ error |
|---|---|---|
| 1 | ต้องมี 3 ส่วนพอดี | `malformed token` |
| 2 | `alg` ต้องเป็น `ML-DSA-65` เท่านั้น | `unexpected alg` |
| 3 | ลายเซ็นตรงกับ public key | `invalid signature` |
| 4 | parse payload หลังลายเซ็นผ่านแล้วเท่านั้น | `bad payload` |
| 5 | เช็ก claims (ตารางถัดไป) | `token expired` ฯลฯ |

**ขั้น 2 สำคัญที่สุดด้านความปลอดภัย** ไลบรารี JWT รุ่นเก่าหลายตัวเคยมีช่องโหว่เพราะเชื่อค่า `alg` ที่มากับ token

- `alg: "none"` ใช้ข้ามการตรวจลายเซ็น
- `alg: "HS256"` เอา public key ที่เปิดเผยอยู่มาใช้เป็นรหัสลับ HMAC แล้วเซ็น token ปลอมเอง

โค้ดนี้ไม่ฟังค่า `alg` จาก token และรับได้แค่อัลกอริทึมเดียว

**การเช็ก claims**

| Claim | token ไม่ผ่านเมื่อ |
|---|---|
| `exp` | เวลาปัจจุบันเลย `exp + leeway` ไปแล้ว |
| `nbf` | ยังไม่ถึงเวลาที่ token เริ่มใช้ได้ |
| `iss` | ผู้ออก token ไม่ตรงกับที่ระบุไว้ (ตรวจเมื่อส่งค่า `issuer` มา) |
| `aud` | token ไม่ได้ออกให้ service นี้ รับได้ทั้ง string และ array (ตรวจเมื่อส่งค่า `audience` มา) |

`leeway` มีค่าเริ่มต้น 30 วินาที เผื่อนาฬิกาของแต่ละเซิร์ฟเวอร์เดินไม่ตรงกัน

---

## 4. วิธีติดตั้งและรัน

### TypeScript (Node.js 18+)

```bash
cd ts
npm i @noble/post-quantum
npx tsx pq-jwt.ts
```

### Python (3.9+)

```bash
cd python
pip install dilithium-py
python pq_jwt.py
```

### Rust (1.87+)

```bash
cd rust
cargo run --release
```

Dependencies: `ml-dsa`, `base64`, `getrandom`, `serde`, `serde_json` (อยู่ใน `Cargo.toml` แล้ว)

### C# .NET Framework 4.8

เปิด `csharp/NetFramework48/PqJwt.csproj` ใน Visual Studio 2019/2022 แล้ว build หรือใช้คำสั่ง:

```bash
cd csharp/NetFramework48
dotnet run
```

NuGet: `BouncyCastle.Cryptography` (2.5.0 ขึ้นไป) และ `Newtonsoft.Json`

ไฟล์นี้ใช้กับ .NET Core 3.1 / .NET 6 / .NET 8 ได้ด้วย เพราะ BouncyCastle รองรับ netstandard2.0

### C# .NET 10

```bash
cd csharp/NetCore
dotnet run
```

ไม่ต้องลง NuGet เพิ่ม แต่ระบบปฏิบัติการต้องรองรับ ML-DSA (เช็กด้วย `MLDsa.IsSupported`)

- **Windows:** รุ่นที่มี ML-DSA ใน CNG (Windows 11 / Server 2025 ที่อัปเดตล่าสุด)
- **Linux:** OpenSSL 3.5 ขึ้นไป
- **macOS:** ยังไม่รองรับในตัว ให้ใช้เวอร์ชัน BouncyCastle แทน

---

## 5. ตัวอย่างการใช้งาน

### TypeScript

```ts
import { generateKeyPair, sign, verify } from './pq-jwt.ts';

const { publicKey, secretKey } = generateKeyPair();
const token = sign({ sub: 'user-123', iss: 'auth.example.com', aud: 'api' },
                   secretKey, { expiresInSec: 3600, kid: 'pq-key-1' });
const claims = verify(token, publicKey, { issuer: 'auth.example.com', audience: 'api' });
```

### Python

```python
from pq_jwt import generate_keypair, sign, verify

pk, sk = generate_keypair()
token = sign({"sub": "user-123", "iss": "auth.example.com", "aud": "api"},
             sk, expires_in=3600, kid="pq-key-1")
claims = verify(token, pk, issuer="auth.example.com", audience="api")
```

### Rust

```rust
let (sk, vk) = generate_keypair();
let token = sign(claims, &sk, Some(3600), Some("pq-key-1"));
let opts = VerifyOptions { issuer: Some("auth.example.com"), audience: Some("api"), leeway_sec: 30 };
let claims = verify(&token, &vk, &opts)?;
```

### C# .NET Framework 4.8

```csharp
byte[] pub, priv;
PqJwt.GenerateKeyPair(out pub, out priv);   // SPKI / PKCS#8

string token = PqJwt.Sign(new Dictionary<string, object> { { "sub", "user-123" } },
                          priv, 3600, "pq-key-1");
JObject claims = PqJwt.Verify(token, pub,
    new VerifyOptions { Issuer = "auth.example.com", Audience = "api" });
```

### C# .NET 10

```csharp
using MLDsa key = PqJwt.GenerateKey();
string token = PqJwt.Sign(new Dictionary<string, object?> { ["sub"] = "user-123" },
                          key, expiresInSeconds: 3600, kid: "pq-key-1");

using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, key.ExportMLDsaPublicKey());
JsonObject claims = PqJwt.Verify(token, verifier, new VerifyOptions("auth.example.com", "api"));
```

### ใช้ใน web framework

เรียก `verify()` ใน middleware กับค่าจาก header `Authorization: Bearer <token>` เช่น Express, FastAPI, Axum หรือ ASP.NET

---

## 6. ผลการทดสอบ

| เวอร์ชัน | สถานะ | รายละเอียด |
|---|---|---|
| TypeScript | ✅ รันจริงผ่าน | เซ็นและตรวจผ่าน, token ปลอมถูกปฏิเสธ, `tsc --strict` ผ่าน |
| Python | ✅ รันจริงผ่าน | เซ็นและตรวจผ่าน, token ปลอมถูกปฏิเสธ |
| Rust | ✅ รันจริงผ่าน | เซ็นและตรวจผ่าน, token ปลอมถูกปฏิเสธ |
| ข้ามภาษา | ✅ ผ่าน | token ที่เซ็นด้วย TypeScript ตรวจผ่านใน Python |
| C# .NET 10 | ⚠️ ทดสอบบางส่วน | compile ผ่านโดยไม่มี warning ส่วน logic ผ่านครบ 14 กรณีด้วยตัวเซ็นจำลอง แต่ยังไม่ได้เซ็นด้วย ML-DSA จริง เพราะเครื่องทดสอบมี OpenSSL 3.0 |
| C# .NET Framework 4.8 | ⚠️ ยังไม่ได้ compile | เขียนตาม API ของ BouncyCastle 2.5+ แต่เครื่องทดสอบดาวน์โหลดแพ็กเกจจาก NuGet ไม่ได้ |

**ผลรันเดโม (TypeScript / Python / Rust)**

```
public key: 1952 B, secret key: 4032 B
token length: 4658 chars
verified: { sub: 'user-123', iss: 'auth.example.com', aud: 'api', role: 'admin', ... }
✅ forged rejected: invalid signature
```

กรณีทดสอบ 14 ข้อของ .NET 10: token ถูกต้องพร้อม `iss` และ `aud` แบบ array, payload ถูกแก้, `alg: none`, `alg: HS256`, `alg` ไม่ใช่ string, token มี 2 ส่วน, base64url เสีย, header ไม่ใช่ JSON object, ผิด `iss`, ผิด `aud`, หมดอายุ, ยังไม่ถึง `nbf`, หมดอายุแต่ยังอยู่ในช่วง leeway และใช้กุญแจผิดดอก

---

## 7. ข้อควรรู้ก่อนใช้งานจริง

### token ใหญ่ขึ้นมาก

| อัลกอริทึม | ขนาดลายเซ็น |
|---|---|
| ES256 | 64 ไบต์ |
| Ed25519 | 64 ไบต์ |
| RS256 (2048-bit) | 256 ไบต์ |
| ML-DSA-44 | 2,420 ไบต์ |
| **ML-DSA-65** | **3,309 ไบต์** |

- token ทั้งก้อนยาวประมาณ 4.6 KB ซึ่งเกินเพดาน cookie 4 KB จึงควรส่งทาง header `Authorization`
- ถ้าต้องการ token เล็กลง ใช้ ML-DSA-44 ได้ (NIST Category 2 ส่วน ML-DSA-65 เป็น Category 3)

### ความพร้อมของไลบรารี

| ไลบรารี | ข้อควรรู้ |
|---|---|
| `@noble/post-quantum` (TS) | เขียนด้วย TS ล้วน ไม่มี dependency อื่น ผ่านการ audit แล้ว |
| `dilithium-py` (Python) | Python ล้วน ช้าและไม่ constant-time **ใน production ให้ใช้ `liboqs-python`** (`oqs.Signature("ML-DSA-65")`) |
| `ml-dsa` (Rust) | ยังไม่ผ่านการ audit อิสระ (README ของไลบรารีเตือนไว้เอง) เซ็นแบบ deterministic ซึ่ง FIPS 204 อนุญาต |
| BouncyCastle (C# 4.8) | ไลบรารีที่ใช้กันแพร่หลาย ตั้งค่าให้เซ็นแบบ hedged (มีค่าสุ่มผสม) |
| `MLDsa` (.NET 10) | เรียกใช้ OpenSSL หรือ Windows CNG ของระบบ เมธอด SPKI/PKCS#8 ยังเป็น experimental (SYSLIB5006) |

### ลำดับ parameter ต่างกันในแต่ละภาษา

- TypeScript: `ml_dsa65.sign(msg, secretKey)`
- Python: `ML_DSA_65.sign(sk, msg)` (สลับกัน ระวังใส่ผิดตำแหน่ง)

### การแลกกุญแจระหว่าง .NET 4.8 กับ .NET 10

เวอร์ชัน 4.8 เก็บกุญแจเป็น SPKI / PKCS#8 ฝั่ง .NET 10 ต้องใช้ `MLDsa.ImportSubjectPublicKeyInfo` / `ImportPkcs8PrivateKey` และใส่ `#pragma warning disable SYSLIB5006`

### ความเข้ากันได้กับระบบอื่น

ชื่อ `alg` ว่า `"ML-DSA-65"` ยังเป็น IETF draft ไลบรารี JWT ทั่วไปจึงยังไม่รองรับ ถ้าระบบต้องเชื่อมกับระบบอื่น ต้องตกลงชื่อนี้ร่วมกันก่อน

---

## 8. ขั้นต่อไป

- [ ] **Hybrid signature:** เซ็นทั้ง Ed25519 และ ML-DSA ในโทเค็นเดียว ยังปลอดภัยแม้อัลกอริทึมหนึ่งจะถูกเจาะ เป็นแนวทางที่นิยมใช้ช่วงเปลี่ยนผ่าน
- [ ] **Python:** เปลี่ยนไปใช้ `liboqs-python` ใน production
- [ ] **C# 4.8:** build ใน Visual Studio เพื่อยืนยันว่า compile ผ่าน
- [ ] **C# .NET 10:** รันบน Windows ที่มี ML-DSA ใน CNG หรือ Linux ที่มี OpenSSL 3.5+ เพื่อทดสอบลายเซ็นจริง
- [ ] **Middleware:** ใส่ `verify()` ใน Express, FastAPI, Axum หรือ ASP.NET
- [ ] **การจัดการกุญแจ:** เก็บ secret key หรือ seed ใน vault/KMS และใช้ `kid` หมุนเวียนกุญแจ
- [ ] **ตกลงชื่อ `alg`** กับระบบที่เชื่อมต่อ

---

## อ้างอิง

- NIST FIPS 204: Module-Lattice-Based Digital Signature Standard
- IETF draft: `draft-ietf-cose-dilithium` (ML-DSA สำหรับ JOSE/COSE)
- RFC 7519: JSON Web Token (JWT)
