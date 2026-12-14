ผมจะเขียน JWT ที่เซ็นด้วย ML-DSA-65 (มาตรฐาน FIPS 204 ที่ทนต่อการโจมตีด้วยควอนตัม) ทั้ง 3 ภาษา แล้วทดสอบรันจริงให้ครับ

The type errors come from the tsc config, not the code. I'll check again with a proper config, then write the Rust version.

All three versions work. Next I'll check that a token from one language verifies in another (TS signs, Python verifies).

ผมเขียน JWT แบบทนต่อควอนตัมครบ 3 ภาษาแล้ว และรันทดสอบผ่านทั้งหมด โดยใช้ลายเซ็น **ML-DSA-65** ซึ่งเป็นมาตรฐาน NIST FIPS 204 (ชื่อเดิมคือ Dilithium) มาแทน RS256 หรือ ES256 ที่อัลกอริทึมของ Shor บนคอมพิวเตอร์ควอนตัมเจาะได้

| ภาษา | ไฟล์ | ไลบรารี |
|---|---|---|
| TypeScript | `pq-jwt.ts` | `@noble/post-quantum` |
| Python | `pq_jwt.py` | `dilithium-py` |
| Rust | `main.rs` | `ml-dsa` (RustCrypto) |

**ผลการทดสอบ**
- ทั้ง 3 ภาษาเซ็นและตรวจ token ผ่าน และถ้าแก้ payload ปลอมเป็น `role: superadmin` ทุกตัวจะปฏิเสธ token นั้น
- token ที่เซ็นด้วย TypeScript ตรวจผ่านใน Python ได้ จึงใช้ข้ามภาษากันได้
- ฝั่ง TypeScript ผ่าน `tsc --strict` แล้ว

**ทุกเวอร์ชันมีความปลอดภัยเหมือนกัน**
- ฝั่งตรวจรับเฉพาะ `alg = "ML-DSA-65"` เท่านั้น เพื่อกันการโจมตีด้วย `alg: none` หรือการสลับอัลกอริทึม
- ตรวจ `exp`, `nbf`, `iss` และ `aud` โดยเผื่อเวลาคลาดเคลื่อนได้ 30 วินาที
- ใส่ `iat` และ `jti` (สุ่มจาก CSPRNG) ให้อัตโนมัติ

**สิ่งที่ควรรู้ก่อนใช้จริง**
- **token ใหญ่ขึ้นมาก** ยาวประมาณ 4.6 KB เพราะลายเซ็นมีขนาด 3,309 ไบต์ ส่วน ES256 มีแค่ประมาณ 64 ไบต์ ถ้าส่ง token ทาง cookie จะชนเพดาน 4 KB ควรส่งทาง header `Authorization` แทน
- **Python:** `dilithium-py` เขียนด้วย Python ล้วน จึงช้าและไม่เป็น constant-time ถ้าจะขึ้น production ให้เปลี่ยนไปใช้ `liboqs-python` ซึ่ง API แทนกันได้ตรง ๆ (ผมเขียนหมายเหตุไว้ในไฟล์แล้ว)
- **Rust:** ไลบรารี `ml-dsa` ยังไม่เคยผ่านการ audit อิสระ ตามที่ README ของไลบรารีเองเตือนไว้
- **ชื่อ `alg`:** ค่า `"ML-DSA-65"` มาจาก IETF draft (draft-ietf-cose-dilithium) ซึ่งยังเปลี่ยนได้ ไลบรารี JWT ทั่วไปเลยยังไม่รองรับ ถ้าระบบต้องเชื่อมกับคนอื่นต้องตกลงชื่อนี้ร่วมกันก่อน

ไฟล์ zip มี `package.json` กับ `Cargo.toml` ครบ วิธีรัน: TypeScript ใช้ `npm i && npx tsx pq-jwt.ts`, Python ใช้ `pip install dilithium-py && python pq_jwt.py`, Rust ใช้ `cargo run --release`

ถ้าต้องการ ผมทำต่อเป็นแบบ hybrid ได้ คือเซ็นทั้ง Ed25519 และ ML-DSA ในโทเค็นเดียวกัน ซึ่งเป็นแนวทางที่นิยมใช้ช่วงเปลี่ยนผ่าน เพราะยังปลอดภัยแม้วันหนึ่งจะพบช่องโหว่ในอัลกอริทึมใดอัลกอริทึมหนึ่ง
