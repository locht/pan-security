# Crypto & PQC Checklist — hậu khẩn cấp 12/2026

> Bối cảnh: 02–03/12/2026, NSA + 9 gã khổng lồ (OpenAI, Anthropic, Google,
> Microsoft, Apple, Amazon, Oracle, Cloudflare, Meta) kêu gọi migrate sang
> NIST Post-Quantum Cryptography "as soon as possible". Frontier AI đã làm
> rút ngắn đáng kể thời gian bẻ `curve25519` và `P-256`.
> Anthropic cũng tự công bố Claude tìm được tấn công lý thuyết vào toán học
> đằng sau 2 chuẩn PQC — chưa có hậu quả thực tế nhưng cho thấy AI đang
> tăng tốc nghiên cứu crypto.

## 1. Thuật ngữ — tránh nhầm (quan trọng!)

| Thuật ngữ | Thực chất | Dùng khi nào |
|-----------|-----------|--------------|
| **PQC / Post-Quantum Cryptography** | Mật mã hậu lượng tử — chống được cả máy tính lượng tử VÀ AI phá toán | Cái cần migrate sang, KHẨN CẤP sau 12/2026 |
| **"Khóa bảo mật nguyên tử"** | Cách gọi không chuẩn — thường chỉ FIDO2 security key (xem fido2-checklist.md) | KHÔNG phải PQC |
| **QKD (Quantum Key Distribution)** | Phân phối khóa bằng vật lý lượng tử | Hạ tầng quốc gia/doanh nghiệp lớn, không phải code app |
| **Crypto cổ điển** | RSA, ECDH/ECDSA (P-256, secp256r1), Ed25519/X25519, DH | Đang dùng phổ biến — đều là PQC migration candidate |

## 2. Thuật toán YẾU — block ngay (không cần chờ PQC)

| Thuật toán | Vấn đề | Thay bằng |
|------------|--------|-----------|
| MD5 | Collision attack thực tế | SHA-256+ |
| SHA-1 | Deprecated cho chữ ký | SHA-256+ |
| DES / 3DES | Key nhỏ, broken | AES-256-GCM / ChaCha20-Poly1305 |
| AES-ECB | Lộ pattern plaintext | AES-GCM hoặc ChaCha20-Poly1305 |
| RC4 | Broken stream cipher | AES-GCM |
| RSA < 2048 | Factor được | RSA-3072+/P-256+ tạm thời, PQC dài hạn |
| `Math.random()`, `random.random`, `mt_rand`, `java.util.Random` | PRNG không crypto-grade | `crypto.randomBytes`, `secrets`, `crypto.getRandomValues`, OS CSPRNG |
| JWT `alg:none` / alg confusion | Forge token | Pin algorithm, verify `alg` đúng, không cho client chọn |

## 3. Crypto cổ điển — PQC migration candidate (WARN, không block)

Sau 12/2026, các thuật toán này **không "hỏng hôm nay"** nhưng có "hạn dùng":

- RSA (key exchange, chữ ký) → **ML-KEM** (key encapsulation) + **ML-DSA** (signature)
- ECDH P-256 / X25519 → **ML-KEM**
- ECDSA P-256 / Ed25519 → **ML-DSA** (signature)
- DH cổ điển → **ML-KEM**

**NIST PQC standards (2024):**
- `ML-KEM` (FIPS 203) — key encapsulation, thay RSA/ECDH key exchange
- `ML-DSA` (FIPS 204) — signature, thay RSA/ECDSA/EdDSA
- `SLH-DSA` (FIPS 205) — signature stateless hash-based, dự phòng

**Lộ trình khuyến nghị:**
1. **Inventory** — `crypto-inventory.sh` liệt kê toàn bộ usage trong repo
2. **Phân loại** — crypto bảo vệ gì? (mật khẩu? TLS? chữ ký? token?)
   → dữ liệu nhạy cảm/có giá trị dài hạn = ưu tiên cao
3. **Hybrid trước** — TLS hybrid (classical + PQC) là đường an toàn nhất
   hiện nay; nhiều lib hỗ trợ sẵn
4. **Migrate dần** — đừng big-bang; ưu tiên key exchange > signature
5. **Theo dõi** — Anthropic/NSA sẽ có cập nhật; plugin sẽ sync rules mới

## 4. Password hashing — vẫn quan trọng, không thay bằng PQC

PQC bảo vệ **truyền tải và chữ ký**, KHÔNG thay password hashing:
- Dùng Argon2id > scrypt > bcrypt > PBKDF2 (với params đủ mạnh)
- KHÔNG BAO GIỜ MD5/SHA1/SHA256 trần để hash password

## 5. Lỗi crypto do AI hay sinh ra (checklist review)

- Hardcode salt/IV (IV phải random mỗi lần, không phải secret nhưng phải unique)
- ECB mode
- `random()`/`Math.random()` làm key/IV/nonce
- Key derivation từ password không qua KDF
- JWT: client chọn `alg`, không verify signature, `alg:none`
- TLS: `verify=False`/`rejectUnauthorized: false` trong production
- so sánh secret bằng `==` thay vì constant-time compare → timing attack
- Crypto tự chế (đừng bao giờ tự viết thuật toán — dùng lib chuẩn)

## 6. Tooling gợi ý

- `crypto-inventory.sh` — quét repo (script của pan-security)
- `npm audit` / `pip-audit` / `cargo audit` — CVE dependency
- `testssl.sh` / `sslyze` — audit TLS config server
- `bandit` / `semgrep` — SAST có crypto rules
- liboqs / AWS-LC / BoringSSL — PQC-capable TLS/crypto
