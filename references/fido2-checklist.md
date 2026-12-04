# FIDO2 / WebAuthn Checklist — Khóa bảo mật nguyên tử

> Làm rõ thuật ngữ trước: "khóa bảo mật nguyên tử" trong ngữ cảnh bảo mật
> hiện đại thường chỉ **FIDO2 hardware security key** (YubiKey, OneKey, Titan
> Key...). KHÔNG phải QKD (phân phối khóa lượng tử) hay "khóa lượng tử" nói chung.
> Xem phân biệt đầy đủ trong `references/crypto-pqc-checklist.md` mục 1.

## 1. FIDO2 là gì & vì sao quan trọng với agent

- Thiết bị vật lý (USB/NFC/Bluetooth) chứa private key **không bao giờ rời
  thiết bị** — chỉ ký challenge server gửi → chống phishing hoàn toàn
- Private key không export được → **AI agent không thể đọc/trộm** → an toàn
  hơn password/token rất nhiều trước mặt prompt injection
- Đây là "phòng thủ cuối" khi mọi lớp mềm (password, MFA app, session) bị đánh

## 2. Lỗi WebAuthn/FIDO2 kinh điển do AI hay sinh ra

### 🔴 Bỏ verify origin/rpID — phishing vẫn thành công
```javascript
// SAI: không check origin → chữ ký dùng được trên evil.com
const assertion = await navigator.credentials.get(...);
// server verify signature NHƯNG không check clientDataJSON.origin
```
→ Phải verify `origin`/`rpId` khớp domain đăng ký. Kẻ tấn công proxy
challenge sang domain lừa đảo vẫn pass nếu thiếu check này.

### 🔴 Không verify challenge đúng phiên — replay attack
```javascript
// SAI: challenge hardcode hoặc không gắn session
const challenge = new Uint8Array([1,2,3]); // dùng lại mọi lần
```
→ Challenge phải random mỗi phiên, single-use, gắn user session.

### 🔴 Tin tưởng attestation sai / cho phép mọi attestation
```javascript
// SAI: fmt:"none" nhưng vẫn coi là verified
// SAI: không pin allowed credentials → bất kỳ ai có key đều login
```
→ Quyết định rõ: cho phép attestation `none` (phổ biến) hay require
`packed`/`tpm`/`apple`/`android-key`; pin credential ID cho user.

### 🟡 userHandle handling sai
- `userHandle` là opaque identifier, KHÔNG phải user id — không decode/parse
- Phải handle cả case userHandle absent (discoverable credential)

### 🟡 Token counter không check
- Một số authenticator tăng counter mỗi lần dùng → phát hiện clone
- Không phải tất cả đều tăng → không nên hard-fail, chỉ log/monitor

### 🔴 Fallback nguy hiểm
```javascript
// SAI: FIDO fail → fallback password → attacker chỉ cần đánh password
if (!fidoOk) { loginWithPassword(); }
```
→ Fallback phải rate-limit chặt, alert, hoặc tắt hẳn cho tài khoản admin.

## 3. Quy tắc cho AI agent (bắt buộc trong AGENTS.md)

1. **Không bao giờ** đọc/ghi/yêu cầu: private key file, seed phrase (12-24 từ),
   recovery code, FIDO key handle nhạy cảm, master password.
2. **Không "test" FIDO/WebAuthn** bằng credential thật — dùng test vector/mock.
3. **Mọi thay đổi** liên quan `origin`, `rpID`, `challenge`, `attestation`,
   `allowCredentials` → flag 🔴 bắt buộc human review.
4. **Khuyến nghị FIDO2** cho: admin panel, CI/CD deploy key, root account,
   bất kỳ hệ thống nào prompt injection có thể chạm tới.
5. **Không commit**: credential ID store nhạy cảm (public key OK để lưu,
   private material tuyệt đối không), test private key thật.

## 4. Pattern nhận diện key material (cho secret-scan)

- PEM private key: `-----BEGIN ... PRIVATE KEY-----`
- BIP39 seed phrase: 12-24 từ lowercase từ wordlist (entropy cao, khó regex —
  detect qua ngữ cảnh: "seed phrase", "mnemonic", "recovery phrase")
- File `.securitykey`, `*.fido`, `id_rsa`, `id_ecdsa`, `id_ed25519`
- Recovery code: chuỗi xxxx-xxxx-xxxx format trong file config

## 5. Khi nào FIDO2 KHÔNG đủ

- FIDO2 chống phishing login, KHÔNG chống: session hijack sau login,
  malware trên máy user (keylog/clipboard), server-side breach
- Cần kết hợp: secure session management, CSP, chống XSS (vì XSS đánh cắp
  session kể cả khi login bằng FIDO2)
