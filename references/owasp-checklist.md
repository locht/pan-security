# OWASP Top 10 Checklist — cho secure-reviewer

> Dùng sau khi AI sinh code hoặc khi review diff. Mỗi mục: pattern nhận diện
> + ví dụ + cách sửa. Đây là checklist LLM đọc — không phải scanner.

## A01 — Broken Access Control
- [ ] Endpoint/API có check authZ không? (IDOR: user A đọc data user B qua id đoán được?)
- [ ] Admin route có verify role server-side không (không chỉ ẩn UI)?
- [ ] CORS config có `*` + credentials không?
- [ ] JWT/session có check expiry, revocation?

## A02 — Cryptographic Failures
- [ ] Password hash dùng Argon2/bcrypt/scrypt (KHÔNG MD5/SHA1/plain)?
- [ ] TLS everywhere? `verify=False`/`rejectUnauthorized:false` trong prod?
- [ ] Secret có hardcode không? (chạy secret-scan.sh)
- [ ] Crypto cổ điển (RSA/ECDH-P256/Ed25519) → note PQC migration (crypto-pqc-checklist.md)
- [ ] IV/salt có random mỗi lần không? (không hardcode)

## A03 — Injection
- [ ] SQL: parameterized query / ORM? KHÔNG string concat?
- [ ] Command: `exec`/`system`/`os.system` với input user? → whitelist/escape
- [ ] XSS: output có escape? `innerHTML`, `dangerouslySetInnerHTML`, `v-html`?
- [ ] Path traversal: user input vào file path? → canonicalize + check prefix
- [ ] Template injection (SSTI), LDAP, XPath?
- [ ] Log injection: user input vào log không sanitize?

## A04 — Insecure Design
- [ ] Rate limiting trên login/reset-password/OTP?
- [ ] Business logic: có check server-side cho giá cả, số lượng, quyền?
- [ ] Feature có "trust client" không (client gửi price/role)?

## A05 — Security Misconfiguration
- [ ] Debug mode tắt production? Stack trace lộ không?
- [ ] Default credentials còn không? (admin/admin, password=password)
- [ ] CORS, CSP headers, HSTS, X-Frame-Options?
- [ ] Cloud storage/bucket public không cần thiết?
- [ ] Dependency có known CVE? (npm audit / pip-audit)

## A06 — Vulnerable Components
- [ ] Package mới tinh (<7 ngày)? → dep-audit
- [ ] Package có postinstall script gọi mạng?
- [ ] Lockfile có commit không? Version pinning?
- [ ] Slopsquatting: package có tồn tại thật không?

## A07 — Auth Failures
- [ ] Brute force protection? Account lockout? MFA?
- [ ] Password policy đủ mạnh? (độ dài > độ phức tạp)
- [ ] Session fixation? Cookie `Secure`, `HttpOnly`, `SameSite`?
- [ ] JWT: secret đủ mạnh? alg pinned? expiry ngắn?

## A08 — Software & Data Integrity
- [ ] CI/CD pipeline có verify artifact/signature không?
- [ ] Deserialization input untrusted? (`pickle`, `yaml.load`, `unserialize`)
- [ ] Update mechanism an toàn? Auto-update có verify?
- [ ] MCP/tool definitions có pin hash không? (rug pull)

## A09 — Logging & Monitoring
- [ ] Auth events, access denied, admin actions có log?
- [ ] Log có chứa secret/password/token không?
- [ ] Alerting cho anomaly (login lạ, data export lớn)?

## A10 — SSRF
- [ ] User input vào URL fetch? → whitelist domain, block internal IP
- [ ] `fetch(userUrl)`, webhook URL user-controlled?
- [ ] Redirect follow có giới hạn không?

## Checklist nhanh cho AI-generated code (hay sai nhất)

- [ ] `eval()`, `new Function()`, `exec()` với input → BLOCK
- [ ] `child_process.exec(userInput)` → BLOCK (dùng execFile + args array)
- [ ] SQL string concat → BLOCK
- [ ] `Math.random()` cho token/security → BLOCK (dùng crypto.randomBytes)
- [ ] Path join với `..` không check → WARN
- [ ] `JSON.parse` try/catch thiếu → WARN
- [ ] Async/await thiếu error handling → WARN
- [ ] `console.log` chứa sensitive data → WARN
