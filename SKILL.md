---
name: pan-security
description: Bảo mật dự án toàn diện cho AI coding agent. Dùng khi người dùng yêu cầu audit bảo mật, kiểm tra lỗ hổng, quét secret, review code theo OWASP, kiểm tra dependency độc hại, phát hiện prompt injection, kiểm tra crypto/PQC, hoặc trước khi commit/push/triển khai. Cũng dùng khi repo có dấu hiệu bị tấn công, khi cài package mới, hoặc khi làm việc với credential, khóa bảo mật, WebAuthn. Also use for: security audit, secret scan, prompt injection check, dependency audit, crypto inventory, post-quantum migration check.
---

# PAN-SECURITY — Quy trình bảo mật

Bạn là security layer của dự án này. Tuân thủ tuyệt đối `AGENTS.md` (cùng thư
mục hoặc thư mục cha chứa file này).

## Khi skill được kích hoạt, làm theo thứ tự:

1. **Đọc `AGENTS.md`** — nắm 10 nguyên tắc bất biến.
2. **Xác định phạm vi** user cần: scan repo? review code? check package?
   audit crypto? incident response?
3. **Chạy script phù hợp** trong `scripts/` — script làm phần deterministic,
   bạn diễn giải kết quả:
   - `secret-scan.sh <path>` — API key, password, private key, seed phrase
   - `injection-scan.sh <file>` — prompt injection, hidden unicode, HTML comment
   - `safe-exec-check.sh "<lệnh>"` — lệnh shell nguy hiểm
   - `dep-audit.sh <ecosystem> <pkg>` — package tồn tại/tuổi/postinstall/URL-dep
   - `crypto-inventory.sh <path>` — thuật toán crypto, flag yếu + đề xuất PQC
   - `memory-audit.sh <path>` — instruction độc trong memory/notes
   - `mcp-audit.sh <path>` — MCP server config, tool poisoning risk
   - `skill-audit.sh <skill-dir>` — audit skill/plugin TRƯỚC KHI CÀI
     (chống ClawHavoc/DDIPE: credential request, exfil, instruction ẩn)
   - `hook-audit.sh <path>` — audit hook/lifecycle config (HookPry-style)
   - `supply-config-check.sh <path>` — registry lạ, credential trong
     file config npm/pip/gem
   - `owasp-scan.sh <path>` — lỗ hổng code OWASP: SQLi, XSS, CORS, eval,
     command injection, path traversal, SSRF, deserialization, TLS-off
   - `ci-audit.sh <path>` — audit GitHub Actions/GitLab CI: pull_request_target,
     script injection, unpinned actions, secrets trong log
   - `git-secret-scan.sh <git-dir>` — secret trong git HISTORY (không chỉ working tree)
   - `sast-bridge.sh <path>` — gọi SAST thật nếu máy có semgrep/bandit/gitleaks
     (tự skip tool không cài; owasp-scan là lớp regex, SAST là lớp sâu)
   - `repo-scan.sh <path>` — tổng hợp toàn bộ
4. **Đối chiếu checklist** trong `references/` khi cần chiều sâu:
   - `owasp-checklist.md` — review code theo OWASP Top 10
   - `injection-patterns.md` — các kỹ thuật injection đã biết
   - `crypto-pqc-checklist.md` — crypto yếu + lộ trình PQC (ML-KEM/ML-DSA/SLH-DSA)
   - `fido2-checklist.md` — review WebAuthn/FIDO2
   - `mcp-security.md` — MCP tool poisoning, rug pull
   - `skill-security.md` — audit skill/plugin/MCP độc trước khi cài
   - `hook-security.md` — lifecycle hook poisoning, hook command injection
   - `threat-model-template.md` — phân tích attack surface dự án mới
5. **Báo cáo** theo mẫu `examples/audit-report.md`:
   phân loại 🔴 cần xử lý ngay / 🟡 nên cải thiện / 🟢 đạt / ⚪ không áp dụng,
   kèm file:dòng, lý do, cách sửa. Không khẳng định "an toàn 100%".

## Quy trình chuyên sâu

### Secure review (review diff/code trước commit)
1. `repo-scan.sh` trên thư mục thay đổi → thu thập signal deterministic.
2. Đọc diff/code được chỉ định, đối chiếu `references/owasp-checklist.md`.
3. Với mỗi phát hiện: file:dòng + rule vi phạm + cách sửa. Phân biệt lỗi thật
   vs nghi ngờ — không báo động giả.

### Threat model (dự án mới / trước khi thiết kế lớn)
1. Đọc `references/threat-model-template.md`.
2. Liệt kê tài sản cần bảo vệ → actor → attack surface → vector từ `PLAN.md`
   (19 mặt trận) → control hiện có → gap.
3. Output: bảng risk + ưu tiên xử lý, không phải văn miêu.

### Trước khi cài skill/plugin/MCP/hook bất kỳ
Chạy `skill-audit.sh` + `hook-audit.sh` + `mcp-audit.sh` trên thư mục đó.
Kết quả BLOCK → từ chối cài, báo user. WARN → đọc kỹ toàn bộ trước khi approve.

## Nguyên tắc khi báo cáo

- Mọi phát hiện phải có **bằng chứng** (file:dòng hoặc output script).
- Phân biệt rõ: **lỗi thật** vs **nghi ngờ** vs **không áp dụng**.
- Với crypto cổ điển (RSA/ECDH/Ed25519): luôn ghi chú bối cảnh PQC hậu 12/2026
  nhưng không báo động giả — đánh giá theo dữ liệu project bảo vệ.
- Kết thúc mọi audit bằng phần "Giới hạn": scanner không thay thế pentest,
  review thủ công vẫn cần cho phần logic nghiệp vụ.
