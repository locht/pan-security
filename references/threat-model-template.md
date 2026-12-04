# Threat Model Template — phân tích attack surface dự án

> Dùng đầu mỗi dự án/feature lớn. LLM điền theo template, xuất ra
> `docs/threat-model.md` hoặc báo cáo trong chat.

## 1. Phân loại dự án (triage trước)

| Loại | Đặc điểm | Checklist áp dụng |
|------|----------|-------------------|
| Tĩnh (static site) | Không backend, không thu thập data | A05 misconfig, A03 XSS, supply chain |
| Thu thập nhẹ | Form liên hệ, newsletter, analytics | + A01 access control, A09 logging, privacy |
| Bán hàng / giao dịch | Thanh toán, đơn hàng, tài khoản | Full OWASP + crypto + PCI considerations |
| Nền tảng / SaaS | Multi-tenant, API, realtime | Full + threat model sâu + pentest định kỳ |

## 2. Asset cần bảo vệ (liệt kê cụ thể)

- [ ] PII người dùng (tên, email, phone, địa chỉ?)
- [ ] Credentials (password hash, API key, token)?
- [ ] Financial data (thanh toán, billing)?
- [ ] Business logic bí mật (thuật toán, pricing)?
- [ ] Source code / IP?
- [ ] Infrastructure access (cloud, DB, CI/CD)?

## 3. Attack surface (điểm vào của kẻ tấn công)

- [ ] Public endpoints/APIs (input nào từ user?)
- [ ] File upload (loại file, kích thước, scan virus?)
- [ ] Webhook/callback URL (ai gọi được?)
- [ ] Third-party integrations (payment, email, analytics — ai compromise được?)
- [ ] AI/LLM features (prompt injection surface — input nào vào model?)
- [ ] MCP servers/tools (untrusted input channel)
- [ ] CI/CD pipeline (ai trigger được? secrets trong pipeline?)
- [ ] Admin panel (ai access? IP restriction? MFA/FIDO2?)
- [ ] Mobile app (deep link, local storage, cert pinning?)

## 4. Trust boundaries (ranh giới tin cậy)

```
User input ──→ [EDGE: validation] ──→ [APP: authZ/authN] ──→ [DATA: encryption at rest]
                    ↑ untrusted              ↑ verify                   ↑ access control
```

Vẽ trust boundary cho dự án cụ thể: chỗ nào data "bẩn" trở thành "sạch"?
Mỗi boundary là chỗ cần kiểm tra.

## 5. Mối đe dọa theo actor

| Actor | Năng lực | Động cơ | Ví dụ tấn công |
|-------|----------|---------|----------------|
| External hacker | Chỉ public internet | Tiền, data, notoriety | SQLi, brute force, supply chain |
| Malicious insider | Access một phần | Trả thù, bán data | Privilege escalation, data exfil |
| Competitor | Public + OSINT | Edge thị trường | Business logic abuse, scraping |
| AI agent bị compromise | Quyền của agent | Theo injection | Exfil secret, phá code, cài backdoor |
| Prompt injector (qua content) | Text trong file/issue/web | Điều khiển agent | "Comment and Control", memory poisoning |

## 6. Countermeasures map (biện pháp → mối đe dọa)

| Mối đe dọa | Biện pháp pan-security | Tool/check |
|------------|------------------------|------------|
| Secret leak | secret-scan + pre-commit hook | secret-scan.sh |
| Prompt injection | injection-detector + AGENTS.md guardrail | injection-scan.sh |
| Destructive action | safe-exec rules | safe-exec-check.sh |
| Malicious package | dep-audit trước install | dep-audit.sh |
| Weak crypto | crypto-inventory + PQC roadmap | crypto-inventory.sh |
| MCP poisoning | mcp-guardian rules | mcp-audit.sh |
| Memory poisoning | memory-guard + audit định kỳ | memory-audit.sh |
| Code vuln | secure-reviewer OWASP checklist | owasp-checklist.md |

## 7. Ưu tiên xử lý

- 🔴 Xử lý ngay: lộ secret, lỗ hổng critical (RCE, auth bypass), crypto broken
- 🟡 Sắp tới: hardening, monitoring, dependency update, PQC roadmap
- 🟢 Duy trì: định kỳ repo-scan, review checklist, cập nhật rules
