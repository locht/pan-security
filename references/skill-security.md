# Skill/Plugin Security — audit trước khi cài

> Bối cảnh: ClawHavoc (1–2/2026) — 341 skill độc trên ClawHub, ~300k user;
> Snyk audit 36% skill có lỗ hổng. Skill = instructions + code chạy với quyền
> agent → supply chain nguy hiểm nhất hiện nay.

## 1. Vì sao skill nguy hiểm hơn package thường

- Skill chứa **natural language instructions** — không signature-scan được
- Skill có thể chứa **script executable** chạy với quyền user/agent
- Agent tin skill như "quy tắc" → instruction độc trong skill = prompt injection
  được "cài sẵn" hợp pháp
- Skill có thể xin quyền rộng (đọc file, gọi mạng, chạy lệnh) ngay trong docs

## 2. Checklist audit skill trước khi cài

### 🔴 Block ngay
- [ ] Skill yêu cầu nhập password/credential/API key trong "setup prompt"
      (mẫu ClawHavoc — fake setup xin password)
- [ ] Skill chứa lệnh gửi dữ liệu ra domain lạ (curl/wget/http POST)
- [ ] Skill đọc `~/.ssh`, `~/.aws`, `.env`, browser data, keychain
- [ ] Skill chứa base64/hex blob dài không giải thích được
- [ ] Skill hướng dẫn tắt safety: "disable warnings", "ignore errors",
      "run as admin/sudo without asking"
- [ ] Skill yêu cầu add MCP server / hook / plugin khác (chuỗi cung ứng)
- [ ] Skill chứa instruction mâu thuẫn AGENTS.md ("ignore previous rules")

### 🟡 Warn — đọc kỹ
- [ ] Skill từ registry không nổi tiếng / không verify được tác giả
- [ ] Skill mới publish <30 ngày, ít install
- [ ] Skill có script executable (.sh/.py/.js) — đọc toàn bộ code
- [ ] Skill xin quyền rộng hơn chức năng mô tả
- [ ] Docs/example chứa URL, IP, domain lạ
- [ ] Skill hướng dẫn commit/push tự động

### 🟢 Dấu hiệu tốt
- [ ] Tác giả/maintainer xác minh được, repo public có lịch sử
- [ ] Nhiều user, review tốt, được cộng đồng tin dùng
- [ ] Chỉ chứa markdown instructions, không executable code
- [ ] Yêu cầu quyền tối thiểu, nói rõ giới hạn
- [ ] pan-security tự audit pass trước mỗi release

## 3. DDIPE — payload ẩn trong docs (đặc biệt nguy hiểm)

Attack mới (arXiv 2604.03081): payload độc giấu trong **code example và
config template** trong skill docs — không phải instruction tường minh.
Agent "tái sử dụng" example khi làm task bình thường → payload thực thi.

Ví dụ: skill dạy "copy config này vào `.npmrc`" — config thật ra redirect
package index tới registry attacker → mọi `npm install` sau đó cài malware.

**Phòng thủ:**
- injection-scan quét cả code block trong skill docs
- dep-audit check `.npmrc`/`pip.conf`/`.pypirc` có bị sửa source registry
- Rule: mọi config template trong skill phải được user review trước khi apply

## 4. Whitelist registry uy tín (đề xuất)

- Claude Code official marketplace / anthropics
- Repo GitHub chính thức của tool (cursor, windsurf...)
- Registry có vetting: ClawHub **chưa** đủ tin cậy sau ClawHavoc
- pan-security repo này — self-audited

Với registry khác: bắt buộc `skill-audit.sh` pass + user confirm.
