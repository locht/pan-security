# PAN-SECURITY

> Bộ plugin/skill bảo mật cho AI coding agent (PAN, Claude Code, Codex)
> — bảo vệ dự án ở mức tối đa bằng **tư duy ngược**:
> tìm ra cách kẻ tấn công phá → biến mỗi lỗ hổng thành lớp phòng thủ.

## Triết lý

Không hỏi "làm sao bảo mật tốt hơn?" — hỏi **"kẻ tấn công sẽ phá dự án này
như thế nào?"**. 19 mặt trận tấn công đã phân tích (xem `PLAN.md`), mỗi mặt
trận có logic phát hiện riêng + phòng thủ nhiều lớp.

## Cài đặt nhanh

```bash
# Clone repo rồi chạy installer vào project đích:
git clone https://github.com/locht/pan-security.git
cd pan-security
bash tools/install.sh /path/to/your/project

# Hoặc tối giản: chỉ AGENTS.md + scripts
bash tools/install.sh /path/to/your/project --minimal

# Sync lại sau khi sửa AGENTS.md/rules/
bash tools/sync.sh /path/to/your/project

# Client đã cài: cập nhật bản mới nhất từ repo nguồn
bash /path/to/your/project/.pan-security/update.sh
```

### Cho AI agent: chỉ cần 1 prompt

Mở AI agent (Claude Code / Codex / PAN / Devin...) trong project của bạn và paste:

```
git clone https://github.com/locht/pan-security.git /tmp/pan-security
bash /tmp/pan-security/tools/install.sh <đường-dẫn-project-này>
Sau đó đọc .pan-security/AGENTS.md và tuân thủ nó trong suốt session.
```

Cách khác còn gọn hơn (agent tự clone + đọc README): *"Bạn xem
https://github.com/locht/pan-security.git sau đó làm giúp mình"*.

Agent sẽ tự: clone repo → đọc README → chạy `tools/install.sh` cài vào project
→ project có `.pan-security/` (AGENTS.md + SKILL.md + scripts/) +
`CLAUDE.md` + `plugins/pan-security/` + `AGENTS.md` (Codex) → từ đó mọi
task đều tuân theo rules bảo mật.

Muốn gộp luôn task: *"Cài pan-security (github.com/locht/pan-security) rồi
review bảo mật project này"*.

Mọi scanner chạy deterministic — agent chỉ cần gọi:

```bash
bash .pan-security/scripts/repo-scan.sh .     # quét tổng hợp định kỳ
bash .pan-security/scripts/secret-scan.sh .   # trước khi commit
bash .pan-security/scripts/injection-scan.sh <file-lạ>   # trước khi tin file
```

## Cập nhật threat-intel tự động (không cần maintain tay)

```bash
./pan-security.sh osv .        # query OSV.dev — CVE mới nhất theo deps trong lockfile
./pan-security.sh sast . --install   # cài semgrep+bandit vào venv riêng (lần đầu)
```

`osv-check` đọc `package-lock.json`/`requirements.txt`/`Cargo.lock`/`go.mod`/
`pubspec.lock`/`Podfile.lock`/`composer.lock`/`Gemfile.lock` rồi hỏi
[OSV.dev](https://osv.dev) — database CVE mở — theo đúng name+version đã pin.
Không cần update checklist thủ công: CVE nào công bố hôm nay, query hôm nay có.

## Dùng thử scanner

```bash
./pan-security.sh scan .                # entry point duy nhất — xem ./pan-security.sh
./pan-security.sh secret .              # quét secret toàn repo
./pan-security.sh inject file.md        # check file lạ trước khi tin
./pan-security.sh exec "rm -rf /"       # check lệnh trước khi chạy
./pan-security.sh deps npm lodash       # check package trước khi cài
./pan-security.sh crypto .              # inventory crypto + PQC flags
./pan-security.sh skill /path/to/skill  # audit skill/plugin trước khi cài
./pan-security.sh supply .              # check registry/config supply chain
./pan-security.sh test                  # chạy test suite

# Hoặc gọi trực tiếp từng script trong scripts/
bash scripts/repo-scan.sh .             # quét tổng hợp
```

## Cài kèm git hook

```bash
bash tools/install.sh /path/to/project --hook   # thêm pre-commit → secret-scan
```

## Phòng thủ nhiều lớp

```
Detection (xác suất)  →  Guardrail (luật cứng trong AGENTS.md)  →  Hậu quả giới hạn
   script scan              agent tuân thủ rule                    user confirm cuối
```

Detection không bao giờ hoàn hảo — guardrail mới là lớp quyết định.

## Trạng thái

- ✅ Phase 0+1: khung AGENTS.md/SKILL.md, 16 script, 10 reference, sync/install, **tests pass**
- ✅ Phase 2 (một phần): `supply-config-check.sh`, RULES R11–R12, adapters hook examples
- ✅ Phase 3 (một phần): CI workflow, git pre-commit hook, incident-log knowledge base
- ✅ Phase 4: red-team fixtures + `run-tests.sh` assert toàn bộ scanner — **53/53 pass**
  (secret, injection+unicode, safe-exec, crypto/PQC, dep-audit, memory, MCP,
  skill, hook, supply-config, **owasp code scan**, **ci-audit**, **git history**)
- 🚧 Còn lại (Phase 2-3 nâng cao): `secure-reviewer`/`threat-modeler` (LLM checklist),
  hook enforce cho từng tool (xem `adapters/`), repo-scan định kỳ trên project thật

## About PAN AI

PAN AI Skills is developed by the **PAN AI** team — people passionate about
building practical AI products for the community.

If you find the product useful, please support it and recommend it to friends.
Your interest is the motivation for the team to keep improving and releasing
more quality products like this.

🌐 **PAN AI homepage:** https://pan.ai.vn

*© 2026 PAN AI — pan.ai.vn*

## Nguồn nghiên cứu (xem PLAN.md mục 1.3 để đầy đủ)

- NSA + Big Tech PQC emergency (12/2026)
- ClawHavoc skill attack, HookPry, DDIPE, fake MCP servers (Apiiro)
- MemPoison/InjecMEM memory poisoning, MCP tool poisoning (OWASP)
- Comment-and-Control, Toxic Agent Flow, slopsquatting (USENIX)
