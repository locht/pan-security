# Adapters — tích hợp & hook enforce cho từng tool

Mô hình file+script (Phase 1-2) là "lời khuyên" cho agent. Để **chặn cứng**
hành động nguy hiểm cần hook/policy ở execution boundary của từng tool.

## claude-code/settings-hooks.json
PreToolUse hook chạy `safe-exec-check.sh` trước mọi Bash tool call.
Exit code 2 = chặn tool call. Copy vào `.claude/settings.json` của project.

## codex/
Codex đọc `AGENTS.md` native — không cần file riêng. Enforcement cứng nằm ở:
- sandbox flags (`--sandbox`, approval policy) khi chạy codex CLI
- AGENTS.md rules (đã sync) cho phần "lời khuyên"

## pan/ (pan-work)
PAN là agent desktop tự xây — integration sâu hơn file-sync:
- **Skills**: nạp `.pan-security/` như skill pack qua conversation
  capabilities → Wharf BE (`skills` field trong inference payload).
- **Rules**: AGENTS.md project context (agent đọc khi làm việc trong repo).
- **Enforcement thật**: hard guardrail phải nằm ở BE tool-execution boundary
  (nơi tool_call được admit/chạy), không phải prompt. Xem đánh giá trong
  `PLAN.md` — pan-security scripts có thể được BE gọi deterministic trước
  khi admit tool call (safe-exec, secret-scan trên file write, injection-scan
  trên untrusted content vào context).

## Lưu ý
Hook/policy coverage khác nhau giữa các tool — kiểm tra docs từng tool trước
khi dựa vào hook làm lớp chặn chính. File-only plugin không cưỡng chế được
hành động; guardrail trong AGENTS.md là lớp "lời khuyên", hook/policy mới là
lớp chặn.
