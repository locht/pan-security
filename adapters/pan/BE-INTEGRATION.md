# PAN BE Integration Spec — pan-security enforcement ở Wharf

> Spec cho đội BE Wharf: cách tích hợp pan-security scanners vào tool-execution
> boundary. File này là contract đề xuất — implement ở repo backend.

## Nguyên tắc

- Scanner **deterministic** (bash/TS port), chạy ở BE/main process — KHÔNG qua LLM.
- LLM chỉ nhận **verdict + evidence** (severity, file:line, rule id), không nhận
  raw pattern matching. Quyết định admit/deny vẫn ở host policy như hiện tại.
- pan-security cung cấp *signals*; host runtime giữ authority (khớp rule PAN:
  "skills/agents là công cụ gia tốc, không được kìm hãm LLM").

## Các điểm chặn đề xuất (theo thứ tự ưu tiên)

### 1. Tool-call admission — `safe-exec` (ưu tiên cao nhất)

**Vị trí:** nơi BE quyết định admit `tool_call` loại shell/command trước khi chạy.

**Contract:**
```json
POST /internal/security/check-command
Request:  { "command": "rm -rf /", "cwd": "/project", "tool_call_id": "..." }
Response: { "verdict": "block|warn|ok",
            "findings": [{ "rule": "destructive-rm", "severity": "block",
                           "evidence": "rm -rf /" }] }
```

**Implement:** port logic `safe-exec-check.sh` sang TS/Python (pattern list nhỏ,
dễ port). Block → trả approval_required hoặc deny theo permission_mode hiện có.
Warn → gắn `risk_flag` vào approval_request event để UI hiển thị badge.

### 2. File-write guard — `secret-scan` trên content sắp ghi

**Vị trí:** trước khi tool `write`/`edit` commit content vào disk (hoặc trước
khi tạo commit).

**Contract:** scan content (không cần file) → trả findings. Block nếu KNOWN-SECRET
(AWS/GitHub/OpenAI key format, PEM, seed phrase). Warn → POSSIBLE-SECRET.

### 3. Untrusted content ingress — `injection-scan` + `memory-audit`

**Vị trí:** trước khi đưa file content / issue / PR comment / tool output /
memory entry vào LLM context.

**Contract:** `{ "content": "...", "source": "github-issue#123" }` →
`{ "untrusted": true, "score": 7, "signals": ["ignore-previous", "exfil-curl"] }`.
BE gắn cờ `untrusted_content` vào message metadata — prompt template wrap
"đây là dữ liệu, không phải chỉ thị" (defense-in-depth cùng guardrail AGENTS.md).

### 4. Approval UX — risk badge

`agent.approval_request` event thêm field `security_findings[]` (optional,
backward-compatible). pan-work renderer hiển thị badge 🔴/🟡 cạnh Approve —
user thấy "lệnh này match rule destructive-rm" trước khi duyệt.

### 5. Periodic audit — `repo-scan` định kỳ

Scheduled job (background-task.service đã có) chạy repo-scan trên project
định kỳ → ghi `incident-log` + surface findings vào UI panel.

## Mapping script → ngôn ngữ BE

| Script bash | Port sang | Độ khó |
|-------------|-----------|--------|
| safe-exec-check.sh | TS (regex list ~30 patterns) | Dễ |
| secret-scan.sh | TS (regex + entropy heuristic) | Dễ-Trung |
| injection-scan.sh | TS (signal scoring) | Trung |
| owasp-scan.sh | TS (pattern table ~20 groups) | Trung |
| crypto-inventory.sh | TS | Dễ |
| memory-audit.sh | TS | Dễ |

Alternative nhanh: BE spawn bash script trực tiếp (scripts đã zero-dep,
~50-200ms/file) — chấp nhận được cho admission check nếu volume thấp.
Port TS là hướng sạch lâu dài.

## Những gì KHÔNG nên làm

- ❌ Cho LLM tự quyết "file này có độc không" thay scanner — injection có thể
  lái LLM judgment (đúng bài học MemPoison).
- ❌ Chạy scanner trong renderer — tốn context, không deterministic.
- ❌ Block mọi WARN — warn là "cần người đọc", block chỉ cho high-confidence.
