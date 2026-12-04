# PAN adapter (pan-work)

PAN là agent desktop nội bộ — tích hợp pan-security theo 3 lớp:

## 1. Skill pack (đã có sẵn qua sync.sh)

`tools/sync.sh` sinh `.pan-security/` self-contained:
`AGENTS.md` + `SKILL.md` + `scripts/` + `references/`.

PAN nạp skill qua conversation capabilities (`skills` field sync tới BE).
Khi BE hỗ trợ custom skill pack: đăng ký `.pan-security/SKILL.md` làm 1 skill,
scripts đi kèm làm deterministic tools.

## 2. Rules layer

AGENTS.md của project được agent đọc khi làm việc trong repo — guardrail
"lời khuyên" (10 nguyên tắc bất biến) áp dụng ngay khi cài.

## 3. Enforcement layer (mục tiêu Phase 3)

Đây là điểm khác biệt lớn nhất so với tool file-based: PAN có **thật sự
execution boundary** — tool_call đi qua BE admission trước khi chạy.

Điểm tích hợp đề xuất (theo thứ tự ưu tiên):

| Lớp | Vị trí | pan-security đóng vai trò |
|-----|--------|---------------------------|
| Tool-call admission | BE nơi duyệt `agent.tool_call` | gọi `safe-exec-check` logic (port sang TS/Python) trước khi admit lệnh shell |
| File-write guard | trước khi ghi file | `secret-scan` trên content sắp ghi → chặn commit secret |
| Untrusted content | trước khi đưa file/issue/tool-output vào context | `injection-scan` → gắn cờ "untrusted" cho LLM |
| Approval UX | `agent.approval_request` event | hiển thị risk badge từ scanner output cạnh nút Approve |
| Periodic audit | scheduled/background | `repo-scan` định kỳ → incident-log |

Nguyên tắc: scanner deterministic chạy ở BE/main process (không qua LLM),
LLM chỉ nhận verdict + evidence. Khớp rule PAN: "skills/agents là công cụ gia
tốc, không được kìm hãm LLM" — pan-security cung cấp *signals*, policy/quyết
định cuối vẫn ở host runtime.
