# Codex adapter

Codex (OpenAI) đọc `AGENTS.md` ở root repo **native** — không cần file config
riêng. `tools/sync.sh` đã xử lý:

- Repo chưa có `AGENTS.md` → sync tạo mới từ pan-security AGENTS.md.
- Repo đã có `AGENTS.md` → KHÔNG ghi đè; merge thủ công từ
  `.pan-security/AGENTS.md` (bản copy luôn được sync sẵn).

## Enforcement cứng (ngoài file rules)

Phần "lời khuyên" do AGENTS.md đảm nhiệm. Chặn cứng khi chạy codex CLI:

```bash
codex --sandbox workspace-write        # giới hạn FS writes trong workspace
codex --ask-for-approval on-request   # hoặc stricter: untrusted/on-failure
```

Kết hợp `safe-exec-check.sh` thủ công trước khi approve lệnh nguy hiểm,
hoặc port pattern vào approval hook nếu Codex hỗ trợ trên phiên bản đang dùng.
