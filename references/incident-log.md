# Incident Log — knowledge base "bài học"

> Mỗi lần suýt bị tấn công / phát hiện kỹ thuật injection mới → ghi 1 entry.
> Định kỳ rà soát → pattern mới được promote thành rule trong `rules/` hoặc
> `references/injection-patterns.md` → `tools/sync.sh` → mọi project cập nhật.

## Format entry

```
### YYYY-MM-DD — <tên ngắn>
- **Nguồn:** <ai phát hiện / tool nào flag / link nghiên cứu>
- **Kỹ thuật:** <mô tả attack>
- **Phát hiện bởi:** <script/rule nào — hoặc "thủ công">
- **Kết quả:** <đã chặn / suýt bị / thiệt hại>
- **Bài học → action:** <rule/pattern mới cần thêm, file nào sửa>
- **Trạng thái:** open | promoted-to-rule | wontfix
```

## Entries

### 2026-12-04 — baseline
- Khởi tạo knowledge base cùng repo. Chưa có incident thật.
- Nguồn pattern hiện có: PLAN.md mục 1.3 (9+ vụ tấn công 2025–2026 đã nghiên cứu).
