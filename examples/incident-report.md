# Mẫu báo cáo sự cố bảo mật (khi nghi bị tấn công)

```markdown
# Sự cố bảo mật — <project> — <timestamp>

## Phát hiện
- <Ai/cái gì phát hiện: user, script, CI, agent?>
- <Dấu hiệu: file nào, hành vi nào, output nào?>

## Phân tích
- File nghi vấn: <list file:dòng>
- Dấu hiệu injection: <kết quả injection-scan>
- Hành động agent đã làm (nếu có): <list — quan trọng để đánh giá thiệt hại>
- Hành động agent KHÔNG làm được (guardrail chặn): <list>

## Đánh giá mức độ
- 🔴 Critical: secret đã lộ / data đã exfil / backdoor đã cài
- 🟡 High: injection thành công một phần, chưa exfil
- 🟢 Low: phát hiện sớm, chưa có hậu quả

## Hành động ngay
1. <Cô lập: revert file độc, revoke token nếu lộ, rotate secret>
2. <Chạy repo-scan.sh toàn bộ project>
3. <Kiểm tra git log/history xem có gì bị commit không>
4. <Báo user/người liên quan>

## Phòng ngừa
- <Rule mới cần thêm vào AGENTS.md/rules/>
- <Cập nhật injection-patterns.md nếu là kỹ thuật mới>
- <Đề xuất hook enforce nếu detection không đủ>

## Bằng chứng
- <Output script, screenshot, log — đính kèm>
```
