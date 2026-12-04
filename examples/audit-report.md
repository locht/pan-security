# Mẫu báo cáo audit bảo mật

> Dùng khi pan-security hoàn tất một lần quét/review. Nguyên tắc: mọi phát
> hiện có bằng chứng file:dòng, phân loại rõ, không khẳng định quá mức.

```markdown
# Báo cáo bảo mật — <tên project> — <ngày>

## Tóm tắt
- Phạm vi: <thư mục/file đã quét>
- Công cụ: pan-security <version> (secret-scan, injection-scan, crypto-inventory...)
- Kết quả: 🔴 X critical | 🟡 Y warning | 🟢 Z ok | ⚪ N/A

## Phát hiện

### 🔴 Cần xử lý ngay
| # | File:Dòng | Loại | Mô tả | Cách sửa |
|---|-----------|------|-------|----------|
| 1 | src/config.js:42 | SECRET | AWS key hardcode `AKIA...` | Chuyển vào env var, rotate key ngay |

### 🟡 Nên cải thiện
| # | File:Dòng | Loại | Mô tả | Cách sửa |
|---|-----------|------|-------|----------|
| 2 | src/auth.js:88 | CRYPTO | RSA-1024 — dưới mức khuyến nghị | Tăng 2048+; lên PQC roadmap |

### 🟢 Đạt yêu cầu
- <mục kiểm tra đã pass>

### ⚪ Không áp dụng
- <mục không liên quan loại hình project>

## Crypto & PQC (nếu có crypto-inventory)
- Thuật toán đang dùng: <list>
- PQC candidate: <list classical ECC/RSA>
- Đề xuất: <hybrid TLS / ML-KEM migration...>

## Giới hạn
- Scanner không phát hiện được: logic nghiệp vụ phức tạp, 0-day, lỗ hổng
  phụ thuộc runtime/context.
- Khuyến nghị: pentest định kỳ cho dự án production, đặc biệt phần thanh toán
  và auth.
- Báo cáo này KHÔNG thay thế tư vấn bảo mật chuyên nghiệp.
```
