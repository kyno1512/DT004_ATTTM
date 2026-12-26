# DT004 – Phát hiện tái sử dụng Nonce trong AES-GCM bằng phân tích nhật ký

## Giới thiệu
Đồ án môn **An toàn và Bảo mật Hệ thống Thông tin** (Ngô Thành Hữu – MSSV: `1150070015`, lớp `11_ĐH_TMĐT`, Trường Đại học Tài nguyên và Môi trường TP.HCM).

Đề tài xây dựng hệ thống phân tích nhật ký để phát hiện lỗi tái sử dụng cặp `(key_id, nonce)` trong AES-GCM mà không ghi khóa bí mật ra log, đồng thời đối sánh 5 bộ phát hiện (`Baseline`, `RawHashSet`, `NonceOnlySet`, `SQLiteIndex`, `Proposed`) qua kiểm định McNemar và Bootstrap 95% CI.

## Dữ liệu thực nghiệm
- **NIST ACVP-AES-GCM-1.0:** 60 vector chuẩn, sinh 10.000 log/seed (3% lặp Nonce, 2% `hard_negative`).
- **Google Project Wycheproof:** 232 vector sạch (lọc từ 316 vector gốc), sinh 10.000 log/seed (0,5% lặp hiếm, 5% `hard_negative`).
- **PyCA / NIST CAVS 14.0:** 7.875 vector AES-256-GCM, sinh 30.000 log/seed (2% lặp, 6 biến thể định dạng hex).
- Chạy tái lập trên 3 hạt giống cố định `[7, 123, 2024]` (tổng 45 lượt chạy).

## Cấu trúc thư mục
- `configs/`: Cấu hình thực nghiệm và 3 hạt giống (`config.yaml`).
- `data/`: Dữ liệu gốc (`data/raw/`), mã băm toàn vẹn (`manifest.json`), 9 tệp log CSV và CSDL SQLite (`data/processed/logs.db`).
- `src/`: Mã nguồn Python lõi (`data_loader.py`, `database.py`, `detectors.py`, `evaluator.py`, `aes_gcm_gk.py`).
- `tests/`: 3 tệp kiểm thử tự động `pytest` (22/22 test `PASSED`).
- `results/`: Thống kê EDA, 5 biểu đồ 300 DPI, 45 lượt chạy thô, kết quả McNemar/CI và 314 cảnh báo SIEM JSON.
- `docs/`: Phiếu tái lập, khảo sát 13 tài liệu DOI, Threat Model và thư mục sơ đồ/hình minh họa (`docs/diagrams/`).

## Hướng dẫn chạy
Cài đặt thư viện:

```bash
pip install -r requirements.txt
```

Chạy trọn gói toàn bộ quy trình (Bước 1 → Bước 3 và kiểm thử):

```bash
python run_all.py
```

Hoặc chạy từng bước riêng lẻ:

```bash
python step1_data_prep.py
python step2_detectors.py
python step3_evaluate.py
```

Chạy chương trình minh họa trực tiếp (kiểm chuẩn NIST/Wycheproof, `InvalidTag`, demo XOR) và kiểm thử tự động:

```bash
python app_demo_ck.py
pytest -v
```

## Bài báo tham chiếu
Halpin, H. (2025). *The adversary: the philosophy of cryptography*. Journal of Cybersecurity, 11(1), tyaf006.

https://doi.org/10.1093/cybsec/tyaf006
