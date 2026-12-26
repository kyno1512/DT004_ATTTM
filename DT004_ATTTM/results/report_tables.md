# BÁO CÁO KẾT QUẢ THỰC NGHIỆM ĐỒ ÁN DT004 (CUỐI KỲ)
*Cấu hình thực nghiệm:* 3 nguồn dữ liệu chuẩn công khai độc lập × **3 seed** `[7, 123, 2024]` × **5 bộ phát hiện** (45 lượt chạy có kiểm soát).

---

## 1. BẢNG ĐỐI SÁNH BASELINE & ABLATION STUDY (TẬP CHUẨN NIST ACVP — 10.000 LOG)

| Bộ phát hiện | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) | False Alarm (%) | Tốc độ (log/s) | RAM đỉnh (KB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1. Baseline (Linear List O(N)) | 98.49 ± 0.10 | 100.00 ± 0.00 | 50.88 ± 2.59 | 67.42 ± 2.27 | 0.000 ± 0.000 | 8,148.8 | 695.2 |
| 2. Raw Hash Set *(Ablation: bỏ chuẩn hóa)* | 98.49 ± 0.10 | 100.00 ± 0.00 | 50.88 ± 2.59 | 67.42 ± 2.27 | 0.000 ± 0.000 | 1,368,682.1 | 1,210.1 |
| 3. Nonce-Only Set *(Ablation: bỏ key_id)* | 98.03 ± 0.07 | 60.95 ± 1.13 | 100.00 ± 0.00 | 75.74 ± 0.88 | 2.036 ± 0.072 | 1,396,092.8 | 1,225.6 |
| 4. SQLite Indexed Query *(Đối chứng CSDL)* | 100.00 ± 0.00 | 100.00 ± 0.00 | 100.00 ± 0.00 | 100.00 ± 0.00 | 0.000 ± 0.000 | 284,402.8 | 101.1 |
| **5. Proposed (Hash Set O(1) + Chuẩn hóa)** | 100.00 ± 0.00 | 100.00 ± 0.00 | 100.00 ± 0.00 | 100.00 ± 0.00 | 0.000 ± 0.000 | 638,249.5 | 2,383.7 |

---

## 2. KIỂM CHỨNG TỔNG QUÁT HÓA TRÊN 3 TẬP DỮ LIỆU THẬT ĐỘC LẬP (PROPOSED VS BASELINE)

| Tập dữ liệu chuẩn công khai | Quy mô / Seed | Baseline Recall (%) | Nonce-Only FPR (%) | **Proposed Recall (%)** | **Proposed FPR (%)** | **Proposed Tốc độ (log/s)** | Hệ số tăng tốc |
|---|---:|---:|---:|---:|---:|---:|---:|
| Tập 1: NIST ACVP-AES-GCM-1.0 | 10.000 log | 50.9% | 2.036% | **100.0%** | **0.000%** | **638,249.5** | **78.3×** |
| Tập 2: Google Wycheproof (0.5% hiếm) | 10.000 log | 50.5% | 7.591% | **100.0%** | **0.000%** | **649,597.1** | **83.0×** |
| Tập 3: PyCA / NIST CAVS 14.0 (Đa định dạng) | 30.000 log | 50.5% | 33.337% | **100.0%** | **0.000%** | **381,832.7** | **174.4×** |

---

## 3. KIỂM ĐỊNH THỐNG KÊ GHÉP CẶP (MCNEMAR & BOOTSTRAP 95% CI — 2.000 LẦN, SEED 2024)

| Cặp so sánh (Proposed vs Đối chứng) | b (Proposed thắng) | c (Đối chứng thắng) | McNemar $p$-value | $\Delta$Recall (95% CI) | $\Delta$F1 (95% CI) | Kết luận thống kê |
|---|---:|---:|---:|---:|---:|---|
| Proposed vs 1. Baseline (Linear) | 162 | 0 | < 0.0001 | +51.63% [46.28, 57.14] | +34.85% [30.11, 40.00] | **Vượt trội có ý nghĩa ($p < 0.001$)** |
| Proposed vs 2. Raw Hash Set | 162 | 0 | < 0.0001 | +51.63% [46.28, 57.14] | +34.85% [30.11, 40.00] | **Vượt trội có ý nghĩa ($p < 0.001$)** |
| Proposed vs 3. Nonce-Only Set | 198 | 0 | < 0.0001 | +0.00% [0.00, 0.00] | +23.99% [20.96, 27.34] | **Vượt trội có ý nghĩa ($p < 0.001$)** |
| Proposed vs 4. SQLite Index | 0 | 0 | 1.0000 (Tương đương về dự đoán) | +0.00% [0.00, 0.00] | +0.00% [0.00, 0.00] | Tương đương độ chính xác (hơn tốc độ) |

---

## 4. ĐỐI CHIẾU MINH BẠCH VỚI BÀI BÁO NỀN (HALPIN 2025 — OXFORD)

> **Lưu ý trung thực học thuật:** Bài báo nền của Harry Halpin (*The adversary: the philosophy of cryptography*, Journal of Cybersecurity 2025, DOI `10.1093/cybsec/tyaf006`) là nghiên cứu **lý thuyết triết học định tính, không có mô hình thực nghiệm và không có số liệu**. Mọi chỉ số định lượng dưới đây đều ghi rõ **Không được báo cáo trong bài**; đồ án DT004 đóng góp bằng cách thực nghiệm hóa và kiểm chứng định lượng 5 luận điểm của tác giả.

| Metric thực nghiệm (DT004) | Kết quả Proposed (Tập chuẩn NIST) | Trong bài Halpin (2025) | Liên hệ luận điểm lý thuyết |
|---|---:|---|---|
| **Recall** | **100.0%** *(Baseline: 50.9%)* | Không được báo cáo | Kiểm chứng định lý Shannon & đề xuất ghi log khóa (tr. 4, 11) |
| **Khắc phục lỗi định dạng** | Hơn Baseline **+49.1%** ($p < 0.0001$) | Không được báo cáo | Kiểm chứng lỗi khâu triển khai phần mềm như CRIME/BREACH (tr. 9–10) |
| **False Alarm Rate** | **0.000%** *(Nonce-Only: >2%)* | Không được báo cáo | Tránh cảnh báo sai ca `hard_negative` trong vận hành quy mô lớn (tr. 4) |
| **Tốc độ xử lý** | **638,249.5 log/s** *(nhanh gấp 78.3×)* | Không được báo cáo | Tôi luyện lý thuyết bằng thực nghiệm đo lường thực tế (tr. 13) |
| **RAM đỉnh** | **2,383.7 KB** | Không được báo cáo | Kiểm soát chi phí tài nguyên triển khai thực tế |
