# PHIẾU TÁI LẬP BÀI BÁO NỀN – ĐỒ ÁN DT004

> **Bài báo gốc:** Halpin, H. (2025). *The adversary: the philosophy of cryptography*. Journal of Cybersecurity, 11(1), tyaf006.  
> **DOI:** [10.1093/cybsec/tyaf006](https://doi.org/10.1093/cybsec/tyaf006) – Nhà xuất bản: Oxford University Press.  
> **Loại bài báo:** Nghiên cứu lý thuyết triết học định tính (không có dữ liệu và số liệu thực nghiệm).

---

## 1. PHIẾU TÁI LẬP (REPLICATION FORM)

| Hạng mục | Trong bài báo gốc (Halpin 2025) | Cách xử lý trong Đồ án DT004 |
|---|---|---|
| **Bài toán** | Bản chất của "bí mật" và "đối thủ" trong mật mã học; phân tích lý do các mô hình hình thức toán học (Shannon, an toàn chứng minh được) thất bại trước đối thủ thực tế ngoài đời. | Hiện thực hóa thành bài toán kỹ thuật cụ thể: **Phát hiện tái sử dụng Nonce trong AES-GCM bằng phân tích nhật ký giao dịch** nhằm ngăn chặn lộ bản rõ và giả mạo Tag. |
| **Giả định** | - Đối thủ thực tế khai thác lỗi triển khai và con người chứ không tấn công vào toán học.<br>- Hệ mật an toàn trên lý thuyết có thể sụp đổ khi vật liệu mật mã bị dùng lại. | - Thuật toán AES-GCM an toàn khi mỗi nonce là duy nhất trên một khóa.<br>- Hệ thống sinh nonce có thể bị lỗi vận hành dẫn đến lặp nonce.<br>- Có nhật ký giám sát ghi nhận cặp định danh `(key_id, nonce)`. |
| **Pipeline** | **Không có pipeline** (Bài báo chỉ bàn luận lý thuyết khái niệm, không đề xuất hệ thống phần mềm). | Thiết kế pipeline 3 bước hoàn chỉnh:<br>Nạp vector NIST ACVP $\rightarrow$ Sinh log có nhãn ground-truth $\rightarrow$ Nạp SQLite $\rightarrow$ Detector (Baseline vs Proposed) $\rightarrow$ Cảnh báo SIEM $\rightarrow$ Đánh giá 6 metric & vẽ biểu đồ. |
| **Dữ liệu** | **Không có dataset số** (Chỉ dẫn chứng các sự kiện lịch sử: One-Time Pad Liên Xô, tài liệu Snowden, Dual_EC_DRBG). | Sử dụng tập vector kiểm thử chuẩn **NIST ACVP-AES-GCM-1.0** (60 vector mẫu) và sinh luồng $10.000$ bản ghi log thực nghiệm có gán nhãn cho đa seed (theo cấu hình `configs/config.yaml`). |
| **Metric** | **Không có metric định lượng** (Từ khóa *Precision, Recall, False Alarm, Speed* không xuất hiện). | Đánh giá qua bộ 6 chỉ số: **Precision, Recall, F1-Score, False Alarm Rate, Processing Rate (log/s) và RAM đỉnh (KB)** kèm thống kê trung bình (Mean) & độ lệch chuẩn (Std) qua đa seed. |
| **Kết quả mục tiêu** | **Không có số liệu** (Chỉ có các luận điểm và câu hỏi nghiên cứu mở ở phần Kết luận). | Chuyển hóa các luận điểm thành giả thuyết kiểm chứng định lượng: Proposed đạt Recall $100\%$, False Alarm $0\%$, nhanh hơn Baseline $\ge 50$ lần. |

> ⚠️ **Lưu ý trung thực học thuật:** Vì bài báo gốc là nghiên cứu lý thuyết định tính không có số liệu, Đồ án DT004 **không tự gán ghép số liệu cho tác giả**, mà đóng góp giá trị bằng cách **thực nghiệm hóa các luận điểm của tác giả** để kiểm chứng khoa học.

---

## 2. TRÍCH XUẤT 5 HẠN CHẾ & LUẬN ĐIỂM TỪ BÀI BÁO (THEO YÊU CẦU ĐỀ BÀI)

Dưới đây là 5 luận điểm / hạn chế cốt lõi được trích xuất trực tiếp từ bài báo `tyaf006.pdf`:

### 📌 Luận điểm 1: Lỗ hổng do lý thuyết toán học bỏ qua khâu triển khai phần mềm
* **Vị trí trong bài báo gốc tiếng Anh (tyaf006.pdf):** Trang 9–10 (dòng 1083–1091).
* **Vị trí trong bản dịch tiếng Việt (Ban_dich_2_cot_A4_chu_13_khong_bi_hep.pdf):** **Trang 21** (Cột trái, Ctrl+F: `CRIME` hoặc `BREACH`).
* **Nguyên văn tiếng Anh:**  
  > *"The root of the problem was that formal definitions that undergirded the entire field of provable security: the definitions were idealizations of reality, which failed to take into account important aspects of the implementation, and it was precisely the aspects left out of the idealization that were often crucial for a successful adversarial attack. For example... leading to real-world attacks like CRIME and BREACH on TLS."*
* **Bản dịch tiếng Việt trong PDF:**  
  *...điểm yếu của các thuật toán mã hóa khi xử lý độ dài thay đổi đã dẫn đến những cuộc tấn công thực tế như CRIME và BREACH đối với TLS...*
* **Ý nghĩa với Đồ án DT004:** Trong log thực tế, nonce bị ghi dưới nhiều định dạng hex khác nhau (`0xABC` vs `abc`). Nếu không chuẩn hóa khâu triển khai, bộ phát hiện Baseline bị mù và bỏ sót gần $50\%$ vi phạm.

---

### 📌 Luận điểm 2: Shannon chứng minh tái sử dụng khóa sẽ làm lộ bản rõ
* **Vị trí trong bài báo gốc tiếng Anh (tyaf006.pdf):** Trang 4 (dòng 379–381).
* **Vị trí trong bản dịch tiếng Việt (Ban_dich_2_cot_A4_chu_13_khong_bi_hep.pdf):** **Trang 9** (Cột trái, Ctrl+F: `Shannon còn chứng minh` hoặc `khóa này được tái sử dụng`).
* **Nguyên văn tiếng Anh:**  
  > *"To the eternal disappointment of any simple-minded approach to encryption, Shannon then proves that if this key is reused, the cryptanalyst can in theory break the encryption."*
* **Bản dịch tiếng Việt trong PDF:**  
  *Và để làm thất vọng mọi cách tiếp cận quá đơn giản đối với mã hóa, Shannon còn chứng minh rằng nếu khóa này được tái sử dụng, nhà phân tích mật mã về lý thuyết có thể phá được mã hóa.*
* **Ý nghĩa với Đồ án DT004:** Đây là cơ sở lý thuyết chứng minh việc tái sử dụng Nonce trên AES-GCM làm mất sạch tính bí mật (lộ $P_1 \oplus P_2$) và mất tính toàn vẹn (giả mạo GHASH tag).

---

### 📌 Luận điểm 3: Áp lực vận hành quy mô lớn dẫn đến vô tình dùng lại vật liệu mật mã
* **Vị trí trong bài báo gốc tiếng Anh (tyaf006.pdf):** Trang 4 (dòng 432–435).
* **Vị trí trong bản dịch tiếng Việt (Ban_dich_2_cot_A4_chu_13_khong_bi_hep.pdf):** **Trang 8** (Cột phải, Ctrl+F: `vô tình` hoặc `tình báo Mỹ`).
* **Nguyên văn tiếng Anh:**  
  > *"The sheer hassle of the amount of key material being produced led to accidental key reusage, which in turn enabled American intelligence to successfully decrypt messages."*
* **Bản dịch tiếng Việt trong PDF:**  
  *Sự phiền toái từ lượng lớn vật liệu khóa được tạo ra đã dẫn tới việc vô tình tái sử dụng khóa, từ đó cho phép tình báo Mỹ giải mã thành công các thông điệp (dự án Venona).*
* **Ý nghĩa với Đồ án DT004:** Trong các hệ thống lớn, lỗi reset bộ đếm nonce hoặc nhân bản máy ảo (VM snapshot/fork) là lỗi vận hành phổ biến, đòi hỏi phải có hệ thống giám sát độc lập.

---

### 📌 Luận điểm 4: Giải pháp ghi log vật liệu khóa để ngăn ngừa giả mạo
* **Vị trí trong bài báo gốc tiếng Anh (tyaf006.pdf):** Trang 11 (dòng 1288–1289).
* **Vị trí trong bản dịch tiếng Việt (Ban_dich_2_cot_A4_chu_13_khong_bi_hep.pdf):** **Trang 24** (Đầu trang 24, cột trái, Ctrl+F: `tài liệu khóa để ngăn chặn giả mạo`).
* **Nguyên văn tiếng Anh:**  
  > *"...as did the logging of key material to prevent forgeries (including for TLS)..."*
* **Bản dịch tiếng Việt trong PDF:**  
  *...cũng như ghi nhật ký đối với tài liệu khóa để ngăn chặn giả mạo (kể cả trong TLS)...*
* **Ý nghĩa với Đồ án DT004:** Cung cấp cơ sở học thuật trực tiếp biện minh cho giải pháp kỹ thuật của đồ án: Dùng phân tích nhật ký giao dịch (Log Analysis) để phát hiện và cảnh báo sớm vi phạm lặp nonce.

---

### 📌 Luận điểm 5: Lý thuyết phải được tôi luyện bằng nghiên cứu thực nghiệm
* **Vị trí trong bài báo gốc tiếng Anh (tyaf006.pdf):** Trang 13 (dòng 1413–1415 & dòng 1430–1431).
* **Vị trí trong bản dịch tiếng Việt (Ban_dich_2_cot_A4_chu_13_khong_bi_hep.pdf):** **Trang 26** (Cột phải, Ctrl+F: `giấy tờ` hoặc `nghiên cứu thực nghiệm`).
* **Nguyên văn tiếng Anh:**  
  > *"In order to qualify as a science, abstraction must be tempered by empirical research in order to allow secure communication in reality, not just on pen and paper... By incorporating statistics, can new models of the adversary take into account more accurate data about their capabilities?"*
* **Bản dịch tiếng Việt trong PDF:**  
  *...sự trừu tượng hóa phải được điều chỉnh bằng nghiên cứu thực nghiệm, nhằm tạo điều kiện cho truyền thông an toàn trong thực tế chứ không chỉ trên giấy tờ...*
* **Ý nghĩa với Đồ án DT004:** Thúc đẩy đồ án phải đo đạc định lượng qua nhiều seed độc lập, tính trung bình qua các seed, đo tốc độ quét log/giây và chi phí bộ nhớ RAM thực tế.

---

## 3. BẢNG ÁNH XẠ BÀI BÁO $\leftrightarrow$ ĐỒ ÁN DT004

| Luận điểm lý thuyết của bài báo Halpin | Triển khai kỹ thuật trong Đồ án DT004 | Kết quả kiểm chứng thực nghiệm |
|---|---|---|
| L1: Lỗ hổng khâu triển khai (CRIME/BREACH) | Thiết kế ca kiểm thử `case_variant` (chữ hoa/thường) và hàm `chuan_hoa_hex` | Baseline bỏ sót gần $50\%$ Recall; Proposed bắt được $100\%$ |
| L2: Shannon - Tái sử dụng khóa làm lộ dữ liệu | Giám sát cặp `(key_id, nonce)` để phát hiện vi phạm | Proposed đạt Recall $100\%$ trên vi phạm quan sát được |
| L3: Lỗi vận hành quy mô lớn | Mô phỏng luồng log $10.000$ bản ghi kèm mất mát log và ca khó | Đánh giá ổn định qua đa seed độc lập (theo cấu hình `configs/config.yaml`) |
| L4: Giải pháp ghi log để ngăn giả mạo | Xây dựng hệ thống phát hiện từ log, nạp CSDL SQLite và xuất cảnh báo SIEM | Bắn cảnh báo định dạng JSON có đầy đủ thông tin truy vết |
| L5: Kiểm chứng bằng thực nghiệm và thống kê | Benchmark đo tốc độ, RAM, tính trung bình qua các seed | Proposed đạt hàng trăm nghìn log/s (nhanh gấp $> 50\times$ Baseline) |
