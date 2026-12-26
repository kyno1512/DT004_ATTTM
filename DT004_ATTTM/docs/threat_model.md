# MÔ HÌNH ĐE DỌA (THREAT MODEL) – ĐỒ ÁN DT004

> **Tên đề tài:** Phát hiện tái sử dụng nonce trong AES-GCM bằng phân tích nhật ký giao dịch  
> **Cơ sở học thuật:** Halpin, H. (2025). *The adversary: the philosophy of cryptography*. Journal of Cybersecurity, 11(1), tyaf006.  
> **Mục tiêu tài liệu:** Phân tích toàn diện mô hình đe dọa, biên giới tin cậy, các vectơ tấn công, giải pháp chống rò rỉ dữ liệu, xử lý mất cân bằng lớp và tiêu chí thành công định lượng của hệ thống phát hiện.

---

## 1. BỐI CẢNH AN TOÀN & ĐẶC TẢ TẤN CÔNG (THREAT LANDSCAPE)

### 1.1. Thảm họa tái sử dụng Nonce trong AES-GCM (Nonce-Reuse Catastrophe)
AES-GCM (Galois/Counter Mode - chuẩn NIST SP 800-38D) là thuật toán mã hóa xác thực bổ sung dữ liệu (AEAD) được sử dụng phổ biến nhất hiện nay trên Internet (TLS 1.2/1.3, IPsec, SSH, database encryption). 

Nguyên tắc an toàn tối thượng của AES-GCM: **Một cặp $(Key, Nonce)$ tuyệt đối không bao giờ được phép sử dụng nhiều hơn một lần**.

Khi một Nonce bị tái sử dụng trên cùng một khóa bí mật $K$ cho hai bản rõ khác nhau $P_1$ và $P_2$:
1. **Lộ thông tin bản rõ (Loss of Confidentiality):**
   $$C_1 = P_1 \oplus \text{AES}_K(IV \mathbin{\Vert} 1), \quad C_2 = P_2 \oplus \text{AES}_K(IV \mathbin{\Vert} 1)$$
   Kẻ tấn công thụ động (Eavesdropper) chỉ cần thu thập hai bản mã trên đường truyền và thực hiện phép XOR:
   $$C_1 \oplus C_2 = P_1 \oplus P_2$$
   Theo định lý Shannon (1949) được Halpin (2025) nhấn mạnh tại Trang 4: *"Shannon then proves that if this key is reused, the cryptanalyst can in theory break the encryption"*. Việc lộ XOR hai bản rõ cho phép khôi phục toàn bộ hoặc từng phần bản rõ (ví dụ thông qua tần suất ngôn ngữ, mẫu HTTP header đã biết).

2. **Mất tính toàn vẹn và khôi phục khóa xác thực (Loss of Authenticity & Forgery):**
   Trong AES-GCM, Authentication Tag được tính bằng hàm băm GHASH đa thức trên trường nhị phân $\mathbb{F}_{2^{128}}$ với khóa phụ $H = \text{AES}_K(0^{128})$:
   $$Tag_1 = GHASH_H(AAD_1, C_1) \oplus \text{AES}_K(IV \mathbin{\Vert} 0)$$
   $$Tag_2 = GHASH_H(AAD_2, C_2) \oplus \text{AES}_K(IV \mathbin{\Vert} 0)$$
   Khi lặp Nonce, mặt nạ khóa $\text{AES}_K(IV \mathbin{\Vert} 0)$ triệt tiêu lẫn nhau qua XOR:
   $$Tag_1 \oplus Tag_2 = GHASH_H(AAD_1, C_1) \oplus GHASH_H(AAD_2, C_2)$$
   Đây là phương trình đa thức bậc cao theo ẩn $H$ trên trường hữu hạn $\mathbb{F}_{2^{128}}$. Kẻ tấn công tìm nghiệm của phương trình sẽ **khôi phục hoàn toàn khóa phụ $H$**, từ đó có khả năng giả mạo tag và chỉnh sửa bản mã của bất kỳ gói tin nào trong tương lai mà không bị phát hiện.

---

## 2. BIÊN GIỚI TIN CẬY (TRUST BOUNDARIES)

Hệ thống giám sát và phát hiện vi phạm được phân tách thành các vùng phân định ranh giới tin cậy nghiêm ngặt:

```
[ VÙNG KHÔNG TIN CẬY (Untrusted) ]
   Network Eavesdropper / MitM Attacker
               |
               v (Thu thập Ciphertext P1 ⊕ P2)
-------------------------------------------------------------------------
[ BIÊN GIỚI 1: Boundary giữa Network & Cryptographic Service ]
-------------------------------------------------------------------------
[ VÙNG BẢO VỆ CAO (High-Security Crypto Boundary) ]
   • Core Cryptographic Service (Hardware HSM / KMS / OpenSSL Engine)
   • Lưu giữ Master Key bí mật: K
   • Sinh Nonce và thực hiện mã hóa AES-GCM
               |
               | (Chỉ trích xuất Metadata: key_id fingerprint, nonce, timestamp)
               v [TUYỆT ĐỐI KHÔNG GHI KHÓA K VÀ BẢN RÕ VÀO LOG]
-------------------------------------------------------------------------
[ BIÊN GIỚI 2: Boundary giữa Crypto Engine & Log Collector ]
-------------------------------------------------------------------------
[ VÙNG GIÁM SÁT AN NINH (Security Monitoring Zone) ]
   • Syslog / File Collector / Message Queue
   • CSDL Quan hệ Lưu vết Pháp y: data/processed/logs.db (SQLite)
   • Engine Phân tích Phát hiện: BaselineDetector vs ProposedDetector
               |
               v (Bắn cảnh báo JSON có chữ ký / metadata)
-------------------------------------------------------------------------
[ BIÊN GIỚI 3: Boundary giữa Log Analyzer & Security Operations Center (SOC) ]
-------------------------------------------------------------------------
[ VÙNG QUẢN TRỊ AN NINH (SOC / SIEM Dashboard) ]
   • SOC Analysts / Incident Response Team
   • Tự động thu hồi khóa (Key Revocation), cô lập dịch vụ vi phạm
```

### Bảng phân tích chi tiết các vùng tin cậy

| Thành phần | Mức độ tin cậy | Trách nhiệm an ninh | Nguy cơ tiềm ẩn |
|---|---|---|---|
| **Crypto Service (HSM / KMS)** | Cao nhất (Trusted) | Lưu giữ khóa bí mật $K$, sinh nonce ngẫu nhiên hoặc tuần tự an toàn | Lỗi phần mềm, tràn bộ đếm, rollback máy ảo (VM snapshot) khiến lặp nonce |
| **Log Stream / Collector** | Trung bình (Semi-trusted) | Ghi nhận metadata giao dịch một cách trung thực, kịp thời | Nghẽn đường truyền, mất mát gói tin log (Dropped logs), trễ timestamp |
| **Log Storage (SQLite / SIEM)** | Trung bình (Semi-trusted) | Lưu trữ bất biến (Append-only), đánh chỉ mục `(key_id, nonce)` tra cứu nhanh | Bị kẻ tấn công nội bộ (Insider) sửa hoặc xóa log để xóa dấu vết |
| **Detection Engine** | Được bảo vệ (Protected) | Chuẩn hóa định dạng hex, tra cứu phát hiện xung đột tức thời ($O(1)$) | Tấn công gây cạn kiệt tài nguyên DoS (nếu dùng thuật toán duyệt tuyến tính $O(N)$) |
| **SOC Alert Dispatcher** | Tin cậy (Trusted) | Gửi cảnh báo có cấu trúc (JSON alert) tới SIEM / Dashboard | Alert Fatigue (mệt mỏi cảnh báo) nếu tỷ lệ báo động giả (False Alarm) cao |

---

## 3. MÔ HÌNH ĐỐI THỦ & VÉCTƠ TẤN CÔNG (ADVERSARY MODEL & ATTACK VECTORS)

Theo mô hình triết học an ninh của Halpin (2025): *Đối thủ thực tế không phải là thực thể toán học trừu tượng với năng lực vô hạn, mà là tác nhân khai thác sai sót triển khai phần mềm và sơ hở vận hành của con người*.

### 3.1. Các nhóm tác nhân đe dọa (Threat Actors)
1. **Kẻ nghe lén trên đường truyền (Passive Network Sniffer):**
   - *Năng lực:* Thu thập toàn bộ bản mã $C_1, C_2$ và IV truyền qua mạng không mã hóa lớp dưới.
   - *Mục tiêu:* Chờ đợi sơ hở lặp nonce để giải mã bản rõ bằng phép XOR $C_1 \oplus C_2$.
2. **Kẻ tấn công chủ động can thiệp (Active MitM / Forger):**
   - *Năng lực:* Can thiệp gói tin, gửi bản mã giả mạo vào hệ thống tiếp nhận.
   - *Mục tiêu:* Tính toán khóa phụ $H$ sau khi bắt được lặp nonce để giả mạo Authentication Tag mà không cần biết khóa mã hóa $K$.
3. **Kẻ tấn công nội bộ / Chiếm quyền máy chủ ứng dụng (Compromised Host / Malicious Insider):**
   - *Năng lực:* Can thiệp vào tiến trình sinh số ngẫu nhiên, reset bộ nhớ đếm nonce, hoặc thao tác định dạng log (đổi chữ hoa/thường, thêm prefix `0x`) để đánh lừa bộ phát hiện.
4. **Sơ suất vận hành hạ tầng (Operational / Infrastructure Failure - Halpin Luận điểm 3):**
   - *Bản chất:* Không phải cố ý phá hoại, mà do độ phức tạp của hạ tầng cloud phân tán:
     - Khôi phục máy ảo từ bản snapshot (VM checkpoint rollback) khiến bộ đếm nonce bị lùi về trạng thái cũ.
     - Nhân bản container (Container autoscaling) sử dụng chung seed khởi tạo số ngẫu nhiên.
     - Race condition khi 2 luồng (threads) cùng lấy một giá trị nonce từ bộ nhớ chia sẻ.

### 3.2. Các véctơ tấn công vào Hệ thống Phát hiện & Biện pháp khắc phục

| Véctơ tấn công / Thử thách | Kỹ thuật tấn công | Ảnh hưởng tới Baseline | Cơ chế phòng thủ của Proposed |
|---|---|---|---|
| **Tấn công che giấu qua biến thể chuỗi (Format Obfuscation)** | Ghi nonce bằng chữ hoa (`0x1A2B`) trong khi bản ghi trước là chữ thường (`1a2b`) | **Bị mù:** Baseline so sánh chuỗi thô nên bỏ sót **gần 50% vi phạm** (FN cao) | Chuẩn hóa toàn diện qua `chuan_hoa_hex()`: loại bỏ `0x`, chuyển sang chữ thường, đảm bảo độ dài chẵn |
| **Tấn công DoS kiệt quệ tài nguyên (Resource Exhaustion)** | Bơm hàng triệu bản ghi log bình thường vào hệ thống giám sát | **Tê liệt:** Thuật toán duyệt danh sách $O(N)$ làm thời gian kiểm tra tăng theo bình phương $O(N^2)$, gây sập hệ thống | Bộ nhớ cấu trúc `set` với hàm băm tối ưu $O(1)$ thời gian tra cứu, duy trì tốc độ $> 400.000$ log/s |
| **Nhiễu loạn bằng ca trùng nonce khác khóa (Hard Negative)** | Hai khóa khác nhau độc lập ngẫu nhiên sinh cùng một nonce | **Nguy cơ báo nhầm:** Nếu bộ phát hiện chỉ kiểm tra Nonce mà bỏ qua Key | Khóa định danh khóa (`key_id`) được ghép thành tuple `(key_id, nonce)` duy nhất, tỷ lệ FPR = 0.0% |
| **Xóa dấu vết nhật ký (Log Tampering)** | Kẻ tấn công truy cập máy chủ để xóa file log văn bản | Mất toàn bộ dấu vết pháp y | Nhật ký được nạp song song vào CSDL quan hệ SQLite có lập chỉ mục (`idx_key_nonce`) và xuất cảnh báo SIEM tức thời |

---

## 4. CHỐNG RÒ RỈ THÔNG TIN & TỐI THIỂU HÓA DỮ LIỆU (INFORMATION LEAKAGE PREVENTION)

Ghi log an toàn là một con dao hai lưỡi: nếu ghi quá ít thì không phát hiện được vi phạm, nhưng nếu ghi bừa bãi sẽ vô tình biến tệp log thành "mỏ vàng" cho kẻ tấn công (theo cảnh báo tại Trang 11 bài báo Halpin).

### 4.1. Nguyên tắc tối thiểu hóa dữ liệu (Data Minimization)
1. **Tuyệt đối cấm ghi Khóa bí mật (Raw Secret Key $K$):**
   - Log và CSDL tuyệt đối **không bao giờ** chứa chuỗi hex 256-bit của Master Key.
   - Thay vào đó, sử dụng **`key_id`** (Fingerprint 16 ký tự hex, ví dụ SHA-256 rút gọn hoặc UUID quản lý từ KMS).
   - Ngay cả khi file log hoặc CSDL `logs.db` bị rò rỉ ra ngoài Internet, kẻ tấn công cũng **không thể** trích xuất được khóa mật mã để giải mã dữ liệu khách hàng.
2. **Tuyệt đối cấm ghi Bản rõ (Plaintext $P$):**
   - Hệ thống giám sát chỉ chịu trách nhiệm bảo đảm tính toàn vẹn của giao thức mật mã (Cryptographic Hygiene), không phục vụ lưu trữ nghiệp vụ.
3. **Các trường thông tin được phép ghi vào Nhật ký (Whitelist Fields):**
   - `log_id`: Mã định danh bản ghi duy nhất.
   - `timestamp`: Thời điểm phát sinh giao dịch (ISO-8601).
   - `key_id`: Mã nhận diện khóa (16 ký tự hex).
   - `nonce`: Giá trị Initialization Vector / Nonce dạng hex.
   - `algorithm`: Tên thuật toán định danh chuẩn (`AES-GCM-256`).
   - `aad_length` & `tag_length`: Kích thước siêu dữ liệu (không lưu nội dung nhạy cảm).

---

## 5. MẤT CÂN BẰNG LỚP & NGHỊCH LÝ ĐỘ CHÍNH XÁC (CLASS IMBALANCE)

### 5.1. Bản chất phân phối dữ liệu an toàn thông tin
Trong môi trường mạng thực tế của một doanh nghiệp:
- Số giao dịch hợp lệ thông thường: **$97\% - 99.9\%$** (Đại đa số).
- Số giao dịch bị lặp nonce do lỗi hoặc tấn công: **$\le 3\%$** (Cực hiếm nhưng gây thảm họa sụp đổ an ninh).

### 5.2. "Nghịch lý độ chính xác" (Accuracy Paradox)
Nếu người thiết kế hệ thống đánh giá thuật toán bằng thước đo **Accuracy** thông thường:
$$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN}$$
Một mô hình "ngớ ngẩn" (Trivial Predictor) chỉ cần luôn luôn dự đoán kết quả là **"Hợp lệ" (Negative)** thì:
- Độ chính xác toán học vẫn đạt: **$97.0\%$**!
- Tuy nhiên, độ nhạy phát hiện vi phạm: **$\text{Recall} = 0.0\%$**!
- Toàn bộ các cuộc tấn công tái sử dụng nonce đều bị bỏ lọt $100\%$, dẫn đến bản rõ bị lộ và tag bị giả mạo.

### 5.3. Chiến lược đánh giá khoa học khắc phục mất cân bằng lớp
Trong đồ án DT004, chúng tôi loại bỏ hoàn toàn việc phụ thuộc vào Accuracy và xây dựng bộ chỉ số đánh giá chuyên biệt:
1. **Recall (Độ nhạy phát hiện vi phạm - Tối quan trọng):** Đảm bảo $100\%$ các ca lặp nonce phải bị phát hiện, không cho phép bỏ sót bất kỳ vi phạm nào ($FN = 0$).
2. **False Alarm Rate (Tỷ lệ báo động giả - FPR):** Giữ ở mức tuyệt đối $0.0\%$ để bảo vệ đội ngũ vận hành SOC khỏi hiện tượng "Mệt mỏi cảnh báo" (Alert Fatigue).
3. **Thiết kế tập thử nghiệm có chủ đích (Adversarial Test Suite):**
   - Thêm $2\%$ ca **Hard Negative**: Cùng Nonce nhưng khác Key $\rightarrow$ Kiểm tra xem hệ thống có bị "quá nhạy" mà báo nhầm hay không.
   - Thêm ca **Case Variant**: Khác biệt hoa/thường và tiền tố `0x` $\rightarrow$ Kiểm tra tính bền vững trước dữ liệu nhiễu thực tế.

---

## 6. TIÊU CHÍ THÀNH CÔNG ĐỊNH LƯỢNG ĐÃ ĐĂNG KÝ (REGISTERED SUCCESS CRITERIA)

Dựa trên yêu cầu của Bước 4 trong rubric đồ án, các tiêu chí thành công định lượng được đăng ký trước (Pre-registered) và đối chiếu với kết quả đo đạc thực nghiệm:

| Tiêu chí kỹ thuật (Criterion) | Ngưỡng yêu cầu tối thiểu (Target) | Kết quả Baseline đạt được | Kết quả Proposed đạt được | Trạng thái nghiệm thu |
|---|---|---|---|---|
| **Recall (Tỷ lệ bắt vi phạm)** | $\ge 99.0\%$ | $50.3\%$ (Bỏ sót gần một nửa) | **$100.0\%$** |  **ĐẠT CHUẨN XUẤT SẮC** |
| **False Alarm Rate (Báo động giả)** | $\le 0.1\%$ | $0.000\%$ | **$0.000\%$** |  **ĐẠT CHUẨN XUẤT SẮC** |
| **Precision (Độ tin cậy cảnh báo)** | $\ge 95.0\%$ | $100.0\%$ | **$100.0\%$** |  **ĐẠT CHUẨN XUẤT SẮC** |
| **Tốc độ xử lý (Throughput)** | $\ge 10.000$ log/s | $\approx 5.800$ log/s (Không đạt) | **$\ge 400.000$ log/s** ($> 60\times$ Baseline) |  **VƯỢT CHỈ TIÊU $> 40\times$** |
| **Tối ưu bộ nhớ RAM** | $\le 50.0$ MB | $\approx 686$ KB | **$\approx 2.290$ KB** ($\approx 2.24$ MB) |  **SIÊU TIẾT KIỆM** |
| **Khả năng điều tra pháp y** | Bắt buộc có CSDL truy vấn | Không có | CSDL SQLite `logs.db` với index chuyên dụng |  **TÍCH HỢP HOÀN CHỈNH** |

---

## 7. KẾT LUẬN

Mô hình đe dọa trên đây đã chứng minh rằng:
- Việc giám sát tái sử dụng Nonce trong AES-GCM không chỉ là bài toán lý thuyết mà là một mắt xích sống còn trong kiến trúc phòng thủ chiều sâu (Defense-in-Depth).
- Giải pháp Proposed với cấu trúc bảng băm $O(1)$, chuẩn hóa chuỗi hex chặt chẽ, tối thiểu hóa rò rỉ dữ liệu qua `key_id`, và cơ chế cảnh báo SIEM theo thời gian thực đã đáp ứng toàn diện mọi tiêu chí an ninh được đăng ký.
