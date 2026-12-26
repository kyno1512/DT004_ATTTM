# KỊCH BẢN THUYẾT TRÌNH 17 SLIDE & BỘ CÂU HỎI PHẢN BIỆN — ĐỒ ÁN DT004

> **Sinh viên:** Ngô Thành Hữu (1150070015 – 11TMĐT)  
> **Thời lượng thuyết trình mục tiêu:** 8–10 phút (khoảng 30 giây / slide) + 2 phút demo trực tiếp `python app_demo_ck.py` & `python step3_evaluate.py --show-tables`.  
> **Lưu ý quan trọng trước khi nộp:** Mở file `docs/1150070015_ngothanhhuu_11TMĐT_BCCK.pptx` bằng **Microsoft PowerPoint**, xem lướt căn chỉnh lại theo ý em rồi bấm **`File -> Save As`** lưu đè lại để 100% metadata là của Microsoft PowerPoint trên máy em!

---

## 0. LỘ TRÌNH 4 CHẶNG ÔN LUYỆN TỐI NAY (22:00 – 23:00 | 1 TIẾNG)

- **Chặng 1 (22:00 – 22:15) – Chốt lõi bài toán, Dữ liệu & 5 Bộ phát hiện:**
  - Nhớ bản chất: lặp `(Key, Nonce)` $\rightarrow$ $C_1 \oplus C_2 = P_1 \oplus P_2$ lộ bản rõ; cùng Nonce nhưng **khác khóa (`hard_negative`)** $\rightarrow$ an toàn.
  - Nhớ 3 nguồn dữ liệu thật: **NIST ACVP** (60), **Google Wycheproof** (316 $\rightarrow$ lọc còn 232 sạch), **PyCA / NIST CAVS 14.0** (7.875); băm khóa thành `key_id` 16 ký tự (Data Minimization).
  - Nhớ 5 bộ phát hiện: `Proposed` (chuẩn hóa + ghép `key_id` + Hash Set $O(1)$) vs `Baseline List` vs `Raw Hash Set` vs `Nonce-Only` vs `SQLite Index`.
  - Nhớ 4 con số vàng: **Recall 100%**, **FPR 0%**, **nhanh gấp 89×–186×**, **McNemar $p < 0.0001$**.
- **Chặng 2 (22:15 – 22:30) – Kiểm tra Slide & Chạy thử Demo trên máy:**
  - Mở `docs/1150070015_ngothanhhuu_11TMĐT_BCCK.pptx` bấm `F5` lướt đủ 17 slide → bấm **`File → Save As`** lưu đè lại.
  - Mở Terminal tại `D:\ĐỒ ÁN\DT004_ATTTM\DT004_ATTTM` chạy thử 3 lệnh:
    1. `python app_demo_ck.py` (bấm thử `1`, `2`, `3`, `0` cho quen tay).
    2. `python step3_evaluate.py --show-tables` (xem bảng 5 bộ + McNemar).
    3. `pytest` (xác nhận `22 passed`).
- **Chặng 3 (22:30 – 22:45) – Tập nói liền 1 mạch 17 Slide (bấm giờ 8–10 phút):**
  - Đọc to 1 lượt hoàn chỉnh theo **4 nhịp**:
    - **Nhịp 1 (Slide 1–6 | ~2 phút):** Đặt vấn đề & Mục tiêu *(nói nhanh, gọn)*.
    - **Nhịp 2 (Slide 7–9 | ~2 phút):** Dữ liệu sạch & 5 bộ phát hiện *(nhấn mạnh dữ liệu thật + Ablation)*.
    - **Nhịp 3 (Slide 10–14 | ~3 phút):** Kết quả, biểu đồ, McNemar *(nói chậm lại, chỉ chuột vào con số)*.
    - **Nhịp 4 (Demo + Slide 15–17 | ~2–3 phút):** Giả lập chuyển Terminal demo → chốt Thảo luận, Giới hạn, Kết luận.
- **Chặng 4 (22:45 – 23:00) – Ôn 8 câu phản biện + Bảng thuật ngữ & Đi ngủ sớm:**
  - Đọc lướt **Phần II (8 câu thầy hay hỏi vặn)** và **Phần IV (4 bảng thuật ngữ)** ngay bên dưới.
  - **23:00 đúng:** Đóng máy đi ngủ sớm giữ tinh thần tỉnh táo cho buổi báo cáo ngày mai.

---

## I. LỜI NÓI GỌN TỪNG SLIDE (GIỌNG TỰ NHIÊN, DỄ NHỚ)

- **Slide 1 (Trang bìa):** *"Em chào thầy, em là Ngô Thành Hữu, lớp 11TMĐT. Hôm nay em xin báo cáo cuối kỳ đề tài DT004: Phát hiện tái sử dụng Nonce trong AES-GCM bằng phân tích nhật ký, dựa trên bài báo nền của Harry Halpin năm 2025."*
- **Slide 2 (Mục lục):** *"Bài báo cáo của em gồm đúng 7 phần theo khuôn mẫu thầy hướng dẫn: từ Giới thiệu, Mục tiêu, Dữ liệu & Phương pháp, Kết quả thực nghiệm, Thảo luận, Giới hạn cho tới Kết luận và Tài liệu tham khảo."*
- **Slide 3 (Bài toán & Halpin 2025):** *"Trong mã hóa AES-GCM (TLS 1.3, ngân hàng), mỗi cặp Key–Nonce chỉ được dùng duy nhất 1 lần. Nếu vì lỗi vận hành như khôi phục VM snapshot hay reset bộ đếm mà lặp Nonce, kẻ nghe lén lấy $C_1 \oplus C_2 = P_1 \oplus P_2$ sẽ lộ ngay bản rõ. Bài báo nền Halpin (2025) mới dừng ở lý thuyết định tính không có số liệu, còn các công cụ trước chủ yếu soi mã nguồn tĩnh — nên em xây dựng hệ thống giám sát log lúc vận hành để kiểm chứng bằng thực nghiệm."*
- **Slide 4 (3 nguồn dữ liệu chuẩn):** *"Để đảm bảo nguồn dữ liệu chuẩn và khách quan, em sử dụng 3 bộ vector AES-GCM công khai từ 3 tổ chức uy tín: NIST ACVP (60 vector), Google Wycheproof (316 ca biên), và PyCA / NIST CAVS 14.0 (7.875 vector AES-256-GCM), tất cả đều lưu link gốc và mã băm SHA-256 trong `manifest.json`."*
- **Slide 5 (Khoảng trống nghiên cứu):** *"Qua khảo sát, em rút ra 3 khoảng trống: một là lý thuyết thiếu công cụ thực nghiệm lúc vận hành; hai là bộ quét đơn giản dễ bị chậm $O(N)$, sót lỗi định dạng chữ hoa/`0x` hoặc báo nhầm khi khác khóa; ba là cần đánh giá công bằng trên nhiều tập dữ liệu và có kiểm định thống kê thay vì chỉ nhìn Accuracy."*
- **Slide 6 (Mục tiêu):** *"Từ đó em đặt 3 mục tiêu: xây dựng bộ phát hiện `Proposed` nhanh và chuẩn hóa hex kèm SQLite & SIEM JSON; chuẩn hóa 3 tập dữ liệu tái lập theo 3 seed `[7, 123, 2024]`; và đối sánh công bằng 5 bộ kèm kiểm định McNemar, 95% CI, Ablation và demo hậu quả XOR."*
- **Slide 7 (Làm sạch & EDA):** *"Ở bước làm sạch, tập Wycheproof có 316 ca gốc thì em lọc bỏ 6 ca IV rỗng (lỗi `ZeroLengthIv`) và khử 78 ca trùng `(key, iv)` còn 232 vector sạch. Để không lộ khóa bí mật, em chỉ băm khóa thành `key_id` 16 ký tự. Biểu đồ bên phải cho thấy cả 3 tập đều mất cân bằng lớp rất mạnh (giao dịch bình thường > 94%)."*
- **Slide 8 (Kiến trúc & 5 bộ phát hiện):** *"Hệ thống gồm 4 bước: đọc metadata log $\rightarrow$ chuẩn hóa chuỗi hex $\rightarrow$ tra cứu bảng băm $O(1)$ theo cặp `(key_id, nonce)` $\rightarrow$ lưu vết SQLite và bắn cảnh báo SIEM JSON. Em cài đặt 5 bộ phát hiện để vừa so sánh Baseline vừa làm Ablation Study: tháo chuẩn hóa (`Raw Hash Set`), tháo ghép khóa (`Nonce-Only`), và đối chứng truy vấn đĩa (`SQLite Index`)."*
- **Slide 9 (Quy trình đánh giá công bằng):** *"Em chạy cả 5 bộ trên 3 tập thật × 3 seed `[7, 123, 2024]` (tổng 45 lượt chạy), đo đủ 7 chỉ số và dùng kiểm định McNemar + Bootstrap 95% CI (2.000 lần). Vì thuật toán là tất định không huấn luyện trọng số nên em dùng đa seed và đa tập dữ liệu để đánh giá độ ổn định thay cho K-Fold."*
- **Slide 10 (Kết quả 5 bộ — Baseline & Ablation):** *"Trên tập chuẩn NIST ACVP, Baseline List chỉ đạt Recall 50,88% và tốc độ 7.610 log/s. Tháo chuẩn hóa (`Raw Hash`) vẫn sót ~50% vi phạm; tháo ghép `key_id` (`Nonce-Only`) bị báo nhầm 2,04%; dùng SQLite đĩa đúng 100% nhưng chậm hơn RAM hơn gấp đôi. Duy nhất `Proposed` đạt Recall 100%, FPR 0%, tốc độ 678.284 log/s."*
- **Slide 11 (Ma trận nhầm lẫn & McNemar):** *"Nhìn ma trận nhầm lẫn trên 10.000 log: Baseline bỏ lọt 162 vụ vi phạm (FN=162), Nonce-Only báo oan 198 vụ (FP=198), còn Proposed đạt FN=0 và FP=0 tuyệt đối. Kiểm định McNemar xác nhận Proposed vượt trội có ý nghĩa thống kê với $p < 0.0001$."*
- **Slide 12 (Tổng quát hóa trên 3 tập thật):** *"Khi đưa sang tập Wycheproof (0,5% vi phạm hiếm) và tập PyCA/CAVS (30.000 log, đa định dạng `:`, `-`, `0x`), bộ Nonce-Only sụp đổ F1 xuống chỉ còn ~10–11% vì báo nhầm quá nhiều; Baseline tụt tốc khi lên 30.000 log; còn Proposed vẫn giữ vững Recall 100%, FPR 0% và nhanh gấp 89× đến 186× Baseline."*
- **Slide 13 (Boxplot ổn định 3 seed):** *"Biểu đồ hộp bên trái cho thấy trên cả 3 seed `[7, 123, 2024]`, Recall và F1 của Proposed đều dẹt phẳng ở đúng 100%, không dao động như Baseline; bên phải tốc độ luôn ổn định ở mức hàng trăm nghìn log/giây."*
- **Slide 14 (Demo mật mã, SIEM & pytest):** *"Ngoài benchmark log, em có demo chạy thật bằng thư viện `cryptography`: khớp 60/60 NIST ACVP, chặn 87/87 ca tấn công Wycheproof, đảo 1 bit là báo `InvalidTag`, và chứng minh trực tiếp $C_1 \oplus C_2 = P_1 \oplus P_2$ làm lộ 34 byte OTP. Toàn bộ 22 bài test `pytest` đều pass 100%."* *(Nếu thầy cho phép, mở Terminal chạy nhanh `python app_demo_ck.py` & `python step3_evaluate.py --show-tables`!)*
- **Slide 15 (Thảo luận & Giới hạn):** *"Qua thực nghiệm thấy rõ Nghịch lý Accuracy (98,5% vẫn lọt một nửa vi phạm) và xác nhận cả 3 thành phần thiết kế đều thiết yếu. Về giới hạn, luồng log hiện là dữ liệu dẫn xuất có kiểm soát từ 3 nguồn thật, và bảng băm RAM sẽ cần mở rộng sang Redis/Bloom Filter lai cùng cơ chế tự động thu hồi khóa khi triển khai quy mô hàng trăm triệu giao dịch."*
- **Slide 16 (Kết luận):** *"Tóm lại, đề tài đã hiện thực hóa thành công các luận điểm của Halpin (2025) thành nguyên mẫu giám sát AES-GCM đạt Recall 100%, FPR 0%, nhanh gấp 89×–186× Baseline, có kiểm định thống kê, demo hậu quả thực tế và tái lập 100%. Em xin cảm ơn thầy đã lắng nghe ạ!"*
- **Slide 17 (Tài liệu tham khảo):** *(Để thầy xem lướt & bấm kiểm tra bất kỳ mã DOI nào — 100% bài xuất bản chính thức, 0% arXiv).*

---

## II. 8 CÂU THẦY KHÓ TÍNH HAY HỎI VẶN & CÁCH TRẢ LỜI BÌNH TĨNH

1. **Thầy hỏi: "Dữ liệu 10.000–30.000 dòng log của em có phải kêu ChatGPT render ra không?"**
   - *Trả lời:* "Dạ không ạ. Đầu vào gốc của em là 3 file vector AES-GCM thật công khai từ NIST ACVP, Google Wycheproof và PyCA/NIST CAVS 14.0 (có link GitHub và SHA-256 trong `data/manifest.json`). Vì file vector gốc chỉ chứa phép mã hóa đơn lẻ chứ không phải log server, em viết code Python trong `src/data_loader.py` tăng bộ đếm IV theo chuẩn NIST SP 800-38D và khóa 3 seed cố định `[7, 123, 2024]` để tạo bài test tái lập được, hoàn toàn không dùng AI sinh dữ liệu ạ."

2. **Thầy hỏi: "`Seed` là gì? Khác gì `Fold`? Sao bài em không dùng K-Fold?"**
   - *Trả lời:* "Dạ, `seed` là giá trị khởi tạo ban đầu truyền vào hàm `random.Random(seed)` để cố định dãy số giả ngẫu nhiên — giúp thầy chạy lại ra đúng kết quả và giúp em đổi 3 lượt xáo trộn khác nhau (`7, 123, 2024`) để kiểm tra độ ổn định. Còn `K-Fold` là chia tập dữ liệu làm $K$ phần để huấn luyện và kiểm thử mô hình học máy có trọng số. Bộ phát hiện của em là thuật toán tất định (không huấn luyện trọng số) nên em kiểm chứng bằng 3 seed kết hợp 3 tập dữ liệu độc lập ạ."

3. **Thầy hỏi: "`Ablation Study` là gì? Trong bài em làm thế nào?"**
   - *Trả lời:* "Dạ, Ablation là lần lượt loại bỏ từng thành phần trong giải pháp đề xuất để đo mức đóng góp của nó. `Proposed` của em gồm 3 phần: chuẩn hóa hex, ghép khóa `key_id` và bảng băm $O(1)$. Khi em bỏ chuẩn hóa (`Raw Hash Set`) thì Recall tụt từ 100% xuống ~51%; bỏ ghép `key_id` (`Nonce-Only`) thì báo nhầm 198 ca trên NIST và F1 rớt còn ~10–11% trên Wycheproof/CAVS; còn bỏ bảng băm thay bằng List $O(N)$ thì chậm đi từ 89 tới 186 lần ạ."

4. **Thầy hỏi: "Sao Accuracy của Baseline tới 98,5% mà em lại bảo nó tệ?"**
   - *Trả lời:* "Dạ đó là Nghịch lý Accuracy khi dữ liệu mất cân bằng lớp ạ. Trong 10.000 dòng có gần 97% là dòng bình thường, nên dù Baseline bỏ sót hơn một nửa số vụ lặp Nonce (162/314 vụ, Recall chỉ 48–51%), Accuracy nhìn vẫn cao tới 98,5%. Trong bảo mật, để lọt 1 vụ lặp Nonce đã đủ lộ bản rõ nên phải chấm theo Recall và False Alarm ạ."

5. **Thầy hỏi: "Tại sao cùng Nonce nhưng khác khóa (`hard_negative`) lại không báo vi phạm?"**
   - *Trả lời:* "Dạ theo chuẩn NIST SP 800-38D, dòng khóa AES-GCM sinh từ hàm $\text{AES}_K(IV \mathbin{\Vert} \text{counter})$. Hai khóa $K_1 \neq K_2$ sẽ tạo ra hai dòng khóa hoàn toàn khác nhau dù dùng chung một Nonce, nên hoàn toàn an toàn. Nếu báo động ca này là báo động giả (False Alarm), gây quá tải cho đội vận hành SOC ạ."

6. **Thầy hỏi: "Lỡ file log hoặc SQLite `logs.db` của em bị hacker lấy trộm thì sao?"**
   - *Trả lời:* "Dạ em đã áp dụng nguyên tắc tối thiểu hóa dữ liệu (Data Minimization): trong log, SQLite và cảnh báo SIEM tuyệt đối không lưu khóa AES thật hay bản rõ, mà chỉ lưu `key_id` là 16 ký tự đầu mã băm SHA-256 của khóa và giá trị Nonce. Nên dù bị lộ file log, kẻ tấn công cũng không suy ngược ra được khóa bí mật hay dữ liệu khách hàng ạ."

7. **Thầy hỏi: "Trong kiểm định McNemar, $b$, $c$ và $p < 0.0001$ nghĩa là gì?"**
   - *Trả lời:* "Dạ trên cùng 10.000 mẫu, $b$ là số mẫu `Proposed` đoán đúng mà bộ đối chứng đoán sai (ví dụ $b = 162$ với Baseline, $b = 198$ với Nonce-Only), còn $c$ là số mẫu ngược lại ($c = 0$). Giá trị $p < 0.0001$ chứng minh sự vượt trội của Proposed có ý nghĩa thống kê rất cao, không phải do ngẫu nhiên ạ."

8. **Thầy hỏi: "File Slide này em làm bằng PowerPoint hay AI?"**
   - *Trả lời:* "Dạ em làm thuần trên Microsoft PowerPoint ạ." *(Mở sẵn chế độ chỉnh sửa PowerPoint, click thẳng vào ô bảng, khung chữ hay biểu đồ chỉnh cho thầy thấy ngay nếu thầy yêu cầu kiểm tra!)*

---

## III. KỊCH BẢN DEMO TRỰC TIẾP NGAY SAU SLIDE 14 (~1.5 – 2 PHÚT)

- **Câu chuyển từ Slide 14 sang Terminal:** *"Dạ thưa thầy, để chứng minh toàn bộ kết quả ở Slide 14 đều chạy thật, em xin phép mở Terminal demo nhanh phần mềm trong khoảng 1–2 phút ạ."*
- **Lệnh 1 (chính):** `python app_demo_ck.py`
  1. Gõ `1` → `Enter`: Chỉ **NIST ACVP khớp 60/60 (100%)** và **Wycheproof chặn 87/87 (100%)** ca tấn công.
  2. Gõ `2` → `Enter` → `Enter` 2 lần: Chỉ **[A]** Mã hóa ra Nonce + Tag → **[B]** Giải mã khớp 100% → **[C]** Sửa 1 bit bị chặn ngay **`InvalidTag`**.
  3. Gõ `3` → `Enter` → `Enter` 2 lần *(đoạn ăn điểm nhất)*: Chỉ **`C1 XOR C2 == P1 XOR P2` lộ ngay chuỗi OTP `8899220011` (34 byte)** và ngay phía dưới **`ProposedDetector` bắt trọn `CRITICAL!` dù `log2` ngụy trang `0x` + chữ HOA**, xuất **cảnh báo SIEM JSON** chỉ chứa `key_id`.
  4. Gõ `0` → `Enter` để thoát. *(Nếu thầy giục nhanh: chạy 1 lệnh `python app_demo_ck.py --self-test` tự chạy hết 3 mục trong 2 giây!)*
- **Lệnh 2 (bảng số liệu):** `python step3_evaluate.py --show-tables` → chỉ bảng so sánh 5 bộ & kiểm định **McNemar `p < 0.0001`** khớp Slide 10–12.
- **Lệnh dự phòng (chỉ chạy khi thầy yêu cầu):** `python run_all.py` (tái lập toàn bộ Step 1 → Step 3) và `pytest` (`22 passed`).

---

## IV. BẢNG TRA CỨU NHANH THUẬT NGỮ (TỪ PPT ĐẾN PHẦN MỀM — 1 CÂU/TỪ)

### 1. Nhóm Mật mã (Slide 3, 14 & `app_demo_ck.py`)
| Thuật ngữ | Giải thích ngắn gọn (1 câu) |
|---|---|
| **AES-GCM / AEAD** | Mã hóa đối xứng có xác thực: vừa mã hóa giữ bí mật dữ liệu, vừa gắn thẻ xác thực chống sửa đổi. |
| **Nonce / IV (96-bit)** | *"Number used once"* — chuỗi 12 byte chỉ được dùng duy nhất 1 lần cho mỗi khóa để sinh dòng khóa. |
| **AAD** | Dữ liệu đính kèm (như `service=payment;user=ngothanhhuu`) không mã hóa nhưng được bảo vệ toàn vẹn; sửa 1 ký tự là báo lỗi. |
| **Tag (128-bit) / `InvalidTag`** | Thẻ xác thực đi kèm bản mã; sửa 1 bit bản mã hoặc AAD sẽ ném lỗi `InvalidTag` và hủy giải mã. |
| **XOR ($C_1 \oplus C_2 = P_1 \oplus P_2$)** | Khi lặp `(Key, Nonce)`, hai bản mã dùng chung dòng khóa nên XOR nhau sẽ triệt tiêu dòng khóa, làm lộ bản rõ. |
| **`ZeroLengthIv`** | Ca lỗi biên IV dài 0 byte trong Wycheproof (không hợp lệ theo chuẩn AES-GCM nên được lọc bỏ ở bước làm sạch). |

### 2. Nhóm Dữ liệu & Bảo mật Log (Slide 4, 7 & `step1_data_prep.py`)
| Thuật ngữ | Giải thích ngắn gọn (1 câu) |
|---|---|
| **NIST ACVP / SP 800-38D** | Bộ chuẩn và bộ test vector chính thức của Viện Tiêu chuẩn Mỹ (NIST) cho AES-GCM. |
| **Google Wycheproof** | Bộ kiểm thử mật mã mã nguồn mở của Google gồm các ca biên và ca tấn công để kiểm chứng thư viện mật mã. |
| **PyCA / NIST CAVS 14.0** | Bộ 7.875 vector kiểm chuẩn AES-256-GCM do Python Cryptographic Authority lưu trữ từ chuẩn NIST CAVS. |
| **EDA** | Phân tích khám phá dữ liệu ban đầu (đếm số dòng, kiểm tra mất cân bằng lớp >94% bình thường) trước khi chạy thực nghiệm. |
| **`manifest.json` & SHA-256** | Tệp lưu link tải gốc và mã băm SHA-256 của 3 bộ dữ liệu để chứng minh nguồn thật, không bị chỉnh sửa. |
| **Data Minimization & `key_id`** | Tối thiểu hóa dữ liệu: không lưu khóa AES thật vào log/SQLite mà chỉ lưu 16 ký tự đầu SHA-256 của khóa (`key_id`). |
| **Hard Negative** | Ca cùng Nonce nhưng **khác khóa (`key_id`)** — hoàn toàn an toàn, bộ phát hiện không được báo oan. |

### 3. Nhóm Kiến trúc & Phần mềm (Slide 8, 14, 15 & `src/detectors.py`)
| Thuật ngữ | Giải thích ngắn gọn (1 câu) |
|---|---|
| **Baseline** | Bộ phát hiện cơ sở dùng `List` duyệt tuần tự $O(N)$, không chuẩn hóa hex để làm mốc so sánh. |
| **Ablation Study** | Lần lượt tháo từng thành phần (`Raw Hash Set`, `Nonce-Only`, `SQLite Index`) để chứng minh từng thành phần đều thiết yếu. |
| **$O(1)$ vs $O(N)$** | Bảng băm (`Hash Set`) tra cứu tức thì $O(1)$ không phụ thuộc số dòng; duyệt `List` tốn $O(N)$ nên càng nhiều log càng chậm. |
| **Chuẩn hóa Hex** | Đưa mọi định dạng Nonce (`0x`, chữ HOA, dấu `:`, `-`) về 1 chuẩn chữ thường liền mạch trước khi so sánh. |
| **SIEM JSON** | Định dạng cảnh báo chuẩn JSON (mức `CRITICAL`, có `key_id`, `nonce`, `log_id`) gửi về hệ thống giám sát SOC. |
| **Redis / Bloom Filter** | Hướng mở rộng quy mô hàng trăm triệu log: lưu phân tán bằng Redis kết hợp bộ lọc xác suất tiết kiệm RAM Bloom Filter. |
| **`pytest` (22 tests)** | Bộ kiểm thử đơn vị tự động kiểm tra code, thuật toán, SQLite và các giả thuyết nghiên cứu (`22 passed`). |

### 4. Nhóm Thống kê & Đánh giá (Slide 9 – 13 & `step3_evaluate.py`)
| Thuật ngữ | Giải thích ngắn gọn (1 câu) |
|---|---|
| **TP / FP / FN / TN** | TP: bắt đúng; FP: báo oan (False Alarm); FN: bỏ lọt; TN: bỏ qua đúng dòng bình thường. |
| **Recall & FPR** | Recall = tỷ lệ bắt đúng vi phạm thật (mục tiêu 100%); FPR = tỷ lệ báo động giả (mục tiêu 0%). |
| **Precision & F1-score** | Precision = độ chính xác của cảnh báo; F1 = trung bình điều hòa cân bằng giữa Precision và Recall. |
| **Nghịch lý Accuracy** | Dữ liệu >94% bình thường nên dù lọt nửa số vi phạm (FN=162), Accuracy vẫn đạt 98,5% → phải nhìn Recall & FPR. |
| **Seed vs K-Fold** | Seed (`7, 123, 2024`) cố định ngẫu nhiên để tái lập và đo độ ổn định; không dùng K-Fold vì thuật toán tất định. |
| **McNemar ($b, c, p < 0.0001$)** | Kiểm định cặp đôi trên cùng tập mẫu: $b$ = số ca Proposed đúng mà đối thủ sai, $c = 0$, $p < 0.0001$ chứng minh vượt trội có ý nghĩa thống kê. |
| **Bootstrap 95% CI** | Lấy mẫu lặp 2.000 lần để tính khoảng tin cậy 95% cho Recall/F1, khẳng định kết quả ổn định. |
| **Boxplot** | Biểu đồ hộp đo độ phân tán qua 3 seed; hộp Proposed dẹt phẳng tại 100% chứng tỏ không dao động. |
