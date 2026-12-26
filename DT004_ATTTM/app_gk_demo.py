"""Phần mềm Demo Giữa Kỳ (DT004) - Giao diện Terminal (CLI):
Chạy thuật toán AES-GCM trên Dataset NIST ACVP, Quét trùng Nonce (Baseline O(N))
và Thử nghiệm AES-GCM / Lỗi tái sử dụng Nonce.

Chạy menu tương tác: python app_gk_demo.py
Tự kiểm thử nhanh:   python app_gk_demo.py --self-test
"""
from __future__ import annotations

import os
import sys
from typing import Any

from cryptography.exceptions import InvalidTag

# Đảm bảo hiển thị tiếng Việt UTF-8 ổn định trên Windows Terminal / PowerShell / CMD
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from aes_gcm_gk import (  # noqa: E402
    KetQuaVectorNIST,
    chay_baseline_xac_dinh_nonce_log,
    chay_kiem_chung_dataset_nist,
    chuan_hoa_hex_input,
    demo_loi_trung_nonce,
    giai_ma_aes_gcm,
    ma_hoa_aes_gcm,
    self_test,
    sinh_key_hex,
    sinh_nonce_hex,
    xuat_ket_qua_baseline_csv,
    xuat_ket_qua_nist_csv,
)

DEFAULT_NIST_DATASET = os.path.join(ROOT, "data", "raw", "internalProjection.json")
DEFAULT_LOG_DATASET = os.path.join(ROOT, "data", "processed", "logs_seed2024.csv")
LINE_WIDTH = 96


def in_tieu_de(tieu_de: str) -> None:
    print("\n" + "=" * LINE_WIDTH)
    print(f"  {tieu_de}")
    print("=" * LINE_WIDTH)


def nhap(prompt: str, mac_dinh: str | None = None) -> str:
    """Đọc input từ người dùng, hỗ trợ giá trị mặc định khi nhấn Enter."""
    if mac_dinh is not None:
        raw = input(f"{prompt} [{mac_dinh}]: ").strip()
        return raw if raw else mac_dinh
    return input(f"{prompt}: ").strip()


def tam_dung() -> None:
    try:
        input("\nNhấn Enter để tiếp tục...")
    except EOFError:
        pass


class TerminalDemoApp:
    """Ứng dụng Terminal tương tác cho Demo Giữa Kỳ DT004 (thay thế giao diện Tkinter)."""

    def __init__(self) -> None:
        self.nist_path: str = DEFAULT_NIST_DATASET
        self.nist_result: dict[str, Any] | None = None

        self.log_path: str = DEFAULT_LOG_DATASET
        self.baseline_result: dict[str, Any] | None = None

        # Trạng thái phiên thử nghiệm thủ công (Tab 3 cũ)
        self.key_hex: str = sinh_key_hex(128)
        self.nonce_hex: str = sinh_nonce_hex(12)
        self.plaintext: str = "Xin chao AES-GCM"
        self.ciphertext_hex: str = ""
        self.tag_hex: str = ""
        self.p1: str = "Message_001_Secret"
        self.p2: str = "Message_002_Attack"

    # =========================================================================
    # MENU CHÍNH
    # =========================================================================
    def run(self) -> None:
        while True:
            in_tieu_de("AES-GCM - KIỂM CHỨNG DATASET NIST ACVP & PHÁT HIỆN TRÙNG NONCE (DT004)")
            print("  [1] Kiểm chứng Dataset NIST ACVP (60 vector)")
            print("  [2] Quét trùng Nonce trên Dataset Log (Baseline O(N))")
            print("  [3] Thử nghiệm AES-GCM & Kiểm tra tái sử dụng Nonce")
            print("  [4] Chạy tự kiểm thử nhanh (--self-test)")
            print("  [0] Thoát")
            print("-" * LINE_WIDTH)

            chon = nhap("Chọn chức năng (0-4)")
            if chon == "1":
                self._menu_nist()
            elif chon == "2":
                self._menu_baseline()
            elif chon == "3":
                self._menu_manual()
            elif chon == "4":
                self._run_self_test()
            elif chon == "0":
                print("Đã thoát chương trình.")
                break
            else:
                print("[!] Lựa chọn không hợp lệ. Vui lòng nhập số từ 0 đến 4.")

    def _run_self_test(self) -> None:
        in_tieu_de("TỰ KIỂM THỬ HỆ THỐNG (--self-test)")
        try:
            self_test(self.nist_path, self.log_path)
        except Exception as exc:
            print(f"[LỖI] Self-test thất bại: {exc}")
        tam_dung()

    # =========================================================================
    # MỤC 1: KIỂM CHỨNG DATASET NIST ACVP (60 VECTOR)
    # =========================================================================
    def _chay_nist(self) -> bool:
        try:
            self.nist_result = chay_kiem_chung_dataset_nist(self.nist_path)
            return True
        except Exception as exc:
            print(f"[LỖI] Không thể chạy kiểm chứng NIST: {exc}")
            return False

    def _in_tong_quan_nist(self) -> None:
        kq = self.nist_result
        if not kq:
            return

        lens = ", ".join(f"{b}-bit ({c} vector)" for b, c in sorted(kq["thong_ke_do_dai_nonce"].items()))
        print(f"File JSON       : {kq['dataset_path']}")
        print(f"SHA-256         : {kq['sha256']}")
        print(
            f"Tổng kết        : {kq['tong_pass']}/{kq['tong_so_vector']} PASS ({kq['ty_le_pass']:.1f}%) | "
            f"Encrypt: {kq['encrypt_pass']}/{kq['tong_encrypt']} | "
            f"Decrypt hợp lệ: {kq['decrypt_hop_le_pass']}/{kq['tong_decrypt_hop_le']} | "
            f"Chặn sai Tag: {kq['decrypt_gia_mao_bi_chan']}/{kq['tong_decrypt_gia_mao']}"
        )
        print(f"Độ dài Nonce    : {lens}")
        print(f"Trùng (Key, IV) : {kq['so_cap_trung_nonce']} cặp")

        print("\nThống kê theo từng nhóm Test Group (NIST ACVP):")
        print("-" * 80)
        print(
            f"{'Nhóm':<6} | {'Chiều':<8} | {'Key':<8} | {'Nonce':<8} | {'Tag':<8} | "
            f"{'Đạt chuẩn':<11} | {'Ca sai Tag':<10}"
        )
        print("-" * 80)
        for g in kq["thong_ke_nhom"]:
            print(
                f"TG{g['tg_id']:<4} | {g['direction'].upper():<8} | {g['key_bits']:>4}-bit | "
                f"{g['nonce_bits']:>4}-bit | {g['tag_bits']:>4}-bit | "
                f"{g['passed']:>2}/{g['total']:<8} | {g['tampered_cases']:<10}"
            )
        print("-" * 80)

    def _in_bang_vector_nist(self, loc: str) -> None:
        if not self.nist_result:
            return

        rows: list[KetQuaVectorNIST] = []
        for r in self.nist_result["ket_qua_chi_tiet"]:
            if loc == "1" and r.tg_id != 1:
                continue
            if loc == "2" and r.tg_id != 2:
                continue
            if loc == "3" and r.tg_id != 3:
                continue
            if loc == "4" and r.tg_id != 4:
                continue
            if loc == "5" and r.ky_vong_nist != "Phải báo lỗi Tag":
                continue
            rows.append(r)

        print(f"\nHiển thị {len(rows)} vector:")
        print("-" * LINE_WIDTH)
        print(
            f"{'TC':>3} | {'Nhóm':<4} | {'Chiều':<7} | {'Key (rút gọn)':<17} | "
            f"{'Nonce / IV (HEX)':<30} | {'IV':>3} | {'Tag':>3} | {'Kết quả':<20} | {'TT':<4}"
        )
        print("-" * LINE_WIDTH)
        for r in rows:
            key_short = f"{r.key_hex[:10]}..{r.key_hex[-4:]}"
            nonce_disp = r.nonce_hex if len(r.nonce_hex) <= 30 else r.nonce_hex[:27] + "..."
            tt = "PASS" if r.dat_chuan else "FAIL"
            print(
                f"{r.tc_id:>3} | TG{r.tg_id:<2} | {r.direction.upper():<7} | {key_short:<17} | "
                f"{nonce_disp:<30} | {r.nonce_bits:>3} | {r.tag_bits:>3} | {r.ket_qua_chay:<20} | {tt:<4}"
            )
        print("-" * LINE_WIDTH)

    def _xem_chi_tiet_nist(self) -> None:
        if not self.nist_result:
            return
        tc_str = nhap("Nhập mã TC cần xem chi tiết (ví dụ 1..60)")
        if not tc_str.isdigit():
            print("[!] Mã TC phải là số nguyên.")
            return
        tc_id = int(tc_str)
        tim_thay = next((r for r in self.nist_result["ket_qua_chi_tiet"] if r.tc_id == tc_id), None)
        if not tim_thay:
            print(f"[!] Không tìm thấy vector TC#{tc_id}.")
            return

        r = tim_thay
        print("\n" + "-" * LINE_WIDTH)
        print(
            f"TC#{r.tc_id} | Nhóm TG{r.tg_id} | {r.direction.upper()} | "
            f"Key {r.key_bits}-bit | Nonce {r.nonce_bits}-bit | Tag {r.tag_bits}-bit | "
            f"{'PASS' if r.dat_chuan else 'FAIL'}"
        )
        print(f"Kỳ vọng NIST : {r.ky_vong_nist}")
        print(f"Kết quả chạy : {r.ket_qua_chay}")
        print(f"Key (HEX)    : {r.key_hex}")
        print(f"Nonce (IV)   : {r.nonce_hex}")
        print(f"AAD (HEX)    : {r.aad_hex or '(rỗng)'}")
        print(f"Plaintext    : {r.pt_hex or '(rỗng)'}")
        print(f"Ciphertext   : {r.ct_hex or '(rỗng)'}")
        print(f"Tag NIST     : {r.tag_hex}")
        if r.direction == "encrypt":
            print(f"Tag tính ra  : {r.tag_tinh_toan}")
        elif r.pt_tinh_toan:
            print(f"PT giải mã   : {r.pt_tinh_toan}")
        print("-" * LINE_WIDTH)

    def _menu_nist(self) -> None:
        if self.nist_result is None:
            in_tieu_de("KIỂM CHỨNG DATASET NIST ACVP (60 VECTOR)")
            print("Đang nạp và chạy kiểm chứng dataset NIST ACVP...")
            self._chay_nist()

        while True:
            in_tieu_de("MỤC 1: KIỂM CHỨNG DATASET NIST ACVP (60 VECTOR)")
            if self.nist_result:
                self._in_tong_quan_nist()
            else:
                print(f"Chưa có kết quả. File hiện tại: {self.nist_path}")

            print("\nTùy chọn:")
            print("  [1] Xem bảng danh sách vector (có lọc theo nhóm / ca sai Tag)")
            print("  [2] Xem chi tiết 1 vector theo mã TC#")
            print("  [3] Xuất kết quả kiểm chứng ra file CSV")
            print("  [4] Đổi file JSON dataset và chạy lại")
            print("  [0] Quay lại menu chính")

            chon = nhap("Chọn (0-4)")
            if chon == "1":
                if not self.nist_result:
                    print("[!] Chưa có dữ liệu.")
                    continue
                print("\nChọn bộ lọc:")
                print("  [0] Tất cả (60 vector)")
                print("  [1] Nhóm 1 (TG1): Encrypt - Nonce 96-bit, Tag 128-bit")
                print("  [2] Nhóm 2 (TG2): Encrypt - Nonce 120-bit, Tag 32-bit")
                print("  [3] Nhóm 3 (TG3): Decrypt - Nonce 96-bit, Tag 128-bit")
                print("  [4] Nhóm 4 (TG4): Decrypt - Nonce 120-bit, Tag 32-bit")
                print("  [5] Chỉ các ca sai Tag (testPassed = False)")
                loc = nhap("Bộ lọc", "0")
                self._in_bang_vector_nist(loc)
                tam_dung()
            elif chon == "2":
                self._xem_chi_tiet_nist()
                tam_dung()
            elif chon == "3":
                if not self.nist_result:
                    print("[!] Chưa có dữ liệu để xuất.")
                    continue
                mac_dinh = os.path.join(ROOT, "ket_qua_nist_aes_gcm.csv")
                out_path = nhap("Đường dẫn file CSV xuất", mac_dinh)
                try:
                    n = xuat_ket_qua_nist_csv(self.nist_result, out_path)
                    print(f"[OK] Đã xuất {n} dòng ra file: {out_path}")
                except Exception as exc:
                    print(f"[LỖI] Không thể xuất CSV: {exc}")
                tam_dung()
            elif chon == "4":
                self.nist_path = nhap("Đường dẫn file JSON mới", self.nist_path)
                self._chay_nist()
            elif chon == "0":
                break
            else:
                print("[!] Lựa chọn không hợp lệ.")

    # =========================================================================
    # MỤC 2: QUÉT TRÙNG NONCE TRÊN DATASET LOG (BASELINE O(N))
    # =========================================================================
    def _chay_baseline(self) -> bool:
        try:
            print("Đang quét Baseline O(N)...")
            self.baseline_result = chay_baseline_xac_dinh_nonce_log(self.log_path)
            return True
        except Exception as exc:
            print(f"[LỖI] Không thể quét file log: {exc}")
            return False

    def _in_tong_quan_baseline(self) -> None:
        kq = self.baseline_result
        if not kq:
            return

        print(f"File log CSV    : {kq['dataset_path']}")
        print(f"Bộ phát hiện    : {kq['detector_name']}")
        print(
            f"Hiệu năng       : {kq['tong_log']:,} log | Thời gian: {kq['thoi_gian_giay']:.3f}s "
            f"({kq['toc_do_log_s']:,.0f} log/s)"
        )
        print(
            f"Độ chính xác    : TP={kq['tp']} | FN (bỏ sót)={kq['fn']} | FP={kq['fp']} | TN={kq['tn']:,}"
        )

        tk = kq["thong_ke_loai"]
        print("\nPhân rã theo loại kịch bản trong dataset log:")
        print("-" * 80)
        print(f"{'Loại kịch bản':<34} | {'Tổng số':>10} | {'Baseline bắt':>14} | {'Ghi chú'}")
        print("-" * 80)
        mo_ta = [
            ("exact_reuse", "1. exact_reuse (Trùng nguyên văn)", "Vi phạm thật"),
            ("case_variant", "2. case_variant (Biến thể Hex/0x)", "Vi phạm thật (Baseline bỏ sót)"),
            ("hard_negative", "3. hard_negative (Khác khóa)", "An toàn"),
            ("normal", "4. normal (Giao dịch hợp lệ)", "An toàn"),
        ]
        for key, label, note in mo_ta:
            bat, tong = tk.get(key, [0, 0])
            pct = (bat / tong * 100.0) if tong else 0.0
            print(f"{label:<34} | {tong:>10,} | {bat:>6}/{tong:<7} | {pct:>5.1f}% - {note}")
        print("-" * 80)

    def _in_bang_log_baseline(self, loc: str) -> None:
        if not self.baseline_result:
            return

        rows: list[dict[str, Any]] = []
        for r in self.baseline_result["cac_dong_dang_chu_y"]:
            if loc == "1" and not r["ground_truth"]:
                continue
            if loc == "2" and not (r["ground_truth"] and r["baseline_detected"]):
                continue
            if loc == "3" and not (r["ground_truth"] and not r["baseline_detected"]):
                continue
            if loc == "4" and r["case_type"] != "hard_negative":
                continue
            rows.append(r)

        gioi_han_str = nhap(f"Tổng {len(rows)} bản ghi khớp. Số dòng muốn hiển thị (nhập 'all' để xem hết)", "20")
        if gioi_han_str.lower() == "all":
            hien_thi = rows
        elif gioi_han_str.isdigit() and int(gioi_han_str) > 0:
            hien_thi = rows[: int(gioi_han_str)]
        else:
            hien_thi = rows[:20]

        def _nhan_ket_qua(r: dict[str, Any]) -> str:
            if r["baseline_detected"] and r["ground_truth"]:
                return "BẮT ĐƯỢC"
            if r["baseline_detected"] and not r["ground_truth"]:
                return "BÁO NHẦM"
            if (not r["baseline_detected"]) and r["ground_truth"]:
                return "BỎ SÓT (Biến thể Hex)"
            return "AN TOÀN"

        print(f"\nHiển thị {len(hien_thi)}/{len(rows)} bản ghi:")
        print("-" * LINE_WIDTH)
        print(
            f"{'Log ID':<15} | {'Key ID':<16} | {'Nonce trong log':<26} | "
            f"{'Bit':>3} | {'Loại ca':<13} | {'Kết quả Baseline'}"
        )
        print("-" * LINE_WIDTH)
        for r in hien_thi:
            nonce_disp = r["nonce"] if len(r["nonce"]) <= 26 else r["nonce"][:23] + "..."
            print(
                f"{r['log_id']:<15} | {r['key_id']:<16} | {nonce_disp:<26} | "
                f"{str(r['iv_bits']):>3} | {r['case_type']:<13} | {_nhan_ket_qua(r)}"
            )
        print("-" * LINE_WIDTH)

    def _xem_chi_tiet_log(self) -> None:
        if not self.baseline_result:
            return
        log_id = nhap("Nhập Log ID cần xem chi tiết (ví dụ LOG_2024_000080)")
        tim_thay = next(
            (r for r in self.baseline_result["cac_dong_dang_chu_y"] if r["log_id"].lower() == log_id.lower()),
            None,
        )
        if not tim_thay:
            print(f"[!] Không tìm thấy '{log_id}' trong danh sách các ca đáng chú ý.")
            return

        r = tim_thay
        if r["baseline_detected"] and r["ground_truth"]:
            ket_qua = "BẮT ĐƯỢC"
        elif r["baseline_detected"] and not r["ground_truth"]:
            ket_qua = "BÁO NHẦM"
        elif (not r["baseline_detected"]) and r["ground_truth"]:
            ket_qua = "BỎ SÓT (Biến thể Hex)"
        else:
            ket_qua = "AN TOÀN"

        print("\n" + "-" * LINE_WIDTH)
        print(f"Log ID   : {r['log_id']} | Thời gian: {r['timestamp']} | Dịch vụ: {r['service']}")
        print(f"Key ID   : {r['key_id']} | Loại ca: {r['case_type']} | Log gốc: {r['orig_log_id'] or '(không)'}")
        print(f"Nonce    : {r['nonce']} ({r['iv_bits']}-bit)")
        print(f"Kết quả  : {ket_qua}")
        print("-" * LINE_WIDTH)

    def _menu_baseline(self) -> None:
        if self.baseline_result is None:
            in_tieu_de("QUÉT TRÙNG NONCE TRÊN DATASET LOG (BASELINE O(N))")
            self._chay_baseline()

        while True:
            in_tieu_de("MỤC 2: QUÉT TRÙNG NONCE TRÊN DATASET LOG (BASELINE O(N))")
            if self.baseline_result:
                self._in_tong_quan_baseline()
            else:
                print(f"Chưa có kết quả. File hiện tại: {self.log_path}")

            print("\nTùy chọn:")
            print("  [1] Xem danh sách bản ghi đáng chú ý (lọc theo loại ca)")
            print("  [2] Xem chi tiết 1 bản ghi theo Log ID")
            print("  [3] Xuất các ca vi phạm / bỏ sót ra file CSV")
            print("  [4] Đổi file log CSV và quét lại")
            print("  [0] Quay lại menu chính")

            chon = nhap("Chọn (0-4)")
            if chon == "1":
                if not self.baseline_result:
                    print("[!] Chưa có dữ liệu.")
                    continue
                print("\nChọn bộ lọc:")
                print("  [1] Tất cả ca vi phạm (trùng Nonce)")
                print("  [2] Baseline bắt được (exact_reuse)")
                print("  [3] Baseline bỏ sót (case_variant)")
                print("  [4] Khác khóa (hard_negative - An toàn)")
                loc = nhap("Bộ lọc", "1")
                self._in_bang_log_baseline(loc)
                tam_dung()
            elif chon == "2":
                self._xem_chi_tiet_log()
                tam_dung()
            elif chon == "3":
                if not self.baseline_result:
                    print("[!] Chưa có dữ liệu để xuất.")
                    continue
                mac_dinh = os.path.join(ROOT, "ket_qua_baseline_nonce.csv")
                out_path = nhap("Đường dẫn file CSV xuất", mac_dinh)
                try:
                    n = xuat_ket_qua_baseline_csv(self.baseline_result, out_path)
                    print(f"[OK] Đã xuất {n} dòng ra file: {out_path}")
                except Exception as exc:
                    print(f"[LỖI] Không thể xuất CSV: {exc}")
                tam_dung()
            elif chon == "4":
                self.log_path = nhap("Đường dẫn file log CSV mới", self.log_path)
                self._chay_baseline()
            elif chon == "0":
                break
            else:
                print("[!] Lựa chọn không hợp lệ.")

    # =========================================================================
    # MỤC 3: THỬ NGHIỆM AES-GCM & KIỂM TRA TÁI SỬ DỤNG NONCE
    # =========================================================================
    def _in_trang_thai_manual(self) -> None:
        key_bits = len(bytes.fromhex(self.key_hex)) * 8 if self.key_hex else 0
        nonce_bits = len(bytes.fromhex(self.nonce_hex)) * 8 if self.nonce_hex else 0
        print(f"Key (HEX)       : {self.key_hex} ({key_bits}-bit)")
        print(f"Nonce (HEX)     : {self.nonce_hex} ({nonce_bits}-bit)")
        print(f"Plaintext       : {self.plaintext}")
        if self.ciphertext_hex or self.tag_hex:
            print(f"Ciphertext (HEX): {self.ciphertext_hex or '(rỗng)'}")
            print(f"Tag (HEX)       : {self.tag_hex}")

    def _doi_key(self) -> None:
        print("\n  [1] Sinh ngẫu nhiên 128-bit   [2] Sinh 192-bit   [3] Sinh 256-bit   [4] Tự nhập HEX")
        c = nhap("Chọn", "1")
        try:
            if c == "1":
                self.key_hex = sinh_key_hex(128)
            elif c == "2":
                self.key_hex = sinh_key_hex(192)
            elif c == "3":
                self.key_hex = sinh_key_hex(256)
            elif c == "4":
                raw = chuan_hoa_hex_input(nhap("Nhập Key (HEX 16/24/32 byte)"), "Key")
                if len(raw) not in (16, 24, 32):
                    raise ValueError(f"Key AES phải 16, 24 hoặc 32 byte (hiện có {len(raw)} byte).")
                self.key_hex = raw.hex().upper()
            else:
                print("[!] Không thay đổi Key.")
                return
            print(f"[OK] Key mới: {self.key_hex}")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _doi_nonce(self) -> None:
        print("\n  [1] Sinh ngẫu nhiên 12 byte (96-bit chuẩn)   [2] Sinh độ dài khác   [3] Tự nhập HEX")
        c = nhap("Chọn", "1")
        try:
            if c == "1":
                self.nonce_hex = sinh_nonce_hex(12)
            elif c == "2":
                n_str = nhap("Số byte Nonce (ví dụ 12, 15, 16)", "12")
                self.nonce_hex = sinh_nonce_hex(int(n_str))
            elif c == "3":
                raw = chuan_hoa_hex_input(nhap("Nhập Nonce (HEX)"), "Nonce")
                self.nonce_hex = raw.hex().upper()
            else:
                print("[!] Không thay đổi Nonce.")
                return
            print(f"[OK] Nonce mới: {self.nonce_hex}")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _encrypt_manual(self) -> None:
        try:
            pt_text = nhap("Nhập Plaintext (Enter để giữ nguyên)", self.plaintext)
            key = chuan_hoa_hex_input(self.key_hex, "Key")
            nonce = chuan_hoa_hex_input(self.nonce_hex, "Nonce")
            res = ma_hoa_aes_gcm(pt_text.encode("utf-8"), key, nonce)

            self.plaintext = pt_text
            self.ciphertext_hex = res["ciphertext_hex"]
            self.tag_hex = res["tag_hex"]

            print("\n--- KẾT QUẢ MÃ HÓA AES-GCM ---")
            print(f"Thuật toán      : AES-{res['key_bits']}-GCM (Nonce: {res['nonce_bits']}-bit, Tag: {res['tag_bits']}-bit)")
            print(f"Plaintext       : {self.plaintext}")
            print(f"Key (HEX)       : {self.key_hex}")
            print(f"Nonce (HEX)     : {res['nonce_hex']}")
            print(f"Ciphertext (HEX): {res['ciphertext_hex']}")
            print(f"Tag (HEX)       : {res['tag_hex']}")
            print(f"Gói Base64      : {res['packet_b64']}")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _decrypt_manual(self) -> None:
        try:
            ct_input = nhap("Ciphertext (HEX)", self.ciphertext_hex)
            tag_input = nhap("Tag (HEX)", self.tag_hex)
            key = chuan_hoa_hex_input(self.key_hex, "Key")
            nonce = chuan_hoa_hex_input(self.nonce_hex, "Nonce")
            ct = chuan_hoa_hex_input(ct_input, "Ciphertext", cho_phep_rong=True)
            tag = chuan_hoa_hex_input(tag_input, "Tag")

            pt = giai_ma_aes_gcm(ct, key, nonce, tag)
            decoded = pt.decode("utf-8", errors="replace")
            self.plaintext = decoded
            print("\n--- KẾT QUẢ GIẢI MÃ ---")
            print("[OK] Xác thực Tag hợp lệ!")
            print(f"Plaintext khôi phục: {decoded}")
        except InvalidTag:
            print("\n--- KẾT QUẢ GIẢI MÃ ---")
            print("[BỊ CHẶN - InvalidTag] Xác thực Tag thất bại: sai Key/Nonce hoặc bản mã/Tag đã bị sửa đổi!")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _tamper_manual(self) -> None:
        if not self.ciphertext_hex:
            print("[!] Chưa có Ciphertext. Hãy chạy [3] Mã hóa (Encrypt) trước.")
            return
        try:
            ct = bytearray(chuan_hoa_hex_input(self.ciphertext_hex, "Ciphertext"))
            cu = self.ciphertext_hex
            ct[0] ^= 0x01
            self.ciphertext_hex = ct.hex().upper()
            print("\n--- SỬA 1 BIT ĐẦU CỦA CIPHERTEXT ---")
            print(f"Ciphertext cũ : {cu}")
            print(f"Ciphertext mới: {self.ciphertext_hex}")

            key = chuan_hoa_hex_input(self.key_hex, "Key")
            nonce = chuan_hoa_hex_input(self.nonce_hex, "Nonce")
            tag = chuan_hoa_hex_input(self.tag_hex, "Tag")
            try:
                giai_ma_aes_gcm(bytes(ct), key, nonce, tag)
                print("[CẢNH BÁO] Giải mã vẫn thành công ngoài dự kiến!")
            except InvalidTag:
                print("[OK - ĐÃ CHẶN] Thử giải mã ngay lập tức báo lỗi InvalidTag (đảm bảo tính toàn vẹn AEAD).")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _test_reuse_manual(self) -> None:
        try:
            p1 = nhap("Nhập Plaintext 1 (P1)", self.p1)
            p2 = nhap("Nhập Plaintext 2 (P2)", self.p2)
            self.p1, self.p2 = p1, p2

            key = chuan_hoa_hex_input(self.key_hex, "Key")
            nonce = chuan_hoa_hex_input(self.nonce_hex, "Nonce")
            kq = demo_loi_trung_nonce(p1, p2, key, nonce)

            print("\n--- MINH HỌA LỖI TÁI SỬ DỤNG NONCE (C1 XOR C2 == P1 XOR P2) ---")
            print(f"Key dùng chung            : {kq['key_hex']}")
            print(f"Nonce dùng chung          : {kq['nonce_hex']}")
            print(f"Plaintext 1 (P1)          : {p1}")
            print(f"Plaintext 2 (P2)          : {p2}")
            print(f"C1 (HEX)                  : {kq['c1_hex']}")
            print(f"C2 (HEX)                  : {kq['c2_hex']}")
            print(f"C1 XOR C2                 : {kq['c1_xor_c2_hex']}")
            print(f"P1 XOR P2                 : {kq['p1_xor_p2_hex']}")
            print(f"C1^C2 == P1^P2            : {kq['khop_tuyet_doi']}")
            print(f"Khôi phục P2 từ P1^(C1^C2): {kq['p2_khoi_phuc']} ({kq['so_byte_bi_lo']} byte bị lộ)")
        except Exception as exc:
            print(f"[LỖI] {exc}")

    def _menu_manual(self) -> None:
        while True:
            in_tieu_de("MỤC 3: THỬ NGHIỆM AES-GCM & KIỂM TRA TÁI SỬ DỤNG NONCE")
            self._in_trang_thai_manual()
            print("\nTùy chọn:")
            print("  [1] Sinh / Đổi Key (HEX)")
            print("  [2] Sinh / Đổi Nonce (HEX)")
            print("  [3] Nhập Plaintext & Mã hóa (Encrypt)")
            print("  [4] Giải mã (Decrypt)")
            print("  [5] Sửa 1 bit bản mã & kiểm tra InvalidTag")
            print("  [6] Chạy thử trùng Nonce (C1 XOR C2 == P1 XOR P2)")
            print("  [0] Quay lại menu chính")

            chon = nhap("Chọn (0-6)")
            if chon == "1":
                self._doi_key()
                tam_dung()
            elif chon == "2":
                self._doi_nonce()
                tam_dung()
            elif chon == "3":
                self._encrypt_manual()
                tam_dung()
            elif chon == "4":
                self._decrypt_manual()
                tam_dung()
            elif chon == "5":
                self._tamper_manual()
                tam_dung()
            elif chon == "6":
                self._test_reuse_manual()
                tam_dung()
            elif chon == "0":
                break
            else:
                print("[!] Lựa chọn không hợp lệ.")


def main() -> None:
    if "--self-test" in sys.argv:
        self_test(DEFAULT_NIST_DATASET, DEFAULT_LOG_DATASET)
        return
    try:
        TerminalDemoApp().run()
    except (KeyboardInterrupt, EOFError):
        print("\nĐã dừng chương trình.")


if __name__ == "__main__":
    main()
