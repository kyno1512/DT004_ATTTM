"""Bộ kiểm thử tự động (Unit Test / Integration / Negative Test) cho đồ án DT004.
Chạy bằng lệnh: pytest
"""
from __future__ import annotations

import os
import sys

# Thêm thư mục src vào sys.path để pytest import được module
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

try:
    from data_loader import doc_vector_acvp, sinh_tap_nhat_ky
    from database import ket_noi_csdl, luu_nhat_ky_sqlite, tao_bang_nhat_ky, thong_ke_csdl
    from detectors import BaselineDetector, ProposedDetector, chuan_hoa_hex
    from evaluator import tinh_cac_chi_so
except ImportError:
    from src.data_loader import doc_vector_acvp, sinh_tap_nhat_ky
    from src.database import ket_noi_csdl, luu_nhat_ky_sqlite, tao_bang_nhat_ky, thong_ke_csdl
    from src.detectors import BaselineDetector, ProposedDetector, chuan_hoa_hex
    from src.evaluator import tinh_cac_chi_so



def test_chuan_hoa_hex() -> None:
    """[Unit Test] Kiểm tra hàm chuẩn hóa chuỗi hex về dạng duy nhất."""
    assert chuan_hoa_hex("0xABCD") == "abcd"
    assert chuan_hoa_hex(" ab:cd ") == "abcd"
    assert chuan_hoa_hex("A1-B2-C3") == "a1b2c3"
    assert chuan_hoa_hex("") == ""
    assert chuan_hoa_hex(None) == ""


def test_ca_binh_thuong_khong_vi_pham() -> None:
    """[Unit Test] Kiểm tra phiên mã hóa bình thường, chưa trùng lặp."""
    b = BaselineDetector()
    p = ProposedDetector()
    log = {"log_id": "T1", "key_id": "key_1", "nonce": "nonce_1"}

    # Lần đầu tiên xuất hiện -> Cả hai phải trả về False (An toàn)
    assert b.kiem_tra_va_cap_nhat(log) is False
    assert p.kiem_tra_va_cap_nhat(log) is False


def test_phat_hien_trung_nonce_nguyen_van() -> None:
    """[Unit Test] Kiểm tra phát hiện vi phạm khi lặp lại đúng (key, nonce)."""
    b = BaselineDetector()
    p = ProposedDetector()
    log1 = {"log_id": "T1", "key_id": "key_1", "nonce": "nonce_1"}
    log2 = {"log_id": "T2", "key_id": "key_1", "nonce": "nonce_1"}

    b.kiem_tra_va_cap_nhat(log1)
    p.kiem_tra_va_cap_nhat(log1)

    # Lần 2 lặp lại đúng (key_1, nonce_1) -> Cả hai phải báo động True (Vi phạm)
    assert b.kiem_tra_va_cap_nhat(log2) is True
    assert p.kiem_tra_va_cap_nhat(log2) is True


def test_bap_bay_dinh_dang_case_variant() -> None:
    """[Unit Test] Kiểm tra lỗi triển khai thực tế: chữ hoa / chữ thường và tiền tố 0x."""
    b = BaselineDetector()
    p = ProposedDetector()
    log1 = {"log_id": "T1", "key_id": "key_1", "nonce": "a1b2c3"}
    log2 = {"log_id": "T2", "key_id": "key_1", "nonce": "0xA1B2C3"}  # Cùng byte nhưng viết HOA & có 0x

    b.kiem_tra_va_cap_nhat(log1)
    p.kiem_tra_va_cap_nhat(log1)

    # Baseline không chuẩn hóa chuỗi nên bị BỎ SÓT (False)
    assert b.kiem_tra_va_cap_nhat(log2) is False

    # Proposed có chuẩn hóa hex nên BẮT ĐƯỢC chính xác (True)
    assert p.kiem_tra_va_cap_nhat(log2) is True


def test_negative_cung_nonce_khac_khoa() -> None:
    """[Negative Test] Kiểm tra ca cùng nonce nhưng KHÁC khóa AES.
    
    Theo chuẩn AES-GCM: Nonce chỉ cần duy nhất đối với cùng 1 khóa. Khác khóa thì an toàn!
    Hệ thống KHÔNG ĐƯỢC báo động nhầm (False Alarm = 0).
    """
    b = BaselineDetector()
    p = ProposedDetector()
    log1 = {"log_id": "T1", "key_id": "key_ALPHA", "nonce": "nonce_shared_123"}
    log2 = {"log_id": "T2", "key_id": "key_BETA", "nonce": "nonce_shared_123"}  # KHÁC KHÓA

    b.kiem_tra_va_cap_nhat(log1)
    p.kiem_tra_va_cap_nhat(log1)

    # Khác khóa thì không vi phạm -> Cả hai phải trả về False (An toàn)
    assert b.kiem_tra_va_cap_nhat(log2) is False
    assert p.kiem_tra_va_cap_nhat(log2) is False


def test_tich_hop_sqlite_va_index(tmp_path) -> None:
    """[Integration Test] Kiểm tra khởi tạo CSDL SQLite, đánh Index và lưu trữ log."""
    db_file = str(tmp_path / "test_logs.db")
    test_logs = [
        {"log_id": "L1", "timestamp": "2026-01-01T00:00:00Z", "service": "auth", "key_id": "k1", "nonce": "n1", "is_reused": 0, "case_type": "normal"},
        {"log_id": "L2", "timestamp": "2026-01-01T00:00:05Z", "service": "auth", "key_id": "k1", "nonce": "n1", "is_reused": 1, "case_type": "exact_reuse", "orig_log_id": "L1"},
    ]

    so_luong = luu_nhat_ky_sqlite(test_logs, db_file, lam_moi=True)
    assert so_luong == 2

    stats = thong_ke_csdl(db_file)
    assert stats["tong_so_log"] == 2
    assert stats["so_vi_pham"] == 1


def test_tinh_cac_chi_so_accuracy_va_edge_cases() -> None:
    """[Unit Test] Kiểm tra tính toán Accuracy và xử lý an toàn ngoại lệ total == 0."""
    # Ca bình thường: 2 đúng (1 TP, 1 TN), 2 sai (1 FP, 1 FN) -> Accuracy = (1+1)/4 * 100 = 50.0%
    y_true = [1, 0, 0, 1]
    y_pred = [1, 0, 1, 0]
    metrics = tinh_cac_chi_so(y_true, y_pred, thoi_gian_giay=1.0, ram_kb=100.0)
    assert "accuracy" in metrics
    assert metrics["accuracy"] == 50.0
    assert metrics["tp"] == 1
    assert metrics["tn"] == 1
    assert metrics["fp"] == 1
    assert metrics["fn"] == 1

    # Ca đặc biệt: total == 0 (tập kiểm thử rỗng) -> Không văng ZeroDivisionError, trả về 0.0 an toàn
    metrics_empty = tinh_cac_chi_so([], [], thoi_gian_giay=0.0, ram_kb=0.0)
    assert metrics_empty["accuracy"] == 0.0
    assert metrics_empty["precision"] == 100.0
    assert metrics_empty["recall"] == 0.0


def test_sinh_tap_nhat_ky_nist_counter_mode() -> None:
    """[Unit Test] Kiểm tra 60 dòng đầu giữ nguyên vector NIST và dòng sau tăng theo Counter Mode."""
    duong_dan_acvp = os.path.join(ROOT, "data", "raw", "internalProjection.json")
    vector_mau, _ = doc_vector_acvp(duong_dan_acvp)
    logs = sinh_tap_nhat_ky(vector_mau, seed=2024, so_luong=500, ty_le_trung=0.03, ty_le_hard_neg=0.02)

    assert len(logs) == 500
    # 60 dòng đầu tiên phải khớp 100% với 60 vector NIST gốc
    for idx, mau in enumerate(vector_mau):
        assert logs[idx]["key_id"] == mau["key_id"]
        assert logs[idx]["nonce"] == mau["iv_hex"]
        assert logs[idx]["is_reused"] == 0
        assert logs[idx]["case_type"] == "normal"

    # Kiểm tra các dòng normal sau đó tăng tuần tự (iv_goc_int + k) từ IV gốc của NIST
    iv_goc_theo_key = {m["key_id"]: (int(m["iv_hex"], 16), m["iv_bits"]) for m in vector_mau}
    p = ProposedDetector()
    for ban_ghi in logs:
        du_doan = p.kiem_tra_va_cap_nhat(ban_ghi)
        assert du_doan == bool(ban_ghi["is_reused"]), f"Sai lệch ở {ban_ghi['log_id']} ({ban_ghi['case_type']})"
        if ban_ghi["case_type"] == "normal":
            iv_goc_int, iv_bits = iv_goc_theo_key[ban_ghi["key_id"]]
            delta = (int(ban_ghi["nonce"], 16) - iv_goc_int) % (1 << iv_bits)
            assert 0 <= delta < 500

