"""Kiểm thử tự động đối chiếu trực tiếp 5 Luận điểm & Giả thuyết thực nghiệm
từ bài báo nền: Harry Halpin, 'The adversary: the philosophy of cryptography',
Journal of Cybersecurity, 2025 (Oxford University Press).
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

try:
    from database import ket_noi_csdl, thong_ke_csdl
    from detectors import BaselineDetector, ProposedDetector, chuan_hoa_hex, tao_canh_bao_siem
except ImportError:
    from src.database import ket_noi_csdl, thong_ke_csdl
    from src.detectors import BaselineDetector, ProposedDetector, chuan_hoa_hex, tao_canh_bao_siem



def test_luan_diem_1_loi_khau_trien_khai_implementation_details():
    """LUẬN ĐIỂM 1 (Trang 9-10 Halpin 2025):
    'Lý thuyết chứng minh an toàn thất bại vì bỏ qua chi tiết triển khai phần mềm (CRIME, BREACH)'.
    
    Kiểm chứng: Log thực tế ghi lẫn lộn hoa/thường ('0x1A2B' vs '1a2b').
    - Baseline (bỏ qua triển khai): BỎ SÓT vi phạm.
    - Proposed (chuẩn hóa triển khai): BẮT TRỌN vi phạm.
    """
    b = BaselineDetector()
    p = ProposedDetector()
    
    log1 = {"log_id": "L1", "key_id": "key_01", "nonce": "6a76985a"}
    log2 = {"log_id": "L2", "key_id": "key_01", "nonce": "0x6A76985A"}  # Cùng byte nhưng viết HOA & prefix 0x
    
    b.kiem_tra_va_cap_nhat(log1)
    p.kiem_tra_va_cap_nhat(log1)
    
    # Baseline bị mù trước khâu triển khai -> Bỏ sót (False)
    assert b.kiem_tra_va_cap_nhat(log2) is False, "Baseline phải bỏ sót để chứng minh luận điểm của Halpin"
    # Proposed bắt được nhờ chuẩn hóa triển khai (True)
    assert p.kiem_tra_va_cap_nhat(log2) is True, "Proposed phải bắt được vi phạm"


def test_luan_diem_2_shannon_tai_su_dung_khoa_lam_lo_ban_ro():
    """LUẬN ĐIỂM 2 (Trang 4 Halpin 2025):
    'Shannon chứng minh nếu khóa/vật liệu mật mã bị tái sử dụng, đối thủ có thể phá vỡ an toàn'.
    
    Kiểm chứng: Lặp cặp (key_id, nonce) trên AES-GCM làm lộ XOR bản rõ và mất tag GHASH.
    Hệ thống phát hiện phải đạt độ nhạy Recall = 100% đối với vi phạm này.
    """
    p = ProposedDetector()
    log1 = {"log_id": "L1", "key_id": "master_key_1", "nonce": "iv_session_abc"}
    log2 = {"log_id": "L2", "key_id": "master_key_1", "nonce": "iv_session_abc"}
    
    assert p.kiem_tra_va_cap_nhat(log1) is False
    assert p.kiem_tra_va_cap_nhat(log2) is True, "Phải bắt trọn vi phạm tái sử dụng nonce trên cùng khóa"


def test_luan_diem_3_ap_luc_van_hanh_va_ca_nhieu_hard_negative():
    """LUẬN ĐIỂM 3 (Trang 4 Halpin 2025):
    'Áp lực tạo lượng lớn vật liệu khóa dẫn đến vô tình tái sử dụng khóa (như dự án Venona)'.
    
    Kiểm chứng: Trong hệ thống quy mô lớn, hai dịch vụ độc lập ngẫu nhiên sinh cùng nonce nhưng KHÁC khóa.
    Theo AES-GCM, điều này HOÀN TOÀN AN TOÀN, hệ thống KHÔNG ĐƯỢC báo động giả (False Alarm = 0).
    """
    p = ProposedDetector()
    log_service_a = {"log_id": "L1", "key_id": "key_service_A", "nonce": "shared_nonce_999"}
    log_service_b = {"log_id": "L2", "key_id": "key_service_B", "nonce": "shared_nonce_999"}
    
    p.kiem_tra_va_cap_nhat(log_service_a)
    # Khác khóa -> Không vi phạm -> Phải an toàn (False)
    assert p.kiem_tra_va_cap_nhat(log_service_b) is False, "Hard Negative không được phép báo động giả"


def test_luan_diem_4_ghi_log_ngan_ngua_gia_mao_va_chong_ro_ri():
    """LUẬN ĐIỂM 4 (Trang 11 Halpin 2025):
    '...ghi nhật ký đối với tài liệu khóa để ngăn chặn giả mạo (kể cả cho TLS)...'
    
    Kiểm chứng:
    1. Cảnh báo SIEM xuất ra đầy đủ thông tin truy vết sự cố.
    2. Data Minimization: Log và Alert TUYỆT ĐỐI KHÔNG chứa Plaintext hay Raw Master Key.
    """
    log_vi_pham = {
        "log_id": "LOG_SEC_001",
        "timestamp": "2026-10-19T06:00:00Z",
        "service": "payment",
        "key_id": "key_fingerprint_88",
        "nonce": "1a2b3c4d5e6f",
    }
    alert = tao_canh_bao_siem(log_vi_pham, "ProposedDetector")
    
    assert alert["event"] == "NONCE_REUSE_DETECTED"
    assert alert["severity"] == "CRITICAL"
    assert alert["key_id"] == "key_fingerprint_88"
    assert "raw_key" not in alert and "key" not in alert
    assert "plaintext" not in alert


def test_luan_diem_5_toi_luyen_ly_thuyet_bang_thuc_nghiem_thong_ke():
    """LUẬN ĐIỂM 5 (Trang 13 Halpin 2025):
    'Lý thuyết trừu tượng phải được tôi luyện bằng nghiên cứu thực nghiệm và thống kê'.
    
    Kiểm chứng: Báo cáo thống kê trung bình (Mean) và độ lệch chuẩn (Std) qua đa seed (summary_stats.json)
    chứng minh Proposed vượt trội toàn diện so với Baseline về Recall và Tốc độ.
    """
    stats_path = os.path.join(ROOT, "results", "experiments", "summary_stats.json")
    assert os.path.exists(stats_path), "Tệp kết quả thống kê đa seed (summary_stats.json) phải tồn tại"
    
    with open(stats_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    # Kiểm chứng số lượng seed kiểm định >= 3
    assert data["so_seed"] >= 3
    # Kiểm chứng Recall Proposed đạt 100%
    assert data["proposed"]["recall"]["mean"] == 100.0
    # Kiểm chứng Tốc độ Proposed nhanh vượt trội (> 100,000 log/s)
    assert data["proposed"]["processing_rate"]["mean"] > 100000.0
    # Kiểm chứng False Alarm bằng 0%
    assert data["proposed"]["false_alarm"]["mean"] == 0.0
