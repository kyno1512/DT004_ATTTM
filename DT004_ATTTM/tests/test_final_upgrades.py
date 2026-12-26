"""Bộ kiểm thử bổ sung cho các nâng cấp Cuối Kỳ (DT004):
- Đọc & làm sạch 3 nguồn chuẩn công khai (NIST ACVP, Google Wycheproof, PyCA/NIST CAVS 14.0) + Manifest SHA-256.
- Kiểm chứng đầy đủ 5 bộ phát hiện (Baseline, RawHashSet, NonceOnlySet, SQLiteIndex, Proposed) & đa định dạng hex.
- Kiểm định thống kê McNemar & Bootstrap 95% CI.
- Minh họa hậu quả mật mã học tái sử dụng Nonce (C1 XOR C2 == P1 XOR P2).
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from aes_gcm_gk import demo_loi_trung_nonce  # noqa: E402
from data_loader import (  # noqa: E402
    doc_vector_cavs_rsp,
    doc_vector_wycheproof,
    tinh_sha256,
)
from detectors import (  # noqa: E402
    NonceOnlySetDetector,
    ProposedDetector,
    RawHashSetDetector,
    SQLiteIndexDetector,
)
from evaluator import kiem_dinh_mcnemar, uoc_luong_bootstrap_ci, uoc_luong_bootstrap_ghep_cap  # noqa: E402


def test_doc_va_lam_sach_wycheproof() -> None:
    """[Unit Test] Kiểm tra đọc Google Wycheproof: lọc bỏ ca IV rỗng và khử trùng lặp."""
    duong_dan = os.path.join(ROOT, "data", "raw", "aes_gcm_test.json")
    vectors, stats = doc_vector_wycheproof(duong_dan)

    assert stats["tong_so_vector_goc"] == 316
    assert stats["so_vector_loai_bo_loi"] > 0  # Có lọc ca ZeroLengthIv (CVE-2017-7822)
    assert stats["so_vector_trung"] > 0        # Có khử trùng cặp (key, iv)
    assert len(vectors) == stats["so_vector_hop_le"]
    assert all(len(v["key_id"]) == 16 and len(v["iv_hex"]) > 0 for v in vectors)


def test_doc_va_lam_sach_cavs_pyca_rsp() -> None:
    """[Unit Test] Kiểm tra đọc PyCA cryptography / NIST CAVS 14.0 (.rsp)."""
    duong_dan = os.path.join(ROOT, "data", "raw", "gcmEncryptExtIV256.rsp")
    vectors, stats = doc_vector_cavs_rsp(duong_dan)

    assert stats["tong_so_vector_goc"] >= 7000
    assert len(vectors) == stats["so_vector_hop_le"]
    assert all(v["key_bits"] == 256 for v in vectors[:50])


def test_manifest_xac_thuc_sha256_ca_3_nguon() -> None:
    """[Integration Test] Đảm bảo manifest.json ghi đủ 3 nguồn và khớp SHA-256 thật trên đĩa."""
    manifest_path = os.path.join(ROOT, "data", "manifest.json")
    assert os.path.exists(manifest_path)

    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "datasets" in data and len(data["datasets"]) == 3
    for ds in data["datasets"]:
        raw_path = os.path.join(ROOT, "data", "raw", ds["file"])
        assert os.path.exists(raw_path)
        assert tinh_sha256(raw_path) == ds["sha256"]


def test_ablation_raw_hash_set_bo_sot_bien_the() -> None:
    """[Ablation 1] RawHashSet (bỏ chuẩn hóa) nhanh O(1) nhưng bỏ sót biến thể chữ HOA / 0x / ':'."""
    det = RawHashSetDetector()
    det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "a1b2c3d4"})
    assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "a1b2c3d4"}) is True
    assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "0xA1B2C3D4"}) is False
    assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "a1:b2:c3:d4"}) is False


def test_ablation_nonce_only_set_bao_dong_gia_hard_negative() -> None:
    """[Ablation 2 / Negative Test] NonceOnlySet (bỏ key_id) gây báo động giả khi khác khóa."""
    det = NonceOnlySetDetector()
    assert det.kiem_tra_va_cap_nhat({"key_id": "key_A", "nonce": "a1b2c3d4"}) is False
    # Khác khóa nhưng cùng nonce -> theo AES-GCM là an toàn, nhưng NonceOnlySet báo nhầm True
    assert det.kiem_tra_va_cap_nhat({"key_id": "key_B", "nonce": "a1b2c3d4"}) is True


def test_sqlite_index_detector_chinh_xac_va_don_dep() -> None:
    """[Integration Test] SQLiteIndexDetector bắt đủ biến thể, không báo nhầm và dọn file tạm."""
    det = SQLiteIndexDetector()
    try:
        assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "a1b2c3d4"}) is False
        assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "0xA1:B2:C3:D4"}) is True
        assert det.kiem_tra_va_cap_nhat({"key_id": "k2", "nonce": "a1b2c3d4"}) is False
    finally:
        temp_path = det._temp_path
        det.close()
        assert temp_path is None or not os.path.exists(temp_path)


def test_proposed_bat_tron_da_dinh_dang_hex() -> None:
    """[Unit Test] ProposedDetector bắt trọn mọi kiểu ngụy trang định dạng hex thực tế."""
    det = ProposedDetector()
    assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": "0123456789abcdef"}) is False
    for bien_the in ["0x0123456789ABCDEF", "01:23:45:67:89:ab:cd:ef", "0123-4567-89AB-CDEF", "  0x0123456789abcdef  "]:
        assert det.kiem_tra_va_cap_nhat({"key_id": "k1", "nonce": bien_the}) is True


def test_kiem_dinh_mcnemar_va_bootstrap_ci() -> None:
    """[Unit Test] Kiểm tra toán học hàm McNemar p-value và Bootstrap 95% CI."""
    y_true = [1] * 100 + [0] * 900
    y_prop = [1] * 100 + [0] * 900
    y_base = [1] * 50 + [0] * 50 + [0] * 900  # Baseline bỏ sót 50/100 vi phạm

    mc = kiem_dinh_mcnemar(y_true, y_prop, y_base)
    assert mc["b_proposed_wins"] == 50
    assert mc["c_other_wins"] == 0
    assert mc["p_value"] < 0.001
    assert mc["significant_001"] is True

    ci = uoc_luong_bootstrap_ci(y_true, y_base, n_bootstrap=500, seed=42)
    assert ci["recall"]["ci_low"] <= ci["recall"]["mean"] <= ci["recall"]["ci_high"]

    delta_ci = uoc_luong_bootstrap_ghep_cap(y_true, y_prop, y_base, n_bootstrap=500, seed=42)
    assert delta_ci["delta_recall"]["ci_low"] > 35.0


def test_minh_hoa_hau_qua_xor_tai_su_dung_nonce() -> None:
    """[Security Test] Kiểm chứng định lý Shannon: lặp Nonce làm C1 XOR C2 == P1 XOR P2 và lộ P2."""
    key = bytes.fromhex("00" * 32)
    nonce = bytes.fromhex("11" * 12)
    kq = demo_loi_trung_nonce("Tin_nhan_bi_mat_01", "Mat_khau_quan_tri!", key, nonce)

    assert kq["khop_tuyet_doi"] is True
    assert kq["c1_xor_c2_hex"] == kq["p1_xor_p2_hex"]
    assert kq["p2_khoi_phuc"] == "Mat_khau_quan_tri!"
