"""Module Bộ phát hiện & Cảnh báo SIEM (Phần 2 - DT004):
Định nghĩa 5 bộ phát hiện để vừa đối sánh Baseline vừa thực hiện kiểm chứng Ablation:
  1. BaselineDetector (LinearRawDetector) : Danh sách O(N), KHÔNG chuẩn hóa hex.
  2. RawHashSetDetector                   : Bảng băm O(1), BỎ chuẩn hóa hex (Ablation 1).
  3. NonceOnlySetDetector                 : Bảng băm O(1) có chuẩn hóa, BỎ ghép key_id (Ablation 2).
  4. SQLiteIndexDetector                  : Tra cứu qua chỉ mục B-Tree SQLite (Đối chứng CSDL).
  5. ProposedDetector                     : Bảng băm O(1) + Chuẩn hóa hex + Ghép cặp (key_id, nonce).
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from typing import Any


# ==============================================================================
# 1. HÀM CHUẨN HÓA CHUỖI HEX TOÀN DIỆN
# ==============================================================================
def chuan_hoa_hex(gia_tri: str | None) -> str:
    """Đưa chuỗi hex về dạng chuẩn chữ thường, bỏ '0x' và các ký tự phân tách (' ', ':', '-', '_').

    Ví dụ:
      '0xAB:CD-EF'  -> 'abcdef'
      '  A1B2C3  '  -> 'a1b2c3'
    """
    if gia_tri is None:
        return ""
    s = str(gia_tri).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    for ky_tu in (" ", ":", "-", "_"):
        s = s.replace(ky_tu, "")
    return s


# ==============================================================================
# 2. NĂM BỘ PHÁT HIỆN (BASELINE, ABLATION & PROPOSED)
# ==============================================================================
class BaselineDetector:
    """[Bộ 1 - Baseline gốc] Lưu vào List, duyệt tuyến tính O(N) và KHÔNG chuẩn hóa hex.

    Hạn chế:
      - Chậm theo thời gian O(N^2) khi quét N bản ghi.
      - Bỏ sót toàn bộ ca biến thể định dạng (case_variant: chữ HOA, 0x, ':', '-').
    """

    def __init__(self) -> None:
        self.ma = "linear_raw"
        self.ten = "1. Baseline (Linear List O(N))"
        self.vai_tro = "Baseline gốc"
        self.danh_sach_da_gap: list[tuple[str, str]] = []

    def kiem_tra_va_cap_nhat(self, ban_ghi: dict[str, Any]) -> bool:
        """Duyệt từng phần tử trong List: trùng nguyên văn (key_id, nonce) thì báo True."""
        khoa = str(ban_ghi.get("key_id", ""))
        nonce = str(ban_ghi.get("nonce", ""))
        cap_hien_tai = (khoa, nonce)

        for cap_da_luu in self.danh_sach_da_gap:
            if cap_da_luu == cap_hien_tai:
                return True

        self.danh_sach_da_gap.append(cap_hien_tai)
        return False

    def reset(self) -> None:
        self.danh_sach_da_gap.clear()


# Bí danh rõ nghĩa hơn, giữ nguyên BaselineDetector để tương thích 100% với code & test cũ
LinearRawDetector = BaselineDetector


class RawHashSetDetector:
    """[Bộ 2 - Ablation 1: Bỏ chuẩn hóa] Dùng bảng băm Set O(1) nhưng KHÔNG chuẩn hóa hex.

    Mục đích Ablation: Chứng minh dù tăng tốc lên O(1), nếu tháo bước chuẩn hóa chuỗi hex
    thì vẫn bị mù trước ca biến thể (case_variant), tụt Recall xuống khoảng ~50%.
    """

    def __init__(self) -> None:
        self.ma = "raw_hash_set"
        self.ten = "2. Raw Hash Set (Không chuẩn hóa)"
        self.vai_tro = "Ablation: Bỏ chuẩn hóa"
        self.tap_hop_da_gap: set[tuple[str, str]] = set()

    def kiem_tra_va_cap_nhat(self, ban_ghi: dict[str, Any]) -> bool:
        """Tra bảng băm O(1) bằng chuỗi thô nguyên văn (chưa chuẩn hóa)."""
        khoa = str(ban_ghi.get("key_id", ""))
        nonce = str(ban_ghi.get("nonce", ""))
        cap_tho = (khoa, nonce)

        if cap_tho in self.tap_hop_da_gap:
            return True

        self.tap_hop_da_gap.add(cap_tho)
        return False

    def reset(self) -> None:
        self.tap_hop_da_gap.clear()


class NonceOnlySetDetector:
    """[Bộ 3 - Ablation 2: Bỏ ghép khóa] Có chuẩn hóa hex & Set O(1), nhưng CHỈ kiểm tra Nonce.

    Mục đích Ablation: Chứng minh nếu chỉ lưu `nonce` mà bỏ quên `key_id`, bộ phát hiện sẽ
    báo động giả (False Alarm) hàng loạt ở ca `hard_negative` (cùng Nonce nhưng khác khóa).
    """

    def __init__(self) -> None:
        self.ma = "nonce_only_set"
        self.ten = "3. Nonce-Only Set (Bỏ ghép khóa)"
        self.vai_tro = "Ablation: Bỏ key_id"
        self.nonce_da_gap: set[str] = set()

    def kiem_tra_va_cap_nhat(self, ban_ghi: dict[str, Any]) -> bool:
        """Chỉ kiểm tra trùng Nonce (bỏ qua key_id) -> dễ dính báo động giả ở hard_negative."""
        nonce = chuan_hoa_hex(ban_ghi.get("nonce", ""))

        if nonce in self.nonce_da_gap:
            return True

        self.nonce_da_gap.add(nonce)
        return False

    def reset(self) -> None:
        self.nonce_da_gap.clear()


class SQLiteIndexDetector:
    """[Bộ 4 - Đối chứng CSDL] Chuẩn hóa hex + ghép (key_id, nonce), tra cứu trực tiếp bằng SQLite Index.

    Mục đích đối chứng: Đạt chuẩn xác 100% (Recall=100%, FPR=0%) và lưu trữ bền vững,
    nhưng chậm hơn nhiều so với bảng băm RAM O(1) do chi phí truy vấn SQL và chỉ mục B-Tree.
    """

    def __init__(self) -> None:
        self.ma = "sqlite_index"
        self.ten = "4. SQLite Indexed Query (CSDL)"
        self.vai_tro = "Đối chứng CSDL SQLite"
        self._temp_path: str | None = None
        self._conn: sqlite3.Connection | None = None
        self._khoi_tao_csdl()

    def _khoi_tao_csdl(self) -> None:
        self.close()
        fd, duong_dan = tempfile.mkstemp(prefix="dt004_det_", suffix=".db")
        os.close(fd)
        self._temp_path = duong_dan
        self._conn = sqlite3.connect(duong_dan)
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute(
            """
            CREATE TABLE seen_nonces (
                key_id TEXT NOT NULL,
                nonce  TEXT NOT NULL,
                PRIMARY KEY (key_id, nonce)
            ) WITHOUT ROWID
            """
        )

    def kiem_tra_va_cap_nhat(self, ban_ghi: dict[str, Any]) -> bool:
        """Tra cứu & chèn cặp (key_id, nonce) đã chuẩn hóa thông qua PRIMARY KEY của SQLite."""
        if self._conn is None:
            self._khoi_tao_csdl()
        assert self._conn is not None

        khoa = chuan_hoa_hex(ban_ghi.get("key_id", ""))
        nonce = chuan_hoa_hex(ban_ghi.get("nonce", ""))

        cur = self._conn.execute(
            "INSERT OR IGNORE INTO seen_nonces (key_id, nonce) VALUES (?, ?)",
            (khoa, nonce),
        )
        # rowcount == 0 nghĩa là cặp (key_id, nonce) đã tồn tại -> Vi phạm lặp Nonce!
        return cur.rowcount == 0

    def reset(self) -> None:
        if self._conn is not None:
            self._conn.execute("DELETE FROM seen_nonces")
        else:
            self._khoi_tao_csdl()

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        if self._temp_path:
            for hau_to in ("", "-wal", "-shm"):
                p = self._temp_path + hau_to
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
            self._temp_path = None

    def __del__(self) -> None:
        self.close()


class ProposedDetector:
    """[Bộ 5 - Đề xuất] Bảng băm Set O(1) trên RAM + Chuẩn hóa Hex + Ghép cặp (key_id, nonce).

    Ưu điểm toàn diện:
      - Recall = 100%: Bắt trọn cả exact_reuse lẫn mọi biến thể định dạng hex.
      - False Alarm = 0%: Không báo nhầm ca hard_negative (khác khóa).
      - Tốc độ O(1) trên RAM: Quét hàng trăm nghìn log/giây, gọn nhẹ bộ nhớ.
    """

    def __init__(self) -> None:
        self.ma = "proposed"
        self.ten = "5. Proposed (Hash Set O(1) + Chuẩn hóa)"
        self.vai_tro = "Giải pháp đề xuất"
        self.tap_hop_da_gap: set[tuple[str, str]] = set()

    def kiem_tra_va_cap_nhat(self, ban_ghi: dict[str, Any]) -> bool:
        """Chuẩn hóa hex rồi tra bảng băm O(1): đã tồn tại thì báo True, chưa có thì lưu lại."""
        khoa = chuan_hoa_hex(ban_ghi.get("key_id", ""))
        nonce = chuan_hoa_hex(ban_ghi.get("nonce", ""))
        cap_chuan_hoa = (khoa, nonce)

        if cap_chuan_hoa in self.tap_hop_da_gap:
            return True

        self.tap_hop_da_gap.add(cap_chuan_hoa)
        return False

    def reset(self) -> None:
        self.tap_hop_da_gap.clear()


def tao_danh_sach_bo_phat_hien() -> list[Any]:
    """Khởi tạo trọn bộ 5 bộ phát hiện theo thứ tự chuẩn cho đối sánh & Ablation."""
    return [
        BaselineDetector(),
        RawHashSetDetector(),
        NonceOnlySetDetector(),
        SQLiteIndexDetector(),
        ProposedDetector(),
    ]


# ==============================================================================
# 3. CẢNH BÁO AN NINH SIEM (JSON)
# ==============================================================================
def tao_canh_bao_siem(ban_ghi: dict[str, Any], bo_phat_hien: str) -> dict[str, Any]:
    """Tạo gói tin cảnh báo nguy hiểm (CRITICAL) gửi về trung tâm giám sát an ninh SIEM/SOC.

    Đảm bảo Data Minimization: Chỉ ghi key_id rút gọn và nonce, KHÔNG ghi khóa bí mật hay bản rõ.
    """
    return {
        "event": "NONCE_REUSE_DETECTED",
        "severity": "CRITICAL",
        "detector": bo_phat_hien,
        "log_id": ban_ghi.get("log_id"),
        "timestamp": ban_ghi.get("timestamp"),
        "service": ban_ghi.get("service"),
        "key_id": ban_ghi.get("key_id"),
        "nonce": ban_ghi.get("nonce"),
        "nonce_normalized": chuan_hoa_hex(ban_ghi.get("nonce", "")),
        "orig_log_id": ban_ghi.get("orig_log_id", ""),
        "description": "Phát hiện tái sử dụng nonce trên cùng một khóa AES-GCM. Nguy cơ lộ bản rõ và giả mạo Tag.",
    }


def xuat_canh_bao_siem_json(danh_sach_canh_bao: list[dict[str, Any]], duong_dan_json: str) -> int:
    """Xuất toàn bộ các gói tin cảnh báo SIEM ra tệp JSON chuẩn."""
    os.makedirs(os.path.dirname(duong_dan_json), exist_ok=True)
    goi_bao_cao = {
        "schema": "DT004-SIEM-ALERT-1.0",
        "total_alerts": len(danh_sach_canh_bao),
        "severity": "CRITICAL",
        "alerts": danh_sach_canh_bao,
    }
    with open(duong_dan_json, "w", encoding="utf-8") as f:
        json.dump(goi_bao_cao, f, indent=2, ensure_ascii=False)
    return len(danh_sach_canh_bao)
