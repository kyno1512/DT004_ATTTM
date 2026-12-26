"""Module quản lý cơ sở dữ liệu SQLite: lưu trữ log, đánh chỉ mục và truy vấn vi phạm."""
from __future__ import annotations

import os
import sqlite3
from typing import Any


def ket_noi_csdl(duong_dan_db: str) -> sqlite3.Connection:
    """Mở kết nối tới CSDL SQLite logs.db (tự tạo thư mục nếu chưa có)."""
    os.makedirs(os.path.dirname(duong_dan_db), exist_ok=True)
    conn = sqlite3.connect(duong_dan_db)
    conn.row_factory = sqlite3.Row  # Trả về kết quả dạng dict-like
    return conn


def tao_bang_nhat_ky(conn: sqlite3.Connection) -> None:
    """Tạo bảng logs và tạo INDEX (key_id, nonce) để truy vấn vi phạm cực nhanh."""
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                service TEXT NOT NULL,
                key_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                iv_bits INTEGER,
                is_reused INTEGER NOT NULL,
                case_type TEXT NOT NULL,
                orig_log_id TEXT
            )
        """)
        # Tạo index tăng tốc truy vấn theo cặp (key_id, nonce)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_key_nonce 
            ON logs (key_id, nonce)
        """)


def luu_nhat_ky_sqlite(danh_sach_log: list[dict[str, Any]], duong_dan_db: str, lam_moi: bool = False) -> int:
    """Lưu 10.000 dòng log vào bảng logs trong SQLite (có tùy chọn xóa cũ nạp mới)."""
    conn = ket_noi_csdl(duong_dan_db)
    tao_bang_nhat_ky(conn)

    with conn:
        if lam_moi:
            conn.execute("DELETE FROM logs")

        du_lieu_chen = [
            (
                item["log_id"],
                item["timestamp"],
                item["service"],
                item["key_id"],
                item["nonce"],
                item.get("iv_bits", 96),
                item["is_reused"],
                item["case_type"],
                item.get("orig_log_id", ""),
            )
            for item in danh_sach_log
        ]

        conn.executemany("""
            INSERT OR REPLACE INTO logs (
                log_id, timestamp, service, key_id, nonce, iv_bits, is_reused, case_type, orig_log_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, du_lieu_chen)

    conn.close()
    return len(danh_sach_log)


def truy_van_cac_vi_pham(duong_dan_db: str, gioi_han: int = 10) -> list[dict[str, Any]]:
    """Dùng câu lệnh SQL SELECT ... WHERE is_reused = 1 để tìm các ca vi phạm lặp Nonce."""
    conn = ket_noi_csdl(duong_dan_db)
    with conn:
        cau_lenh = """
            SELECT log_id, timestamp, service, key_id, nonce, case_type, orig_log_id
            FROM logs
            WHERE is_reused = 1
            ORDER BY id ASC
        """
        if gioi_han and gioi_han > 0:
            cau_lenh += f" LIMIT {gioi_han}"
        cursor = conn.execute(cau_lenh)
        ket_qua = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return ket_qua


def xuat_toan_bo_vi_pham_csv(duong_dan_db: str, duong_dan_csv: str) -> int:
    """Xuất 100% tất cả các ca vi phạm ra file CSV để minh bạch và phục vụ điều tra pháp y."""
    import csv
    cac_vi_pham = truy_van_cac_vi_pham(duong_dan_db, gioi_han=0)  # 0 nghĩa là lấy hết không giới hạn
    os.makedirs(os.path.dirname(duong_dan_csv), exist_ok=True)
    if cac_vi_pham:
        cac_cot = list(cac_vi_pham[0].keys())
        with open(duong_dan_csv, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=cac_cot)
            writer.writeheader()
            writer.writerows(cac_vi_pham)
    return len(cac_vi_pham)


def thong_ke_csdl(duong_dan_db: str) -> dict[str, Any]:
    """Đếm tổng số log, số vụ vi phạm, số dịch vụ và số khóa bí mật có trong CSDL."""
    conn = ket_noi_csdl(duong_dan_db)
    with conn:
        tong_so = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        so_vi_pham = conn.execute("SELECT COUNT(*) FROM logs WHERE is_reused = 1").fetchone()[0]
        so_dich_vu = conn.execute("SELECT COUNT(DISTINCT service) FROM logs").fetchone()[0]
        so_khoa = conn.execute("SELECT COUNT(DISTINCT key_id) FROM logs").fetchone()[0]
    conn.close()

    return {
        "tong_so_log": tong_so,
        "so_vi_pham": so_vi_pham,
        "so_dich_vu": so_dich_vu,
        "so_khoa_duy_nhat": so_khoa,
    }


def trich_xuat_cac_ca_dai_dien(duong_dan_db: str) -> list[dict[str, Any]]:
    """Trích xuất 4 ca thực nghiệm tiêu biểu từ CSDL SQLite để soi kính hiển vi từng tình huống."""
    conn = ket_noi_csdl(duong_dan_db)
    cac_ca: list[dict[str, Any]] = []
    with conn:
        # Ca 1: Lấy 1 bản ghi normal
        cur = conn.execute("SELECT * FROM logs WHERE case_type = 'normal' ORDER BY id ASC LIMIT 1")
        row_n = cur.fetchone()
        if row_n:
            cac_ca.append({
                "ten_ca": "Ca 1: Phiên bình thường đầu tiên",
                "log": dict(row_n),
                "ky_vong": False,
                "mo_ta": f"Bản ghi {row_n['log_id']} mới tinh, nonce chưa từng xuất hiện -> Không vi phạm.",
            })

        # Ca 2: Lấy 1 bản ghi exact_reuse và bản ghi gốc của nó
        cur = conn.execute("SELECT * FROM logs WHERE case_type = 'exact_reuse' ORDER BY id ASC LIMIT 1")
        row_exact = cur.fetchone()
        if row_exact:
            cur_orig = conn.execute("SELECT * FROM logs WHERE log_id = ?", (row_exact["orig_log_id"],))
            row_exact_orig = cur_orig.fetchone()
            cac_ca.append({
                "ten_ca": "Ca 2: Trùng cả Khóa và Nonce nguyên văn (Exact Reuse)",
                "log_truoc": dict(row_exact_orig) if row_exact_orig else None,
                "log": dict(row_exact),
                "ky_vong": True,
                "mo_ta": f"Dùng lại đúng Nonce và Khóa của bản ghi {row_exact['orig_log_id']} -> NGUY HIỂM: Vi phạm tái sử dụng Nonce!",
            })

        # Ca 3: Lấy 1 bản ghi case_variant và bản ghi gốc của nó
        cur = conn.execute("SELECT * FROM logs WHERE case_type = 'case_variant' ORDER BY id ASC LIMIT 1")
        row_var = cur.fetchone()
        if row_var:
            cur_orig = conn.execute("SELECT * FROM logs WHERE log_id = ?", (row_var["orig_log_id"],))
            row_var_orig = cur_orig.fetchone()
            cac_ca.append({
                "ten_ca": "Ca 3: Trùng Nonce nhưng biến thể định dạng (Case Variant: Viết HOA & 0x)",
                "log_truoc": dict(row_var_orig) if row_var_orig else None,
                "log": dict(row_var),
                "ky_vong": True,
                "mo_ta": f"Cùng giá trị byte với {row_var['orig_log_id']} nhưng ghi chữ HOA (Halpin 2025 cảnh báo).",
            })

        # Ca 4: Lấy 1 bản ghi hard_negative và bản ghi tham chiếu cùng nonce khác khóa
        cur = conn.execute("SELECT * FROM logs WHERE case_type = 'hard_negative' ORDER BY id ASC LIMIT 1")
        row_hn = cur.fetchone()
        if row_hn:
            cur_ref = conn.execute(
                "SELECT * FROM logs WHERE lower(nonce) = lower(?) AND key_id != ? LIMIT 1",
                (row_hn["nonce"], row_hn["key_id"])
            )
            row_hn_ref = cur_ref.fetchone()
            cac_ca.append({
                "ten_ca": "Ca 4: Hard Negative (Cùng Nonce nhưng KHÁC Khóa)",
                "log_truoc": dict(row_hn_ref) if row_hn_ref else None,
                "log": dict(row_hn),
                "ky_vong": False,
                "mo_ta": f"Cùng nonce với {row_hn_ref['log_id'] if row_hn_ref else 'phiên khác'} nhưng thuộc 2 khóa độc lập -> AN TOÀN.",
            })

    conn.close()
    return cac_ca

