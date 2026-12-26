"""BƯỚC 1 (PHẦN 1): NẠP 3 NGUỒN DỮ LIỆU THẬT, GHI MANIFEST SHA-256,
SINH 9 TỆP LOG CSV (3 TẬP × 3 SEED), NẠP SQLITE & PHÂN TÍCH EDA
Đồ án DT004 - An toàn & Bảo mật Hệ thống Thông tin
"""
from __future__ import annotations

import glob
import os
import sys
from typing import Any

# Đảm bảo hiển thị tiếng Việt UTF-8 trên Windows Terminal / PowerShell
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from database import luu_nhat_ky_sqlite, thong_ke_csdl
from data_loader import (
    doc_cau_hinh,
    doc_vector_theo_dinh_dang,
    luu_nhat_ky_csv,
    sinh_tap_nhat_ky,
    tao_manifest,
    thuc_hien_eda,
    tinh_sha256,
)


def tao_bang_co_cau_log(thong_ke_eda: dict[str, Any]) -> str:
    """Tạo bảng thống kê cơ cấu kịch bản log dễ đọc trên Terminal."""
    tong_log = int(thong_ke_eda.get("tong_so_log_thuc_nghiem", 0))
    co_cau = thong_ke_eda.get("co_cau_log", {})

    cac_dong = [
        ("1. exact_reuse (Trùng nguyên văn)", int(co_cau.get("exact_reuse", 0)), "Vi phạm"),
        ("2. case_variant (Bẫy định dạng)", int(co_cau.get("case_variant", 0)), "Vi phạm"),
        ("3. hard_negative (Khác key)", int(co_cau.get("hard_negative", 0)), "An toàn"),
        ("4. normal (Giao dịch hợp lệ)", int(co_cau.get("normal", 0)), "An toàn"),
    ]
    tong_vp = int(
        thong_ke_eda.get("so_luong_vi_pham_dung_lai_nonce", cac_dong[0][1] + cac_dong[1][1])
    )
    nhan_cot = f"LOẠI KỊCH BẢN TRONG {tong_log:,} LOG"
    w1 = max(len(nhan_cot), len("TỔNG VI PHẠM LẶP NONCE"), *(len(t) for t, _, _ in cac_dong))
    w2 = max(len("SỐ LƯỢNG"), len(f"{tong_log:,}"))
    w3 = 7
    duong_ke = "-" * (w1 + w2 + w3 + 22)

    def _pct(n: int) -> str:
        return f"{(n / tong_log * 100.0) if tong_log else 0.0:.2f}%"

    dong_bang = [
        duong_ke,
        f"{nhan_cot:<{w1}} | {'SỐ LƯỢNG':<{w2}} | {'TỶ LỆ':>{w3}} | PHÂN LOẠI",
        duong_ke,
    ]
    for ten, sl, pl in cac_dong:
        dong_bang.append(f"{ten:<{w1}} | {sl:<{w2},} | {_pct(sl):>{w3}} | {pl}")
    dong_bang.extend([
        duong_ke,
        f"{'TỔNG VI PHẠM LẶP NONCE':<{w1}} | {tong_vp:<{w2},} | {_pct(tong_vp):>{w3}} | Cần giám sát",
        duong_ke,
    ])
    return "\n".join(dong_bang)


def main() -> None:
    print("=" * 84)
    print("  [PHẦN 1] NẠP 3 NGUỒN DỮ LIỆU THẬT, MANIFEST SHA-256, 9 FILE LOG CSV, SQLITE & EDA")
    print("=" * 84)

    cfg = doc_cau_hinh()
    cac_seed: list[int] = cfg.get("test_seeds") or []
    if not cac_seed:
        raise ValueError("Thiếu danh sách 'test_seeds' trong configs/config.yaml!")
    thu_muc_processed = os.path.join(ROOT, cfg.get("processed_dir", "data/processed"))
    duong_dan_db = os.path.join(ROOT, cfg.get("sqlite_db", "data/processed/logs.db"))
    duong_dan_manifest = os.path.join(ROOT, "data", "manifest.json")
    os.makedirs(thu_muc_processed, exist_ok=True)

    # Dọn các file CSV cũ (ví dụ seed 999 cũ) để thư mục data/processed/ sạch đúng 9 file CSV mới
    for old_csv in glob.glob(os.path.join(thu_muc_processed, "*.csv")):
        os.remove(old_csv)

    cau_hinh_tap: dict[str, dict[str, Any]] = cfg.get("datasets", {})
    if not cau_hinh_tap:
        raise ValueError("Thiếu mục 'datasets' trong configs/config.yaml!")

    # 1. Đọc & làm sạch cả 3 nguồn dữ liệu chuẩn công khai
    print("\n[1] Đọc, kiểm tra schema & làm sạch 3 bộ vector công khai trong data/raw/:")
    du_lieu_da_tap: dict[str, dict[str, Any]] = {}
    danh_sach_manifest: list[dict[str, Any]] = []

    for ds_key, ds_cfg in cau_hinh_tap.items():
        duong_dan_raw = os.path.join(ROOT, ds_cfg["raw_file"])
        vectors, stats = doc_vector_theo_dinh_dang(duong_dan_raw, ds_cfg["format"])
        sha256_hex = tinh_sha256(duong_dan_raw)

        du_lieu_da_tap[ds_key] = {
            "display_name": ds_cfg["display_name"],
            "config": ds_cfg,
            "vectors": vectors,
            "raw_stats": stats,
            "sample_logs": [],
        }

        danh_sach_manifest.append({
            "id": ds_key,
            "dataset_name": ds_cfg["display_name"],
            "source_url": ds_cfg["source_url"],
            "download_date": ds_cfg["download_date"],
            "license": ds_cfg["license"],
            "file": os.path.basename(duong_dan_raw),
            "size_bytes": os.path.getsize(duong_dan_raw),
            "sha256": sha256_hex,
            "raw_vectors": stats["tong_so_vector_goc"],
            "invalid_filtered": stats["so_vector_loai_bo_loi"],
            "duplicates_removed": stats["so_vector_trung"],
            "valid_vectors": stats["so_vector_hop_le"],
        })

        print(f"  • [{ds_key}] {ds_cfg['display_name']}")
        print(
            f"      Gốc: {stats['tong_so_vector_goc']:,} | Lọc lỗi/IV rỗng: {stats['so_vector_loai_bo_loi']:,} "
            f"| Khử trùng: {stats['so_vector_trung']:,} | Hợp lệ sạch: {stats['so_vector_hop_le']:,}"
        )
        print(f"      SHA-256: {sha256_hex[:32]}...")

    # 2. Ghi tệp data/manifest.json xác thực cho cả 3 bộ
    print("\n[2] Ghi tệp data/manifest.json (Checksum SHA-256 cho cả 3 nguồn thật)...")
    duong_dan_acvp = os.path.join(ROOT, cau_hinh_tap["nist_acvp"]["raw_file"])
    tao_manifest(
        duong_dan_raw=duong_dan_acvp,
        duong_dan_manifest=duong_dan_manifest,
        nguon_url=cau_hinh_tap["nist_acvp"]["source_url"],
        ngay_tai=cau_hinh_tap["nist_acvp"]["download_date"],
        danh_sach_bo_sung=danh_sach_manifest,
    )
    print(f"  • Đã ghi thành công {len(danh_sach_manifest)} nguồn vào: data/manifest.json")

    # 3. Sinh 9 file CSV nhật ký (3 tập × 3 seed)
    print(f"\n[3] Sinh {len(cau_hinh_tap) * len(cac_seed)} tệp nhật ký CSV (3 tập × {len(cac_seed)} seed {cac_seed}):")
    tap_log_chuan_sqlite: list[dict[str, Any]] = []

    for ds_key, info in du_lieu_da_tap.items():
        ds_cfg = info["config"]
        prefix = ds_cfg["csv_prefix"]
        n_logs = int(ds_cfg["n_logs"])
        reuse_rate = float(ds_cfg["reuse_rate"])
        hard_neg_rate = float(ds_cfg["hard_negative_rate"])
        da_dinh_dang = bool(ds_cfg.get("multi_format", False))
        tien_to_id = "LOG" if ds_key == "nist_acvp" else ds_key.upper()

        print(f"\n  --- Tập [{ds_key}]: {n_logs:,} log/seed | reuse={reuse_rate*100:.1f}% | hard_neg={hard_neg_rate*100:.1f}% ---")
        for seed in cac_seed:
            nhat_ky = sinh_tap_nhat_ky(
                vector_mau=info["vectors"],
                seed=seed,
                so_luong=n_logs,
                ty_le_trung=reuse_rate,
                ty_le_hard_neg=hard_neg_rate,
                da_dinh_dang=da_dinh_dang,
                tien_to_id=tien_to_id,
            )
            ten_file = f"{prefix}_seed{seed}.csv"
            luu_nhat_ky_csv(nhat_ky, os.path.join(thu_muc_processed, ten_file))

            so_vp = sum(1 for r in nhat_ky if r["is_reused"] == 1)
            so_hn = sum(1 for r in nhat_ky if r["case_type"] == "hard_negative")
            print(f"    • Seed {seed:4d} -> {ten_file:<26} | {len(nhat_ky):,} log | {so_vp:3d} vi phạm | {so_hn:3d} hard_neg")

            if seed == cac_seed[-1]:
                info["sample_logs"] = nhat_ky
            if ds_key == "nist_acvp" and (seed == 2024 or not tap_log_chuan_sqlite):
                tap_log_chuan_sqlite = nhat_ky

    # 4. Nạp tập chuẩn NIST (seed 2024) vào SQLite logs.db
    print("\n[4] Nạp tập chuẩn (NIST ACVP, seed 2024) vào CSDL SQLite (data/processed/logs.db)...")
    luu_nhat_ky_sqlite(tap_log_chuan_sqlite, duong_dan_db, lam_moi=True)
    stats_db = thong_ke_csdl(duong_dan_db)
    print(f"  • Tổng bản ghi  : {stats_db['tong_so_log']:,}")
    print(f"  • Số vi phạm    : {stats_db['so_vi_pham']:,}")
    print(f"  • Số dịch vụ    : {stats_db['so_dich_vu']}")
    print("  • Chỉ mục       : CREATE INDEX idx_key_nonce ON logs (key_id, nonce)")

    # 5. Phân tích EDA & Vẽ biểu đồ 300 DPI cho cả 3 tập
    thu_muc_eda = os.path.join(ROOT, "results", "eda")
    print("\n[5] Phân tích khám phá dữ liệu (EDA) cho cả 3 tập vào results/eda/...")
    thong_ke_eda = thuc_hien_eda(
        vector_mau=du_lieu_da_tap["nist_acvp"]["vectors"],
        nhat_ky=tap_log_chuan_sqlite,
        thu_muc_eda=thu_muc_eda,
        du_lieu_da_tap=du_lieu_da_tap,
    )
    print("  • Cơ cấu log tập chuẩn chính (NIST ACVP, seed 2024):")
    print(tao_bang_co_cau_log(thong_ke_eda))
    print("  • Đã xuất: results/eda/thong_ke_eda.json, thong_ke_eda.csv, bieu_do_eda.png (300 DPI)")

    print("\n[+] HOÀN TẤT PHẦN 1! Đủ 3 nguồn thật, manifest SHA-256, 9 CSV, SQLite và EDA.")
    print("=" * 84)


if __name__ == "__main__":
    main()
