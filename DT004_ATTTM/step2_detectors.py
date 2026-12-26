"""BƯỚC 2 (PHẦN 2): ĐỐI SÁNH 5 BỘ PHÁT HIỆN TRÊN CSDL SQLITE, XUẤT CẢNH BÁO SIEM (JSON)
VÀ TRUY VẤN HẬU KIỂM RA CSV
Đồ án DT004 - An toàn & Bảo mật Hệ thống Thông tin
"""
from __future__ import annotations

import json
import os
import sys
import time

# Đảm bảo hiển thị tiếng Việt UTF-8 trên Windows Terminal / PowerShell
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from database import ket_noi_csdl, truy_van_cac_vi_pham, xuat_toan_bo_vi_pham_csv
from detectors import (
    ProposedDetector,
    tao_canh_bao_siem,
    tao_danh_sach_bo_phat_hien,
    xuat_canh_bao_siem_json,
)


def main() -> None:
    duong_dan_db = os.path.join(ROOT, "data", "processed", "logs.db")
    if not os.path.exists(duong_dan_db):
        print(f"[!] Chưa tìm thấy CSDL {duong_dan_db}. Vui lòng chạy step1_data_prep.py trước!")
        return

    # Đọc toàn bộ 10.000 dòng log từ SQLite logs.db
    conn = ket_noi_csdl(duong_dan_db)
    cur = conn.cursor()
    cur.execute("SELECT * FROM logs ORDER BY id ASC")
    tat_ca_log = [dict(r) for r in cur.fetchall()]
    conn.close()
    tong_log = len(tat_ca_log)

    print("=" * 108)
    print(f"  [PHẦN 2] ĐỐI SÁNH 5 BỘ PHÁT HIỆN (BASELINE / ABLATION / PROPOSED) TRÊN SQLITE ({tong_log:,} LOG)")
    print("=" * 108)

    # 1. Quét toàn bộ 10.000 bản ghi bằng cả 5 bộ phát hiện
    print("\n[1] BẢNG ĐỐI SÁNH TRỰC TIẾP 5 BỘ PHÁT HIỆN TRÊN CÙNG TẬP logs.db:")
    bo_phat_hien_list = tao_danh_sach_bo_phat_hien()
    canh_bao_proposed: list[dict] = []

    print("-" * 108)
    print(
        f"{'BỘ PHÁT HIỆN':<40} | {'EXACT':>7} | {'VARIANT':>7} | {'BÁO NHẦM':>8} | "
        f"{'RECALL':>7} | {'FPR':>7} | {'THỜI GIAN':>10}"
    )
    print("-" * 108)

    for det in bo_phat_hien_list:
        det.reset()
        exact_bat = exact_tong = 0
        var_bat = var_tong = 0
        fp_count = neg_tong = 0

        t0 = time.perf_counter()
        for ban_ghi in tat_ca_log:
            loai = ban_ghi["case_type"]
            ket_qua = det.kiem_tra_va_cap_nhat(ban_ghi)

            if loai == "exact_reuse":
                exact_tong += 1
                if ket_qua:
                    exact_bat += 1
            elif loai == "case_variant":
                var_tong += 1
                if ket_qua:
                    var_bat += 1
            else:
                neg_tong += 1
                if ket_qua:
                    fp_count += 1

            # Lưu gói cảnh báo SIEM nếu là ProposedDetector phát hiện vi phạm
            if isinstance(det, ProposedDetector) and ket_qua:
                canh_bao_proposed.append(tao_canh_bao_siem(ban_ghi, det.ten))

        thoi_gian_ms = (time.perf_counter() - t0) * 1000.0
        tong_vp = exact_tong + var_tong
        recall_pct = ((exact_bat + var_bat) / tong_vp * 100.0) if tong_vp else 0.0
        fpr_pct = (fp_count / neg_tong * 100.0) if neg_tong else 0.0

        print(
            f"{det.ten:<40} | {exact_bat:3d}/{exact_tong:<3d} | {var_bat:3d}/{var_tong:<3d} | "
            f"{fp_count:>8d} | {recall_pct:6.1f}% | {fpr_pct:6.2f}% | {thoi_gian_ms:7.2f} ms"
        )

        if hasattr(det, "close"):
            det.close()

    print("-" * 108)

    # 2. Xuất toàn bộ cảnh báo SIEM ra file JSON và hiển thị 1 mẫu đại diện
    duong_dan_siem = os.path.join(ROOT, "results", "experiments", "siem_alerts.json")
    so_alert = xuat_canh_bao_siem_json(canh_bao_proposed, duong_dan_siem)
    print(f"\n[2] XUẤT CẢNH BÁO AN NINH SIEM (JSON):")
    print(f"  • Đã xuất toàn bộ {so_alert:,} cảnh báo CRITICAL vào: {os.path.relpath(duong_dan_siem, ROOT)}")
    if canh_bao_proposed:
        print("  • Mẫu 1 gói tin cảnh báo SIEM JSON đại diện (bắt ca biến thể định dạng):")
        mau = next((a for a in canh_bao_proposed if str(a["nonce"]) != str(a["nonce_normalized"])), canh_bao_proposed[0])
        print(json.dumps(mau, indent=2, ensure_ascii=False))

    # 3. Truy vấn hậu kiểm trên CSDL SQLite & xuất 100% vi phạm ra CSV
    print("\n[3] TRUY VẤN HẬU KIỂM TỪ CSDL SQLITE (logs.db) & XUẤT CSV:")
    conn = ket_noi_csdl(duong_dan_db)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM logs WHERE is_reused = 1")
    tong_vp_db = cur.fetchone()[0]
    cur.execute("SELECT service, COUNT(*) FROM logs WHERE is_reused = 1 GROUP BY service ORDER BY COUNT(*) DESC")
    phan_bo_dv = cur.fetchall()
    conn.close()

    duong_dan_csv_vp = os.path.join(ROOT, "results", "experiments", "tat_ca_vi_pham_sqlite.csv")
    so_xuat = xuat_toan_bo_vi_pham_csv(duong_dan_db, duong_dan_csv_vp)

    print(f"  • Tổng vi phạm trong SQLite : {tong_vp_db:,} / {tong_log:,} log ({tong_vp_db / tong_log * 100:.2f}%)")
    print("  • Phân bổ theo dịch vụ      : " + ", ".join(f"{dv}: {sl} vụ" for dv, sl in phan_bo_dv))
    print(f"  • Đã xuất 100% vi phạm CSV  : {os.path.relpath(duong_dan_csv_vp, ROOT)} ({so_xuat:,} dòng)")

    # Hiển thị gọn 10 dòng vi phạm đầu tiên trên Terminal cho dễ quan sát
    top_10 = truy_van_cac_vi_pham(duong_dan_db, gioi_han=10)
    print("\n  • Xem nhanh 10 bản ghi vi phạm đầu tiên (chi tiết đủ 100% xem trong file CSV):")
    print("  " + "-" * 102)
    for idx, item in enumerate(top_10, 1):
        loai_hien_thi = "Trùng nguyên văn" if item["case_type"] == "exact_reuse" else "Bẫy định dạng"
        print(
            f"    {idx:2d}. {item['log_id']} [{item['service']:<14}] | {loai_hien_thi:<16} | "
            f"key={item['key_id']} | nonce={item['nonce']} (gốc: {item['orig_log_id']})"
        )
    print("  " + "-" * 102)

    print("\n[+] HOÀN TẤT PHẦN 2! Đã đối sánh 5 bộ phát hiện, xuất SIEM JSON và CSV truy vết.")
    print("=" * 108)


if __name__ == "__main__":
    main()
