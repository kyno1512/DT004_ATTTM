"""Script chạy trọn gói toàn bộ pipeline Đồ án DT004 (Phần 1 -> Phần 2 -> Phần 3)."""
from __future__ import annotations

import os
import subprocess
import sys
import time

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.abspath(__file__))


def chay_script(ten_script: str) -> None:
    duong_dan = os.path.join(ROOT, ten_script)
    print(f"\n>>> ĐANG CHẠY: {ten_script} ...\n")
    ket_qua = subprocess.run([sys.executable, duong_dan], cwd=ROOT)
    if ket_qua.returncode != 0:
        print(f"[!] Lỗi khi chạy {ten_script} (Mã lỗi: {ket_qua.returncode})")
        sys.exit(ket_qua.returncode)


def main() -> None:
    t0 = time.time()
    print("=" * 84)
    print("  KHỞI CHẠY TOÀN BỘ PIPELINE ĐỒ ÁN DT004 (3 TẬP THẬT × 3 SEED × 5 BỘ PHÁT HIỆN)")
    print("=" * 84)

    chay_script("step1_data_prep.py")
    chay_script("step2_detectors.py")
    chay_script("step3_evaluate.py")

    tong_thoi_gian = time.time() - t0
    print("\n" + "=" * 84)
    print(f"[+] HOÀN TẤT TOÀN BỘ PIPELINE TRONG {tong_thoi_gian:.2f} GIÂY!")
    print("    • Dữ liệu 9 CSV & SQLite : data/processed/")
    print("    • Manifest 3 nguồn thật  : data/manifest.json")
    print("    • Cảnh báo SIEM (JSON)   : results/experiments/siem_alerts.json")
    print("    • Kiểm định McNemar / CI : results/experiments/mcnemar_ci.json")
    print("    • 4 biểu đồ 300 DPI      : results/figures/")
    print("    • Báo cáo bảng tổng hợp  : results/report_tables.md")
    print("    • Mở Demo bảo vệ cuối kỳ : python app_demo_ck.py")
    print("=" * 84)


if __name__ == "__main__":
    main()
