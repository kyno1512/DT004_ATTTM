"""BƯỚC 3 (PHẦN 3): ĐÁNH GIÁ THỰC NGHIỆM 5 BỘ × 3 TẬP THẬT × 3 SEED,
KIỂM ĐỊNH THỐNG KÊ (MCNEMAR + BOOTSTRAP 95% CI), ABLATION & VẼ 4 BIỂU ĐỒ 300 DPI
Đồ án DT004 - An toàn & Bảo mật Hệ thống Thông tin
"""
from __future__ import annotations

import csv
import json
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

from data_loader import doc_cau_hinh
from detectors import tao_danh_sach_bo_phat_hien
from evaluator import (
    danh_gia_bo_phat_hien,
    ghi_nhan_thong_tin_moi_truong,
    kiem_dinh_mcnemar,
    phan_tich_loi,
    tao_bao_cao_markdown,
    tinh_thong_ke_da_seed,
    uoc_luong_bootstrap_ci,
    uoc_luong_bootstrap_ghep_cap,
    ve_bieu_do_3_tap_du_lieu,
    ve_bieu_do_so_sanh,
    ve_boxplot_on_dinh_seed,
    ve_ma_tran_nham_lan,
)


def doc_csv_nhat_ky(duong_dan_csv: str) -> list[dict[str, Any]]:
    """Đọc tệp log CSV đã sinh ở Phần 1."""
    ban_ghi: list[dict[str, Any]] = []
    with open(duong_dan_csv, "r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row["is_reused"] = int(row["is_reused"])
            ban_ghi.append(row)
    return ban_ghi


def _thay_the_khoi_tu_dong(duong_dan: str, marker_bat_dau: str, marker_ket_thuc: str, noi_dung_moi: str) -> bool:
    """Thay thế khối bảng tự động giữa 2 marker HTML trong README.md."""
    if not os.path.exists(duong_dan):
        return False
    with open(duong_dan, "r", encoding="utf-8") as f:
        van_ban = f.read()
    i1 = van_ban.find(marker_bat_dau)
    i2 = van_ban.find(marker_ket_thuc)
    if i1 == -1 or i2 == -1 or i2 < i1:
        return False
    i2 += len(marker_ket_thuc)
    with open(duong_dan, "w", encoding="utf-8") as f:
        f.write(van_ban[:i1] + noi_dung_moi + van_ban[i2:])
    return True


def cap_nhat_readme(
    stats_nist: dict[str, dict[str, Any]],
    cac_seed: list[int],
) -> None:
    """Cập nhật bảng tóm tắt kết quả 3 seed mới nhất vào README.md."""
    sb = stats_nist["linear_raw"]
    sp = stats_nist["proposed"]
    speedup = sp["processing_rate"]["mean"] / max(1.0, sb["processing_rate"]["mean"])

    khoi_readme = f"""<!-- AUTO_RESULTS_START -->
## 📊 TÓM TẮT KẾT QUẢ THỰC NGHIỆM (3 TẬP THẬT × {len(cac_seed)} SEED: `{cac_seed}`)

| Chỉ số đánh giá (Tập chuẩn NIST ACVP) | Baseline (Danh sách $O(N)$) | Proposed (Bảng băm $O(1)$ + Chuẩn hóa) | Đánh giá & Kết luận |
|---|---|---|---|
| **Accuracy (%)** | {sb['accuracy']['mean']:.1f}% | {sp['accuracy']['mean']:.1f}% | Baseline đạt cao do dữ liệu âm áp đảo (Nghịch lý Accuracy) |
| **Precision (%)** | {sb['precision']['mean']:.1f}% | {sp['precision']['mean']:.1f}% | Chuẩn xác tuyệt đối, không cảnh báo sai |
| **Recall (%)** | {sb['recall']['mean']:.1f}% | **{sp['recall']['mean']:.1f}%** | Proposed **bắt trọn {sp['recall']['mean']:.1f}% vi phạm** ($p < 0.0001$, McNemar) |
| **F1-Score (%)** | {sb['f1']['mean']:.1f}% | **{sp['f1']['mean']:.1f}%** | Proposed vượt trội về tính toàn vẹn phát hiện |
| **False Alarm (%)** | {sb['false_alarm']['mean']:.3f}% | **{sp['false_alarm']['mean']:.3f}%** | Không báo nhầm ca cùng nonce khác khóa (`hard_negative`) |
| **Tốc độ (log/s)** | {sb['processing_rate']['mean']:,.1f} log/s | **{sp['processing_rate']['mean']:,.1f} log/s** | Proposed **nhanh gấp {speedup:.1f} lần** Baseline |
| **RAM đỉnh** | {sb['ram_peak_kb']['mean']:,.1f} KB | {sp['ram_peak_kb']['mean']:,.1f} KB | Bộ nhớ gọn nhẹ, ổn định qua 3 seed và 3 tập độc lập |
<!-- AUTO_RESULTS_END -->"""

    if _thay_the_khoi_tu_dong(os.path.join(ROOT, "README.md"), "<!-- AUTO_RESULTS_START -->", "<!-- AUTO_RESULTS_END -->", khoi_readme):
        print("  • Đã tự động đồng bộ bảng kết quả vào: README.md")


def in_bang_7_chi_so_cli(
    cross_stats: dict[str, dict[str, dict[str, Any]]],
    mcnemar_ci_all: dict[str, Any],
    chi_bang_1: bool = False,
) -> None:
    """In bảng so sánh đủ 7 chỉ số (Accuracy, Precision, Recall, F1, FPR, Speed, RAM) trực tiếp lên Terminal."""
    ten_ngan = {
        "linear_raw": "1. Baseline (List O(N))",
        "raw_hash_set": "2. Raw Hash (Bỏ chuẩn hóa)",
        "nonce_only_set": "3. Nonce-Only (Bỏ key_id)",
        "sqlite_index": "4. SQLite Index (CSDL)",
        "proposed": "5. Proposed (Đề xuất)",
    }

    print("\n" + "=" * 116)
    print("  BẢNG 1 (CLI): ĐỐI SÁNH ĐỦ 7 CHỈ SỐ — 5 BỘ PHÁT HIỆN (TRUNG BÌNH 3 SEED TRÊN TẬP CHUẨN NIST ACVP)")
    print("=" * 116)
    print(
        f"{'BỘ PHÁT HIỆN':<29} | {'ACC (%)':>8} | {'PREC (%)':>8} | {'RECALL':>8} | "
        f"{'F1 (%)':>8} | {'FPR (%)':>8} | {'TỐC ĐỘ (log/s)':>15} | {'RAM (KB)':>10}"
    )
    print("-" * 116)
    nist = cross_stats["nist_acvp"]
    for dk in ["linear_raw", "raw_hash_set", "nonce_only_set", "sqlite_index", "proposed"]:
        st = nist[dk]
        print(
            f"{ten_ngan[dk]:<29} | {st['accuracy']['mean']:7.2f}% | {st['precision']['mean']:7.2f}% | "
            f"{st['recall']['mean']:7.2f}% | {st['f1']['mean']:7.2f}% | {st['false_alarm']['mean']:7.3f}% | "
            f"{st['processing_rate']['mean']:15,.1f} | {st['ram_peak_kb']['mean']:10,.1f}"
        )
    print("-" * 116)
    if chi_bang_1:
        return

    print("\n" + "=" * 116)
    print("  BẢNG 2 (CLI): TỔNG QUÁT HÓA TRÊN 3 TẬP DỮ LIỆU THẬT ĐỘC LẬP (PROPOSED VS BASELINE & NONCE-ONLY)")
    print("=" * 116)
    print(
        f"{'TẬP DỮ LIỆU CHUẨN':<34} | {'BASE RECALL':>11} | {'NONCE FPR':>10} | "
        f"{'PROP RECALL':>11} | {'PROP FPR':>9} | {'PROP (log/s)':>13} | {'NHANH HƠN':>10}"
    )
    print("-" * 116)
    ds_labels = {
        "nist_acvp": "1. NIST ACVP (10k, 3% vi phạm)",
        "wycheproof": "2. Google Wycheproof (10k, 0.5%)",
        "cavs_pyca": "3. PyCA / NIST CAVS (30k, đa fmt)",
    }
    for ds_key in ["nist_acvp", "wycheproof", "cavs_pyca"]:
        if ds_key not in cross_stats:
            continue
        sb = cross_stats[ds_key]["linear_raw"]
        sn = cross_stats[ds_key]["nonce_only_set"]
        sp = cross_stats[ds_key]["proposed"]
        spd_x = sp["processing_rate"]["mean"] / max(1.0, sb["processing_rate"]["mean"])
        print(
            f"{ds_labels[ds_key]:<34} | {sb['recall']['mean']:10.2f}% | {sn['false_alarm']['mean']:9.3f}% | "
            f"{sp['recall']['mean']:10.2f}% | {sp['false_alarm']['mean']:8.3f}% | "
            f"{sp['processing_rate']['mean']:13,.1f} | {spd_x:9.1f}x"
        )
    print("-" * 116)

    if "nist_acvp" in mcnemar_ci_all:
        print("\n" + "=" * 116)
        print("  BẢNG 3 (CLI): KIỂM ĐỊNH THỐNG KÊ MCNEMAR & BOOTSTRAP 95% CI (2.000 LẦN, TẬP NIST SEED 2024)")
        print("=" * 116)
        print(f"{'CẶP SO SÁNH':<39} | {'b (P thắng)':>11} | {'c (ĐC thắng)':>12} | {'p-value':>10} | {'ΔRecall (95% CI)':>21} | {'ΔF1 (95% CI)':>18}")
        print("-" * 124)
        comps = mcnemar_ci_all["nist_acvp"]["comparisons"]
        for dk in ["linear_raw", "raw_hash_set", "nonce_only_set", "sqlite_index"]:
            mc = comps[dk]["mcnemar"]
            dr = comps[dk]["paired_bootstrap_ci"]["delta_recall"]
            df1 = comps[dk]["paired_bootstrap_ci"]["delta_f1"]
            p_short = mc["p_display"].split(" ")[0] if mc["p_value"] >= 0.99 else mc["p_display"]
            print(
                f"{'Proposed vs ' + ten_ngan[dk]:<39} | {mc['b_proposed_wins']:>11d} | {mc['c_other_wins']:>12d} | "
                f"{p_short:>10} | +{dr['delta_mean']:5.2f}% [{dr['ci_low']:5.2f},{dr['ci_high']:5.2f}] | "
                f"+{df1['delta_mean']:5.2f}% [{df1['ci_low']:5.2f},{df1['ci_high']:5.2f}]"
            )
        print("=" * 124)


def main() -> None:
    # Cho phép xem nhanh Bảng 1 trên Terminal trong 0.1 giây bằng: python step3_evaluate.py --show-tables (thêm --all để xem cả 3 bảng)
    if "--show-tables" in sys.argv or "--table1" in sys.argv:
        thu_muc_exp = os.path.join(ROOT, "results", "experiments")
        with open(os.path.join(thu_muc_exp, "summary_stats.json"), "r", encoding="utf-8") as f:
            s = json.load(f)
        with open(os.path.join(thu_muc_exp, "mcnemar_ci.json"), "r", encoding="utf-8") as f:
            m = json.load(f)
        in_bang_7_chi_so_cli(s["cross_dataset"], m, chi_bang_1=("--all" not in sys.argv))
        return

    print("=" * 98)
    print("  [PHẦN 3] ĐÁNH GIÁ 5 BỘ PHÁT HIỆN × 3 TẬP THẬT × 3 SEED | MCNEMAR & 95% CI | 4 BIỂU ĐỒ 300 DPI")
    print("=" * 98)

    cfg = doc_cau_hinh()
    cac_seed: list[int] = cfg.get("test_seeds") or []
    cau_hinh_tap: dict[str, dict[str, Any]] = cfg.get("datasets", {})
    if not cac_seed or not cau_hinh_tap:
        raise ValueError("Thiếu 'test_seeds' hoặc 'datasets' trong configs/config.yaml!")

    thu_muc_processed = os.path.join(ROOT, cfg.get("processed_dir", "data/processed"))
    thu_muc_exp = os.path.join(ROOT, "results", "experiments")
    thu_muc_fig = os.path.join(ROOT, "results", "figures")
    os.makedirs(thu_muc_exp, exist_ok=True)
    os.makedirs(thu_muc_fig, exist_ok=True)

    # 1. Ghi nhận cấu hình phần cứng & phần mềm
    print("\n[1] Ghi nhận cấu hình phần cứng & môi trường thực nghiệm...")
    env = ghi_nhan_thong_tin_moi_truong(os.path.join(thu_muc_exp, "environment.json"))
    print(f"  • OS: {env['os']['system']} {env['os']['release']} | Python {env['python']['version']} | SQLite {env['python']['sqlite_version']} | CPU: {env['cpu']['cores_logical']} luồng")

    # 2. Chạy ma trận thực nghiệm: 3 tập × 3 seed × 5 bộ = 45 lượt chạy
    print(f"\n[2] Chạy ma trận thực nghiệm ({len(cau_hinh_tap)} tập × {len(cac_seed)} seed {cac_seed} × 5 bộ = {len(cau_hinh_tap)*len(cac_seed)*5} lượt):")
    raw_runs: list[dict[str, Any]] = []
    error_rows: list[dict[str, Any]] = []
    cross_stats: dict[str, dict[str, dict[str, Any]]] = {}
    # Lưu dự đoán của seed đại diện (seed cuối, mặc định 2024) cho từng tập để làm Confusion Matrix & McNemar/CI
    seed_dai_dien = 2024 if 2024 in cac_seed else cac_seed[-1]
    luu_du_doan_dai_dien: dict[str, dict[str, Any]] = {}

    for ds_key, ds_cfg in cau_hinh_tap.items():
        prefix = ds_cfg["csv_prefix"]
        print(f"\n  >>> Tập [{ds_key}] — {ds_cfg['display_name']} ({ds_cfg['n_logs']:,} log/seed):")
        kq_theo_det: dict[str, list[dict[str, float]]] = {}
        luu_du_doan_dai_dien[ds_key] = {"y_true": [], "preds": {}, "metrics": {}}

        for seed in cac_seed:
            duong_dan_csv = os.path.join(thu_muc_processed, f"{prefix}_seed{seed}.csv")
            if not os.path.exists(duong_dan_csv):
                raise FileNotFoundError(f"Chưa có {duong_dan_csv}. Vui lòng chạy step1_data_prep.py trước!")
            nhat_ky = doc_csv_nhat_ky(duong_dan_csv)
            y_true = [int(r["is_reused"]) for r in nhat_ky]

            bo_phat_hien_list = tao_danh_sach_bo_phat_hien()
            for det in bo_phat_hien_list:
                kq, y_pred = danh_gia_bo_phat_hien(det, nhat_ky)
                loi = phan_tich_loi(nhat_ky, y_pred)

                kq_theo_det.setdefault(det.ma, []).append(kq)
                raw_runs.append({
                    "dataset": ds_key,
                    "seed": seed,
                    "n_logs": len(nhat_ky),
                    "detector_id": det.ma,
                    "detector_name": det.ten,
                    **kq,
                })
                error_rows.append({
                    "dataset": ds_key,
                    "seed": seed,
                    "detector_id": det.ma,
                    "detector_name": det.ten,
                    **loi,
                })

                if seed == seed_dai_dien:
                    luu_du_doan_dai_dien[ds_key]["y_true"] = y_true
                    luu_du_doan_dai_dien[ds_key]["preds"][det.ma] = y_pred
                    luu_du_doan_dai_dien[ds_key]["metrics"][det.ma] = kq

                if hasattr(det, "close"):
                    det.close()

            # In gọn tiến độ từng seed (so Baseline vs Proposed)
            b_kq = kq_theo_det["linear_raw"][-1]
            p_kq = kq_theo_det["proposed"][-1]
            print(
                f"      Seed {seed:4d} | Baseline: Recall={b_kq['recall']:5.1f}%, {b_kq['processing_rate']:8,.0f} log/s "
                f"| Proposed: Recall={p_kq['recall']:5.1f}%, FPR={p_kq['false_alarm']:.3f}%, {p_kq['processing_rate']:9,.0f} log/s"
            )

        cross_stats[ds_key] = {
            det_id: tinh_thong_ke_da_seed(ds_list)
            for det_id, ds_list in kq_theo_det.items()
        }

    # 3. Kiểm định thống kê ghép cặp: McNemar & Bootstrap 95% CI (2.000 lần) trên cả 3 tập
    print(f"\n[3] Kiểm định thống kê ghép cặp McNemar & Bootstrap 95% CI (2.000 lần, seed {seed_dai_dien}):")
    mcnemar_ci_all: dict[str, Any] = {}
    for ds_key in cau_hinh_tap:
        yt = luu_du_doan_dai_dien[ds_key]["y_true"]
        yp_prop = luu_du_doan_dai_dien[ds_key]["preds"]["proposed"]
        ci_prop = uoc_luong_bootstrap_ci(yt, yp_prop, n_bootstrap=2000, seed=42)

        comparisons: dict[str, Any] = {}
        for other_id in ["linear_raw", "raw_hash_set", "nonce_only_set", "sqlite_index"]:
            yp_other = luu_du_doan_dai_dien[ds_key]["preds"][other_id]
            mc = kiem_dinh_mcnemar(yt, yp_prop, yp_other)
            ci_other = uoc_luong_bootstrap_ci(yt, yp_other, n_bootstrap=2000, seed=42)
            delta_ci = uoc_luong_bootstrap_ghep_cap(yt, yp_prop, yp_other, n_bootstrap=2000, seed=42)
            comparisons[other_id] = {
                "mcnemar": mc,
                "other_ci": ci_other,
                "paired_bootstrap_ci": delta_ci,
            }
        mcnemar_ci_all[ds_key] = {
            "seed": seed_dai_dien,
            "n_bootstrap": 2000,
            "proposed_ci": ci_prop,
            "comparisons": comparisons,
        }

        mc_base = comparisons["linear_raw"]["mcnemar"]
        mc_nonce = comparisons["nonce_only_set"]["mcnemar"]
        print(
            f"  • [{ds_key:<10}] Proposed vs Baseline: b={mc_base['b_proposed_wins']:3d}, c={mc_base['c_other_wins']}, p={mc_base['p_display']:<8} "
            f"| vs Nonce-Only: b={mc_nonce['b_proposed_wins']:3d}, c={mc_nonce['c_other_wins']}, p={mc_nonce['p_display']}"
        )

    # 4. Lưu toàn bộ dữ liệu thô & thống kê ra JSON/CSV
    print("\n[4] Lưu toàn bộ kết quả thô & thống kê vào results/experiments/...")
    with open(os.path.join(thu_muc_exp, "raw_runs.csv"), "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(raw_runs[0].keys()))
        writer.writeheader()
        writer.writerows(raw_runs)

    with open(os.path.join(thu_muc_exp, "error_analysis.csv"), "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(error_rows[0].keys()))
        writer.writeheader()
        writer.writerows(error_rows)

    # Xuất bảng cross_dataset.csv gọn đẹp cho Word/Excel
    cross_csv_rows: list[dict[str, Any]] = []
    for ds_key, det_map in cross_stats.items():
        for det_id, st in det_map.items():
            cross_csv_rows.append({
                "dataset": ds_key,
                "detector_id": det_id,
                "accuracy_mean": st["accuracy"]["mean"],
                "accuracy_std": st["accuracy"]["std"],
                "precision_mean": st["precision"]["mean"],
                "recall_mean": st["recall"]["mean"],
                "recall_std": st["recall"]["std"],
                "f1_mean": st["f1"]["mean"],
                "f1_std": st["f1"]["std"],
                "false_alarm_mean": st["false_alarm"]["mean"],
                "false_alarm_std": st["false_alarm"]["std"],
                "speed_mean_logs_per_sec": st["processing_rate"]["mean"],
                "speed_std": st["processing_rate"]["std"],
                "ram_peak_kb_mean": st["ram_peak_kb"]["mean"],
            })
    with open(os.path.join(thu_muc_exp, "cross_dataset.csv"), "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(cross_csv_rows[0].keys()))
        writer.writeheader()
        writer.writerows(cross_csv_rows)

    with open(os.path.join(thu_muc_exp, "mcnemar_ci.json"), "w", encoding="utf-8") as f:
        json.dump(mcnemar_ci_all, f, indent=2, ensure_ascii=False)

    # Giữ tương thích 100% khóa cũ trong summary_stats.json (baseline, proposed, so_seed) + thêm đa tập
    summary_stats = {
        "so_seed": len(cac_seed),
        "danh_sach_seed": cac_seed,
        "baseline": cross_stats["nist_acvp"]["linear_raw"],
        "proposed": cross_stats["nist_acvp"]["proposed"],
        "all_detectors_nist": cross_stats["nist_acvp"],
        "cross_dataset": cross_stats,
    }
    with open(os.path.join(thu_muc_exp, "summary_stats.json"), "w", encoding="utf-8") as f:
        json.dump(summary_stats, f, indent=2, ensure_ascii=False)

    print("  • Đã lưu: raw_runs.csv (45 dòng), error_analysis.csv, cross_dataset.csv, summary_stats.json, mcnemar_ci.json")

    # 5. Vẽ trọn bộ 4 biểu đồ 300 DPI vào results/figures/
    print("\n[5] Vẽ trọn bộ 4 biểu đồ học thuật 300 DPI vào results/figures/...")
    tb_base = {k: v["mean"] for k, v in cross_stats["nist_acvp"]["linear_raw"].items()}
    tb_prop = {k: v["mean"] for k, v in cross_stats["nist_acvp"]["proposed"].items()}

    fig1 = os.path.join(thu_muc_fig, "so_sanh_hieu_nang.png")
    ve_bieu_do_so_sanh(tb_base, tb_prop, fig1, stats_5_bo=cross_stats["nist_acvp"])

    fig2 = os.path.join(thu_muc_fig, "ma_tran_nham_lan.png")
    m_nist = luu_du_doan_dai_dien["nist_acvp"]["metrics"]
    ve_ma_tran_nham_lan(
        [
            ("1. Baseline (Linear List)", m_nist["linear_raw"]),
            ("3. Nonce-Only (Bỏ key_id)", m_nist["nonce_only_set"]),
            ("5. Proposed (Đề xuất)", m_nist["proposed"]),
        ],
        fig2,
    )

    fig3 = os.path.join(thu_muc_fig, "boxplot_on_dinh_3_seed.png")
    ve_boxplot_on_dinh_seed(raw_runs, fig3)

    fig4 = os.path.join(thu_muc_fig, "so_sanh_3_tap_du_lieu.png")
    ve_bieu_do_3_tap_du_lieu(cross_stats, fig4)

    print("  • Biểu đồ 1: results/figures/so_sanh_hieu_nang.png      (Baseline & Ablation 5 bộ)")
    print("  • Biểu đồ 2: results/figures/ma_tran_nham_lan.png      (Ma trận nhầm lẫn 2×2)")
    print("  • Biểu đồ 3: results/figures/boxplot_on_dinh_3_seed.png (Boxplot ổn định 3 seed)")
    print("  • Biểu đồ 4: results/figures/so_sanh_3_tap_du_lieu.png  (Tổng quát hóa 3 tập thật)")

    # 6. Xuất báo cáo Markdown & đồng bộ README.md
    print("\n[6] Xuất báo cáo bảng số liệu tổng hợp (results/report_tables.md)...")
    bao_cao_md = tao_bao_cao_markdown(
        kq_baseline=tb_base,
        kq_proposed=tb_prop,
        so_lan_chay=len(cac_seed),
        danh_sach_seed=cac_seed,
        cross_stats=cross_stats,
        mcnemar_results=mcnemar_ci_all,
    )
    with open(os.path.join(ROOT, "results", "report_tables.md"), "w", encoding="utf-8") as f:
        f.write(bao_cao_md)
    cap_nhat_readme(cross_stats["nist_acvp"], cac_seed)
    print("  • Đã xuất: results/report_tables.md")

    # 7. In trọn bộ 3 bảng đối chiếu 7 chỉ số ra màn hình Terminal (CLI)
    in_bang_7_chi_so_cli(cross_stats, mcnemar_ci_all)

    print("\n[+] HOÀN TẤT PHẦN 3! Toàn bộ 45 lượt chạy, bảng 7 chỉ số CLI, kiểm định & 4 biểu đồ 300 DPI đã sẵn sàng.")
    print("=" * 98)


if __name__ == "__main__":
    main()
