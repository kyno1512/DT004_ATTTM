"""Module chuẩn bị dữ liệu (Phần 1 - DT004):
- Đọc & làm sạch 3 nguồn vector công khai: NIST ACVP, Google Wycheproof, PyCA/NIST CAVS 14.0.
- Ghi tệp manifest.json kèm mã băm SHA-256 cho cả 3 tệp gốc.
- Sinh luồng nhật ký có kiểm soát theo chuẩn NIST SP 800-38D với seed cố định.
- Phân tích khám phá dữ liệu (EDA) và vẽ biểu đồ 300 DPI.
"""
from __future__ import annotations

from collections import Counter
import csv
import hashlib
import json
import os
import random
from datetime import datetime, timezone
from typing import Any

import yaml


# ==============================================================================
# 1. CẤU HÌNH & HÀM TIỆN ÍCH CƠ BẢN
# ==============================================================================
def doc_cau_hinh(duong_dan_yaml: str | None = None) -> dict[str, Any]:
    """Đọc tệp cấu hình configs/config.yaml (nguồn cấu hình duy nhất của toàn dự án)."""
    if duong_dan_yaml is None:
        goc = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        duong_dan_yaml = os.path.join(goc, "configs", "config.yaml")
    if not os.path.exists(duong_dan_yaml):
        raise FileNotFoundError(
            f"Không tìm thấy tệp cấu hình bắt buộc: {duong_dan_yaml}. "
            "Mọi tham số (test_seeds, datasets) phải được khai báo trong configs/config.yaml."
        )
    with open(duong_dan_yaml, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def tinh_sha256(duong_dan_file: str) -> str:
    """Tính mã băm SHA-256 của một tệp tin để kiểm tra tính toàn vẹn."""
    hasher = hashlib.sha256()
    with open(duong_dan_file, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def rut_gon_khoa(khoa_hex: str) -> str:
    """Tạo định danh khóa (key_id) dài 16 ký tự từ SHA-256 của khóa.

    Nguyên tắc bảo mật (Data Minimization): Tuyệt đối không ghi khóa AES thật vào log.
    """
    s = khoa_hex.strip().lower()
    return hashlib.sha256(bytes.fromhex(s)).hexdigest()[:16]


def _la_hex_hop_le(gia_tri: str) -> bool:
    """Kiểm tra chuỗi hex hợp lệ (khác rỗng, độ dài chẵn, đúng ký tự hệ 16)."""
    s = gia_tri.strip().lower()
    if not s or len(s) % 2 != 0:
        return False
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False


# ==============================================================================
# 2. ĐỌC, KIỂM TRA SCHEMA & LÀM SẠCH 3 NGUỒN DỮ LIỆU CHUẨN CÔNG KHAI
# ==============================================================================
def kiem_tra_schema_acvp(du_lieu: dict[str, Any]) -> list[str]:
    """Kiểm tra cấu trúc tối thiểu của tệp NIST ACVP. Trả về danh sách lỗi (nếu có)."""
    cac_loi: list[str] = []
    if du_lieu.get("algorithm") != "ACVP-AES-GCM":
        cac_loi.append(f"Thuật toán không phải ACVP-AES-GCM: {du_lieu.get('algorithm')}")
    if "testGroups" not in du_lieu:
        cac_loi.append("Thiếu trường testGroups")
        return cac_loi

    for nhom in du_lieu["testGroups"]:
        for truong in ["tgId", "ivLen", "keyLen", "tests"]:
            if truong not in nhom:
                cac_loi.append(f"Nhóm {nhom.get('tgId')} thiếu trường {truong}")
        for test in nhom.get("tests", []):
            for truong in ["tcId", "key", "iv"]:
                if truong not in test:
                    cac_loi.append(f"Test {test.get('tcId')} thiếu trường {truong}")
    return cac_loi


def doc_vector_acvp(duong_dan_json: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Đọc tệp NIST ACVP (internalProjection.json), kiểm tra schema và khử trùng lặp."""
    if not os.path.exists(duong_dan_json):
        raise FileNotFoundError(f"Không tìm thấy tệp dữ liệu ACVP tại: {duong_dan_json}")

    with open(duong_dan_json, "r", encoding="utf-8") as f:
        du_lieu: dict[str, Any] = json.load(f)

    cac_loi = kiem_tra_schema_acvp(du_lieu)
    if cac_loi:
        raise ValueError("Tệp ACVP không hợp lệ:\n" + "\n".join(cac_loi))

    danh_sach_mau: list[dict[str, Any]] = []
    da_thay: set[tuple[str, str]] = set()
    so_trung = 0
    so_loi = 0

    for nhom in du_lieu["testGroups"]:
        for test in nhom["tests"]:
            k = str(test["key"]).strip().lower()
            iv = str(test["iv"]).strip().lower()
            if not _la_hex_hop_le(k) or not _la_hex_hop_le(iv):
                so_loi += 1
                continue
            cap = (k, iv)
            if cap in da_thay:
                so_trung += 1
                continue
            da_thay.add(cap)

            danh_sach_mau.append({
                "key_hex": k,
                "key_id": rut_gon_khoa(k),
                "iv_hex": iv,
                "iv_bits": int(nhom.get("ivLen", len(iv) * 4)),
                "key_bits": int(nhom.get("keyLen", len(k) * 4)),
                "tag_bits": int(nhom.get("tagLen", 128)),
                "direction": nhom.get("direction", "encrypt"),
                "source": "nist_acvp",
            })

    thong_ke = {
        "algorithm": du_lieu.get("algorithm", "ACVP-AES-GCM"),
        "revision": du_lieu.get("revision", "1.0"),
        "tong_so_vector_goc": sum(len(g.get("tests", [])) for g in du_lieu.get("testGroups", [])),
        "so_vector_loai_bo_loi": so_loi,
        "so_vector_trung": so_trung,
        "so_vector_hop_le": len(danh_sach_mau),
    }
    return danh_sach_mau, thong_ke


def doc_vector_wycheproof(duong_dan_json: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Đọc tệp Google Wycheproof (aes_gcm_test.json), lọc IV rỗng/lỗi và khử trùng lặp."""
    if not os.path.exists(duong_dan_json):
        raise FileNotFoundError(f"Không tìm thấy tệp Wycheproof tại: {duong_dan_json}")

    with open(duong_dan_json, "r", encoding="utf-8") as f:
        du_lieu: dict[str, Any] = json.load(f)

    if du_lieu.get("algorithm") != "AES-GCM" or "testGroups" not in du_lieu:
        raise ValueError(f"Tệp Wycheproof không đúng định dạng AES-GCM: {du_lieu.get('algorithm')}")

    danh_sach_mau: list[dict[str, Any]] = []
    da_thay: set[tuple[str, str]] = set()
    tong_goc = 0
    so_loai_bo = 0
    so_trung = 0
    dem_nhan: Counter[str] = Counter()

    for nhom in du_lieu["testGroups"]:
        key_size = int(nhom.get("keySize", 128))
        iv_size = int(nhom.get("ivSize", 96))
        tag_size = int(nhom.get("tagSize", 128))
        for test in nhom.get("tests", []):
            tong_goc += 1
            dem_nhan[str(test.get("result", "unknown"))] += 1
            k = str(test.get("key", "")).strip().lower()
            iv = str(test.get("iv", "")).strip().lower()

            # Lọc các ca lỗi như ZeroLengthIv (IV rỗng, CVE-2017-7822) hoặc chuỗi hex sai
            if not _la_hex_hop_le(k) or not _la_hex_hop_le(iv):
                so_loai_bo += 1
                continue
            cap = (k, iv)
            if cap in da_thay:
                so_trung += 1
                continue
            da_thay.add(cap)

            danh_sach_mau.append({
                "key_hex": k,
                "key_id": rut_gon_khoa(k),
                "iv_hex": iv,
                "iv_bits": iv_size if iv_size > 0 else len(iv) * 4,
                "key_bits": key_size if key_size > 0 else len(k) * 4,
                "tag_bits": tag_size,
                "direction": "encrypt",
                "result_label": str(test.get("result", "valid")),
                "source": "wycheproof",
            })

    thong_ke = {
        "algorithm": du_lieu.get("algorithm", "AES-GCM"),
        "revision": du_lieu.get("schema", "aead_test_schema_v1.json"),
        "tong_so_vector_goc": tong_goc,
        "so_vector_loai_bo_loi": so_loai_bo,
        "so_vector_trung": so_trung,
        "so_vector_hop_le": len(danh_sach_mau),
        "phan_bo_result": dict(dem_nhan),
    }
    return danh_sach_mau, thong_ke


def doc_vector_cavs_rsp(duong_dan_rsp: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Đọc tệp PyCA cryptography / NIST CAVS 14.0 (gcmEncryptExtIV256.rsp) và khử trùng lặp."""
    if not os.path.exists(duong_dan_rsp):
        raise FileNotFoundError(f"Không tìm thấy tệp CAVS .rsp tại: {duong_dan_rsp}")

    danh_sach_mau: list[dict[str, Any]] = []
    da_thay: set[tuple[str, str]] = set()
    tong_goc = 0
    so_loai_bo = 0
    so_trung = 0

    key_bits = 256
    iv_bits = 96
    tag_bits = 128
    ban_ghi_tam: dict[str, str] = {}

    def _chot_ban_ghi() -> None:
        nonlocal tong_goc, so_loai_bo, so_trung
        if "Key" not in ban_ghi_tam or "IV" not in ban_ghi_tam:
            return
        tong_goc += 1
        k = ban_ghi_tam["Key"].strip().lower()
        iv = ban_ghi_tam["IV"].strip().lower()
        if not _la_hex_hop_le(k) or not _la_hex_hop_le(iv):
            so_loai_bo += 1
            return
        cap = (k, iv)
        if cap in da_thay:
            so_trung += 1
            return
        da_thay.add(cap)
        danh_sach_mau.append({
            "key_hex": k,
            "key_id": rut_gon_khoa(k),
            "iv_hex": iv,
            "iv_bits": iv_bits if iv_bits > 0 else len(iv) * 4,
            "key_bits": key_bits if key_bits > 0 else len(k) * 4,
            "tag_bits": tag_bits,
            "direction": "encrypt",
            "source": "cavs_pyca",
        })

    with open(duong_dan_rsp, "r", encoding="utf-8", errors="replace") as f:
        for dong_tho in f:
            dong = dong_tho.strip()
            if not dong:
                if ban_ghi_tam:
                    _chot_ban_ghi()
                    ban_ghi_tam = {}
                continue
            if dong.startswith("#"):
                continue
            if dong.startswith("[") and dong.endswith("]"):
                if ban_ghi_tam:
                    _chot_ban_ghi()
                    ban_ghi_tam = {}
                noi_dung = dong[1:-1]
                if "=" in noi_dung:
                    ten, gia_tri = [p.strip() for p in noi_dung.split("=", 1)]
                    if ten.lower() == "keylen":
                        key_bits = int(gia_tri)
                    elif ten.lower() == "ivlen":
                        iv_bits = int(gia_tri)
                    elif ten.lower() == "taglen":
                        tag_bits = int(gia_tri)
                continue
            if "=" in dong:
                ten, gia_tri = [p.strip() for p in dong.split("=", 1)]
                if ten == "Count" and ban_ghi_tam:
                    _chot_ban_ghi()
                    ban_ghi_tam = {}
                ban_ghi_tam[ten] = gia_tri

    if ban_ghi_tam:
        _chot_ban_ghi()

    thong_ke = {
        "algorithm": "AES-256-GCM (NIST CAVS 14.0 / PyCA)",
        "revision": "CAVS 14.0",
        "tong_so_vector_goc": tong_goc,
        "so_vector_loai_bo_loi": so_loai_bo,
        "so_vector_trung": so_trung,
        "so_vector_hop_le": len(danh_sach_mau),
    }
    return danh_sach_mau, thong_ke


def doc_vector_theo_dinh_dang(duong_dan: str, dinh_dang: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Chọn đúng hàm đọc tương ứng với định dạng tệp trong config.yaml."""
    if dinh_dang == "acvp_json":
        return doc_vector_acvp(duong_dan)
    if dinh_dang == "wycheproof_json":
        return doc_vector_wycheproof(duong_dan)
    if dinh_dang == "cavs_rsp":
        return doc_vector_cavs_rsp(duong_dan)
    raise ValueError(f"Định dạng dữ liệu chưa được hỗ trợ: {dinh_dang}")


# ==============================================================================
# 3. GHI TỆP MANIFEST SHA-256 (CHỨNG MINH TOÀN VẸN NGUỒN DỮ LIỆU)
# ==============================================================================
def tao_manifest(
    duong_dan_raw: str,
    duong_dan_manifest: str,
    nguon_url: str = "https://github.com/usnistgov/ACVP-Server",
    ngay_tai: str = "2026-10-01",
    danh_sach_bo_sung: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Tạo tệp data/manifest.json chứa nguồn, giấy phép và SHA-256 cho tất cả tập gốc."""
    os.makedirs(os.path.dirname(duong_dan_manifest), exist_ok=True)
    thong_tin_file = {
        "file": os.path.basename(duong_dan_raw),
        "sha256": tinh_sha256(duong_dan_raw),
        "size_bytes": os.path.getsize(duong_dan_raw),
    }

    manifest: dict[str, Any] = {
        "dataset_name": "NIST ACVP-AES-GCM-1.0",
        "source_url": nguon_url,
        "download_date": ngay_tai,
        "license": "Public Domain (NIST - US Government)",
        "file_info": thong_tin_file,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    if danh_sach_bo_sung:
        manifest["datasets"] = danh_sach_bo_sung

    with open(duong_dan_manifest, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
    return manifest


# ==============================================================================
# 4. SINH LUỒNG NHẬT KÝ CÓ KIỂM SOÁT THEO SEED (CHUẨN NIST SP 800-38D)
# ==============================================================================
def _tao_bien_the_hex(nonce_goc: str, rng: random.Random, da_dinh_dang: bool) -> str:
    """Biến đổi vỏ chuỗi hex (chữ HOA, 0x, dấu ':', '-', khoảng trắng) nhưng giữ nguyên giá trị."""
    if not da_dinh_dang:
        bien_the = ("0x" + nonce_goc.upper()) if (rng.random() < 0.5) else nonce_goc.upper()
        return bien_the if bien_the != nonce_goc else ("0x" + nonce_goc.upper())

    kieu = rng.choice(["0x_upper", "upper", "colon_lower", "colon_upper", "dash_upper", "space_pad"])
    if kieu == "0x_upper":
        return "0x" + nonce_goc.upper()
    if kieu == "upper":
        bt = nonce_goc.upper()
        return bt if bt != nonce_goc else ("0x" + bt)
    if kieu == "colon_lower":
        return ":".join(nonce_goc[j:j + 2] for j in range(0, len(nonce_goc), 2))
    if kieu == "colon_upper":
        up = nonce_goc.upper()
        return ":".join(up[j:j + 2] for j in range(0, len(up), 2))
    if kieu == "dash_upper":
        up = nonce_goc.upper()
        return "-".join(up[j:j + 4] for j in range(0, len(up), 4))
    return f"  0x{nonce_goc.upper()}  "


def sinh_tap_nhat_ky(
    vector_mau: list[dict[str, Any]],
    seed: int,
    so_luong: int = 10000,
    ty_le_trung: float = 0.03,
    ty_le_hard_neg: float = 0.02,
    da_dinh_dang: bool = False,
    tien_to_id: str = "LOG",
) -> list[dict[str, Any]]:
    """Sinh luồng nhật ký giao dịch có nhãn ground-truth, tái lập 100% theo seed.

    Các loại ca (case_type):
      - normal        (is_reused=0): Vector gốc hoặc bộ đếm IV tuần tự theo NIST SP 800-38D.
      - exact_reuse   (is_reused=1): Lặp nguyên văn cặp (key_id, nonce) trước đó.
      - case_variant  (is_reused=1): Lặp (key_id, nonce) nhưng khác định dạng chuỗi hex.
      - hard_negative (is_reused=0): Cùng nonce nhưng KHÁC key_id (an toàn trong AES-GCM).
    """
    if not vector_mau or so_luong <= 0:
        return []

    rng = random.Random(seed)
    nhat_ky: list[dict[str, Any]] = []

    da_phat_sinh: list[dict[str, Any]] = []
    ban_ghi_goc: list[dict[str, Any]] = []
    bo_dem_iv: dict[str, int] = {}
    cac_cap_da_dung: set[tuple[str, str]] = set()
    cac_chuoi_tho_da_dung: set[tuple[str, str]] = set()
    cac_dich_vu = ["payment", "mobile-banking", "user-login", "cloud-storage"]

    # Nạp tối đa 1.000 vector gốc đầu tiên làm khởi đầu dòng log (NIST 60 và Wycheproof ~300 nạp 100%)
    so_nap_dau = min(len(vector_mau), 1000, so_luong)

    def _chuan_hoa_nhanh(s: str) -> str:
        val = s.strip().lower()
        if val.startswith("0x"):
            val = val[2:]
        for kt in (" ", ":", "-", "_"):
            val = val.replace(kt, "")
        return val

    for i in range(so_luong):
        log_id = f"{tien_to_id}_{seed}_{i:06d}"
        dich_vu = rng.choice(cac_dich_vu)
        thoi_gian = f"2026-01-01T{(i // 3600) % 24:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}.{rng.randint(0, 999):03d}Z"

        # 0. Nạp trực tiếp các vector gốc thật vào những dòng đầu tiên
        if i < so_nap_dau:
            mau = vector_mau[i]
            key_id = mau["key_id"]
            nonce_goc = mau["iv_hex"]
            nonce_chuan = _chuan_hoa_nhanh(nonce_goc)
            if (key_id, nonce_chuan) not in cac_cap_da_dung:
                bo_dem_iv[key_id] = bo_dem_iv.get(key_id, 0) + 1
                ban_ghi = {
                    "log_id": log_id,
                    "timestamp": thoi_gian,
                    "service": dich_vu,
                    "key_id": key_id,
                    "nonce": nonce_goc,
                    "iv_bits": mau["iv_bits"],
                    "is_reused": 0,
                    "case_type": "normal",
                    "orig_log_id": "",
                }
                da_phat_sinh.append(ban_ghi)
                ban_ghi_goc.append(ban_ghi)
                cac_cap_da_dung.add((key_id, nonce_chuan))
                cac_chuoi_tho_da_dung.add((key_id, nonce_goc))
                nhat_ky.append(ban_ghi)
                continue

        mau_ngau_nhien = rng.choice(vector_mau)
        chon_loai = rng.random()

        # 1. Nhánh vi phạm tái sử dụng Nonce (tỷ lệ ty_le_trung)
        if da_phat_sinh and chon_loai < ty_le_trung:
            if rng.random() < 0.5:
                case_type = "case_variant"
                goc_chon = None
                nonce_bien_the = ""
                nguon_chon = ban_ghi_goc if (ban_ghi_goc and len(ban_ghi_goc) <= 300) else da_phat_sinh
                for _ in range(60):
                    ung_vien = rng.choice(nguon_chon)
                    bien_the = _tao_bien_the_hex(ung_vien["nonce"], rng, da_dinh_dang)
                    if (ung_vien["key_id"], bien_the) not in cac_chuoi_tho_da_dung:
                        goc_chon = ung_vien
                        nonce_bien_the = bien_the
                        break
                if goc_chon is None:
                    goc_chon = rng.choice(da_phat_sinh)
                    nonce_bien_the = _tao_bien_the_hex(goc_chon["nonce"], rng, da_dinh_dang)
                goc = goc_chon
            else:
                case_type = "exact_reuse"
                goc = rng.choice(ban_ghi_goc) if (ban_ghi_goc and rng.random() < 0.8) else rng.choice(da_phat_sinh)
                nonce_bien_the = goc["nonce"]

            cac_chuoi_tho_da_dung.add((goc["key_id"], nonce_bien_the))
            ban_ghi = {
                "log_id": log_id,
                "timestamp": thoi_gian,
                "service": dich_vu,
                "key_id": goc["key_id"],
                "nonce": nonce_bien_the,
                "iv_bits": goc["iv_bits"],
                "is_reused": 1,
                "case_type": case_type,
                "orig_log_id": goc["log_id"],
            }

        # 2. Nhánh Hard Negative: cùng Nonce nhưng KHÁC khóa (an toàn)
        elif da_phat_sinh and chon_loai < (ty_le_trung + ty_le_hard_neg):
            goc = None
            mau_moi = mau_ngau_nhien
            tim_thay = False

            for _ in range(120):
                ung_vien_goc = rng.choice(ban_ghi_goc if (ban_ghi_goc and rng.random() < 0.7) else da_phat_sinh)
                ung_vien_khoa = rng.choice(vector_mau)
                if ung_vien_khoa["key_id"] == ung_vien_goc["key_id"]:
                    continue
                if (ung_vien_khoa["key_id"], _chuan_hoa_nhanh(ung_vien_goc["nonce"])) not in cac_cap_da_dung:
                    goc = ung_vien_goc
                    mau_moi = ung_vien_khoa
                    tim_thay = True
                    break

            if tim_thay and goc is not None:
                cac_cap_da_dung.add((mau_moi["key_id"], _chuan_hoa_nhanh(goc["nonce"])))
                cac_chuoi_tho_da_dung.add((mau_moi["key_id"], goc["nonce"]))
                ban_ghi = {
                    "log_id": log_id,
                    "timestamp": thoi_gian,
                    "service": dich_vu,
                    "key_id": mau_moi["key_id"],
                    "nonce": goc["nonce"],
                    "iv_bits": goc["iv_bits"],
                    "is_reused": 0,
                    "case_type": "hard_negative",
                    "orig_log_id": "",
                }
            else:
                # Nếu không tìm được khóa khác chưa trùng, sinh bản ghi normal để giữ nhãn chuẩn 100%
                key_id = mau_ngau_nhien["key_id"]
                iv_bits = max(8, int(mau_ngau_nhien["iv_bits"]))
                iv_goc_int = int(mau_ngau_nhien["iv_hex"], 16)
                bo_dem_iv.setdefault(key_id, 0)
                while True:
                    iv_moi_int = (iv_goc_int + bo_dem_iv[key_id]) % (1 << iv_bits)
                    nonce_moi = f"{iv_moi_int:0{max(2, iv_bits // 4)}x}"
                    bo_dem_iv[key_id] += 1
                    if (key_id, nonce_moi) not in cac_cap_da_dung:
                        break
                ban_ghi = {
                    "log_id": log_id,
                    "timestamp": thoi_gian,
                    "service": dich_vu,
                    "key_id": key_id,
                    "nonce": nonce_moi,
                    "iv_bits": iv_bits,
                    "is_reused": 0,
                    "case_type": "normal",
                    "orig_log_id": "",
                }
                da_phat_sinh.append(ban_ghi)
                cac_cap_da_dung.add((key_id, nonce_moi))
                cac_chuoi_tho_da_dung.add((key_id, nonce_moi))

        # 3. Nhánh giao dịch bình thường (Normal): Bộ đếm tuần tự NIST SP 800-38D
        else:
            key_id = mau_ngau_nhien["key_id"]
            iv_bits = max(8, int(mau_ngau_nhien["iv_bits"]))
            iv_goc_int = int(mau_ngau_nhien["iv_hex"], 16)
            bo_dem_iv.setdefault(key_id, 0)

            while True:
                iv_moi_int = (iv_goc_int + bo_dem_iv[key_id]) % (1 << iv_bits)
                nonce_moi = f"{iv_moi_int:0{max(2, iv_bits // 4)}x}"
                bo_dem_iv[key_id] += 1
                if (key_id, nonce_moi) not in cac_cap_da_dung:
                    break

            ban_ghi = {
                "log_id": log_id,
                "timestamp": thoi_gian,
                "service": dich_vu,
                "key_id": key_id,
                "nonce": nonce_moi,
                "iv_bits": iv_bits,
                "is_reused": 0,
                "case_type": "normal",
                "orig_log_id": "",
            }
            da_phat_sinh.append(ban_ghi)
            cac_cap_da_dung.add((key_id, nonce_moi))
            cac_chuoi_tho_da_dung.add((key_id, nonce_moi))

        nhat_ky.append(ban_ghi)

    return nhat_ky


def luu_nhat_ky_csv(nhat_ky: list[dict[str, Any]], duong_dan_file: str) -> None:
    """Lưu danh sách nhật ký ra tệp CSV kèm UTF-8 BOM (mở được tiếng Việt bằng Excel)."""
    os.makedirs(os.path.dirname(duong_dan_file), exist_ok=True)
    if not nhat_ky:
        return
    cac_cot = list(nhat_ky[0].keys())
    with open(duong_dan_file, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=cac_cot)
        writer.writeheader()
        writer.writerows(nhat_ky)


# ==============================================================================
# 5. PHÂN TÍCH KHÁM PHÁ DỮ LIỆU (EDA) & VẼ BIỂU ĐỒ 300 DPI
# ==============================================================================
def thuc_hien_eda(
    vector_mau: list[dict[str, Any]],
    nhat_ky: list[dict[str, Any]],
    thu_muc_eda: str,
    du_lieu_da_tap: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Thống kê EDA ra JSON/CSV và vẽ biểu đồ 300 DPI (hỗ trợ cả đơn tập và đa tập 3 nguồn)."""
    os.makedirs(thu_muc_eda, exist_ok=True)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    phan_bo_iv = dict(Counter(str(v["iv_bits"]) for v in vector_mau))
    phan_bo_key = dict(Counter(str(v["key_bits"]) for v in vector_mau))
    phan_bo_case = dict(Counter(log["case_type"] for log in nhat_ky))
    so_vi_pham = sum(1 for log in nhat_ky if log["is_reused"] == 1)

    thong_ke: dict[str, Any] = {
        "tong_so_vector_acvp": len(vector_mau),
        "phan_bo_iv_bits": phan_bo_iv,
        "phan_bo_key_bits": phan_bo_key,
        "tong_so_log_thuc_nghiem": len(nhat_ky),
        "co_cau_log": phan_bo_case,
        "so_luong_vi_pham_dung_lai_nonce": so_vi_pham,
        "ty_le_vi_pham_phan_tram": round(so_vi_pham / len(nhat_ky) * 100, 2) if nhat_ky else 0,
    }

    if du_lieu_da_tap:
        thong_ke["da_tap_du_lieu"] = {}
        for ds_key, info in du_lieu_da_tap.items():
            vecs = info["vectors"]
            logs = info["sample_logs"]
            cc = dict(Counter(log["case_type"] for log in logs))
            vp = sum(1 for log in logs if log["is_reused"] == 1)
            thong_ke["da_tap_du_lieu"][ds_key] = {
                "display_name": info["display_name"],
                "raw_stats": info["raw_stats"],
                "phan_bo_iv_bits": dict(Counter(str(v["iv_bits"]) for v in vecs)),
                "phan_bo_key_bits": dict(Counter(str(v["key_bits"]) for v in vecs)),
                "tong_log_moi_seed": len(logs),
                "co_cau_log": cc,
                "so_vi_pham": vp,
                "ty_le_vi_pham_pct": round(vp / len(logs) * 100, 2) if logs else 0.0,
            }

    # Xuất JSON
    with open(os.path.join(thu_muc_eda, "thong_ke_eda.json"), "w", encoding="utf-8") as f:
        json.dump(thong_ke, f, indent=2, ensure_ascii=False)

    # Xuất CSV
    with open(os.path.join(thu_muc_eda, "thong_ke_eda.csv"), "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["Tham_So", "Gia_Tri"])
        for k, v in thong_ke.items():
            if k != "da_tap_du_lieu":
                writer.writerow([k, str(v)])
        if du_lieu_da_tap:
            for ds_key, ds_stat in thong_ke["da_tap_du_lieu"].items():
                writer.writerow([f"{ds_key}__vector_goc", ds_stat["raw_stats"]["tong_so_vector_goc"]])
                writer.writerow([f"{ds_key}__vector_hop_le", ds_stat["raw_stats"]["so_vector_hop_le"]])
                writer.writerow([f"{ds_key}__tong_log_moi_seed", ds_stat["tong_log_moi_seed"]])
                writer.writerow([f"{ds_key}__ty_le_vi_pham_pct", ds_stat["ty_le_vi_pham_pct"]])
                writer.writerow([f"{ds_key}__co_cau_log", str(ds_stat["co_cau_log"])])

    # Vẽ biểu đồ EDA 300 DPI
    if du_lieu_da_tap and len(du_lieu_da_tap) >= 2:
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.4))

        ten_nguon = {
            "nist_acvp": "Tập 1: NIST ACVP\n(128/192/256-bit)",
            "wycheproof": "Tập 2: Wycheproof\n(Ca biên Google)",
            "cavs_pyca": "Tập 3: PyCA / CAVS\n(AES-256-GCM)",
        }
        ds_keys = list(du_lieu_da_tap.keys())
        labels_a = [ten_nguon.get(k, k) for k in ds_keys]
        counts_goc = [thong_ke["da_tap_du_lieu"][k]["raw_stats"]["tong_so_vector_goc"] for k in ds_keys]
        counts_sach = [thong_ke["da_tap_du_lieu"][k]["raw_stats"]["so_vector_hop_le"] for k in ds_keys]

        x = np.arange(len(ds_keys))
        w = 0.34
        b1 = ax1.bar(x - w / 2, counts_goc, w, label="Vector gốc ban đầu", color="#93c5fd", edgecolor="#1e40af")
        b2 = ax1.bar(x + w / 2, counts_sach, w, label="Vector sạch sau lọc & khử trùng", color="#2563eb", edgecolor="#1e3a8a")
        ax1.set_yscale("log")
        ax1.set_ylim(10, max(counts_goc) * 4.0)
        for bar in list(b1) + list(b2):
            val = int(bar.get_height())
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0,
                val * 1.18,
                f"{val:,}",
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold",
                color="#111827",
            )
        ax1.set_xticks(x)
        ax1.set_xticklabels(labels_a, fontsize=9.2)
        ax1.set_ylabel("Số lượng vector thật (thang logarit)", fontsize=10)
        ax1.set_title("(A) Quy Mô & Làm Sạch 3 Nguồn Vector Công Khai", fontsize=11, fontweight="bold", pad=10)
        ax1.legend(loc="upper left", fontsize=8.8, frameon=True)
        ax1.grid(axis="y", linestyle="--", alpha=0.5)

        ten_kb = {
            "nist_acvp": "Tập 1: NIST\n(10.000 log)",
            "wycheproof": "Tập 2: Wycheproof\n(10.000 log)",
            "cavs_pyca": "Tập 3: PyCA/CAVS\n(30.000 log)",
        }
        labels_b = [ten_kb.get(k, k) for k in ds_keys]
        pct_exact, pct_variant, pct_hard = [], [], []
        for k in ds_keys:
            ds_stat = thong_ke["da_tap_du_lieu"][k]
            tong = max(1, ds_stat["tong_log_moi_seed"])
            cc = ds_stat["co_cau_log"]
            pct_exact.append(cc.get("exact_reuse", 0) / tong * 100.0)
            pct_variant.append(cc.get("case_variant", 0) / tong * 100.0)
            pct_hard.append(cc.get("hard_negative", 0) / tong * 100.0)

        w2 = 0.25
        c1 = ax2.bar(x - w2, pct_exact, w2, label="exact_reuse (Vi phạm)", color="#f59e0b")
        c2 = ax2.bar(x, pct_variant, w2, label="case_variant (Vi phạm bẫy format)", color="#ef4444")
        c3 = ax2.bar(x + w2, pct_hard, w2, label="hard_negative (An toàn, khác khóa)", color="#8b5cf6")
        for bar in list(c1) + list(c2) + list(c3):
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                h + 0.12,
                f"{h:.2f}%",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )
        ax2.set_xticks(x)
        ax2.set_xticklabels(labels_b, fontsize=9.2)
        ax2.set_ylim(0, max(pct_hard + pct_exact + pct_variant + [5.5]) * 1.28)
        ax2.set_ylabel("Tỷ lệ trên tổng số log (%)", fontsize=10)
        ax2.set_title("(B) Mất Cân Bằng Lớp Trên 3 Kịch Bản (Normal > 94%)", fontsize=11, fontweight="bold", pad=10)
        ax2.legend(loc="upper right", fontsize=8.5, frameon=True)
        ax2.grid(axis="y", linestyle="--", alpha=0.5)

        plt.tight_layout()
        plt.savefig(os.path.join(thu_muc_eda, "bieu_do_eda.png"), dpi=300, bbox_inches="tight")
        plt.close()
    else:
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2))
        tong_log = max(1, sum(phan_bo_case.values()))
        thu_tu = ["normal", "hard_negative", "case_variant", "exact_reuse"]
        nhan = [k for k in thu_tu if k in phan_bo_case] + [k for k in phan_bo_case if k not in thu_tu]
        gia_tri = [phan_bo_case[k] for k in nhan]
        mau = [{"normal": "#3498db", "hard_negative": "#9b59b6", "case_variant": "#e74c3c", "exact_reuse": "#f39c12"}.get(k, "#95a5a6") for k in nhan]
        ax1.pie(gia_tri, colors=mau, startangle=135)
        ax1.set_title("Cơ cấu phân loại bản ghi nhật ký")
        ax2.bar([f"{k}-bit" for k in phan_bo_iv.keys()], list(phan_bo_iv.values()), color="#2ecc71", width=0.4)
        ax2.set_title("Phân bố độ dài IV (NIST ACVP)")
        plt.tight_layout()
        plt.savefig(os.path.join(thu_muc_eda, "bieu_do_eda.png"), dpi=200, bbox_inches="tight")
        plt.close()

    return thong_ke
