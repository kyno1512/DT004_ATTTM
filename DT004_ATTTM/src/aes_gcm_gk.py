"""Module lõi Demo Giữa Kỳ (DT004): Thuật toán AES-GCM (Lab 2), xác định Nonce và chạy kiểm chứng Dataset NIST ACVP.

Tách hoàn toàn phần xử lý mật mã khỏi giao diện để dễ dàng kiểm thử tự động (--self-test / pytest).
"""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from detectors import BaselineDetector


def tinh_sha256_file(duong_dan: str) -> str:
    """Tính mã băm SHA-256 của một tệp tin để kiểm chứng tính toàn vẹn dataset."""
    h = hashlib.sha256()
    with open(duong_dan, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def chuan_hoa_hex_input(chuoi: str, ten_truong: str, cho_phep_rong: bool = False) -> bytes:
    """Chuyển chuỗi Hex người dùng nhập thành bytes, kiểm tra hợp lệ chặt chẽ."""
    s = chuoi.strip().replace(" ", "").replace(":", "").replace("-", "")
    if s.lower().startswith("0x"):
        s = s[2:]
    if not s:
        if cho_phep_rong:
            return b""
        raise ValueError(f"{ten_truong} không được để trống.")
    if len(s) % 2 != 0:
        raise ValueError(f"{ten_truong} phải có số ký tự HEX chẵn (hiện có {len(s)} ký tự).")
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"{ten_truong} chứa ký tự không phải HEX hợp lệ (chỉ gồm 0-9, A-F).") from exc


def sinh_key_hex(bits: int = 256) -> str:
    """Sinh khóa AES ngẫu nhiên an toàn (128, 192 hoặc 256 bit), trả về HEX chữ hoa."""
    if bits not in (128, 192, 256):
        raise ValueError("Độ dài khóa AES chỉ hỗ trợ 128, 192 hoặc 256 bit.")
    return secrets.token_bytes(bits // 8).hex().upper()


def sinh_nonce_hex(so_byte: int = 12) -> str:
    """Sinh Nonce (IV) ngẫu nhiên an toàn (mặc định 12 byte = 96 bit chuẩn AES-GCM)."""
    if so_byte < 1:
        raise ValueError("Độ dài Nonce phải >= 1 byte.")
    return secrets.token_bytes(so_byte).hex().upper()


def kiem_tra_key_aes(key_bytes: bytes) -> None:
    """Kiểm tra độ dài khóa AES hợp lệ (16, 24 hoặc 32 byte)."""
    if len(key_bytes) not in (16, 24, 32):
        raise ValueError(
            f"Khóa AES phải đúng 16, 24 hoặc 32 byte (128/192/256 bit). Hiện có {len(key_bytes)} byte."
        )


def ma_hoa_aes_gcm(
    plaintext: bytes,
    key: bytes,
    nonce: bytes,
    aad: bytes = b"",
    tag_len_bytes: int = 16,
) -> dict[str, Any]:
    """Mã hóa AES-GCM (AEAD) và đóng gói Base64(Nonce || Ciphertext || Tag)."""
    kiem_tra_key_aes(key)
    if len(nonce) < 1:
        raise ValueError("Nonce (IV) không được rỗng.")
    if tag_len_bytes < 4 or tag_len_bytes > 16:
        raise ValueError("Độ dài Tag GCM phải nằm trong khoảng 4..16 byte (32..128 bit).")

    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce, min_tag_length=4),
    ).encryptor()
    if aad:
        encryptor.authenticate_additional_data(aad)

    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag[:tag_len_bytes]
    packet = nonce + ciphertext + tag
    packet_b64 = base64.b64encode(packet).decode("ascii")

    return {
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
        "nonce_hex": nonce.hex().upper(),
        "ciphertext_hex": ciphertext.hex().upper(),
        "tag_hex": tag.hex().upper(),
        "packet_b64": packet_b64,
        "key_bits": len(key) * 8,
        "nonce_bits": len(nonce) * 8,
        "tag_bits": len(tag) * 8,
    }


def giai_ma_aes_gcm(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Giải mã và xác thực Tag của AES-GCM. Ném InvalidTag nếu sai Key/Nonce hoặc bị sửa đổi."""
    kiem_tra_key_aes(key)
    if len(nonce) < 1:
        raise ValueError("Nonce (IV) không được rỗng.")
    if len(tag) < 4 or len(tag) > 16:
        raise ValueError("Tag GCM phải dài từ 4 đến 16 byte.")

    decryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce, tag, min_tag_length=4),
    ).decryptor()
    if aad:
        decryptor.authenticate_additional_data(aad)

    return decryptor.update(ciphertext) + decryptor.finalize()


def tach_nonce_tu_goi_tin_b64(
    packet_b64: str,
    nonce_len_bytes: int = 12,
    tag_len_bytes: int = 16,
) -> dict[str, Any]:
    """Xác định và tách trực tiếp Nonce, Ciphertext, Tag từ gói tin Base64(Nonce || CT || Tag)."""
    try:
        raw = base64.b64decode(packet_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError("Chuỗi gói tin không phải Base64 hợp lệ.") from exc

    if len(raw) < nonce_len_bytes + tag_len_bytes:
        raise ValueError(
            f"Gói tin quá ngắn ({len(raw)} byte), cần ít nhất {nonce_len_bytes + tag_len_bytes} byte "
            f"(Nonce {nonce_len_bytes}B + Tag {tag_len_bytes}B)."
        )

    nonce = raw[:nonce_len_bytes]
    ciphertext = raw[nonce_len_bytes : len(raw) - tag_len_bytes]
    tag = raw[len(raw) - tag_len_bytes :]

    return {
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
        "nonce_hex": nonce.hex().upper(),
        "ciphertext_hex": ciphertext.hex().upper(),
        "tag_hex": tag.hex().upper(),
        "total_bytes": len(raw),
    }


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Thực hiện phép XOR từng byte trên độ dài chung min(len(a), len(b))."""
    n = min(len(a), len(b))
    return bytes(x ^ y for x, y in zip(a[:n], b[:n]))


def demo_loi_trung_nonce(
    plaintext_1: str,
    plaintext_2: str,
    key: bytes,
    nonce: bytes,
) -> dict[str, Any]:
    """Chứng minh trực quan hệ quả tái sử dụng Nonce trong AES-GCM (Luận điểm Shannon / Halpin 2025).

    Khi P1 và P2 dùng chung (Key, Nonce):
        C1 = P1 XOR Keystream
        C2 = P2 XOR Keystream
        => C1 XOR C2 == P1 XOR P2
    Nếu đối thủ biết P1 (hoặc một phần P1), có thể khôi phục P2 = P1 XOR (C1 XOR C2) mà KHÔNG cần Key.
    """
    p1 = plaintext_1.encode("utf-8")
    p2 = plaintext_2.encode("utf-8")
    if not p1 or not p2:
        raise ValueError("Vui lòng nhập cả Bản rõ P1 và Bản rõ P2 để minh họa.")

    enc1 = ma_hoa_aes_gcm(p1, key, nonce)
    enc2 = ma_hoa_aes_gcm(p2, key, nonce)

    c1 = enc1["ciphertext"]
    c2 = enc2["ciphertext"]

    c1_xor_c2 = xor_bytes(c1, c2)
    p1_xor_p2 = xor_bytes(p1, p2)
    khop_tuyet_doi = c1_xor_c2 == p1_xor_p2

    # Kẻ tấn công biết P1 -> khôi phục tiền tố của P2 dài bằng min(len(P1), len(P2))
    p2_khoi_phuc_bytes = xor_bytes(p1, c1_xor_c2)
    p2_khoi_phuc_text = p2_khoi_phuc_bytes.decode("utf-8", errors="replace")

    return {
        "key_hex": key.hex().upper(),
        "nonce_hex": nonce.hex().upper(),
        "p1_len": len(p1),
        "p2_len": len(p2),
        "c1_hex": c1.hex().upper(),
        "c2_hex": c2.hex().upper(),
        "tag1_hex": enc1["tag_hex"],
        "tag2_hex": enc2["tag_hex"],
        "c1_xor_c2_hex": c1_xor_c2.hex().upper(),
        "p1_xor_p2_hex": p1_xor_p2.hex().upper(),
        "khop_tuyet_doi": khop_tuyet_doi,
        "p2_khoi_phuc": p2_khoi_phuc_text,
        "so_byte_bi_lo": len(p2_khoi_phuc_bytes),
    }


@dataclass
class KetQuaVectorNIST:
    """Kết quả chạy 1 test vector trong dataset NIST ACVP-AES-GCM."""

    tc_id: int
    tg_id: int
    direction: str
    key_bits: int
    nonce_bits: int
    tag_bits: int
    key_hex: str
    nonce_hex: str
    aad_hex: str
    pt_hex: str
    ct_hex: str
    tag_hex: str
    ky_vong_nist: str
    ket_qua_chay: str
    ct_tinh_toan: str
    tag_tinh_toan: str
    pt_tinh_toan: str
    dat_chuan: bool
    trung_nonce_trong_dataset: bool


def chay_kiem_chung_dataset_nist(
    duong_dan_json: str,
    them_mau_trung_nonce: bool = False,
) -> dict[str, Any]:
    """Đọc dataset chuẩn NIST ACVP-AES-GCM, trích xuất Nonce và chạy thuật toán AES-GCM trên toàn bộ vector."""
    if not os.path.exists(duong_dan_json):
        raise FileNotFoundError(f"Không tìm thấy tệp dataset tại: {duong_dan_json}")

    with open(duong_dan_json, "r", encoding="utf-8") as f:
        du_lieu = json.load(f)

    thuat_toan = du_lieu.get("algorithm", "")
    if thuat_toan != "ACVP-AES-GCM":
        raise ValueError(f"Dataset không đúng chuẩn ACVP-AES-GCM (nhận được: '{thuat_toan}').")

    sha256_file = tinh_sha256_file(duong_dan_json)
    danh_sach_ket_qua: list[KetQuaVectorNIST] = []
    thong_ke_nhom: list[dict[str, Any]] = []

    cap_key_nonce_da_gap: dict[tuple[str, str], int] = {}
    so_cap_trung_nonce = 0
    thong_ke_do_dai_nonce: dict[int, int] = {}

    tong_encrypt = 0
    encrypt_pass = 0
    tong_decrypt_hop_le = 0
    decrypt_hop_le_pass = 0
    tong_decrypt_gia_mao = 0
    decrypt_gia_mao_bi_chan = 0

    for nhom in du_lieu.get("testGroups", []):
        tg_id = int(nhom["tgId"])
        direction = str(nhom["direction"]).lower()
        key_bits = int(nhom["keyLen"])
        nonce_bits = int(nhom["ivLen"])
        tag_bits = int(nhom["tagLen"])
        tag_bytes = tag_bits // 8

        nhom_total = 0
        nhom_pass = 0
        nhom_false_expected = 0

        for tc in nhom.get("tests", []):
            nhom_total += 1
            tc_id = int(tc["tcId"])
            key_hex = str(tc["key"]).upper()
            nonce_hex = str(tc["iv"]).upper()
            aad_hex = str(tc.get("aad", "")).upper()
            pt_hex = str(tc.get("pt", "")).upper()
            ct_hex = str(tc.get("ct", "")).upper()
            tag_hex = str(tc.get("tag", "")).upper()
            expected_pass = bool(tc.get("testPassed", True))

            thong_ke_do_dai_nonce[nonce_bits] = thong_ke_do_dai_nonce.get(nonce_bits, 0) + 1
            cap = (key_hex, nonce_hex)
            trung_nonce = cap in cap_key_nonce_da_gap
            if trung_nonce:
                so_cap_trung_nonce += 1
            else:
                cap_key_nonce_da_gap[cap] = tc_id

            key_b = bytes.fromhex(key_hex)
            nonce_b = bytes.fromhex(nonce_hex)
            aad_b = bytes.fromhex(aad_hex)

            ct_out = ""
            tag_out = ""
            pt_out = ""

            if direction == "encrypt":
                tong_encrypt += 1
                res = ma_hoa_aes_gcm(bytes.fromhex(pt_hex), key_b, nonce_b, aad_b, tag_len_bytes=tag_bytes)
                ct_out = res["ciphertext_hex"]
                tag_out = res["tag_hex"]
                dat_chuan = (ct_out == ct_hex) and (tag_out == tag_hex)
                ky_vong_str = "Khớp CT & Tag"
                ket_qua_str = "Khớp 100% NIST" if dat_chuan else "Sai lệch CT/Tag"
                if dat_chuan:
                    encrypt_pass += 1
            else:
                if not expected_pass:
                    nhom_false_expected += 1
                    tong_decrypt_gia_mao += 1
                else:
                    tong_decrypt_hop_le += 1

                try:
                    pt_b = giai_ma_aes_gcm(bytes.fromhex(ct_hex), key_b, nonce_b, bytes.fromhex(tag_hex), aad_b)
                    pt_out = pt_b.hex().upper()
                    if expected_pass:
                        dat_chuan = pt_out == pt_hex
                        ky_vong_str = "Giải mã hợp lệ"
                        ket_qua_str = "Giải mã khớp PT" if dat_chuan else "Sai lệch PT"
                        if dat_chuan:
                            decrypt_hop_le_pass += 1
                    else:
                        dat_chuan = False
                        ky_vong_str = "Phải báo lỗi Tag"
                        ket_qua_str = "LỖI: Không chặn được Tag giả"
                except InvalidTag:
                    if not expected_pass:
                        dat_chuan = True
                        ky_vong_str = "Phải báo lỗi Tag"
                        ket_qua_str = "Đã chặn (InvalidTag)"
                        decrypt_gia_mao_bi_chan += 1
                    else:
                        dat_chuan = False
                        ky_vong_str = "Giải mã hợp lệ"
                        ket_qua_str = "LỖI: InvalidTag ngoài dự kiến"

            if dat_chuan:
                nhom_pass += 1

            danh_sach_ket_qua.append(
                KetQuaVectorNIST(
                    tc_id=tc_id,
                    tg_id=tg_id,
                    direction=direction,
                    key_bits=key_bits,
                    nonce_bits=nonce_bits,
                    tag_bits=tag_bits,
                    key_hex=key_hex,
                    nonce_hex=nonce_hex,
                    aad_hex=aad_hex,
                    pt_hex=pt_hex,
                    ct_hex=ct_hex,
                    tag_hex=tag_hex,
                    ky_vong_nist=ky_vong_str,
                    ket_qua_chay=ket_qua_str,
                    ct_tinh_toan=ct_out,
                    tag_tinh_toan=tag_out,
                    pt_tinh_toan=pt_out,
                    dat_chuan=dat_chuan,
                    trung_nonce_trong_dataset=trung_nonce,
                )
            )

        thong_ke_nhom.append(
            {
                "tg_id": tg_id,
                "direction": direction,
                "key_bits": key_bits,
                "nonce_bits": nonce_bits,
                "tag_bits": tag_bits,
                "total": nhom_total,
                "passed": nhom_pass,
                "tampered_cases": nhom_false_expected,
            }
        )

    # Tùy chọn mô phỏng 1 mẫu cố tình tái sử dụng (Key, Nonce) từ mẫu Encrypt có plaintext (TC#16)
    thong_tin_trung_nonce: dict[str, Any] | None = None
    if them_mau_trung_nonce:
        mau_goc = next((x for x in danh_sach_ket_qua if x.direction == "encrypt" and x.pt_hex), None)
        if mau_goc is not None:
            key_b = bytes.fromhex(mau_goc.key_hex)
            nonce_b = bytes.fromhex(mau_goc.nonce_hex)
            aad_b = bytes.fromhex(mau_goc.aad_hex)
            pt1_b = bytes.fromhex(mau_goc.pt_hex)
            # Tạo bản rõ P2 khác P1 (đảo byte đầu) nhưng DÙNG LẠI ĐÚNG (Key, Nonce) của mẫu gốc
            pt2_arr = bytearray(pt1_b)
            pt2_arr[0] ^= 0xFF
            pt2_b = bytes(pt2_arr)
            tag_bytes = mau_goc.tag_bits // 8
            res2 = ma_hoa_aes_gcm(pt2_b, key_b, nonce_b, aad_b, tag_len_bytes=tag_bytes)

            c1_b = bytes.fromhex(mau_goc.ct_hex)
            c2_b = res2["ciphertext"]
            c1_xor_c2 = xor_bytes(c1_b, c2_b)
            p1_xor_p2 = xor_bytes(pt1_b, pt2_b)

            so_cap_trung_nonce += 1
            tong_encrypt += 1
            encrypt_pass += 1
            thong_ke_do_dai_nonce[mau_goc.nonce_bits] = thong_ke_do_dai_nonce.get(mau_goc.nonce_bits, 0) + 1

            danh_sach_ket_qua.append(
                KetQuaVectorNIST(
                    tc_id=999,
                    tg_id=mau_goc.tg_id,
                    direction="encrypt",
                    key_bits=mau_goc.key_bits,
                    nonce_bits=mau_goc.nonce_bits,
                    tag_bits=mau_goc.tag_bits,
                    key_hex=mau_goc.key_hex,
                    nonce_hex=mau_goc.nonce_hex,
                    aad_hex=mau_goc.aad_hex,
                    pt_hex=pt2_b.hex().upper(),
                    ct_hex=res2["ciphertext_hex"],
                    tag_hex=res2["tag_hex"],
                    ky_vong_nist=f"Trùng Nonce TC#{mau_goc.tc_id}",
                    ket_qua_chay="PHÁT HIỆN TRÙNG NONCE!",
                    ct_tinh_toan=res2["ciphertext_hex"],
                    tag_tinh_toan=res2["tag_hex"],
                    pt_tinh_toan="",
                    dat_chuan=True,
                    trung_nonce_trong_dataset=True,
                )
            )
            thong_tin_trung_nonce = {
                "tc_goc": mau_goc.tc_id,
                "tc_trung": 999,
                "key_hex": mau_goc.key_hex,
                "nonce_hex": mau_goc.nonce_hex,
                "p1_hex": pt1_b.hex().upper(),
                "p2_hex": pt2_b.hex().upper(),
                "c1_hex": c1_b.hex().upper(),
                "c2_hex": c2_b.hex().upper(),
                "c1_xor_c2": c1_xor_c2.hex().upper(),
                "p1_xor_p2": p1_xor_p2.hex().upper(),
                "khop_xor": c1_xor_c2 == p1_xor_p2,
            }

    tong_so = len(danh_sach_ket_qua)
    tong_pass = sum(1 for x in danh_sach_ket_qua if x.dat_chuan)

    return {
        "algorithm": thuat_toan,
        "dataset_path": duong_dan_json,
        "sha256": sha256_file,
        "tong_so_vector": tong_so,
        "tong_pass": tong_pass,
        "ty_le_pass": (tong_pass / tong_so * 100.0) if tong_so else 0.0,
        "tong_encrypt": tong_encrypt,
        "encrypt_pass": encrypt_pass,
        "tong_decrypt_hop_le": tong_decrypt_hop_le,
        "decrypt_hop_le_pass": decrypt_hop_le_pass,
        "tong_decrypt_gia_mao": tong_decrypt_gia_mao,
        "decrypt_gia_mao_bi_chan": decrypt_gia_mao_bi_chan,
        "so_cap_trung_nonce": so_cap_trung_nonce,
        "thong_ke_do_dai_nonce": thong_ke_do_dai_nonce,
        "thong_ke_nhom": thong_ke_nhom,
        "thong_tin_trung_nonce": thong_tin_trung_nonce,
        "ket_qua_chi_tiet": danh_sach_ket_qua,
    }


def xuat_ket_qua_nist_csv(ket_qua_tong: dict[str, Any], duong_dan_csv: str) -> int:
    """Xuất bảng kết quả kiểm chứng 60 vector NIST ACVP ra tệp CSV UTF-8-SIG (mở đẹp bằng Excel)."""
    rows: list[KetQuaVectorNIST] = ket_qua_tong["ket_qua_chi_tiet"]
    with open(duong_dan_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "TC_ID",
                "Nhom_TG",
                "Chieu",
                "Key_Bits",
                "Nonce_Bits",
                "Tag_Bits",
                "Key_Hex",
                "Nonce_IV_Hex",
                "Ky_Vong_NIST",
                "Ket_Qua_AES_GCM",
                "Trang_Thai",
                "Trung_Nonce_Trong_Dataset",
            ]
        )
        for r in rows:
            writer.writerow(
                [
                    r.tc_id,
                    r.tg_id,
                    r.direction.upper(),
                    r.key_bits,
                    r.nonce_bits,
                    r.tag_bits,
                    r.key_hex,
                    r.nonce_hex,
                    r.ky_vong_nist,
                    r.ket_qua_chay,
                    "PASS" if r.dat_chuan else "FAIL",
                    "CO" if r.trung_nonce_trong_dataset else "KHONG",
                ]
            )
    return len(rows)


def chay_baseline_xac_dinh_nonce_log(duong_dan_csv: str) -> dict[str, Any]:
    """Chạy thuật toán cơ sở (BaselineDetector O(N)) trên tập dataset log sinh từ NIST ACVP (phạm vi Giữa Kỳ).

    Mục tiêu Giữa Kỳ:
    - Xác định các bản ghi bị tái sử dụng Nonce trên cùng một khóa (exact_reuse).
    - Ghi nhận kết quả gốc (Baseline) và chỉ ra hạn chế bỏ sót các ca biến thể định dạng hex (case_variant)
      cũng như độ trễ tuyến tính O(N) làm động lực cải tiến cho Cuối Kỳ.
    """
    if not os.path.exists(duong_dan_csv):
        raise FileNotFoundError(f"Không tìm thấy tệp dataset log tại: {duong_dan_csv}")

    detector = BaselineDetector()
    tp = fp = fn = tn = 0
    thong_ke_loai: dict[str, list[int]] = {
        "exact_reuse": [0, 0],
        "case_variant": [0, 0],
        "hard_negative": [0, 0],
        "normal": [0, 0],
    }
    cac_dong_dang_chu_y: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    tong_log = 0
    with open(duong_dan_csv, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            tong_log += 1
            du_doan = detector.kiem_tra_va_cap_nhat(row)
            nhan_that = str(row.get("is_reused", "0")).strip() == "1"
            loai_ca = str(row.get("case_type", "normal")).strip()
            if loai_ca not in thong_ke_loai:
                thong_ke_loai[loai_ca] = [0, 0]
            thong_ke_loai[loai_ca][1] += 1
            if du_doan:
                thong_ke_loai[loai_ca][0] += 1

            if du_doan and nhan_that:
                tp += 1
                trang_thai = "BẮT ĐƯỢC (TP)"
            elif du_doan and not nhan_that:
                fp += 1
                trang_thai = "BÁO NHẦM (FP)"
            elif (not du_doan) and nhan_that:
                fn += 1
                trang_thai = "BỎ SÓT (FN - Biến thể Hex)"
            else:
                tn += 1
                trang_thai = "AN TOÀN (TN)"

            # Lưu toàn bộ các ca vi phạm thật, báo nhầm, và hard_negative để hiển thị phân tích trực quan
            if nhan_that or du_doan or loai_ca == "hard_negative":
                cac_dong_dang_chu_y.append(
                    {
                        "log_id": row.get("log_id", ""),
                        "timestamp": row.get("timestamp", ""),
                        "service": row.get("service", ""),
                        "key_id": row.get("key_id", ""),
                        "nonce": row.get("nonce", ""),
                        "iv_bits": row.get("iv_bits", ""),
                        "case_type": loai_ca,
                        "orig_log_id": row.get("orig_log_id", ""),
                        "baseline_detected": du_doan,
                        "ground_truth": nhan_that,
                        "trang_thai": trang_thai,
                    }
                )

    thoi_gian_giay = max(time.perf_counter() - t0, 1e-9)
    toc_do = tong_log / thoi_gian_giay
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_alarm = (fp / (fp + tn) * 100.0) if (fp + tn) else 0.0

    return {
        "dataset_path": duong_dan_csv,
        "detector_name": detector.ten,
        "tong_log": tong_log,
        "tong_vi_pham_that": tp + fn,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_alarm": false_alarm,
        "thoi_gian_giay": thoi_gian_giay,
        "toc_do_log_s": toc_do,
        "thong_ke_loai": thong_ke_loai,
        "cac_dong_dang_chu_y": cac_dong_dang_chu_y,
    }


def xuat_ket_qua_baseline_csv(ket_qua_baseline: dict[str, Any], duong_dan_csv: str) -> int:
    """Xuất danh sách các ca Nonce vi phạm / bỏ sót của Baseline ra tệp CSV."""
    rows = [r for r in ket_qua_baseline["cac_dong_dang_chu_y"] if r["ground_truth"] or r["baseline_detected"]]
    with open(duong_dan_csv, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "Log_ID",
                "Timestamp",
                "Service",
                "Key_ID",
                "Nonce",
                "IV_Bits",
                "Case_Type",
                "Orig_Log_ID",
                "Baseline_Ket_Qua",
            ]
        )
        for r in rows:
            writer.writerow(
                [
                    r["log_id"],
                    r["timestamp"],
                    r["service"],
                    r["key_id"],
                    r["nonce"],
                    r["iv_bits"],
                    r["case_type"],
                    r["orig_log_id"],
                    r["trang_thai"],
                ]
            )
    return len(rows)


def self_test(duong_dan_json: str, duong_dan_log_csv: str | None = None) -> None:
    """Tự kiểm thử toàn bộ hàm AES-GCM, tách Nonce, demo trùng Nonce, 60 vector NIST và Baseline trên log."""
    key = bytes.fromhex(sinh_key_hex(256))
    nonce = bytes.fromhex(sinh_nonce_hex(12))
    msg = "Xin chào Lab 2 - Kiểm chứng AES-GCM & Nonce!".encode("utf-8")

    # 1. Mã hóa, tách Nonce và giải mã
    enc = ma_hoa_aes_gcm(msg, key, nonce)
    tach = tach_nonce_tu_goi_tin_b64(enc["packet_b64"], nonce_len_bytes=12, tag_len_bytes=16)
    assert tach["nonce_hex"] == enc["nonce_hex"]
    plain = giai_ma_aes_gcm(tach["ciphertext"], key, tach["nonce"], tach["tag"])
    assert plain == msg

    # 2. Sửa 1 bit bản mã phải báo lỗi InvalidTag
    tampered = bytearray(tach["ciphertext"])
    tampered[0] ^= 0x01
    try:
        giai_ma_aes_gcm(bytes(tampered), key, tach["nonce"], tach["tag"])
        raise AssertionError("Phải báo InvalidTag khi bản mã bị sửa!")
    except InvalidTag:
        pass

    # 3. Demo trùng Nonce
    demo = demo_loi_trung_nonce("CHUYEN_KHOAN_010_TRIEU", "CHUYEN_KHOAN_999_TRIEU", key, nonce)
    assert demo["khop_tuyet_doi"] is True
    assert demo["p2_khoi_phuc"] == "CHUYEN_KHOAN_999_TRIEU"

    # 4. Chạy 60 vector NIST ACVP
    kq = chay_kiem_chung_dataset_nist(duong_dan_json)
    assert kq["tong_pass"] == kq["tong_so_vector"] == 60
    assert kq["so_cap_trung_nonce"] == 0

    msg_out = (
        f"SELF-TEST OK: AES-GCM + tách Nonce + demo trùng Nonce + "
        f"{kq['tong_pass']}/{kq['tong_so_vector']} vector NIST ACVP PASS (100%)"
    )

    # 5. Nếu có dataset log, kiểm thử luôn BaselineDetector
    if duong_dan_log_csv and os.path.exists(duong_dan_log_csv):
        kq_bl = chay_baseline_xac_dinh_nonce_log(duong_dan_log_csv)
        assert kq_bl["tong_log"] > 0
        assert kq_bl["tp"] > 0 and kq_bl["fn"] > 0 and kq_bl["fp"] == 0
        msg_out += (
            f" + Baseline Log ({kq_bl['tong_log']:,} log: TP={kq_bl['tp']}, "
            f"FN={kq_bl['fn']}, FP={kq_bl['fp']}, Recall={kq_bl['recall']:.1f}%)"
        )

    print(msg_out + ".")
