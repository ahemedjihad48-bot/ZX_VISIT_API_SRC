import base64
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

GEN_UVER = "2018.4.12f1"
GEN_UA_UNITY = f"UnityPlayer/{GEN_UVER} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
RELEASE_VERSION = "OB56"
CLIENT_VERSION = "1.135.3"
CLIENT_VERSION_CODE = "2019121489"
UNITY_VERSION = GEN_UVER

GEN_HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GEN_AKEY = GEN_HKEY.encode("utf-8")

OB56_AES_KEY = base64.b64decode("ND4hP0RNRio0VSs6VCQuNA==")
OB56_AES_IV = base64.b64decode("dHJ1MSplTiF0SUMuYn1qfg==")
LEGACY_AES_KEY = b"Yg&tc%DEuh6%Zc^8"
LEGACY_AES_IV = b"6oyZDr22E3ychjM%"

OB56_F102 = base64.b64decode("SlIXF1haXwhIUw4XDlgRDRc6XQUIVFxzCRQHahUHUltDa1oBYg==")
OB56_F108 = base64.b64decode(
    "R0dSRQEBAQB0AgAAocAy2pc5/KnUJnWzauLYux62I2Pbnpqs9eMbabukKfGWryqNB/xhMkFxj3thQQn6Otc3907QfYECcZYGq+Sgi5U1tO3ryCDzKnG17GwTaRuV/ybcP8BMe1aWF0O6OYWAzIL+ZTAF9BegWBT02ackpLDIiVTBQcdl3n7kgzz3LbVstlsEFED7yFy5AetqjDkZiWReGCM9QOtIhBHXHNqa8Ce5dG0FqNTq+nN9ud1Kh27ujMtafXaumsPHhqLmAbwOvVBpajSzsODmunS0YIzXOzpROs2p7dwF0j2tdLSEDZnhx6u32IDBUZgGEkumOu2kKlZY5FtzEdWn0OHR4XyVu4PJ8jxtX/oy7yqhMUCEcn//lXBPUZTi95zQLF3VQHox+t5l9TJG1/HyZy662Oy9XO8vVTWPIDB7gGQvK2lLs0u1Gj7r9hX54NyBV/Fa3qT7EYfa6vERQcX0KZvf6/XagC/8qi0sHc2g7Loq8vuVoDqTpgGJUI8dVaPodZ/BLxWJpAvndvlBJQEno6TFDPs8UnIgEYHGFaR5/3OyafTQrUJ+yVef7HFM5Ggh2xKF86psSsCMGNIJ3R22ZcSX8kkm+2P/wpkja8EriwqO7HsC+hvSoNFjtSUgcGqWrtpbcVFErW9DdgrBuOZNVRPE6wp7648fxFrMkqj3zud/7j40EalPuBkhqzR6YShNIDGJlneg7+EaT6QKRuU/89nh4zPeIV7qqxbY8WiFxF8aEc8o1P49CPWNNKCjJrubxDdPxevz+N94FjCwTRBnkTl8JqN/iRrrFyK3LDwheJ8HU9Y9UIsnBdYqS1Zxrvro6QLAQd6gS9v3FSOoW7uzeY4WITMBfUdRZlzR9vOVndXUjXhzVBuMCt5XMelLgXf2sIk="
)
OB56_BAK_F102 = base64.b64decode("QlAWEgBdXgBKVw9EXgcWDkpuDwIPXQ99XA98C1NdbQ8CYg==")
OB56_BAK_F108 = base64.b64decode(
    "R0dSRQEBAQB6AgAAz/iDOlvuWQblSRxjjm+hFKdE4+XhMerIIxCnaIR/uDWKgXSJwZRWJaE0RWjHVOrTb4jyUxO1dJ7sqqo6gfkda/Lvq1euxh9FkmGTPUasCDXxVpBoRdK/Cja8Lcv67NUvOYRR8CepYBA8VpKSlsJ5u0KKL7h31RpFOFPaba4Ipc9xd/+ZC3itz44T5Ow3up1lc/P8uzPyTEVc3wYv7D/5wvkg2+xAvSfxcD2/JYxqM1z8xqHaDqbY8TmMPDDLcWZP2lFbgepXS9Xp0X4PSJOh/Lya0Dl0dq4pxhgda9qu9ROd2mEg8juhVlTtu/m2Vq2Ikt6+jiyhS+YMWe+OAq+FIcP8e2ynK+aaASSZKmFJzjcgMQU6DekR0Laf2rXrMRHnvKQhTscMdw3OAlSWcw3g4GdOOpV0hyWWGTs5mqSseKd7qRSZu57d1Q1bt2t07ZuzT/3frRRcqoxifgmxuYRccaOLxLhVHXBqi8t5BqHbRqjii5MRDmSq/hnGX8oihxs0ehuxJ07zSqPcpaE1OAOZaZcAI1ZZaEcPAhYn+EBi6NaoalJ/1h6L8OX+anaga/M49DaasOvh8ZaNgUztdQTMx/5q+Gux6zouJD7e3DjXK0G0FMOYUA0xMhR7mRxYnNEJax09d3ws+ugHbwROGBLN/GRa9O6sqlfryGNq5TkMUrcgZ1TtVnS5TN8SSHj1ZoLPwQtMnCaVp0r7Y6R7EGrXZojPk2VU2dyjvPINo8X1KELcdEnDLEMju3SHU+tYOTA8SC47JUcatPdcUHNUpHjx8MbKtgHU5jZTxbx1bdXNaH1HsIJb2gtyj67zap22DNLo4t/gAalPxfd3MRfBPKfZfqNXjvOTPObbj1OUZlrr69TqNLfgCXRFGSVdoY4OjBHNPlQ="
)

JWT_RE = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")

REGION_SERVERS = {
    "IND": "https://clientbp.freefireind.in",
    "BR": "https://client.us.freefiremobile.com",
    "US": "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
    "NA": "https://client.us.freefiremobile.com",
    "BD": "https://clientbp.ppmainecoonghj.com",
    "SG": "https://clientbp.ppmainecoonghj.com",
    "ID": "https://clientbp.ppmainecoonghj.com",
    "TH": "https://clientbp.ppmainecoonghj.com",
    "VN": "https://clientbp.ppmainecoonghj.com",
    "ME": "https://clientbp.ppmainecoonghj.com",
    "PK": "https://clientbp.ppmainecoonghj.com",
    "EU": "https://clientbp.ppmainecoonghj.com",
    "TW": "https://clientbp.ppmainecoonghj.com",
    "CIS": "https://clientbp.ppmainecoonghj.com",
}

AUTO_LOGIN_BASES = (
    ("https://loginbp.ppmainecoonghj.com", "BD"),
    ("https://loginbp.freefireind.in", "IND"),
    ("https://client.ind.freefiremobile.com", "IND"),
    ("https://loginbp.ggblueshark.com", "SG"),
    ("https://loginbp.us.freefiremobile.com", "BR"),
)

CLUSTER_SERVERS = (
    "https://clientbp.ppmainecoonghj.com",
    "https://clientbp.ggblueshark.com",
    "https://clientbp.freefireind.in",
    "https://client.ind.freefiremobile.com",
    "https://client.us.freefiremobile.com",
)


def deterministic_uuid(seed):
    h = hashlib.sha256(str(seed).encode("utf-8")).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def deterministic_ip(seed, region="BD"):
    h = hashlib.sha256(f"ip:{region}:{seed}".encode("utf-8")).digest()
    if str(region).upper() in ("IND", "IN"):
        pairs = [(27, 56), (49, 36), (106, 200), (157, 48), (223, 178)]
    else:
        pairs = [(103, 108), (103, 230), (27, 147), (118, 179), (103, 145)]
    a, b = pairs[h[0] % len(pairs)]
    return f"{a}.{b}.{1 + (h[1] % 253)}.{2 + (h[2] % 251)}"


def encode_varint(value):
    n = int(value) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def create_proto_field(field_num, value):
    if value is None:
        return b""
    if isinstance(value, bool):
        return encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
    if isinstance(value, int):
        return encode_varint((field_num << 3) | 0) + encode_varint(value)
    if isinstance(value, (str, bytes)):
        ev = value.encode("utf-8") if isinstance(value, str) else value
        return encode_varint((field_num << 3) | 2) + encode_varint(len(ev)) + ev
    if isinstance(value, dict):
        nested = build_proto(value)
        return encode_varint((field_num << 3) | 2) + encode_varint(len(nested)) + nested
    return b""


def build_proto(fields):
    return b"".join(create_proto_field(k, fields[k]) for k in sorted(int(x) for x in fields))


def aes_encrypt_ob56(raw_bytes):
    cipher = AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV)
    return cipher.encrypt(pad(raw_bytes, AES.block_size))


def aes_encrypt_legacy(raw_bytes):
    cipher = AES.new(LEGACY_AES_KEY, AES.MODE_CBC, LEGACY_AES_IV)
    return cipher.encrypt(pad(raw_bytes, AES.block_size))


def aes_decrypt_ob56(raw_bytes):
    if not raw_bytes or len(raw_bytes) < 16 or len(raw_bytes) % 16 != 0:
        return None
    try:
        return unpad(AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV).decrypt(raw_bytes), AES.block_size)
    except Exception:
        return None


def aes_decrypt_legacy(raw_bytes):
    if not raw_bytes or len(raw_bytes) < 16 or len(raw_bytes) % 16 != 0:
        return None
    try:
        return unpad(AES.new(LEGACY_AES_KEY, AES.MODE_CBC, LEGACY_AES_IV).decrypt(raw_bytes), AES.block_size)
    except Exception:
        return None


def create_encrypted_uid_payload(uid, mode="ob56_f7"):
    f2 = b"\x10\x01" if str(mode).endswith("_f1") else b"\x10\x07"
    raw_proto = b"\x08" + encode_varint(int(uid)) + f2
    if str(mode).startswith("legacy"):
        return aes_encrypt_legacy(raw_proto)
    return aes_encrypt_ob56(raw_proto)


def create_uid_payload_variants(uid):
    modes = ("ob56_f7", "ob56_f1", "legacy_f7", "legacy_f1")
    return [(m, create_encrypted_uid_payload(uid, mode=m)) for m in modes]


def build_ob56_login_fields(
    dev_uuid,
    stable_ip,
    reg_upper,
    sync_str,
    open_id,
    access_token,
    ver=CLIENT_VERSION,
    ver_code=CLIENT_VERSION_CODE,
    variant="OB56_EXACT",
    vercfg_sign="",
    model="samsung SM-S908E",
):
    is_ind = str(reg_upper).upper() in ("IND", "IN")
    if is_ind:
        lib_path = "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        apk_path = "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        hotfix_106 = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
    else:
        lib_path = "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64"
        apk_path = "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
        hotfix_106 = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685"

    if variant == "OB56_BAK":
        sign107 = vercfg_sign if vercfg_sign else "1.108e74e66cea27d2"
        return {
            3: sync_str,
            4: "free fire",
            5: 1,
            7: ver or CLIENT_VERSION,
            8: "Android OS 13 / API-33 (TP1A.220624.014)",
            9: "Handheld",
            10: "WIFI",
            11: "WIFI",
            12: 1610,
            13: 720,
            14: "272",
            15: "ARM64 FP ASIMD AES | 5606 | 8",
            16: 7659,
            17: "Adreno (TM) 610",
            18: "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)",
            19: f"Google|{dev_uuid}",
            20: stable_ip,
            21: "en",
            22: open_id,
            23: "4",
            24: "Handheld",
            25: model,
            26: "IND" if is_ind else str(reg_upper).upper(),
            29: access_token,
            30: 1,
            41: "WIFI",
            42: "WIFI",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: 105308,
            61: 71075,
            62: 2425,
            64: 71203,
            65: 105308,
            66: 71203,
            67: 105308,
            73: 2,
            74: lib_path if is_ind else "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64",
            76: 1,
            77: apk_path if is_ind else "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk",
            78: 3,
            79: 2,
            81: "64",
            83: ver_code,
            85: 3,
            86: "OpenGLES2",
            87: 4095,
            88: 4,
            92: 10123,
            93: "android",
            94: "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
            95: 21111207,
            96: '{"cur_rate":null,"support_etc2":false}',
            97: 1,
            99: "4",
            100: "4",
            102: OB56_BAK_F102,
            104: 49863,
            105: 1,
            106: hotfix_106 if is_ind else "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
            107: sign107,
            108: OB56_BAK_F108,
        }

    sign107 = vercfg_sign if (vercfg_sign and variant == "OB56_LIVE") else "1.d730388340c30660"
    return {
        3: sync_str,
        4: "free fire",
        5: 1,
        7: ver or CLIENT_VERSION,
        8: "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)",
        9: "Handheld",
        10: "AT&T",
        11: "WIFI",
        12: 1280,
        13: 720,
        14: "240",
        15: "ARMv7 VFPv3 NEON | 2000 | 2",
        16: 2998,
        17: "Adreno (TM) 540",
        18: "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)",
        19: f"Google|{dev_uuid}",
        20: stable_ip,
        21: "en",
        22: open_id,
        23: "4",
        24: "Handheld",
        25: "samsung SM-S908E",
        26: "IND" if is_ind else str(reg_upper).upper(),
        29: access_token,
        30: 1,
        41: "AT&T",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 128886,
        61: 113791,
        62: 7998,
        63: 5785,
        64: 120361,
        65: 128886,
        66: 120361,
        67: 128886,
        73: 1,
        74: lib_path,
        76: 1,
        77: apk_path,
        78: 3,
        79: 2,
        81: "64",
        83: ver_code,
        85: 3,
        86: "OpenGLES2",
        87: 4095,
        88: 4,
        92: 9622,
        93: "android",
        94: "KqsHT1hO1xhyQE4gOz5eq2jezkBXoumfV0v2eLvK19diMOQRnISUlcWJWKey66B09v/TlkvzDswFhx5cm+ApsbUHZxg=",
        95: 61111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1,
        98: 1,
        99: "4",
        100: "4",
        102: OB56_F102,
        104: 66549,
        105: 1,
        106: hotfix_106,
        107: sign107,
        108: OB56_F108,
    }


def create_encrypted_major_login_payload(
    open_id,
    access_token,
    dev_uuid,
    stable_ip,
    region="BD",
    variant="OB56_EXACT",
    vercfg_sign="",
    sync_ts=None,
):
    ts = int(sync_ts if sync_ts is not None else datetime.now(timezone.utc).timestamp())
    sync_str = datetime.fromtimestamp(ts + 21600, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    fields = build_ob56_login_fields(
        dev_uuid=dev_uuid,
        stable_ip=stable_ip,
        reg_upper=region,
        sync_str=sync_str,
        open_id=open_id,
        access_token=access_token,
        variant=variant,
        vercfg_sign=vercfg_sign,
    )
    return aes_encrypt_ob56(build_proto(fields)), ts


def read_varint(buf, pos):
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            return None, pos
    return None, pos


def parse_proto_raw_fields(buf):
    out = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = read_varint(buf, pos)
        if key is None or key == 0:
            break
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = read_varint(buf, pos)
            if v is None:
                break
            if fn not in out:
                out[fn] = v
        elif wt == 1:
            if pos + 8 > n:
                break
            if fn not in out:
                out[fn] = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                break
            raw = buf[pos:pos + ln]
            pos += ln
            if fn not in out:
                out[fn] = raw
        elif wt == 5:
            if pos + 4 > n:
                break
            if fn not in out:
                out[fn] = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            break
    return out


def decode_proto_tree(buf, depth=0):
    if not buf or depth > 14:
        return None, 0
    out = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = read_varint(buf, pos)
        if key is None or key == 0:
            return None, 0
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            return None, 0
        if wt == 0:
            v, pos = read_varint(buf, pos)
            if v is None:
                return None, 0
            val = v
        elif wt == 1:
            if pos + 8 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                return None, 0
            raw = buf[pos:pos + ln]
            pos += ln
            if not raw:
                val = ""
            else:
                nested, consumed = decode_proto_tree(raw, depth + 1)
                if nested is not None and consumed == len(raw):
                    val = nested
                else:
                    try:
                        s = raw.decode("utf-8")
                        val = s if "\ufffd" not in s else raw.hex()
                    except UnicodeDecodeError:
                        val = raw.hex()
        elif wt == 5:
            if pos + 4 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            return None, 0
        out[fn] = val
    return (out, pos) if pos == n else (None, 0)


def decode_proto_loose(buf):
    out = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = read_varint(buf, pos)
        if key is None or key == 0:
            break
        fn = key >> 3
        wt = key & 7
        if fn == 0:
            break
        if wt == 0:
            v, pos = read_varint(buf, pos)
            if v is None:
                break
            out[fn] = v
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                break
            raw = buf[pos:pos + ln]
            pos += ln
            try:
                s = raw.decode("utf-8")
                out[fn] = s if "\ufffd" not in s else raw.hex()
            except UnicodeDecodeError:
                out[fn] = raw.hex()
        elif wt == 5:
            pos += 4
        elif wt == 1:
            pos += 8
        else:
            break
    return out


def parse_proto_response(raw):
    if not raw:
        return {}
    candidates = [raw]
    dec = aes_decrypt_ob56(raw)
    if dec:
        candidates.insert(0, dec)
    for buf in candidates:
        for off in (0, 64, 48, 32, 80, 16, 8):
            if off >= len(buf):
                continue
            tree, consumed = decode_proto_tree(buf[off:])
            if tree is not None and consumed == len(buf) - off and tree:
                return tree
    for buf in candidates:
        for off in range(1, min(128, len(buf))):
            if off in (64, 48, 32, 80, 16, 8):
                continue
            tree, consumed = decode_proto_tree(buf[off:])
            if tree is not None and consumed == len(buf) - off and tree:
                return tree
    for buf in candidates:
        for off in (0, 64, 48, 32, 80, 16, 8):
            if off >= len(buf):
                continue
            loose = decode_proto_loose(buf[off:])
            if loose and (8 in loose or 1 in loose or len(loose) >= 3):
                return loose
    return {}


def extract_jwt_fallback(raw):
    if not raw:
        return ""
    m = JWT_RE.search(raw)
    if m:
        return m.group(0).decode("utf-8", errors="ignore")
    dec = aes_decrypt_ob56(raw)
    if dec:
        m2 = JWT_RE.search(dec)
        if m2:
            return m2.group(0).decode("utf-8", errors="ignore")
    return ""


def decode_jwt_payload(token):
    try:
        parts = str(token).split(".")
        if len(parts) != 3:
            return {}
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
    except Exception:
        return {}


def is_jwt_valid(token, buffer_sec=120):
    payload = decode_jwt_payload(token)
    if not payload:
        return False
    exp = payload.get("exp")
    if exp is None:
        return True
    try:
        return float(exp) > (time.time() + buffer_sec)
    except Exception:
        return False


def _is_ind_server(url):
    u = str(url or "").lower()
    return ("freefireind" in u) or (".ind." in u) or ("clientind" in u)


def extract_major_login_result(response_bytes, fallback_region="BD"):
    tree = parse_proto_response(response_bytes)
    jwt_token = tree.get(8) if isinstance(tree.get(8), str) else ""
    if not jwt_token:
        jwt_token = extract_jwt_fallback(response_bytes)
    if not jwt_token:
        return None

    server_url = ""
    raw_srv = tree.get(10)
    if isinstance(raw_srv, str) and raw_srv.strip():
        s = raw_srv.strip()
        server_url = (s if s.startswith("http") else f"https://{s}").rstrip("/")

    if not server_url:
        for val in tree.values():
            if not isinstance(val, str):
                continue
            txt = val.strip()
            if (txt.startswith("https://") or txt.startswith("http://")) and "client" in txt:
                server_url = txt.rstrip("/")
                break

    jwt_meta = decode_jwt_payload(jwt_token)
    lock_reg = str(jwt_meta.get("lock_region") or "").upper().strip()
    jwt_reg = str(jwt_meta.get("region") or "").upper().strip()
    noti_reg = str(jwt_meta.get("noti_region") or "").upper().strip()
    fb_reg = str(fallback_region or "").upper().strip()

    region = ""
    if _is_ind_server(server_url):
        region = "IND"
    elif lock_reg in REGION_SERVERS or lock_reg == "IN":
        region = "IND" if lock_reg == "IN" else lock_reg
    elif jwt_reg in REGION_SERVERS or jwt_reg == "IN":
        region = "IND" if jwt_reg == "IN" else jwt_reg

    if not region:
        for fn in (2, 3, 12, 13):
            val = tree.get(fn)
            if isinstance(val, str):
                cand = val.strip().upper()
                if cand in REGION_SERVERS or cand == "IN":
                    region = "IND" if cand == "IN" else cand
                    break

    if not region and (fb_reg in REGION_SERVERS or fb_reg == "IN"):
        region = "IND" if fb_reg == "IN" else fb_reg

    if not region and (noti_reg in REGION_SERVERS or noti_reg == "IN"):
        region = "IND" if noti_reg == "IN" else noti_reg

    if not region:
        region = "BD"

    if not server_url:
        server_url = REGION_SERVERS.get(region, "https://clientbp.ppmainecoonghj.com")

    return {
        "token": jwt_token,
        "server_url": server_url,
        "region": region,
    }


def _extract_profile_from_buf(buf):
    top = parse_proto_raw_fields(buf)
    basic_raw = top.get(1)
    if not isinstance(basic_raw, (bytes, bytearray)) or len(basic_raw) < 4:
        return None
    basic = parse_proto_raw_fields(basic_raw)
    uid_val = int(basic.get(1, 0)) if isinstance(basic.get(1), int) else 0
    nick_raw = basic.get(3, b"")
    reg_raw = basic.get(5, b"")
    nickname = nick_raw.decode("utf-8", errors="ignore").strip() if isinstance(nick_raw, (bytes, bytearray)) else ""
    region = reg_raw.decode("utf-8", errors="ignore").strip().upper() if isinstance(reg_raw, (bytes, bytearray)) else ""
    level = int(basic.get(6, 0)) if isinstance(basic.get(6), int) else 0
    likes = int(basic.get(21, 0)) if isinstance(basic.get(21), int) else 0
    if uid_val == 0 and not nickname:
        return None
    return {
        "uid": uid_val,
        "nickname": nickname,
        "region": region,
        "level": level,
        "likes": likes,
    }


def extract_profile_info(response_bytes):
    if not response_bytes:
        return None
    candidates = [response_bytes]
    dec_ob = aes_decrypt_ob56(response_bytes)
    if dec_ob:
        candidates.append(dec_ob)
    dec_leg = aes_decrypt_legacy(response_bytes)
    if dec_leg:
        candidates.append(dec_leg)
    for buf in candidates:
        try:
            res = _extract_profile_from_buf(buf)
            if res:
                return res
        except Exception:
            continue
    return None


def get_server_url(region, custom_url=None):
    if custom_url:
        s = str(custom_url).strip()
        if s:
            return (s if s.startswith("http") else f"https://{s}").rstrip("/")
    return REGION_SERVERS.get(str(region).upper(), "https://clientbp.ppmainecoonghj.com")
