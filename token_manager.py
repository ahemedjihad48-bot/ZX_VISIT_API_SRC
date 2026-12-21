import asyncio
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import time
import aiohttp
from utils import (
    AUTO_LOGIN_BASES,
    CLIENT_VERSION,
    CLIENT_VERSION_CODE,
    GEN_AKEY,
    GEN_HKEY,
    GEN_UA_UNITY,
    GEN_UVER,
    RELEASE_VERSION,
    create_encrypted_major_login_payload,
    deterministic_ip,
    deterministic_uuid,
    extract_major_login_result,
    get_server_url,
    is_jwt_valid,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNT_FILE_CANDIDATES = ("Account.txt", "account.txt", "accounts.txt")
ACCOUNTS_JSON_CANDIDATES = ("accounts.json", "Account.json")
DEVICES_JSON_FILE = os.path.join(BASE_DIR, "devices.json")
PROXY_FILE_CANDIDATES = ("proxy.txt", "proxies.txt")

OAUTH_V2_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
OAUTH_V1_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
CLIENT_ID = 100067
LOGIN_TIMEOUT = 15

_VERCFG_SIGN_CACHE = {}
_WIN_LOGIN_BASE = None
_WIN_VARIANT = "OB56_EXACT"


def find_account_file():
    for name in ACCOUNT_FILE_CANDIDATES:
        path = os.path.join(BASE_DIR, name)
        if os.path.exists(path):
            return path
    return os.path.join(BASE_DIR, "Account.txt")


def get_cache_path():
    local_path = os.path.join(BASE_DIR, "token_cache.json")
    try:
        with open(local_path, "a", encoding="utf-8"):
            pass
        return local_path
    except OSError:
        return "/tmp/token_cache.json"


def _normalize_proxy(raw):
    p = (raw or "").strip()
    if not p or p.startswith("#"):
        return None
    if p.startswith(("http://", "https://", "socks5://", "socks4://")):
        return p
    parts = p.split(":")
    if len(parts) == 4:
        return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    if len(parts) == 2 and parts[1].isdigit():
        return f"http://{p}"
    return None


def load_proxies():
    out = []
    for name in PROXY_FILE_CANDIDATES:
        path = os.path.join(BASE_DIR, name)
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    norm = _normalize_proxy(line)
                    if norm and norm not in out:
                        out.append(norm)
        except Exception:
            pass
    return out


def load_devices():
    if not os.path.exists(DEVICES_JSON_FILE):
        return {}
    try:
        with open(DEVICES_JSON_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_accounts():
    path = find_account_file()
    accounts = []
    seen = set()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                uid, password = line.split(":", 1)
                uid = uid.strip()
                password = password.strip()
                if not uid or not password or uid in seen:
                    continue
                seen.add(uid)
                accounts.append({"uid": uid, "password": password})
    if accounts:
        return accounts

    for jname in ACCOUNTS_JSON_CANDIDATES:
        jpath = os.path.join(BASE_DIR, jname)
        if not os.path.exists(jpath):
            continue
        try:
            with open(jpath, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, list):
                for item in loaded:
                    if not isinstance(item, dict):
                        continue
                    uid = str(item.get("uid") or "").strip()
                    password = str(item.get("password") or "").strip()
                    if uid and password and uid not in seen:
                        seen.add(uid)
                        accounts.append({"uid": uid, "password": password})
        except Exception:
            pass
    return accounts


def load_prebuilt_tokens():
    prebuilt = {}
    for jname in ACCOUNTS_JSON_CANDIDATES:
        jpath = os.path.join(BASE_DIR, jname)
        if not os.path.exists(jpath):
            continue
        try:
            with open(jpath, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, list):
                for item in loaded:
                    if not isinstance(item, dict):
                        continue
                    uid = str(item.get("uid") or "").strip()
                    tok = str(item.get("jwt_token") or item.get("token") or "").strip()
                    if uid and tok and is_jwt_valid(tok):
                        reg = str(item.get("region") or "BD").upper()
                        srv = get_server_url(reg, item.get("server_url"))
                        prebuilt[uid] = {
                            "token": tok,
                            "server_url": srv,
                            "region": reg,
                            "updated_at": int(time.time()),
                        }
        except Exception:
            pass
    return prebuilt


def load_cache():
    path = get_cache_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(cache_data):
    path = get_cache_path()
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache_data, f, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


async def fetch_vercfg_sign(session, region="BD"):
    reg = str(region or "BD").upper()
    if reg in _VERCFG_SIGN_CACHE:
        return _VERCFG_SIGN_CACHE[reg]
    url = (
        f"https://version.ggwhitehawk.com/live/ver.php?version={CLIENT_VERSION}"
        f"&lang=en&device=android&channel=android&appstore=googleplay"
        f"&region={reg}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
    )
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=6)) as resp:
            if resp.status == 200:
                d = await resp.json(content_type=None)
                sign = str(d.get("vercfg_sign") or "")
                if sign:
                    _VERCFG_SIGN_CACHE[reg] = sign
                    return sign
    except Exception:
        pass
    return ""


async def fetch_guest_oauth(session, uid, password, dev_uuid, proxy=None):
    device_id = f"02-{dev_uuid}"
    ua_v2 = f"GarenaMSDK/4.0.44(samsung SM-A525F;Android 13;en;BD;app {CLIENT_VERSION} {CLIENT_VERSION_CODE};)"
    payload_dict = {
        "client_id": CLIENT_ID,
        "client_secret": GEN_HKEY,
        "client_type": 2,
        "device_id": device_id,
        "password": password,
        "response_type": "token",
        "uid": int(uid) if str(uid).isdigit() else uid,
    }
    raw_body = json.dumps(payload_dict, separators=(",", ":"))
    sig = hmac.new(GEN_AKEY, raw_body.encode("utf-8"), hashlib.sha256).hexdigest()
    headers_v2 = {
        "User-Agent": ua_v2,
        "Authorization": f"Signature {sig}",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com",
    }
    last_err = "oauth_fail"
    try:
        async with session.post(OAUTH_V2_URL, data=raw_body.encode("utf-8"), headers=headers_v2, proxy=proxy) as resp:
            buf = await resp.read()
            txt = buf.decode("utf-8", errors="ignore")
            try:
                data = json.loads(txt) if txt else {}
            except Exception:
                data = {}
            tok_data = data.get("data") if isinstance(data.get("data"), dict) else data
            access_token = tok_data.get("access_token")
            open_id = tok_data.get("open_id")
            if resp.status == 200 and access_token and open_id:
                return {"access_token": access_token, "open_id": open_id}, "OK"
            last_err = f"OAuthV2_{resp.status}_{data.get('code') or data.get('error') or txt[:24]}"
    except Exception as e:
        last_err = f"OAuthV2_{type(e).__name__}"

    headers_v1 = {
        "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
    }
    form_data = {
        "uid": str(uid),
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": GEN_HKEY,
        "client_id": str(CLIENT_ID),
    }
    try:
        async with session.post(OAUTH_V1_URL, data=form_data, headers=headers_v1, proxy=proxy) as resp:
            if resp.status == 200:
                payload = await resp.json(content_type=None)
                access_token = payload.get("access_token")
                open_id = payload.get("open_id")
                if access_token and open_id:
                    return {"access_token": access_token, "open_id": open_id}, "OK"
            last_err = f"{last_err}|V1_{resp.status}"
    except Exception as e:
        last_err = f"{last_err}|V1_{type(e).__name__}"
    return None, last_err


async def fetch_major_login_auto(session, oauth_data, dev_uuid, stable_ip, proxy=None):
    global _WIN_LOGIN_BASE, _WIN_VARIANT

    bases = list(AUTO_LOGIN_BASES)
    if _WIN_LOGIN_BASE:
        bases.sort(key=lambda pair: 0 if pair[0] == _WIN_LOGIN_BASE else 1)

    variants = ["OB56_EXACT", "OB56_LIVE", "OB56_BAK"]
    if _WIN_VARIANT in variants:
        variants.sort(key=lambda v: 0 if v == _WIN_VARIANT else 1)

    last_err = "major_login_fail"
    for login_base, reg_guess in bases:
        vercfg_sign = await fetch_vercfg_sign(session, reg_guess)
        login_host = re.sub(r"^https?://", "", login_base).split("/")[0]

        for variant in variants:
            if variant == "OB56_LIVE" and not vercfg_sign:
                continue
            body, sync_ts = create_encrypted_major_login_payload(
                open_id=oauth_data["open_id"],
                access_token=oauth_data["access_token"],
                dev_uuid=dev_uuid,
                stable_ip=stable_ip,
                region=reg_guess,
                variant=variant,
                vercfg_sign=vercfg_sign,
            )
            headers = {
                "Accept": "*/*",
                "Accept-Encoding": "deflate, gzip",
                "Authorization": "Bearer",
                "Content-Type": "application/x-www-form-urlencoded",
                "Host": login_host,
                "ReleaseVersion": RELEASE_VERSION,
                "User-Agent": GEN_UA_UNITY,
                "X-GA": "v1 1",
                "X-GA-SV": str(sync_ts),
                "X-Unity-Version": GEN_UVER,
            }
            try:
                async with session.post(f"{login_base}/MajorLogin", data=body, headers=headers, proxy=proxy) as resp:
                    raw = await resp.read()
                    if resp.status == 200 and raw:
                        result = extract_major_login_result(raw, fallback_region=reg_guess)
                        if result:
                            _WIN_LOGIN_BASE = login_base
                            _WIN_VARIANT = variant
                            return result, "OK"
                        last_err = f"ML_200_NO_JWT_{reg_guess}"
                    elif resp.status == 404:
                        last_err = f"ML_404_{reg_guess}"
                        break
                    else:
                        last_err = f"ML_{resp.status}_{reg_guess}_{variant}"
            except Exception as e:
                last_err = f"ML_{type(e).__name__}_{reg_guess}"
                break

    return None, last_err


async def login_single_account(session, semaphore, account, devices_map, proxies, idx):
    uid = account["uid"]
    password = account["password"]
    dev_entry = devices_map.get(str(uid), {})
    raw_dev_id = str(dev_entry.get("unique_device_id") or "")
    if "|" in raw_dev_id:
        dev_uuid = raw_dev_id.split("|", 1)[1].strip()
    else:
        dev_uuid = deterministic_uuid(f"visit:{uid}")
    stable_ip = str(dev_entry.get("client_ip") or deterministic_ip(uid, "BD"))
    proxy = proxies[idx % len(proxies)] if proxies else None

    async with semaphore:
        oauth_data, oauth_err = await fetch_guest_oauth(session, uid, password, dev_uuid, proxy=proxy)
        if not oauth_data and proxy is not None:
            oauth_data, oauth_err = await fetch_guest_oauth(session, uid, password, dev_uuid, proxy=None)
            proxy = None
        if not oauth_data:
            return uid, None, oauth_err

        login_res, ml_err = await fetch_major_login_auto(session, oauth_data, dev_uuid, stable_ip, proxy=proxy)
        if not login_res:
            return uid, None, ml_err

        return uid, {
            "token": login_res["token"],
            "server_url": login_res["server_url"],
            "region": login_res["region"],
            "updated_at": int(time.time()),
        }, "OK"


async def ensure_all_tokens(force=False, concurrency=12, max_accounts=None):
    accounts = load_accounts()
    if not accounts:
        return [], 0, 0, "No accounts in Account.txt"

    cache = load_cache()
    if not force:
        prebuilt = load_prebuilt_tokens()
        for uid, entry in prebuilt.items():
            if uid not in cache or not is_jwt_valid(cache[uid].get("token", "")):
                cache[uid] = entry

    ready = []
    pending = []
    for acc in accounts:
        uid = acc["uid"]
        cached = cache.get(uid)
        if not force and cached and is_jwt_valid(cached.get("token", "")):
            ready.append(cached)
        else:
            pending.append(acc)

    if max_accounts is not None and not force and len(ready) >= max_accounts:
        save_cache(cache)
        return ready[:max_accounts], len(accounts), 0, ""

    if max_accounts is not None and not force:
        needed = max(0, max_accounts - len(ready))
        to_login = pending[:max(needed, min(len(pending), needed + 10))]
    else:
        to_login = pending

    login_failed = 0
    last_error = ""
    if to_login:
        devices_map = load_devices()
        proxies = load_proxies()
        eff_conc = max(1, min(int(concurrency), 20))
        semaphore = asyncio.Semaphore(eff_conc)
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        connector = aiohttp.TCPConnector(
            family=socket.AF_INET,
            limit=max(32, eff_conc * 3),
            ssl=ssl_ctx,
        )
        timeout = aiohttp.ClientTimeout(total=LOGIN_TIMEOUT, connect=5)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = [
                login_single_account(session, semaphore, acc, devices_map, proxies, i)
                for i, acc in enumerate(to_login)
            ]
            results = await asyncio.gather(*tasks)
            for uid, entry, err_reason in results:
                if entry:
                    cache[uid] = entry
                    ready.append(entry)
                else:
                    login_failed += 1
                    if not last_error and err_reason:
                        last_error = err_reason
        save_cache(cache)

    if max_accounts is not None:
        ready = ready[:max_accounts]
    return ready, len(accounts), login_failed, last_error