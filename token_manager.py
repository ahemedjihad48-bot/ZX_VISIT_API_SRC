import argparse
import asyncio
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import sys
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

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TMP_DIR = "/tmp"

ACCOUNT_BD_FILE = os.path.join(BASE_DIR, "Account_bd.txt")
ACCOUNT_IND_FILE = os.path.join(BASE_DIR, "Account_ind.txt")

TOKEN_BD_FILE = os.path.join(BASE_DIR, "token_bd.json")
TOKEN_IND_FILE = os.path.join(BASE_DIR, "ind.json")
TOKEN_IND_ALT_FILE = os.path.join(BASE_DIR, "token_ind.json")

TMP_TOKEN_BD_FILE = os.path.join(TMP_DIR, "token_bd.json")
TMP_TOKEN_IND_FILE = os.path.join(TMP_DIR, "ind.json")

BD_NAME_SET = {
    "account_bd.txt",
    "accounts_bd.txt",
    "account-bd.txt",
    "accounts-bd.txt",
    "bd.txt",
    "bd_account.txt",
    "bd_accounts.txt",
}
IND_NAME_SET = {
    "account_ind.txt",
    "accounts_ind.txt",
    "account-ind.txt",
    "accounts-ind.txt",
    "ind.txt",
    "ind_account.txt",
    "ind_accounts.txt",
}
AUTO_NAME_SET = {
    "account.txt",
    "accounts.txt",
}
JSON_NAME_SET = {
    "accounts.json",
    "account.json",
}
PROXY_NAME_SET = {
    "proxy.txt",
    "proxies.txt",
}

OAUTH_V2_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
OAUTH_V1_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
CLIENT_ID = 100067
LOGIN_TIMEOUT = 15

C_RST = "\033[0m"
C_DIM = "\033[90m"
C_WHT = "\033[1;97m"
C_GRN = "\033[1;92m"
C_RED = "\033[1;91m"
C_YLW = "\033[1;93m"
C_CYN = "\033[1;96m"

_VERCFG_SIGN_CACHE = {}
_WIN_LOGIN_BASE = {}
_WIN_VARIANT = "OB56_EXACT"


def _search_dirs():
    cwd = os.getcwd()
    if os.path.abspath(cwd) == os.path.abspath(BASE_DIR):
        return (BASE_DIR,)
    return (BASE_DIR, cwd)


def _find_matching_files(name_set):
    found = []
    seen_paths = set()
    for folder in _search_dirs():
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for fname in entries:
            if fname.lower() in name_set:
                full = os.path.abspath(os.path.join(folder, fname))
                if full not in seen_paths and os.path.isfile(full):
                    seen_paths.add(full)
                    found.append((fname, full))
    return found


def ensure_account_files():
    if IS_VERCEL:
        return []
    created = []
    for path, name_set in ((ACCOUNT_BD_FILE, BD_NAME_SET), (ACCOUNT_IND_FILE, IND_NAME_SET)):
        if _find_matching_files(name_set):
            continue
        try:
            with open(path, "a", encoding="utf-8"):
                pass
            created.append(os.path.basename(path))
        except OSError:
            pass
    return created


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
    for _, path in _find_matching_files(PROXY_NAME_SET):
        try:
            with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
                for line in f:
                    norm = _normalize_proxy(line)
                    if norm and norm not in out:
                        out.append(norm)
        except Exception:
            pass
    return out


def load_devices():
    for folder in _search_dirs():
        path = os.path.join(folder, "devices.json")
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def _parse_account_line(raw_line):
    line = (raw_line or "").strip().lstrip("\ufeff")
    if not line or line.startswith("#"):
        return "", ""
    for sep in (":", "|", ","):
        if sep in line:
            uid, password = line.split(sep, 1)
            return uid.strip(), password.strip()
    parts = line.split()
    if len(parts) >= 2:
        return parts[0].strip(), parts[1].strip()
    return "", ""


def _read_txt_accounts(path, preferred_region, seen, out):
    if not os.path.exists(path):
        return 0
    added = 0
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            for raw_line in f:
                uid, password = _parse_account_line(raw_line)
                if not uid or not password or uid in seen:
                    continue
                seen.add(uid)
                out.append({
                    "uid": uid,
                    "password": password,
                    "preferred_region": preferred_region,
                })
                added += 1
    except Exception:
        pass
    return added


def load_accounts_with_sources():
    accounts = []
    seen = set()
    sources = []

    for fname, full in _find_matching_files(BD_NAME_SET):
        n = _read_txt_accounts(full, "BD", seen, accounts)
        if n > 0:
            sources.append(f"{fname}({n})")

    for fname, full in _find_matching_files(IND_NAME_SET):
        n = _read_txt_accounts(full, "IND", seen, accounts)
        if n > 0:
            sources.append(f"{fname}({n})")

    for fname, full in _find_matching_files(AUTO_NAME_SET):
        n = _read_txt_accounts(full, "", seen, accounts)
        if n > 0:
            sources.append(f"{fname}({n})")

    if accounts:
        return accounts, sources

    for fname, jpath in _find_matching_files(JSON_NAME_SET):
        try:
            with open(jpath, "r", encoding="utf-8-sig") as f:
                loaded = json.load(f)
            added = 0
            if isinstance(loaded, list):
                for item in loaded:
                    if not isinstance(item, dict):
                        continue
                    uid = str(item.get("uid") or "").strip()
                    password = str(item.get("password") or "").strip()
                    pref = str(item.get("region") or "").upper()
                    if uid and password and uid not in seen:
                        seen.add(uid)
                        accounts.append({
                            "uid": uid,
                            "password": password,
                            "preferred_region": pref,
                        })
                        added += 1
            if added > 0:
                sources.append(f"{fname}({added})")
        except Exception:
            pass
    return accounts, sources


def load_accounts():
    accounts, _ = load_accounts_with_sources()
    return accounts


def parse_token_items(raw, default_region="BD"):
    items = raw.get("tokens", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    out = []
    seen = set()
    for item in items:
        if isinstance(item, str):
            tok = item.strip()
            uid = ""
            reg = default_region
            srv = get_server_url(reg)
            updated_at = 0
        elif isinstance(item, dict):
            tok = str(item.get("token") or item.get("jwt") or item.get("jwt_token") or "").strip()
            uid = str(item.get("uid") or "").strip()
            reg = str(item.get("region") or default_region).upper()
            srv = get_server_url(reg, item.get("server_url"))
            updated_at = int(item.get("updated_at") or 0)
        else:
            continue
        if not tok or tok in seen or not is_jwt_valid(tok):
            continue
        seen.add(tok)
        out.append({
            "uid": uid,
            "token": tok,
            "region": reg,
            "server_url": srv,
            "updated_at": updated_at,
        })
    return out


def _read_token_file(path, default_region="BD"):
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = json.load(f)
    except Exception:
        return []
    return parse_token_items(raw, default_region=default_region)


def _write_json_atomic(path, data, fallback_path=None):
    targets = [path]
    if fallback_path and fallback_path != path:
        targets.append(fallback_path)
    for target in targets:
        try:
            tmp = target + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, target)
            return True
        except OSError:
            continue
    return False


def _pick_best_token_list(paths, default_region):
    existing = []
    for p in paths:
        if p and os.path.exists(p):
            try:
                mtime = os.path.getmtime(p)
            except OSError:
                mtime = 0
            existing.append((mtime, p))
    existing.sort(key=lambda x: x[0], reverse=True)
    for _, p in existing:
        toks = _read_token_file(p, default_region=default_region)
        if toks:
            return toks
    return []


def load_saved_tokens():
    bd_paths = [TMP_TOKEN_BD_FILE, TOKEN_BD_FILE] if IS_VERCEL else [TOKEN_BD_FILE, TMP_TOKEN_BD_FILE]
    ind_paths = [TMP_TOKEN_IND_FILE, TOKEN_IND_FILE, TOKEN_IND_ALT_FILE] if IS_VERCEL else [TOKEN_IND_FILE, TOKEN_IND_ALT_FILE, TMP_TOKEN_IND_FILE]
    bd_tokens = _pick_best_token_list(bd_paths, "BD")
    ind_tokens = _pick_best_token_list(ind_paths, "IND")
    return bd_tokens, ind_tokens


def load_cache():
    cache = {}
    bd_tokens, ind_tokens = load_saved_tokens()
    for idx, item in enumerate(bd_tokens + ind_tokens):
        key = item.get("uid") or f"tok_{idx}"
        cache[key] = item
    return cache


def save_region_token_files(bd_tokens, ind_tokens):
    if IS_VERCEL:
        ok_bd = _write_json_atomic(TMP_TOKEN_BD_FILE, bd_tokens)
        ok_ind = _write_json_atomic(TMP_TOKEN_IND_FILE, ind_tokens)
        return ok_bd and ok_ind
    ok_bd = _write_json_atomic(TOKEN_BD_FILE, bd_tokens, fallback_path=TMP_TOKEN_BD_FILE)
    ok_ind = _write_json_atomic(TOKEN_IND_FILE, ind_tokens, fallback_path=TMP_TOKEN_IND_FILE)
    return ok_bd and ok_ind


def load_prebuilt_tokens():
    prebuilt = {}
    for _, jpath in _find_matching_files(JSON_NAME_SET):
        try:
            with open(jpath, "r", encoding="utf-8-sig") as f:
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
                            "uid": uid,
                            "token": tok,
                            "server_url": srv,
                            "region": reg,
                            "updated_at": int(time.time()),
                        }
        except Exception:
            pass
    return prebuilt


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
                _VERCFG_SIGN_CACHE[reg] = sign
                return sign
    except Exception:
        pass
    _VERCFG_SIGN_CACHE[reg] = ""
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


async def fetch_major_login_auto(session, oauth_data, dev_uuid, stable_ip, preferred_region="", proxy=None):
    global _WIN_VARIANT

    pref = str(preferred_region or "").upper()
    bases = list(AUTO_LOGIN_BASES)
    if pref in ("IND", "IN"):
        bases.sort(key=lambda pair: 0 if pair[1] == "IND" else 1)
    elif pref in _WIN_LOGIN_BASE:
        win_base = _WIN_LOGIN_BASE[pref]
        bases.sort(key=lambda pair: 0 if pair[0] == win_base else 1)
    elif "" in _WIN_LOGIN_BASE and not pref:
        win_base = _WIN_LOGIN_BASE[""]
        bases.sort(key=lambda pair: 0 if pair[0] == win_base else 1)

    variants = ["OB56_EXACT", "OB56_LIVE", "OB56_BAK"]
    if _WIN_VARIANT in variants:
        variants.sort(key=lambda v: 0 if v == _WIN_VARIANT else 1)

    last_err = "major_login_fail"
    for login_base, reg_guess in bases:
        vercfg_sign = _VERCFG_SIGN_CACHE.get(reg_guess, "")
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
                            _WIN_LOGIN_BASE[pref] = login_base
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
    pref_region = account.get("preferred_region", "")
    dev_entry = devices_map.get(str(uid), {})
    raw_dev_id = str(dev_entry.get("unique_device_id") or "")
    if "|" in raw_dev_id:
        dev_uuid = raw_dev_id.split("|", 1)[1].strip()
    else:
        dev_uuid = deterministic_uuid(f"visit:{uid}")
    stable_ip = str(dev_entry.get("client_ip") or deterministic_ip(uid, pref_region or "BD"))
    proxy = proxies[idx % len(proxies)] if proxies else None

    async with semaphore:
        oauth_data, oauth_err = await fetch_guest_oauth(session, uid, password, dev_uuid, proxy=proxy)
        if not oauth_data and proxy is not None:
            oauth_data, oauth_err = await fetch_guest_oauth(session, uid, password, dev_uuid, proxy=None)
            proxy = None
        if not oauth_data:
            return uid, None, oauth_err

        login_res, ml_err = await fetch_major_login_auto(
            session,
            oauth_data,
            dev_uuid,
            stable_ip,
            preferred_region=pref_region,
            proxy=proxy,
        )
        if not login_res:
            return uid, None, ml_err

        final_reg = str(login_res.get("region") or pref_region or "BD").upper()
        if pref_region in ("IND", "IN") and final_reg not in ("IND", "IN"):
            srv_l = str(login_res.get("server_url") or "").lower()
            if ("freefireind" in srv_l) or (".ind." in srv_l):
                final_reg = "IND"
        return uid, {
            "uid": str(uid),
            "token": login_res["token"],
            "server_url": login_res["server_url"],
            "region": final_reg,
            "updated_at": int(time.time()),
        }, "OK"


def _is_ind_entry(entry):
    reg = str(entry.get("region") or "").upper().strip()
    srv = str(entry.get("server_url") or "").lower()
    if reg in ("IND", "IN"):
        return True
    if ("freefireind" in srv) or (".ind." in srv) or ("clientind" in srv):
        return True
    return False


def _split_by_region(entries):
    bd_list = []
    ind_list = []
    seen_bd = set()
    seen_ind = set()

    for entry in entries:
        tok = str(entry.get("token") or "").strip()
        if not tok or not is_jwt_valid(tok):
            continue
        if _is_ind_entry(entry):
            if tok not in seen_ind:
                seen_ind.add(tok)
                entry["region"] = "IND"
                ind_list.append(entry)
        else:
            if tok not in seen_bd:
                seen_bd.add(tok)
                bd_list.append(entry)

    return bd_list, ind_list


def _print_cli_progress(done, total, ok_cnt, fail_cnt, bd_cnt, ind_cnt, last_err, start_t, ci_mode=False):
    elapsed = max(0.1, time.perf_counter() - start_t)
    err_txt = f" {C_RED}ERR:{last_err[:28]}{C_RST}" if last_err and ok_cnt == 0 else ""
    if ci_mode:
        if done == total or done % 10 == 0 or done == 1:
            print(
                f"[{done}/{total}] OK:{ok_cnt} FAIL:{fail_cnt} BD:{bd_cnt} IND:{ind_cnt} ({elapsed:.1f}s)",
                flush=True,
            )
        return
    bar_len = 16
    filled = int(bar_len * done / total) if total > 0 else bar_len
    bar = "█" * filled + "░" * (bar_len - filled)
    pct = int(100 * done / total) if total > 0 else 100
    line = (
        f"\r\033[2K {C_GRN}[{bar}]{C_RST} {C_WHT}{pct:3d}%{C_RST} "
        f"{C_DIM}({done}/{total}){C_RST} "
        f"{C_GRN}OK:{ok_cnt}{C_RST} {C_RED}FAIL:{fail_cnt}{C_RST} "
        f"{C_CYN}BD:{bd_cnt}{C_RST} {C_YLW}IND:{ind_cnt}{C_RST} "
        f"{C_DIM}{elapsed:.1f}s{C_RST}{err_txt}"
    )
    sys.stdout.write(line)
    sys.stdout.flush()


async def ensure_all_tokens(force=False, concurrency=12, max_accounts=None, verbose=False, ci_mode=False):
    created_files = ensure_account_files()
    saved_bd, saved_ind = load_saved_tokens()
    saved_all = saved_bd + saved_ind
    accounts, sources = load_accounts_with_sources()

    if verbose:
        if created_files:
            print(
                f"{C_YLW}[INIT]{C_RST} Created empty files: {C_WHT}{', '.join(created_files)}{C_RST}",
                flush=True,
            )
        src_lbl = ", ".join(sources) if sources else "NONE"
        print(
            f"{C_GRN}[ZX TOKEN MANAGER]{C_RST} Loaded: {C_WHT}{len(accounts)}{C_RST} "
            f"{C_DIM}({src_lbl}){C_RST} | Cached BD:{C_CYN}{len(saved_bd)}{C_RST} IND:{C_YLW}{len(saved_ind)}{C_RST}",
            flush=True,
        )

    if not accounts:
        if saved_all:
            trimmed = saved_all[:max_accounts] if max_accounts is not None else saved_all
            return trimmed, len(saved_all), 0, ""
        save_region_token_files([], [])
        if verbose:
            txt_list = [f for f in sorted(os.listdir(BASE_DIR)) if f.lower().endswith(".txt")]
            print(
                f"{C_RED}[ERROR] Account_bd.txt / Account_ind.txt khali!{C_RST} "
                f"{C_DIM}(Dir: {BASE_DIR} | .txt: {', '.join(txt_list) or 'none'}){C_RST}",
                flush=True,
            )
        return [], 0, 0, "No uid:pass found in Account_bd.txt / Account_ind.txt"

    cache_by_uid = {}
    for item in saved_all:
        uid_k = str(item.get("uid") or "").strip()
        if uid_k and is_jwt_valid(item.get("token", "")):
            cache_by_uid[uid_k] = item

    if not force:
        prebuilt = load_prebuilt_tokens()
        for uid_k, entry in prebuilt.items():
            if uid_k not in cache_by_uid:
                cache_by_uid[uid_k] = entry

    ready = []
    pending = []
    for acc in accounts:
        uid_k = acc["uid"]
        cached = cache_by_uid.get(uid_k)
        if not force and cached and is_jwt_valid(cached.get("token", "")):
            ready.append(cached)
        else:
            pending.append(acc)

    if max_accounts is not None and not force and len(ready) >= max_accounts:
        if verbose:
            print(f"{C_GRN}[OK]{C_RST} Cached tokens already valid ({len(ready)} ready).", flush=True)
        return ready[:max_accounts], len(accounts), 0, ""

    if max_accounts is not None and not force:
        needed = max(0, max_accounts - len(ready))
        to_login = pending[:max(needed, min(len(pending), needed + 10))]
    else:
        to_login = pending

    login_failed = 0
    last_error = ""
    error_counts = {}
    if to_login:
        devices_map = load_devices()
        proxies = load_proxies()
        eff_conc = max(1, min(int(concurrency), 20))
        if verbose:
            px_lbl = f"Proxy:{len(proxies)}" if proxies else "DIRECT"
            print(
                f"{C_CYN}[LOGIN]{C_RST} Refreshing {C_WHT}{len(to_login)}{C_RST} accounts "
                f"({C_YLW}T:{eff_conc}{C_RST} | {px_lbl})...",
                flush=True,
            )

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
        start_t = time.perf_counter()
        done_cnt = 0
        ok_cnt = 0
        bd_live = 0
        ind_live = 0
        total_job = len(to_login)

        try:
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                await asyncio.gather(
                    fetch_vercfg_sign(session, "BD"),
                    fetch_vercfg_sign(session, "IND"),
                    return_exceptions=True,
                )
                tasks = [
                    asyncio.create_task(
                        login_single_account(session, semaphore, acc, devices_map, proxies, i)
                    )
                    for i, acc in enumerate(to_login)
                ]
                for fut in asyncio.as_completed(tasks):
                    try:
                        uid_k, entry, err_reason = await fut
                    except Exception as e:
                        uid_k, entry, err_reason = "", None, type(e).__name__
                    done_cnt += 1
                    if entry:
                        cache_by_uid[uid_k] = entry
                        ready.append(entry)
                        ok_cnt += 1
                        if _is_ind_entry(entry):
                            ind_live += 1
                        else:
                            bd_live += 1
                    else:
                        login_failed += 1
                        if err_reason:
                            error_counts[err_reason] = error_counts.get(err_reason, 0) + 1
                            if not last_error:
                                last_error = err_reason
                        prev = cache_by_uid.get(uid_k)
                        if prev and is_jwt_valid(prev.get("token", "")) and prev not in ready:
                            ready.append(prev)
                    if verbose:
                        _print_cli_progress(
                            done_cnt,
                            total_job,
                            ok_cnt,
                            login_failed,
                            bd_live,
                            ind_live,
                            last_error,
                            start_t,
                            ci_mode=ci_mode,
                        )
        finally:
            if verbose and not ci_mode:
                sys.stdout.write("\n")
                sys.stdout.flush()
            all_valid = list(cache_by_uid.values())
            for item in saved_all:
                if not item.get("uid") and is_jwt_valid(item.get("token", "")):
                    all_valid.append(item)
            bd_tokens, ind_tokens = _split_by_region(all_valid)
            save_region_token_files(bd_tokens, ind_tokens)
    else:
        all_valid = list(cache_by_uid.values())
        for item in saved_all:
            if not item.get("uid") and is_jwt_valid(item.get("token", "")):
                all_valid.append(item)
        bd_tokens, ind_tokens = _split_by_region(all_valid)
        save_region_token_files(bd_tokens, ind_tokens)
        if verbose:
            print(
                f"{C_GRN}[OK]{C_RST} All cached tokens valid (use --force to re-login).",
                flush=True,
            )

    if error_counts:
        top_errs = sorted(error_counts.items(), key=lambda kv: kv[1], reverse=True)[:3]
        last_error = ", ".join(f"{k}({v})" for k, v in top_errs)
    combined = bd_tokens + ind_tokens
    if max_accounts is not None:
        combined = combined[:max_accounts]
    return combined, len(accounts), login_failed, last_error


async def build_workflow_files(force=False, concurrency=12, limit=None, verbose=True, ci_mode=False):
    start_t = time.perf_counter()
    tokens, total_accounts, login_failed, last_error = await ensure_all_tokens(
        force=force,
        concurrency=concurrency,
        max_accounts=limit,
        verbose=verbose,
        ci_mode=ci_mode,
    )
    bd_tokens, ind_tokens = load_saved_tokens()
    if not IS_VERCEL:
        if not os.path.exists(TOKEN_BD_FILE):
            _write_json_atomic(TOKEN_BD_FILE, bd_tokens)
        if not os.path.exists(TOKEN_IND_FILE):
            _write_json_atomic(TOKEN_IND_FILE, ind_tokens)
    elapsed = round(time.perf_counter() - start_t, 2)
    return {
        "accounts_loaded": total_accounts,
        "bd_tokens": len(bd_tokens),
        "ind_tokens": len(ind_tokens),
        "total_valid": len(bd_tokens) + len(ind_tokens),
        "login_failed": login_failed,
        "last_error": last_error,
        "time_taken_sec": elapsed,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--concurrency", type=int, default=12)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--ci", action="store_true")
    args = parser.parse_args()

    ci_mode = args.ci or (os.environ.get("GITHUB_ACTIONS", "").lower() == "true")
    try:
        summary = asyncio.run(
            build_workflow_files(
                force=args.force,
                concurrency=args.concurrency,
                limit=args.limit,
                verbose=True,
                ci_mode=ci_mode,
            )
        )
    except KeyboardInterrupt:
        print(f"\n{C_RED}[STOPPED]{C_RST} Partial valid tokens saved to token_bd.json & ind.json.", flush=True)
        return

    color = C_GRN if summary["total_valid"] > 0 else C_RED
    print(
        f"{color}[DONE]{C_RST} token_bd.json: {C_CYN}{summary['bd_tokens']}{C_RST} | "
        f"ind.json: {C_YLW}{summary['ind_tokens']}{C_RST} | "
        f"Failed: {C_RED}{summary['login_failed']}{C_RST} | "
        f"Time: {C_DIM}{summary['time_taken_sec']}s{C_RST}",
        flush=True,
    )
    if summary["last_error"] and summary["login_failed"] > 0:
        print(f"{C_RED}[FAIL REASONS]{C_RST} {summary['last_error']}", flush=True)
    if ci_mode:
        print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
