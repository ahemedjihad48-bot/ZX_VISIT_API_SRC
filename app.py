import asyncio
import json
import os
import random
import re
import socket
import ssl
import threading
import time
import uuid
import aiohttp
from flask import Flask, jsonify, request
from token_manager import (
    ensure_all_tokens,
    load_accounts,
    load_proxies,
    load_saved_tokens,
    parse_token_items,
)
from utils import (
    CLUSTER_SERVERS,
    GEN_UA_UNITY,
    GEN_UVER,
    RELEASE_VERSION,
    create_uid_payload_variants,
    extract_profile_info,
    get_server_url,
)

app = Flask(__name__)
app.url_map.strict_slashes = False

IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
DEFAULT_VISITS = 10000
DEFAULT_TOKEN_DELAY = 1.05
DEFAULT_MAX_CONCURRENCY = 200
DEFAULT_MAX_ACCOUNTS = 0
DEFAULT_VERCEL_BUDGET = float(os.environ.get("VERCEL_TIME_BUDGET", "45"))
MIN_VALID_BODY_BYTES = 16
REQUEST_TIMEOUT = 10 if IS_VERCEL else 12
REMOTE_CACHE_TTL = 300
MAX_STORED_JOBS = 50

_JOBS = {}
_JOBS_LOCK = threading.Lock()
_WIN_PAYLOAD_MODE = None
_REMOTE_CACHE = {
    "fetched_at": 0.0,
    "bd": [],
    "ind": [],
    "source": "local",
}


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


def build_headers(token, host, ts_val=None):
    return {
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {token}",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": host,
        "ReleaseVersion": RELEASE_VERSION,
        "User-Agent": GEN_UA_UNITY,
        "X-GA": "v1 1",
        "X-GA-SV": str(int(ts_val if ts_val is not None else time.time())),
        "X-Unity-Version": GEN_UVER,
    }


def extract_host(server_url):
    return re.sub(r"^https?://", "", str(server_url)).split("/")[0]


def _get_remote_token_urls():
    bd_url = os.environ.get("TOKEN_BD_URL", "").strip()
    ind_url = os.environ.get("TOKEN_IND_URL", "").strip()
    repo = os.environ.get("GITHUB_REPO", "").strip().strip("/")
    branch = os.environ.get("GITHUB_BRANCH", "main").strip() or "main"
    if repo and not bd_url:
        bd_url = f"https://raw.githubusercontent.com/{repo}/{branch}/token_bd.json"
    if repo and not ind_url:
        ind_url = f"https://raw.githubusercontent.com/{repo}/{branch}/ind.json"
    return bd_url, ind_url


async def _fetch_remote_json(session, url, default_region):
    if not url:
        return []
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=6)) as resp:
            if resp.status != 200:
                return []
            text = await resp.text()
            raw = json.loads(text)
            return parse_token_items(raw, default_region=default_region)
    except Exception:
        return []


async def get_available_tokens(force_remote=False):
    bd_url, ind_url = _get_remote_token_urls()
    if bd_url or ind_url:
        now = time.time()
        if not force_remote and (now - _REMOTE_CACHE["fetched_at"]) < REMOTE_CACHE_TTL:
            if _REMOTE_CACHE["bd"] or _REMOTE_CACHE["ind"]:
                return list(_REMOTE_CACHE["bd"]), list(_REMOTE_CACHE["ind"]), "github_raw_cache"

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=ssl_ctx)
        async with aiohttp.ClientSession(connector=conn) as session:
            bd_remote, ind_remote = await asyncio.gather(
                _fetch_remote_json(session, bd_url, "BD"),
                _fetch_remote_json(session, ind_url, "IND"),
            )
        if bd_remote or ind_remote:
            _REMOTE_CACHE["fetched_at"] = now
            _REMOTE_CACHE["bd"] = bd_remote
            _REMOTE_CACHE["ind"] = ind_remote
            _REMOTE_CACHE["source"] = "github_raw"
            return list(bd_remote), list(ind_remote), "github_raw"

    bd_local, ind_local = load_saved_tokens()
    return bd_local, ind_local, "local"


def _prune_old_jobs_locked():
    if len(_JOBS) <= MAX_STORED_JOBS:
        return
    ordered = sorted(_JOBS.items(), key=lambda kv: kv[1].get("started_at", 0))
    for job_id, _ in ordered[: len(_JOBS) - MAX_STORED_JOBS]:
        _JOBS.pop(job_id, None)


def _update_job(job_id, **fields):
    if not job_id:
        return
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job.update(fields)


async def probe_target_server(session, uid, tokens):
    global _WIN_PAYLOAD_MODE

    tokens_by_server = {}
    region_by_server = {}
    server_order = []

    for entry in tokens:
        srv = get_server_url(entry.get("region", ""), entry.get("server_url"))
        if srv not in tokens_by_server:
            tokens_by_server[srv] = []
            region_by_server[srv] = str(entry.get("region") or "BD").upper()
            server_order.append(srv)
        if len(tokens_by_server[srv]) < 2:
            tokens_by_server[srv].append(entry["token"])

    for srv in CLUSTER_SERVERS:
        if srv not in tokens_by_server and tokens:
            tokens_by_server[srv] = [tokens[0]["token"]]
            region_by_server[srv] = "IND" if ("freefireind" in srv or ".ind." in srv) else "BD"
            server_order.append(srv)

    variants = create_uid_payload_variants(uid)
    if _WIN_PAYLOAD_MODE:
        variants.sort(key=lambda pair: 0 if pair[0] == _WIN_PAYLOAD_MODE else 1)

    probe_errors = {}
    fallback_200 = None

    for mode_name, payload in variants:
        for srv in server_order:
            url = f"{srv}/GetPlayerPersonalShow"
            host = extract_host(srv)
            for tok in tokens_by_server[srv]:
                headers = build_headers(tok, host)
                try:
                    async with session.post(url, data=payload, headers=headers) as resp:
                        body = await resp.read()
                        blen = len(body) if body else 0
                        if resp.status != 200:
                            probe_errors[f"{host}:{mode_name}"] = f"HTTP_{resp.status}"
                            if resp.status in (401, 403):
                                continue
                            break
                        if blen < MIN_VALID_BODY_BYTES:
                            probe_errors[f"{host}:{mode_name}"] = f"EMPTY_200_{blen}B"
                            break
                        profile = extract_profile_info(body)
                        if profile and (profile["uid"] == uid or profile["nickname"]):
                            _WIN_PAYLOAD_MODE = mode_name
                            return srv, profile, tok, payload, mode_name, probe_errors
                        if fallback_200 is None and blen >= 40:
                            fallback_200 = (
                                srv,
                                {
                                    "uid": int(uid),
                                    "nickname": "",
                                    "region": region_by_server.get(srv, "BD"),
                                    "level": 0,
                                    "likes": 0,
                                },
                                tok,
                                payload,
                                mode_name,
                            )
                except Exception as e:
                    probe_errors[f"{host}:{mode_name}"] = type(e).__name__
                    break

    if fallback_200 is not None:
        srv, prof, tok, payload, mode_name = fallback_200
        _WIN_PAYLOAD_MODE = mode_name
        return srv, prof, tok, payload, mode_name, probe_errors

    fallback_srv = server_order[0] if server_order else "https://clientbp.ppmainecoonghj.com"
    return fallback_srv, None, None, None, "", probe_errors


async def dispatch_paced_visits(
    uid,
    tokens,
    target_visits,
    token_delay,
    max_concurrency,
    time_budget=0.0,
    proxies=None,
    job_id=None,
):
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    conn_limit = max(32, min(max_concurrency, max(len(tokens), 1)))
    connector = aiohttp.TCPConnector(
        family=socket.AF_INET,
        limit=conn_limit,
        limit_per_host=conn_limit,
        ssl=ssl_ctx,
        keepalive_timeout=45,
        ttl_dns_cache=300,
        enable_cleanup_closed=True,
    )
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT, connect=5)
    start_t = time.perf_counter()
    deadline = (start_t + time_budget) if (time_budget and time_budget > 0) else None

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        target_server, profile, probe_token, payload, payload_mode, probe_errors = await probe_target_server(
            session, uid, tokens
        )
        if not profile or not payload:
            err_summary = ", ".join(f"{k}={v}" for k, v in list(probe_errors.items())[:5])
            return {
                "ok": False,
                "profile": None,
                "server_url": target_server,
                "payload_mode": "",
                "verified": 0,
                "failed": 0,
                "throttled": 0,
                "dead_tokens": 0,
                "accounts_used": 0,
                "budget_hit": False,
                "detail": f"Probe failed: {err_summary or target_server}",
            }

        detected_region = str(profile.get("region") or "").upper()
        if detected_region in ("IND", "IN"):
            matched_tokens = [
                t for t in tokens
                if str(t.get("region") or "").upper() in ("IND", "IN")
                or get_server_url(t.get("region", ""), t.get("server_url")) == target_server
            ]
        else:
            matched_tokens = [
                t for t in tokens
                if str(t.get("region") or "").upper() not in ("IND", "IN")
                or get_server_url(t.get("region", ""), t.get("server_url")) == target_server
            ]

        unique_tokens = []
        seen_tok = set()
        for t in (matched_tokens if matched_tokens else tokens):
            tok_str = str(t.get("token") or "").strip()
            if tok_str and tok_str not in seen_tok:
                seen_tok.add(tok_str)
                unique_tokens.append(tok_str)

        pool_size = len(unique_tokens)
        if pool_size == 0:
            return {
                "ok": False,
                "profile": profile,
                "server_url": target_server,
                "payload_mode": payload_mode,
                "verified": 0,
                "failed": 0,
                "throttled": 0,
                "dead_tokens": 0,
                "accounts_used": 0,
                "budget_hit": False,
                "detail": "No matching region tokens available",
            }

        random.shuffle(unique_tokens)
        endpoint_url = f"{target_server}/GetPlayerPersonalShow"
        host = extract_host(target_server)
        sem = asyncio.Semaphore(min(max_concurrency, pool_size))
        stop_evt = asyncio.Event()

        state = {
            "verified": 1,
            "failed": 0,
            "throttled": 0,
            "dead_tokens": 0,
            "attempts": 1,
            "in_flight": 0,
            "consecutive_fail": 0,
            "budget_hit": False,
        }
        max_attempts = max(target_visits + 50, int(target_visits * 1.35))
        proxy_list = list(proxies) if proxies else []

        _update_job(
            job_id,
            status="running",
            region=detected_region or "AUTO",
            nickname=profile.get("nickname", ""),
            level=profile.get("level", 0),
            likes=profile.get("likes", 0),
            accounts_used=pool_size,
            visits_sent=1,
            failed=0,
            throttled=0,
            dead_tokens=0,
        )

        if target_visits <= 1 or (deadline is not None and time.perf_counter() >= deadline):
            return {
                "ok": True,
                "profile": profile,
                "server_url": target_server,
                "payload_mode": payload_mode,
                "verified": 1,
                "failed": 0,
                "throttled": 0,
                "dead_tokens": 0,
                "accounts_used": pool_size,
                "budget_hit": target_visits > 1,
                "detail": "",
            }

        async def _sleep_bounded(seconds):
            if seconds <= 0:
                return True
            if deadline is not None:
                rem = deadline - time.perf_counter()
                if rem <= 0.15:
                    state["budget_hit"] = True
                    stop_evt.set()
                    return False
                seconds = min(seconds, max(0.0, rem - 0.1))
            if seconds > 0:
                await asyncio.sleep(seconds)
            if deadline is not None and time.perf_counter() >= deadline:
                state["budget_hit"] = True
                stop_evt.set()
                return False
            return not stop_evt.is_set()

        async def token_worker(worker_idx, token_str):
            if token_delay > 0 and pool_size > 1:
                stagger = (worker_idx / pool_size) * min(token_delay, 1.2)
                if not await _sleep_bounded(stagger):
                    return

            last_sent_sec = int(time.time()) if token_str == probe_token else 0
            fail_streak = 0
            proxy_url = proxy_list[worker_idx % len(proxy_list)] if proxy_list else None

            while not stop_evt.is_set():
                if deadline is not None and time.perf_counter() >= deadline:
                    state["budget_hit"] = True
                    stop_evt.set()
                    return
                if state["verified"] >= target_visits:
                    stop_evt.set()
                    return
                if state["attempts"] >= max_attempts:
                    stop_evt.set()
                    return
                if state["verified"] + state["in_flight"] >= target_visits:
                    if not await _sleep_bounded(0.05):
                        return
                    continue

                if token_delay >= 1.0:
                    now_sec = int(time.time())
                    if now_sec <= last_sent_sec:
                        wait_s = max(0.05, (last_sent_sec + 1.02) - time.time())
                        if not await _sleep_bounded(wait_s):
                            return
                        if stop_evt.is_set() or state["verified"] >= target_visits:
                            return

                if deadline is not None and (deadline - time.perf_counter()) < 0.4:
                    state["budget_hit"] = True
                    stop_evt.set()
                    return

                state["attempts"] += 1
                state["in_flight"] += 1
                t_req = time.perf_counter()
                now_ts = int(time.time())
                headers = build_headers(token_str, host, ts_val=now_ts)
                last_sent_sec = now_ts

                status_code = 0
                body_len = 0
                req_timeout = None
                if deadline is not None:
                    rem_t = max(1.0, min(float(REQUEST_TIMEOUT), deadline - time.perf_counter()))
                    req_timeout = aiohttp.ClientTimeout(total=rem_t, connect=min(4.0, rem_t))
                try:
                    async with sem:
                        async with session.post(
                            endpoint_url,
                            data=payload,
                            headers=headers,
                            proxy=proxy_url,
                            timeout=req_timeout,
                        ) as resp:
                            body = await resp.read()
                            status_code = resp.status
                            body_len = len(body) if body else 0
                except Exception:
                    status_code = 0
                    body_len = 0
                finally:
                    state["in_flight"] = max(0, state["in_flight"] - 1)

                if status_code == 200 and body_len >= MIN_VALID_BODY_BYTES:
                    fail_streak = 0
                    state["consecutive_fail"] = 0
                    if state["verified"] < target_visits:
                        state["verified"] += 1
                        if state["verified"] >= target_visits:
                            stop_evt.set()
                elif status_code in (401, 403):
                    state["failed"] += 1
                    state["dead_tokens"] += 1
                    return
                elif status_code in (429, 503) or (status_code == 200 and body_len < MIN_VALID_BODY_BYTES):
                    fail_streak += 1
                    state["throttled"] += 1
                    state["failed"] += 1
                    state["consecutive_fail"] += 1
                    if fail_streak >= 6:
                        state["dead_tokens"] += 1
                        return
                    if not await _sleep_bounded(max(token_delay * 1.8, 1.5)):
                        return
                    continue
                else:
                    fail_streak += 1
                    state["failed"] += 1
                    state["consecutive_fail"] += 1
                    if fail_streak >= 6:
                        state["dead_tokens"] += 1
                        return

                if state["consecutive_fail"] >= max(200, pool_size * 4):
                    stop_evt.set()
                    return

                if job_id and (state["attempts"] % 25 == 0 or state["verified"] >= target_visits):
                    _update_job(
                        job_id,
                        visits_sent=min(state["verified"], target_visits),
                        failed=state["failed"],
                        throttled=state["throttled"],
                        dead_tokens=state["dead_tokens"],
                        active_tokens=max(0, pool_size - state["dead_tokens"]),
                        time_taken_sec=round(time.perf_counter() - start_t, 2),
                    )

                if stop_evt.is_set() or state["verified"] >= target_visits:
                    return

                if token_delay > 0:
                    elapsed_req = time.perf_counter() - t_req
                    jitter = random.uniform(0.0, min(0.18, token_delay * 0.15))
                    wait_sec = (token_delay + jitter) - elapsed_req
                    if not await _sleep_bounded(wait_sec):
                        return

        await asyncio.gather(*(token_worker(i, tok) for i, tok in enumerate(unique_tokens)))

        return {
            "ok": True,
            "profile": profile,
            "server_url": target_server,
            "payload_mode": payload_mode,
            "verified": min(state["verified"], target_visits),
            "failed": state["failed"],
            "throttled": state["throttled"],
            "dead_tokens": state["dead_tokens"],
            "accounts_used": pool_size,
            "budget_hit": state["budget_hit"] and state["verified"] < target_visits,
            "detail": "",
        }


async def run_send_visit(
    uid,
    target_visits,
    token_delay,
    max_concurrency,
    max_accounts,
    time_budget=0.0,
    use_proxy=False,
    job_id=None,
):
    bd_tokens, ind_tokens, token_source = await get_available_tokens(force_remote=False)
    if max_accounts and max_accounts > 0:
        tokens = bd_tokens[:max_accounts] + ind_tokens[:max_accounts]
    else:
        tokens = bd_tokens + ind_tokens

    total_accounts = len(load_accounts()) or (len(bd_tokens) + len(ind_tokens))
    login_failed = 0
    last_error = ""

    if not tokens:
        tokens, total_accounts, login_failed, last_error = await ensure_all_tokens(
            force=False,
            concurrency=12,
            max_accounts=max_accounts if max_accounts and max_accounts > 0 else (30 if IS_VERCEL else None),
        )
        token_source = "live_login"

    if not tokens:
        return {
            "ok": False,
            "error": "No valid JWT tokens in token_bd.json / ind.json",
            "detail": last_error,
            "total_accounts": total_accounts,
            "login_failed": login_failed,
            "token_source": token_source,
        }

    proxies = load_proxies() if use_proxy else None
    res = await dispatch_paced_visits(
        uid=uid,
        tokens=tokens,
        target_visits=target_visits,
        token_delay=token_delay,
        max_concurrency=max_concurrency,
        time_budget=time_budget,
        proxies=proxies,
        job_id=job_id,
    )
    res["total_accounts"] = total_accounts
    res["login_failed"] = login_failed
    res["token_source"] = token_source
    return res


def _background_runner(job_id, uid, target_visits, token_delay, max_concurrency, max_accounts, use_proxy):
    start_t = time.perf_counter()
    try:
        result = asyncio.run(
            run_send_visit(
                uid=uid,
                target_visits=target_visits,
                token_delay=token_delay,
                max_concurrency=max_concurrency,
                max_accounts=max_accounts,
                time_budget=0.0,
                use_proxy=use_proxy,
                job_id=job_id,
            )
        )
        elapsed = round(time.perf_counter() - start_t, 2)
        if result["ok"]:
            profile = result["profile"]
            used = result["accounts_used"]
            _update_job(
                job_id,
                status="completed",
                done=True,
                region=profile.get("region", "AUTO"),
                nickname=profile.get("nickname", ""),
                level=profile.get("level", 0),
                likes=profile.get("likes", 0),
                visits_sent=result["verified"],
                failed=result["failed"],
                throttled=result["throttled"],
                dead_tokens=result["dead_tokens"],
                accounts_used=used,
                visits_per_account=round(result["verified"] / used, 1) if used else 0,
                time_taken_sec=elapsed,
            )
        else:
            _update_job(
                job_id,
                status="failed",
                done=True,
                message=result.get("error") or result.get("detail") or "Visit dispatch failed",
                time_taken_sec=elapsed,
            )
    except Exception as e:
        _update_job(
            job_id,
            status="failed",
            done=True,
            message=f"{type(e).__name__}: {str(e)[:120]}",
            time_taken_sec=round(time.perf_counter() - start_t, 2),
        )


@app.route("/", methods=["GET"])
@app.route("/api", methods=["GET"])
@app.route("/api/index", methods=["GET"])
@app.route("/api/index.py", methods=["GET"])
def index():
    accounts = load_accounts()
    bd_tokens, ind_tokens, source = asyncio.run(get_available_tokens(force_remote=False))
    return jsonify({
        "service": "ZX JIHAD FF Profile Visit API",
        "version": RELEASE_VERSION,
        "platform": "vercel" if IS_VERCEL else "server",
        "token_source": source,
        "accounts_in_file": len(accounts),
        "token_bd_valid": len(bd_tokens),
        "ind_json_valid": len(ind_tokens),
        "default_visits": DEFAULT_VISITS,
        "default_token_delay_sec": DEFAULT_TOKEN_DELAY,
        "vercel_time_budget_sec": DEFAULT_VERCEL_BUDGET if IS_VERCEL else 0,
        "endpoints": [
            "/visit?uid=10609031393",
            "/visit?uid=10609031393&count=10000&delay=1.05",
            "/send-visit?uid=10609031393",
            "/refresh",
        ],
    })


@app.route("/refresh", methods=["GET"])
@app.route("/api/refresh", methods=["GET"])
def refresh_tokens():
    bd_url, ind_url = _get_remote_token_urls()
    force = request.args.get("force", "0") in ("1", "true", "yes")
    start_time = time.perf_counter()

    if (bd_url or ind_url) and not force:
        bd_tokens, ind_tokens, source = asyncio.run(get_available_tokens(force_remote=True))
        elapsed = round(time.perf_counter() - start_time, 2)
        return jsonify({
            "status": "success" if (bd_tokens or ind_tokens) else "failed",
            "source": source,
            "token_bd_valid": len(bd_tokens),
            "ind_json_valid": len(ind_tokens),
            "valid_tokens": len(bd_tokens) + len(ind_tokens),
            "time_taken_sec": elapsed,
        })

    limit_param = request.args.get("limit")
    if limit_param and limit_param.isdigit() and int(limit_param) > 0:
        max_acc = int(limit_param)
    else:
        max_acc = 40 if IS_VERCEL else None

    tokens, total_accounts, login_failed, last_error = asyncio.run(
        ensure_all_tokens(force=force, concurrency=12, max_accounts=max_acc)
    )
    bd_tokens, ind_tokens = load_saved_tokens()
    elapsed = round(time.perf_counter() - start_time, 2)
    resp = {
        "status": "success" if tokens else "failed",
        "platform": "vercel" if IS_VERCEL else "server",
        "accounts_in_file": total_accounts,
        "token_bd_valid": len(bd_tokens),
        "ind_json_valid": len(ind_tokens),
        "valid_tokens": len(tokens),
        "login_failed": login_failed,
        "time_taken_sec": elapsed,
    }
    if last_error and not tokens:
        resp["detail"] = last_error
    return jsonify(resp)


@app.route("/status", methods=["GET"])
@app.route("/api/status", methods=["GET"])
def job_status():
    if IS_VERCEL:
        return jsonify({
            "status": "info",
            "platform": "vercel",
            "message": "Background jobs are disabled on Vercel serverless. Call /visit?uid=<UID> directly.",
        }), 200
    job_id = request.args.get("job_id", "").strip()
    with _JOBS_LOCK:
        if not job_id:
            return jsonify({"jobs": list(_JOBS.values())[-10:]})
        job = _JOBS.get(job_id)
        if not job:
            return jsonify({"status": "error", "message": "Job not found"}), 404
        return jsonify(dict(job)), 200


@app.route("/visit", methods=["GET"])
@app.route("/send-visit", methods=["GET"])
@app.route("/send_visit", methods=["GET"])
@app.route("/api/visit", methods=["GET"])
@app.route("/api/send-visit", methods=["GET"])
def send_visit():
    uid_str = request.args.get("uid", "").strip()
    return _process_visit_request(uid_str)


def _process_visit_request(uid_str):
    if not uid_str.isdigit():
        return jsonify({"status": "error", "message": "Valid numeric uid parameter required"}), 400

    try:
        target_visits = int(request.args.get("count", DEFAULT_VISITS))
    except ValueError:
        target_visits = DEFAULT_VISITS
    target_visits = max(1, min(target_visits, 50000))

    try:
        token_delay = float(request.args.get("delay", DEFAULT_TOKEN_DELAY))
    except ValueError:
        token_delay = DEFAULT_TOKEN_DELAY
    token_delay = max(0.0, min(token_delay, 5.0))

    try:
        max_concurrency = int(request.args.get("concurrency", DEFAULT_MAX_CONCURRENCY))
    except ValueError:
        max_concurrency = DEFAULT_MAX_CONCURRENCY
    max_concurrency = max(1, min(max_concurrency, 500))

    default_budget = DEFAULT_VERCEL_BUDGET if IS_VERCEL else 0.0
    try:
        time_budget = float(request.args.get("budget", default_budget))
    except ValueError:
        time_budget = default_budget
    if IS_VERCEL:
        time_budget = max(5.0, min(time_budget, 55.0))
    else:
        time_budget = max(0.0, time_budget)

    acc_param = request.args.get("accounts")
    max_accounts = int(acc_param) if acc_param and acc_param.isdigit() and int(acc_param) > 0 else DEFAULT_MAX_ACCOUNTS
    use_proxy = request.args.get("proxy", "0") in ("1", "true", "yes")
    run_bg = (not IS_VERCEL) and (request.args.get("bg", "0") in ("1", "true", "yes"))

    if run_bg:
        job_id = uuid.uuid4().hex[:12]
        with _JOBS_LOCK:
            _JOBS[job_id] = {
                "job_id": job_id,
                "status": "starting",
                "done": False,
                "uid": int(uid_str),
                "target_visits": target_visits,
                "delay_per_token_sec": token_delay,
                "visits_sent": 0,
                "failed": 0,
                "throttled": 0,
                "dead_tokens": 0,
                "accounts_used": 0,
                "started_at": time.time(),
                "time_taken_sec": 0.0,
            }
            _prune_old_jobs_locked()
        th = threading.Thread(
            target=_background_runner,
            args=(job_id, int(uid_str), target_visits, token_delay, max_concurrency, max_accounts, use_proxy),
            daemon=True,
        )
        th.start()
        return jsonify({
            "status": "queued",
            "job_id": job_id,
            "uid": int(uid_str),
            "target_visits": target_visits,
            "delay_per_token_sec": token_delay,
            "status_url": f"/status?job_id={job_id}",
        }), 202

    start_time = time.perf_counter()
    result = asyncio.run(
        run_send_visit(
            uid=int(uid_str),
            target_visits=target_visits,
            token_delay=token_delay,
            max_concurrency=max_concurrency,
            max_accounts=max_accounts,
            time_budget=time_budget,
            use_proxy=use_proxy,
        )
    )
    elapsed = round(time.perf_counter() - start_time, 2)

    if not result["ok"]:
        message = result.get("error") or result.get("detail") or "Player not found or region mismatch"
        body = {
            "status": "failed",
            "platform": "vercel" if IS_VERCEL else "server",
            "uid": int(uid_str),
            "message": message,
            "accounts_in_file": result["total_accounts"],
            "login_failed": result["login_failed"],
            "time_taken_sec": elapsed,
        }
        if result.get("detail") and result.get("detail") != message:
            body["detail"] = result["detail"]
        return jsonify(body), 502

    profile = result["profile"]
    accounts_used = result["accounts_used"]
    verified = result["verified"]
    remaining = max(0, target_visits - verified)
    is_partial = bool(result.get("budget_hit") and remaining > 0)

    payload_out = {
        "status": "partial" if is_partial else "success",
        "platform": "vercel" if IS_VERCEL else "server",
        "token_source": result.get("token_source", "local"),
        "payload_mode": result.get("payload_mode", ""),
        "uid": int(uid_str),
        "region": profile.get("region", "AUTO"),
        "nickname": profile.get("nickname", ""),
        "level": profile.get("level", 0),
        "likes": profile.get("likes", 0),
        "target_visits": target_visits,
        "visits_sent": verified,
        "remaining_visits": remaining,
        "failed": result["failed"],
        "throttled": result["throttled"],
        "dead_tokens": result["dead_tokens"],
        "accounts_used": accounts_used,
        "delay_per_token_sec": token_delay,
        "visits_per_account": round(verified / accounts_used, 1) if accounts_used else 0,
        "time_taken_sec": elapsed,
    }
    if is_partial:
        payload_out["next_url"] = f"/visit?uid={uid_str}&count={remaining}&delay={token_delay}"
    return jsonify(payload_out), 200


@app.route("/<region>/<uid>", methods=["GET"])
def send_visit_region_path(region, uid):
    return _process_visit_request(str(uid).strip())


@app.errorhandler(404)
def not_found_handler(_err):
    return jsonify({
        "status": "error",
        "message": "Endpoint not found",
        "requested_path": request.path,
        "valid_endpoints": [
            "/",
            "/visit?uid=10609031393",
            "/send-visit?uid=10609031393",
            "/refresh",
            "/status",
        ],
    }), 404


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
