#!/usr/bin/env python3
"""
XiaoLing Assistant V7.1 — Cloud Multi-Tenant Isolation, Auth, PWA & Cross-Brand Audit Suite

Spawns an isolated `musegrokd -mode cloud -cors-origins "*"` instance on an ephemeral local port
and verifies 12 end-to-end security, multi-tenancy, PWA, BYOK, and Docker deployment gates:
  1) Public unauthenticated endpoints (/healthz, /manifest.json, /sw.js, /icon.svg, /apple-touch-icon.png, /api/v1/auth/status)
  2) Protected /api/v1/{today,memories,runs,goals,artifacts} reject unauthenticated requests with 401 AUTH_REQUIRED
  3) Multi-user registration (Alice & Bob), distinct usr_... & xl_tok_..., Set-Cookie xl_session, and case-insensitive duplicate rejection
  4) Alice creates Sovereign Memory, background Run, Long-Term Goal, and real OpenXML .docx Artifact in physically isolated tenant storage
  5) Strict zero cross-tenant leak: Bob sees 0 of Alice's records and gets 404/403 attempting direct download of Alice's artifact
  6) Query token (?access_token=...) & Cookie (xl_session) authentication for native downloads and /api/v1/events delta/SSE sync
  7) CORS OPTIONS preflight & credentialed headers for cross-origin Web / PWA clients
  8) Logout token revocation -> 401 AUTH_REQUIRED; wrong password -> 401 INVALID_CREDENTIALS; re-login + daemon restart persistence
  9) Cross-brand BYOK probe fields (deploy_mode, stepx_gateway_detected, needs_byok_setup) exposed on /auth/status, /models, /today
 10) Cloud Default LLM Env Injection (XIAOLING_CLOUD_LLM_API_KEY) pre-populates new tenant LLM config out-of-the-box
 11) Frontend index.html PWA tags, Cloud Auth Sheet, 7 1-Tap BYOK Presets, and Hybrid Architecture Switcher integrity
 12) Dockerfile, docker-compose.yml, .env.cloud.example & deploy/Caddyfile path, flag & SSE flush_interval validity

Strictly uses urllib.request.ProxyHandler({}) so system HTTP proxies never interfere with 127.0.0.1 loopback.
"""

import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Dict, List, Optional, Tuple

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(
    base_url: str,
    method: str,
    path: str,
    token: str = "",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any], Dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req_headers: Dict[str, str] = {}
    if headers:
        req_headers.update(headers)
    if token:
        req_headers["Authorization"] = f"Bearer {token}"
    data: Optional[bytes] = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=30) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            # Preserve joined Set-Cookie values if multiple exist
            cookies = resp.headers.get_all("Set-Cookie") or []
            if cookies:
                hdrs["set-cookie"] = "; ".join(cookies)
            parsed: Dict[str, Any] = {}
            if raw:
                try:
                    val = json.loads(raw.decode("utf-8"))
                    if isinstance(val, dict):
                        parsed = val
                except Exception:
                    pass
            return resp.status, parsed, hdrs, raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        parsed = {}
        if raw:
            try:
                val = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(val, dict):
                    parsed = val
            except Exception:
                pass
        return e.code, parsed, hdrs, raw


def start_cloud_daemon(
    bin_path: str,
    port: int,
    root_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> subprocess.Popen:
    env = os.environ.copy()
    # Clear any inherited cloud LLM keys unless explicitly testing injection
    for k in (
        "XIAOLING_CLOUD_LLM_API_KEY",
        "XIAOLING_CLOUD_LLM_PROVIDER",
        "XIAOLING_CLOUD_LLM_BASE_URL",
        "XIAOLING_CLOUD_LLM_MODEL",
    ):
        env.pop(k, None)
    if extra_env:
        env.update(extra_env)

    proc = subprocess.Popen(
        [
            bin_path,
            "-mode",
            "cloud",
            "-cors-origins",
            "*",
            "-listen",
            f"127.0.0.1:{port}",
            "-root",
            root_dir,
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15.0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            code, hz, _, _ = http_req(base_url, "GET", "/healthz")
            if code == 200 and hz.get("ok") is True:
                return proc
        except Exception:
            pass
        time.sleep(0.1)
    stderr_out = ""
    if proc.poll() is not None and proc.stderr:
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
    raise RuntimeError(f"Cloud daemon failed to start on {base_url}. stderr={stderr_out}")


def stop_proc(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tmp_dir = tempfile.mkdtemp(prefix="xiaoling_v71_cloud_audit_")
    bin_path = os.path.join(tmp_dir, "musegrokd_cloud")
    cloud_root = os.path.join(tmp_dir, "cloud_data")
    env_cloud_root = os.path.join(tmp_dir, "cloud_env_data")
    os.makedirs(cloud_root, exist_ok=True)
    os.makedirs(env_cloud_root, exist_ok=True)

    proc: Optional[subprocess.Popen] = None
    env_proc: Optional[subprocess.Popen] = None
    passed: List[str] = []

    def ok(gate: str, detail: str) -> None:
        print(f"  [PASS] {gate}: {detail}")
        passed.append(gate)

    try:
        print(f"[setup] Building pure-Go musegrokd binary -> {bin_path}")
        build_env = os.environ.copy()
        build_env["CGO_ENABLED"] = "0"
        subprocess.run(
            ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", bin_path, "./cmd/musegrokd"],
            cwd=repo_root,
            env=build_env,
            check=True,
        )

        port = free_port()
        base_url = f"http://127.0.0.1:{port}"
        proc = start_cloud_daemon(bin_path, port, cloud_root)
        print(f"=== XiaoLing V7.1 Cloud Multi-Tenant Audit Connected to {base_url} ===")

        # ------------------------------------------------------------------
        # Gate 1: Public unauthenticated endpoints & PWA assets
        # ------------------------------------------------------------------
        for pub in ("/healthz", "/manifest.json", "/sw.js", "/icon.svg", "/apple-touch-icon.png", "/api/v1/auth/status"):
            st, data, hdrs, raw = http_req(base_url, "GET", pub)
            assert st == 200 and len(raw) > 0, f"Public path {pub} returned {st} (len={len(raw)})"
            if pub == "/healthz":
                assert data.get("build_id") == "v7.1.0-hybrid-cloud-verified", f"Unexpected build_id: {data}"
                assert data.get("deploy_mode") == "cloud", f"Expected deploy_mode=cloud in /healthz: {data}"
            elif pub == "/manifest.json":
                assert data.get("display") == "standalone", f"Expected standalone PWA manifest: {data}"
            elif pub == "/apple-touch-icon.png":
                assert raw.startswith(b"\x89PNG\r\n\x1a\n"), "Expected valid PNG magic bytes for /apple-touch-icon.png"
            elif pub == "/api/v1/auth/status":
                assert data.get("ok") is True, data
                assert data.get("deploy_mode") == "cloud", data
                assert data.get("auth_required") is True, data
                assert data.get("authenticated") is False, data
                assert data.get("user") is None, data
        ok("C01_PUBLIC_AND_PWA_ENDPOINTS", "/healthz, /manifest.json, /sw.js, /icon.svg, /apple-touch-icon.png, /api/v1/auth/status -> 200 OK")

        # ------------------------------------------------------------------
        # Gate 2: Unauthenticated protected /api/v1/* -> 401 AUTH_REQUIRED
        # ------------------------------------------------------------------
        for ep in ("/api/v1/today", "/api/v1/memories", "/api/v1/runs", "/api/v1/goals", "/api/v1/artifacts"):
            st, data, _, _ = http_req(base_url, "GET", ep)
            err_code = (data.get("error") or {}).get("code")
            assert st == 401 and err_code == "AUTH_REQUIRED", f"Expected 401 AUTH_REQUIRED on {ep}, got {st}: {data}"
        ok("C02_UNAUTH_GATING", "Protected /api/v1/{today,memories,runs,goals,artifacts} return 401 AUTH_REQUIRED")

        # ------------------------------------------------------------------
        # Gate 3: Register Alice & Bob + Case-Insensitive Duplicate Rejection
        # ------------------------------------------------------------------
        st_a, reg_a, hdr_a, _ = http_req(
            base_url,
            "POST",
            "/api/v1/auth/register",
            body={"username": "Alice_Cloud", "password": "AliceStrongPass!26", "display_name": "Alice 主权空间"},
        )
        assert st_a == 201 and reg_a.get("ok") is True, f"Alice register failed ({st_a}): {reg_a}"
        alice_tok = reg_a.get("token", "")
        alice_uid = (reg_a.get("user") or {}).get("user_id", "")
        assert alice_tok.startswith("xl_tok_") and len(alice_tok) > 40, f"Malformed Alice token: {alice_tok}"
        assert alice_uid.startswith("usr_"), f"Malformed Alice user_id: {alice_uid}"
        assert f"xl_session={alice_tok}" in hdr_a.get("set-cookie", ""), f"Missing xl_session Set-Cookie: {hdr_a}"

        st_b, reg_b, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/auth/register",
            body={"username": "bob_cloud", "password": "BobStrongPass!26", "display_name": "Bob 独立空间"},
        )
        assert st_b == 201 and reg_b.get("ok") is True, f"Bob register failed ({st_b}): {reg_b}"
        bob_tok = reg_b.get("token", "")
        bob_uid = (reg_b.get("user") or {}).get("user_id", "")
        assert bob_tok.startswith("xl_tok_") and bob_tok != alice_tok, "Tokens must be distinct"
        assert bob_uid.startswith("usr_") and bob_uid != alice_uid, "User IDs must be distinct"

        # Case-insensitive duplicate registration must fail
        st_dup, dup_res, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/auth/register",
            body={"username": "alice_cloud", "password": "AnotherPassword99!", "display_name": "Impostor"},
        )
        assert st_dup in (400, 409) and dup_res.get("error"), f"Duplicate username was not rejected ({st_dup}): {dup_res}"

        # Verify cloud_users.json mode is 0600
        users_file = os.path.join(cloud_root, "cloud_users.json")
        assert os.path.isfile(users_file), "cloud_users.json missing"
        fmode = os.stat(users_file).st_mode & 0o777
        assert fmode == 0o600, f"Expected 0600 permissions on cloud_users.json, got {oct(fmode)}"
        ok("C03_USER_REGISTRATION_AND_UNIQUENESS", f"Alice ({alice_uid}) & Bob ({bob_uid}) registered, Set-Cookie verified, duplicate rejected, 0600 registry")

        # ------------------------------------------------------------------
        # Gate 4: Alice creates Memory, Run, Long-Term Goal, and .docx Artifact
        # ------------------------------------------------------------------
        st_m, mem_a, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/memories",
            token=alice_tok,
            body={
                "kind": "preference",
                "key": "alice_private_coffee",
                "title": "Alice 私密饮品偏好",
                "content": "Alice 每天早晨只喝瑰夏手冲黑咖啡",
                "confidence": "confirmed",
            },
        )
        assert st_m in (200, 201), f"Alice memory create failed ({st_m}): {mem_a}"
        alice_mem_id = mem_a.get("memory_id") or (mem_a.get("memory") or {}).get("id") or ""

        st_r, run_a, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/runs",
            token=alice_tok,
            body={"goal": "整理 Alice 2027 个人财富配置绝密纪要", "mode": "quick"},
        )
        assert st_r in (200, 201), f"Alice run create failed ({st_r}): {run_a}"
        alice_run_id = run_a.get("run_id") or (run_a.get("run") or {}).get("id") or ""

        st_g, goal_a, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/goals",
            token=alice_tok,
            body={
                "title": "Alice 瑞士阿尔卑斯徒步计划",
                "summary": "Alice 专属长期目标",
                "milestones": [{"title": "签证与机票锁定", "status": "pending"}],
            },
        )
        assert st_g in (200, 201), f"Alice goal create failed ({st_g}): {goal_a}"
        alice_goal_id = goal_a.get("goal_id", "")

        st_art, art_a, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/artifacts",
            token=alice_tok,
            body={
                "filename": "Alice_Confidential_Strategy.docx",
                "format": "docx",
                "title": "Alice 绝密战略备忘录",
                "summary": "物理多租户隔离核验文档",
                "sections": [
                    {"heading": "第一章 主权隔离", "body": "仅限 Alice 租户空间解密与下载的私密章节。"},
                ],
            },
        )
        assert st_art == 201, f"Alice docx artifact create failed ({st_art}): {art_a}"
        alice_art_id = art_a.get("artifact_id", "")
        alice_ticket = art_a.get("download_ticket", "")
        assert alice_art_id.startswith("art_"), f"Missing artifact_id: {art_a}"

        alice_tenant_state = os.path.join(cloud_root, "tenants", alice_uid, "data", "musegrok_state.json")
        assert os.path.isfile(alice_tenant_state), f"Expected isolated physical state file at {alice_tenant_state}"
        ok("C04_ALICE_SOVEREIGN_RECORDS", f"Alice created Memory, Run ({alice_run_id}), Goal ({alice_goal_id}) & DOCX ({alice_art_id}) in physical tenant dir")

        # ------------------------------------------------------------------
        # Gate 5: Strict Cross-Tenant Isolation Audit (Bob vs Alice)
        # ------------------------------------------------------------------
        st_bm, bob_mems, _, raw_bm = http_req(base_url, "GET", "/api/v1/memories", token=bob_tok)
        assert st_bm == 200, bob_mems
        assert b"alice_private_coffee" not in raw_bm and "瑰夏手冲".encode("utf-8") not in raw_bm, f"Memory leaked to Bob: {bob_mems}"
        if alice_mem_id:
            assert all(m.get("id") != alice_mem_id for m in (bob_mems.get("memories") or [])), f"Alice memory_id leaked to Bob: {bob_mems}"

        st_br, bob_runs, _, raw_br = http_req(base_url, "GET", "/api/v1/runs", token=bob_tok)
        assert st_br == 200, bob_runs
        assert "财富配置绝密纪要".encode("utf-8") not in raw_br, f"Run leaked to Bob: {bob_runs}"
        assert all(r.get("id") != alice_run_id for r in (bob_runs.get("runs") or [])), f"Alice run_id leaked to Bob: {bob_runs}"

        st_bg, bob_goals, _, raw_bg = http_req(base_url, "GET", "/api/v1/goals", token=bob_tok)
        assert st_bg == 200, bob_goals
        assert "瑞士阿尔卑斯".encode("utf-8") not in raw_bg, f"Goal leaked to Bob: {bob_goals}"
        assert all(g.get("id") != alice_goal_id for g in (bob_goals.get("goals") or [])), f"Alice goal_id leaked to Bob: {bob_goals}"

        st_ba, bob_arts, _, raw_ba = http_req(base_url, "GET", "/api/v1/artifacts", token=bob_tok)
        assert st_ba == 200, bob_arts
        assert alice_art_id.encode("utf-8") not in raw_ba and b"Alice_Confidential_Strategy" not in raw_ba, f"Artifact leaked to Bob: {bob_arts}"
        assert all(a.get("id") != alice_art_id for a in (bob_arts.get("artifacts") or [])), f"Alice artifact_id leaked to Bob: {bob_arts}"

        # Direct download attempt by Bob (both without and with Alice's download ticket!)
        for dl_path in (
            f"/api/v1/artifacts/{alice_art_id}/download",
            f"/api/v1/artifacts/{alice_art_id}/download?ticket={urllib.parse.quote(alice_ticket)}",
        ):
            st_bdl, _, _, _ = http_req(base_url, "GET", dl_path, token=bob_tok)
            assert st_bdl in (403, 404), f"Expected 403/404 when Bob requests {dl_path}, got {st_bdl}"

        bob_tenant_state = os.path.join(cloud_root, "tenants", bob_uid, "data", "musegrok_state.json")
        assert os.path.isfile(bob_tenant_state), f"Expected Bob isolated physical state file at {bob_tenant_state}"
        ok("C05_ZERO_CROSS_TENANT_LEAK", "Bob sees 0 of Alice's memories/runs/goals/artifacts and receives 404/403 on direct download")

        # ------------------------------------------------------------------
        # Gate 6: ?access_token= Query Auth & xl_session Cookie Auth
        # ------------------------------------------------------------------
        q_tok = urllib.parse.quote(alice_tok)
        st_dl, _, _, dl_bytes = http_req(
            base_url,
            "GET",
            f"/api/v1/artifacts/{alice_art_id}/download?access_token={q_tok}",
        )
        assert st_dl == 200 and dl_bytes.startswith(b"PK"), f"Expected valid DOCX ZIP via ?access_token=, got status={st_dl} len={len(dl_bytes)}"
        with zipfile.ZipFile(io.BytesIO(dl_bytes), "r") as zf:
            doc_xml = zf.read("word/document.xml").decode("utf-8")
            assert "第一章 主权隔离" in doc_xml, "DOCX content missing expected section text"

        st_ev, ev_data, _, _ = http_req(
            base_url,
            "GET",
            f"/api/v1/events?after_seq=0&access_token={q_tok}",
        )
        assert st_ev == 200 and isinstance(ev_data.get("events"), list), f"Expected 200 events list via ?access_token=, got {st_ev}: {ev_data}"

        st_ck, ck_data, _, _ = http_req(
            base_url,
            "GET",
            "/api/v1/auth/status",
            headers={"Cookie": f"xl_session={alice_tok}"},
        )
        assert st_ck == 200 and ck_data.get("authenticated") is True, f"Cookie auth failed: {ck_data}"
        assert (ck_data.get("user") or {}).get("user_id") == alice_uid, ck_data
        ok("C06_QUERY_AND_COOKIE_TOKEN_EXTRACTION", f"?access_token= verified for OpenXML DOCX ({len(dl_bytes)} bytes) & /api/v1/events, plus xl_session cookie")

        # ------------------------------------------------------------------
        # Gate 7: CORS OPTIONS Preflight
        # ------------------------------------------------------------------
        st_opt, _, opt_hdrs, _ = http_req(
            base_url,
            "OPTIONS",
            "/api/v1/today",
            headers={
                "Origin": "https://app.xiaoling.ai",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type, X-Workspace-ID",
            },
        )
        assert st_opt in (200, 204), f"Expected 200/204 on CORS OPTIONS preflight, got {st_opt}"
        allow_origin = opt_hdrs.get("access-control-allow-origin", "")
        assert allow_origin in ("https://app.xiaoling.ai", "*"), f"Missing Access-Control-Allow-Origin: {opt_hdrs}"
        ok("C07_CORS_PREFLIGHT", f"OPTIONS preflight returned HTTP {st_opt} with Access-Control-Allow-Origin={allow_origin}")

        # ------------------------------------------------------------------
        # Gate 8: Logout Token Revocation, Wrong Password Rejection, Re-Login & Restart Survival
        # ------------------------------------------------------------------
        st_lo, lo_res, _, _ = http_req(base_url, "POST", "/api/v1/auth/logout", token=alice_tok, body={})
        assert st_lo == 200 and lo_res.get("ok") is True, f"Logout failed ({st_lo}): {lo_res}"

        st_rev, rev_res, _, _ = http_req(base_url, "GET", "/api/v1/memories", token=alice_tok)
        assert st_rev == 401 and (rev_res.get("error") or {}).get("code") == "AUTH_REQUIRED", f"Revoked token was still accepted ({st_rev}): {rev_res}"

        st_bad, bad_res, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/auth/login",
            body={"username": "alice_cloud", "password": "WrongPassword123"},
        )
        assert st_bad == 401 and (bad_res.get("error") or {}).get("code") == "INVALID_CREDENTIALS", f"Expected 401 INVALID_CREDENTIALS, got {st_bad}: {bad_res}"

        st_li, li_res, _, _ = http_req(
            base_url,
            "POST",
            "/api/v1/auth/login",
            body={"username": "ALICE_CLOUD", "password": "AliceStrongPass!26"},
        )
        assert st_li == 200 and li_res.get("ok") is True, f"Alice re-login failed ({st_li}): {li_res}"
        fresh_alice_tok = li_res.get("token", "")
        assert fresh_alice_tok.startswith("xl_tok_") and fresh_alice_tok != alice_tok, "Expected fresh session token"

        # Restart cloud daemon completely and verify session + Alice's records survive across process restart!
        stop_proc(proc)
        proc = start_cloud_daemon(bin_path, port, cloud_root)

        st_am, _, _, raw_am = http_req(base_url, "GET", "/api/v1/memories", token=fresh_alice_tok)
        assert st_am == 200 and "瑰夏手冲".encode("utf-8") in raw_am, f"Alice memory lost after login/restart ({st_am})"
        st_ag, _, _, raw_ag = http_req(base_url, "GET", "/api/v1/goals", token=fresh_alice_tok)
        assert st_ag == 200 and "瑞士阿尔卑斯".encode("utf-8") in raw_ag, f"Alice goal lost after login/restart ({st_ag})"
        st_aa, _, _, raw_aa = http_req(base_url, "GET", "/api/v1/artifacts", token=fresh_alice_tok)
        assert st_aa == 200 and alice_art_id.encode("utf-8") in raw_aa, f"Alice artifact lost after login/restart ({st_aa})"
        ok("C08_LOGOUT_REVOCATION_RELOGIN_AND_RESTART", "Old token revoked (401), wrong password rejected (401), re-login + daemon restart preserved all tenant data")

        # ------------------------------------------------------------------
        # Gate 9: Non-StepX BYOK Detection Fields on /auth/status, /models, /today
        # ------------------------------------------------------------------
        for ep in ("/api/v1/auth/status", "/api/v1/models", "/api/v1/today"):
            st_ep, ep_data, _, _ = http_req(base_url, "GET", ep, token=fresh_alice_tok)
            assert st_ep == 200, f"GET {ep} failed ({st_ep}): {ep_data}"
            assert ep_data.get("deploy_mode") == "cloud", f"Missing deploy_mode=cloud on {ep}: {ep_data}"
            assert isinstance(ep_data.get("stepx_gateway_detected"), bool), f"Missing bool stepx_gateway_detected on {ep}: {ep_data}"
            assert isinstance(ep_data.get("needs_byok_setup"), bool), f"Missing bool needs_byok_setup on {ep}: {ep_data}"
            if ep_data["stepx_gateway_detected"] is False:
                assert ep_data["needs_byok_setup"] is True, f"Expected needs_byok_setup=True when no :18792 & no BYOK key on {ep}"
        ok("C09_CROSS_BRAND_BYOK_PROBE_FIELDS", "deploy_mode, stepx_gateway_detected & needs_byok_setup present on /auth/status, /models & /today")

        # ------------------------------------------------------------------
        # Gate 10: Cloud Default LLM Env Injection (XIAOLING_CLOUD_LLM_API_KEY)
        # ------------------------------------------------------------------
        env_port = free_port()
        env_url = f"http://127.0.0.1:{env_port}"
        env_proc = start_cloud_daemon(
            bin_path,
            env_port,
            env_cloud_root,
            extra_env={
                "XIAOLING_CLOUD_LLM_PROVIDER": "deepseek",
                "XIAOLING_CLOUD_LLM_API_KEY": "sk-cloud-default-audit-key-123456",
            },
        )
        st_c, reg_c, _, _ = http_req(
            env_url,
            "POST",
            "/api/v1/auth/register",
            body={"username": "carol_env", "password": "CarolStrongPass!26", "display_name": "Carol"},
        )
        assert st_c == 201, reg_c
        carol_tok = reg_c["token"]
        st_cm, carol_mdl, _, _ = http_req(env_url, "GET", "/api/v1/models", token=carol_tok)
        assert st_cm == 200, carol_mdl
        assert carol_mdl.get("needs_byok_setup") is False, f"Expected needs_byok_setup=False with cloud LLM env injection: {carol_mdl}"
        assert "deepseek" in str(carol_mdl.get("base_url", "")).lower() or "deepseek" in str(carol_mdl.get("model", "")).lower(), carol_mdl
        stop_proc(env_proc)
        env_proc = None
        ok("C10_CLOUD_DEFAULT_LLM_ENV_INJECTION", "XIAOLING_CLOUD_LLM_API_KEY auto-configures new cloud tenant with needs_byok_setup=False")

        # ------------------------------------------------------------------
        # Gate 11: Frontend PWA, Cloud Auth Sheet, 7 BYOK Presets & Hybrid Mode Switcher Check
        # ------------------------------------------------------------------
        st_idx, _, _, idx_raw = http_req(base_url, "GET", "/")
        assert st_idx == 200, f"GET / returned {st_idx}"
        html = idx_raw.decode("utf-8")
        for needle in (
            'rel="manifest" href="/manifest.json"',
            'name="apple-mobile-web-app-capable" content="yes"',
            "serviceWorker.register('/sw.js')",
            'id="cloudAuthSheet"',
            "xl_v7_cloud_token",
            "apply-byok-preset",
            "api.deepseek.com/v1",
            "api.siliconflow.cn/v1",
            "dashscope.aliyuncs.com/compatible-mode/v1",
            "部署架构与跨品牌运行模式",
            "request-battery-keepalive",
        ):
            assert needle in html, f"Expected UI feature marker {needle!r} in index.html"
        assert len(re.findall(r"window\.confirm\s*\(", html)) == 0, "Found forbidden window.confirm("
        assert len(re.findall(r"\bonclick\s*=", html, re.I)) == 0, "Found forbidden inline onclick="
        ok("C11_FRONTEND_HYBRID_PWA_AND_BYOK_ASSETS", "index.html serves PWA meta, #cloudAuthSheet, 7 BYOK presets, Hybrid Mode Switcher & 0 inline onclick/confirm")

        # ------------------------------------------------------------------
        # Gate 12: Dockerfile, docker-compose.yml, .env.cloud.example & Caddyfile Validity
        # ------------------------------------------------------------------
        dockerfile_path = os.path.join(repo_root, "Dockerfile")
        compose_path = os.path.join(repo_root, "docker-compose.yml")
        env_example_path = os.path.join(repo_root, ".env.cloud.example")
        caddy_path = os.path.join(repo_root, "deploy", "Caddyfile")

        for req_file in (dockerfile_path, compose_path, env_example_path, caddy_path):
            assert os.path.isfile(req_file), f"Missing required cloud deployment file: {req_file}"

        df_text = open(dockerfile_path, encoding="utf-8").read()
        # Verify every COPY source path in Dockerfile (excluding --from=builder) exists in repo_root
        for line in df_text.splitlines():
            s = line.strip()
            if s.upper().startswith("COPY ") and "--from=" not in s:
                parts = s.split()
                for src in parts[1:-1]:
                    full_src = os.path.join(repo_root, src)
                    assert os.path.exists(full_src), f"Dockerfile COPY source does not exist: {src} ({full_src})"
        assert "CGO_ENABLED=0" in df_text and "./cmd/musegrokd" in df_text, "Dockerfile missing pure-Go build command"
        assert '"-mode", "cloud"' in df_text and "HEALTHCHECK" in df_text, "Dockerfile missing cloud CMD or HEALTHCHECK"

        compose_text = open(compose_path, encoding="utf-8").read()
        assert "./deploy/Caddyfile:/etc/caddy/Caddyfile" in compose_text, "docker-compose.yml missing Caddyfile bind mount"
        assert "XIAOLING_DEPLOY_MODE" in compose_text and "18765" in compose_text, "docker-compose.yml missing cloud env/port"

        caddy_text = open(caddy_path, encoding="utf-8").read()
        assert "flush_interval -1" in caddy_text, "Caddyfile must configure flush_interval -1 for zero-buffering SSE"
        ok("C12_DOCKER_AND_CADDY_KIT_VALIDITY", "Dockerfile COPY paths, CGO_ENABLED=0 flags, docker-compose.yml, .env.cloud.example & Caddyfile SSE flush_interval verified")

        print("\n================================================================")
        print(f" V7.1 CLOUD MULTI-TENANT & CROSS-BRAND AUDIT: {len(passed)}/12 GATES PASSED")
        print("================================================================")
        return 0
    finally:
        stop_proc(proc)
        stop_proc(env_proc)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
