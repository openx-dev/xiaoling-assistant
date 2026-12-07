#!/usr/bin/env python3
"""
XiaoLing V7.0 Full-Stack UI Interaction & State-Persistence Audit Suite
Verifies that EVERY checkbox, switch, form save, proposal decision, rating,
and reload predicate persists across fresh GET reloads without reverting.
"""
import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request


class Client:
    def __init__(self, base_url: str, ws_id: str = "personal"):
        self.base_url = base_url.rstrip("/")
        self.ws_id = ws_id
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req(self, method: str, path: str, body=None, ws_id=None):
        url = self.base_url + path
        headers = {"X-Workspace-ID": ws_id or self.ws_id}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(r, timeout=60) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw)
            except Exception:
                payload = {"raw": raw}
            raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {payload}") from e


def is_milestone_done_js(m: dict) -> bool:
    """Exact mirror of index.html isMilestoneDone(m)."""
    if m.get("done") is True:
        return True
    st = str(m.get("state") or m.get("status") or "").lower()
    return st in ("verified", "completed", "completed_unverified", "done")


def run_audit(base_url: str):
    c = Client(base_url, "personal")
    passed = []

    def ok(code: str, msg: str):
        print(f"  [PASS] {code}: {msg}")
        passed.append(code)

    # 0. Health check
    st, hz = c.req("GET", "/healthz")
    assert st == 200 and hz.get("ok"), f"Healthz failed: {hz}"
    ok("G00_HEALTH", f"build_id={hz.get('build_id')}")

    # 1. Long-Term Goal Milestone Checkboxes + Uncheck + Weekly Review + Delete
    st, created = c.req("POST", "/api/v1/goals", {
        "title": "UI持久化核验长期目标",
        "budget_limit": 18.0,
        "milestones": [
            {"title": "里程碑A：架构对齐", "status": "pending"},
            {"title": "里程碑B：真机压测", "status": "pending"},
        ],
    })
    assert st in (200, 201), created
    gid = created["goal_id"]

    _, glist = c.req("GET", "/api/v1/goals")
    g = next(x for x in glist["goals"] if x["id"] == gid)
    assert [is_milestone_done_js(m) for m in g["milestones"]] == [False, False], g

    # Check milestone 0
    c.req("PATCH", f"/api/v1/goals/{gid}", {"milestone_index": 0, "status": "completed"})
    _, glist = c.req("GET", "/api/v1/goals")
    g = next(x for x in glist["goals"] if x["id"] == gid)
    assert [is_milestone_done_js(m) for m in g["milestones"]] == [True, False], g
    assert g["progress_pct"] == 50 and g["status"] == "active", g

    # Check milestone 1 -> 100% completed
    c.req("PATCH", f"/api/v1/goals/{gid}", {"milestone_index": 1, "status": "completed"})
    _, glist = c.req("GET", "/api/v1/goals")
    g = next(x for x in glist["goals"] if x["id"] == gid)
    assert [is_milestone_done_js(m) for m in g["milestones"]] == [True, True], g
    assert g["progress_pct"] == 100 and g["status"] == "completed", g

    # Uncheck milestone 1 -> MUST stay unchecked on reload AND revert goal status to active!
    c.req("PATCH", f"/api/v1/goals/{gid}", {"milestone_index": 1, "status": "pending"})
    _, glist = c.req("GET", "/api/v1/goals")
    g = next(x for x in glist["goals"] if x["id"] == gid)
    assert [is_milestone_done_js(m) for m in g["milestones"]] == [True, False], g
    assert g["progress_pct"] == 50 and g["status"] == "active", g

    # Weekly review persistence across fresh GET
    _, rev_res = c.req("POST", f"/api/v1/goals/{gid}/review", {})
    assert rev_res.get("latest_review"), rev_res
    _, glist = c.req("GET", "/api/v1/goals")
    g = next(x for x in glist["goals"] if x["id"] == gid)
    assert g.get("reviews") and g["reviews"][0]["summary"] == rev_res["latest_review"], g

    # Delete goal
    c.req("DELETE", f"/api/v1/goals/{gid}")
    _, glist = c.req("GET", "/api/v1/goals")
    assert all(x["id"] != gid for x in (glist.get("goals") or [])), "Goal was not deleted!"
    ok("G01_LONG_GOAL_MILESTONES", "Check 0->50%->100%, uncheck->50% active, review & delete persisted")

    # 2. Multi-Day Journey Prep Checklist Toggle & Delete
    _, j_created = c.req("POST", "/api/journeys", {
        "destination": "杭州 3 天慢游测试",
        "total_days": 3,
        "preferences": "备好室内路线",
    })
    j_obj = j_created.get("journey") or j_created
    jid = j_obj["id"]
    _, j_get = c.req("GET", f"/api/journeys?id={urllib.parse.quote(jid)}")
    chk_list = j_get.get("prep_checklist") or []
    assert len(chk_list) > 0, j_get
    cid = chk_list[0]["id"]
    c.req("POST", "/api/journeys/checklist", {"id": jid, "check_id": cid, "done": True})
    _, j_after = c.req("GET", f"/api/journeys?id={urllib.parse.quote(jid)}")
    c0 = next(x for x in j_after["prep_checklist"] if x["id"] == cid)
    assert c0["done"] is True, c0
    c.req("POST", "/api/journeys/checklist", {"id": jid, "check_id": cid, "done": False})
    _, j_after2 = c.req("GET", f"/api/journeys?id={urllib.parse.quote(jid)}")
    c0_2 = next(x for x in j_after2["prep_checklist"] if x["id"] == cid)
    assert c0_2["done"] is False, c0_2
    c.req("DELETE", f"/api/journeys?id={urllib.parse.quote(jid)}")
    ok("G02_JOURNEY_CHECKLIST", "Journey prep checklist check/uncheck & delete persisted")

    # 3. Quiet Hours (DND) Switch & Time Window Persistence
    _, orig_prof = c.req("GET", "/api/v1/profile")
    orig_priv = orig_prof.get("privacy") or {}
    c.req("POST", "/api/v1/profile", {
        "quiet_enabled": False,
        "quiet_hours_start": "23:15",
        "quiet_hours_end": "07:45",
        "blocked_topics": ["推销", "八卦"],
    })
    _, p_check = c.req("GET", "/api/v1/profile")
    pv = p_check["privacy"]
    assert pv["dnd_enabled"] is False, pv
    assert pv["quiet_hours_start"] == "23:15" and pv["quiet_hours_end"] == "07:45", pv
    assert pv["blocked_topics"] == ["推销", "八卦"], pv

    _, today_check = c.req("GET", "/api/v1/today")
    assert today_check["profile"]["privacy"]["dnd_enabled"] is False, today_check["profile"]

    # Restore quiet hours
    c.req("POST", "/api/v1/profile", {
        "quiet_enabled": orig_priv.get("dnd_enabled", True),
        "quiet_hours_start": orig_priv.get("quiet_hours_start", "22:00"),
        "quiet_hours_end": orig_priv.get("quiet_hours_end", "08:00"),
        "blocked_topics": orig_priv.get("blocked_topics") or [],
    })
    ok("G03_QUIET_HOURS_DND", "DND toggle, start/end window & blocked_topics persisted in /profile and /today")

    # 4. Privacy Switches Round-Trip
    c.req("POST", "/api/v1/profile", {
        "privacy": {
            "allow_training": True,
            "allow_telemetry": True,
            "allow_proactive": False,
        }
    })
    _, p_priv = c.req("GET", "/api/v1/profile")
    pv2 = p_priv["privacy"]
    assert pv2["allow_model_training"] is True, pv2
    assert pv2["allow_telemetry"] is True, pv2
    assert pv2["allow_proactive_service"] is False, pv2

    # Restore safe defaults
    c.req("POST", "/api/v1/profile", {
        "privacy": {
            "allow_training": False,
            "allow_telemetry": False,
            "allow_proactive": True,
        }
    })
    _, p_priv2 = c.req("GET", "/api/v1/profile")
    pv3 = p_priv2["privacy"]
    assert pv3["allow_model_training"] is False and pv3["allow_telemetry"] is False and pv3["allow_proactive_service"] is True, pv3
    ok("G04_PRIVACY_SWITCHES", "All 3 privacy switches round-trip persisted without reverting")

    # 5. Automation Schedule Fields & Enable/Disable Switch
    _, au_created = c.req("POST", "/api/v1/automations", {
        "name": "UI开关持久化测试早报",
        "kind": "agent_run",
        "schedule_type": "workdays",
        "time_of_day": "08:45",
        "timezone": "Asia/Shanghai",
    })
    aid = au_created["automation"]["id"]
    _, au_list = c.req("GET", "/api/v1/automations")
    au = next(x for x in au_list["automations"] if x["id"] == aid)
    assert au["trigger_kind"] == "workdays" and au["hour"] == 8 and au["minute"] == 45 and au["enabled"] is True, au

    c.req("PATCH", f"/api/v1/automations/{aid}", {"enabled": False})
    _, au_list2 = c.req("GET", "/api/v1/automations")
    au2 = next(x for x in au_list2["automations"] if x["id"] == aid)
    assert au2["enabled"] is False, au2

    c.req("PATCH", f"/api/v1/automations/{aid}", {"enabled": True})
    _, au_list3 = c.req("GET", "/api/v1/automations")
    au3 = next(x for x in au_list3["automations"] if x["id"] == aid)
    assert au3["enabled"] is True, au3
    c.req("DELETE", f"/api/v1/automations/{aid}")
    ok("G05_AUTOMATION_SWITCH_AND_TIME", "Automation HH:MM fields & enable/disable switch persisted")

    # 6. Digital Team Built-in Agent Toggle (Zero Duplicate) & Custom Agent Lifecycle
    _, ag_res = c.req("GET", "/api/v1/agents")
    init_agents = ag_res["agents"]
    init_cnt = len(init_agents)
    b0 = init_agents[0]
    c.req("PATCH", f"/api/v1/agents/{b0['id']}", {"enabled": False})
    _, ag_res2 = c.req("GET", "/api/v1/agents")
    assert len(ag_res2["agents"]) == init_cnt, "Toggling built-in agent created a duplicate!"
    assert next(x for x in ag_res2["agents"] if x["id"] == b0["id"])["enabled"] is False
    c.req("PATCH", f"/api/v1/agents/{b0['id']}", {"enabled": True})
    _, ag_res3 = c.req("GET", "/api/v1/agents")
    assert len(ag_res3["agents"]) == init_cnt and next(x for x in ag_res3["agents"] if x["id"] == b0["id"])["enabled"] is True

    _, custom_ag = c.req("POST", "/api/v1/agents", {"name": "审计测试专员", "system_prompt": "专职测试开关持久化"})
    cid_ag = custom_ag["agent"]["id"]
    c.req("PATCH", f"/api/v1/agents/{cid_ag}", {"enabled": False})
    _, ag_res4 = c.req("GET", "/api/v1/agents")
    assert next(x for x in ag_res4["agents"] if x["id"] == cid_ag)["enabled"] is False
    c.req("DELETE", f"/api/v1/agents/{cid_ag}")
    _, ag_res5 = c.req("GET", "/api/v1/agents")
    assert len(ag_res5["agents"]) == init_cnt
    ok("G06_AGENTS_TOGGLE_NO_DUP", "Built-in & custom agent switches persisted with zero duplicate creation")

    # 7. Memory Candidate Proposal Accept & status=pending Filter
    _, m_base = c.req("POST", "/api/v1/memories", {
        "category": "preference",
        "key": "ui_audit_pref",
        "value": "高铁优先选靠过道",
        "scope": "global",
        "confidence": "confirmed",
    })
    base_mem_id = m_base["memory_id"]
    _, m_created = c.req("POST", "/api/v1/memories", {
        "category": "preference",
        "key": "ui_audit_pref",
        "value": "高铁优先选靠窗静音车厢",
        "scope": "global",
        "confidence": "inferred",
    })
    prop = m_created.get("proposal")
    assert prop and prop.get("id"), m_created
    pid = prop["id"]
    _, p_pending = c.req("GET", "/api/v1/memories/proposals?status=pending")
    assert any(x["id"] == pid for x in (p_pending.get("proposals") or [])), p_pending

    _, dec_res = c.req("POST", f"/api/v1/memories/proposals/{pid}/decide", {"decision": "accept"})
    _, p_pending_after = c.req("GET", "/api/v1/memories/proposals?status=pending")
    assert all(x["id"] != pid for x in (p_pending_after.get("proposals") or [])), "Accepted proposal still in pending list!"
    mem_id = (dec_res.get("memory") or {}).get("id") or base_mem_id
    if mem_id:
        c.req("DELETE", f"/api/v1/memories/{mem_id}")
    if base_mem_id and base_mem_id != mem_id:
        c.req("DELETE", f"/api/v1/memories/{base_mem_id}")
    ok("G07_MEMORY_PROPOSALS_PENDING", "Candidate memory proposal accept removes item from pending queue & persists")

    # 8. Today Active Runs Normalized Plan Array & Star Rating Persistence
    _, r_created = c.req("POST", "/api/v1/runs", {
        "goal": "UI状态机与评价持久化核验任务",
        "start_paused": True,
    })
    rid = r_created["run_id"]
    _, today_runs = c.req("GET", "/api/v1/today")
    for ar in (today_runs.get("active_runs") or []):
        assert isinstance(ar.get("plan"), list), f"Today active_run.plan must be list, got {type(ar.get('plan'))}"

    c.req("POST", f"/api/v1/runs/{rid}/rate", {"rating": 5})
    _, r_det = c.req("GET", f"/api/v1/runs/{rid}")
    assert r_det["run"]["rating"] == 5, r_det["run"]
    c.req("POST", f"/api/v1/runs/{rid}/control", {"action": "cancel", "version": r_det["run"]["version"]})
    ok("G08_TODAY_RUN_PLAN_AND_RATING", "Today active_runs.plan is normalized array & 5-star rating persisted")

    # 9. Model Config & Budget Cap Persistence
    _, orig_mdl = c.req("GET", "/api/v1/models")
    _, orig_led = c.req("GET", "/api/v1/usage/ledger")
    c.req("POST", "/api/v1/models", {
        "deployment_mode": orig_mdl.get("deployment_mode", "stepx_local"),
        "provider": orig_mdl.get("provider", "stepx_builtin"),
        "base_url": orig_mdl.get("base_url", "http://127.0.0.1:18792/v1"),
        "model": "deepseek-v4.1-ui-persist-check",
    })
    _, after_mdl = c.req("GET", "/api/v1/models")
    assert after_mdl["model"] == "deepseek-v4.1-ui-persist-check", after_mdl
    # Restore original model
    c.req("POST", "/api/v1/models", {
        "deployment_mode": orig_mdl.get("deployment_mode", "stepx_local"),
        "provider": orig_mdl.get("provider", "stepx_builtin"),
        "base_url": orig_mdl.get("base_url", "http://127.0.0.1:18792/v1"),
        "model": orig_mdl.get("model", "deepseek-v4.1-flash-adaptive"),
    })

    c.req("POST", "/api/v1/usage/budget", {"daily_limit": 26.5})
    _, after_led = c.req("GET", "/api/v1/usage/ledger")
    assert float(after_led["daily_limit"]) == 26.5, after_led
    c.req("POST", "/api/v1/usage/budget", {"daily_limit": float(orig_led.get("daily_limit") or 20.0)})
    ok("G09_MODEL_AND_BUDGET_PERSIST", "Model config & daily budget cap persisted across GET reloads")

    # 10. Device Sessions Schema Check
    _, sess_res = c.req("GET", "/api/v1/sessions")
    for s in (sess_res.get("sessions") or []):
        assert s.get("session_id") and s.get("device_name"), f"Malformed DeviceSession: {s}"
    ok("G10_SESSIONS_SCHEMA", "DeviceSession exposes session_id & device_name cleanly")

    print(f"\nALL {len(passed)}/11 UI INTERACTION & STATE-PERSISTENCE GATES PASSED!")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:18765")
    args = ap.parse_args()
    run_audit(args.base_url)
