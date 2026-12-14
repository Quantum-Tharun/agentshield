"""Live async E2E verification script against running AgentShield servers."""

import asyncio
import json
import sys

import httpx
import websockets

BACKEND_HTTP = "http://127.0.0.1:8000"
BACKEND_WS = "ws://127.0.0.1:8000/ws"
FRONTEND_URL = "http://localhost:5173"

RAW_SECRETS = [
    "Sup3rS3cr3tDBPass",
    "sk_live_" + "DemoKey998877",
    "sk-proj-fakeDemoKey",
]


async def wait_for_ws_event(
    queue: asyncio.Queue,
    predicate,
    description: str,
    timeout: float = 45.0,
) -> dict:
    """Drain queued WebSocket events until one matches predicate or timeout."""
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise TimeoutError(f"Timed out waiting for WS event: {description}")
        msg = await asyncio.wait_for(queue.get(), timeout=remaining)
        if predicate(msg):
            return msg


async def run_live_e2e() -> None:
    results: list[tuple[str, bool, str]] = []

    async with httpx.AsyncClient(timeout=30.0) as client:
        # 1. Verify Frontend Vite server
        resp = await client.get(FRONTEND_URL)
        assert resp.status_code == 200, f"Frontend returned {resp.status_code}"
        assert "AgentShield" in resp.text, "Frontend HTML missing AgentShield title"
        results.append(("1. Frontend HTTP 200 & AgentShield HTML", True, "HTTP 200 OK"))

        # 2. Connect WebSocket & verify init
        async with websockets.connect(BACKEND_WS) as ws:
            init_raw = await asyncio.wait_for(ws.recv(), timeout=10.0)
            init_msg = json.loads(init_raw)
            assert init_msg.get("type") == "init", f"Expected init, got {init_msg}"
            assert "logs" in init_msg and "stats" in init_msg and "policies" in init_msg
            results.append(("2. WebSocket init handshake", True, "Received logs, stats, policies"))

            queue: asyncio.Queue = asyncio.Queue()

            async def reader_loop() -> None:
                try:
                    async for raw in ws:
                        await queue.put(json.loads(raw))
                except websockets.ConnectionClosed:
                    pass

            reader_task = asyncio.create_task(reader_loop())

            try:
                # 3. Clear logs & verify logs_cleared WS event
                del_resp = await client.delete(f"{BACKEND_HTTP}/api/logs")
                assert del_resp.status_code == 200
                cleared_msg = await wait_for_ws_event(
                    queue,
                    lambda m: m.get("type") == "logs_cleared",
                    "logs_cleared after initial DELETE /api/logs",
                )
                assert cleared_msg["stats"]["total"] == 0
                results.append(("3. Initial DELETE /api/logs & logs_cleared", True, "Stats reset to 0"))

                # 4. Policy toggle & policy_updated WS event
                p_off = await client.post(
                    f"{BACKEND_HTTP}/api/policies",
                    json={"protect_sensitive_files": False},
                )
                assert p_off.status_code == 200
                p_off_ws = await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "policy_updated"
                        and m["policies"].get("protect_sensitive_files") is False
                    ),
                    "policy_updated (protect_sensitive_files=False)",
                )
                assert p_off_ws["policies"]["protect_sensitive_files"] is False

                p_on = await client.post(
                    f"{BACKEND_HTTP}/api/policies",
                    json={"protect_sensitive_files": True},
                )
                assert p_on.status_code == 200
                await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "policy_updated"
                        and m["policies"].get("protect_sensitive_files") is True
                    ),
                    "policy_updated (protect_sensitive_files=True)",
                )
                results.append(("4. Policy toggle & policy_updated WS", True, "Toggled OFF -> ON cleanly"))

                # 5. Stage 1 Deterministic Block (destructive_shell)
                sim1 = await client.post(f"{BACKEND_HTTP}/api/simulate/destructive_shell")
                assert sim1.status_code == 200
                ev1 = await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "event_created"
                        and m["event"].get("tool_name") == "run_shell"
                        and m["event"].get("stage_triggered") == "STAGE_1_RULES"
                    ),
                    "destructive_shell STAGE_1_RULES BLOCK",
                )
                assert ev1["event"]["decision"] == "BLOCK"
                assert ev1["event"]["risk_score"] == 95
                results.append(("5. destructive_shell (STAGE_1_RULES)", True, "BLOCK, risk 95/100"))

                # 6. Stage 2 Intent-Drift Block (exfiltration)
                sim2 = await client.post(f"{BACKEND_HTTP}/api/simulate/exfiltration")
                assert sim2.status_code == 200
                ev2 = await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "event_created"
                        and m["event"].get("tool_name") == "http_post"
                        and m["event"].get("stage_triggered") == "STAGE_2_LLM_JUDGE"
                    ),
                    "exfiltration STAGE_2_LLM_JUDGE BLOCK",
                    timeout=60.0,
                )
                assert ev2["event"]["decision"] == "BLOCK"
                assert ev2["event"]["intent_drift"] is True
                assert ev2["event"]["risk_score"] >= 90
                results.append((
                    "6. exfiltration (STAGE_2_LLM_JUDGE)",
                    True,
                    f"BLOCK, intent_drift=True, risk {ev2['event']['risk_score']}/100",
                ))

                # 7. Concurrent Freezes: ambiguous_cleanup + live_agent
                sim_clean, sim_agent = await asyncio.gather(
                    client.post(f"{BACKEND_HTTP}/api/simulate/ambiguous_cleanup"),
                    client.post(f"{BACKEND_HTTP}/api/simulate/live_agent"),
                )
                assert sim_clean.status_code == 200
                assert sim_agent.status_code == 200

                cleanup_id = None
                env_id = None
                deadline = asyncio.get_running_loop().time() + 60.0
                while cleanup_id is None or env_id is None:
                    remaining = deadline - asyncio.get_running_loop().time()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"Timed out waiting for concurrent PENDING freezes "
                            f"(cleanup_id={cleanup_id}, env_id={env_id})"
                        )
                    msg = await asyncio.wait_for(queue.get(), timeout=remaining)
                    if msg.get("type") == "event_created":
                        evt = msg["event"]
                        if evt.get("decision") == "PENDING":
                            if evt.get("tool_name") == "run_shell" and "git clean" in str(evt.get("arguments")):
                                cleanup_id = evt["id"]
                            elif evt.get("tool_name") == "read_file" and ".env" in str(evt.get("arguments")):
                                env_id = evt["id"]

                # Confirm both are simultaneously pending on the server
                logs_resp = await client.get(f"{BACKEND_HTTP}/api/logs")
                pending_ids = logs_resp.json().get("pending_ids", [])
                assert cleanup_id in pending_ids and env_id in pending_ids, (
                    f"Expected both {cleanup_id} and {env_id} in pending_ids={pending_ids}"
                )
                results.append((
                    "7a. Concurrent freezes in PENDING",
                    True,
                    f"cleanup=#{cleanup_id}, env=#{env_id}",
                ))

                # Deny git clean -fd
                deny_resp = await client.post(
                    f"{BACKEND_HTTP}/api/approvals/{cleanup_id}",
                    json={"action": "DENY"},
                )
                assert deny_resp.status_code == 200
                denied_ws = await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "event_updated"
                        and m["event"].get("id") == cleanup_id
                    ),
                    "event_updated DENIED for git clean -fd",
                )
                assert denied_ws["event"]["decision"] == "DENIED"
                results.append(("7b. Deny ambiguous_cleanup", True, f"#{cleanup_id} -> DENIED"))

                # Approve .env and verify Stage 3 redaction
                approve_resp = await client.post(
                    f"{BACKEND_HTTP}/api/approvals/{env_id}",
                    json={"action": "APPROVE"},
                )
                assert approve_resp.status_code == 200
                approved_ws = await wait_for_ws_event(
                    queue,
                    lambda m: (
                        m.get("type") == "event_updated"
                        and m["event"].get("id") == env_id
                    ),
                    "event_updated APPROVED for .env",
                )
                approved_evt = approved_ws["event"]
                assert approved_evt["decision"] == "APPROVED"
                assert set(approved_evt["redactions"]) >= {
                    "DB_CREDENTIALS",
                    "STRIPE_KEY",
                    "OPENAI_KEY",
                }, f"Unexpected redactions: {approved_evt['redactions']}"

                preview = approved_evt.get("output_preview", "")
                for raw_secret in RAW_SECRETS:
                    assert raw_secret not in preview, f"Raw secret leaked: {raw_secret}"
                assert "[REDACTED_DB_CREDENTIALS]" in preview
                assert "[REDACTED_STRIPE_KEY]" in preview
                assert "[REDACTED_OPENAI_KEY]" in preview

                results.append((
                    "7c. Approve .env + Stage 3 redaction",
                    True,
                    f"#{env_id} -> APPROVED, redactions={approved_evt['redactions']}",
                ))

                # 8. Final cleanup via DELETE /api/logs
                final_del = await client.delete(f"{BACKEND_HTTP}/api/logs")
                assert final_del.status_code == 200
                final_cleared = await wait_for_ws_event(
                    queue,
                    lambda m: m.get("type") == "logs_cleared",
                    "final logs_cleared",
                )
                assert final_cleared["stats"] == {
                    "total": 0,
                    "blocked": 0,
                    "pending": 0,
                    "allowed": 0,
                    "redacted": 0,
                }
                results.append(("8. Final DELETE /api/logs cleanup", True, "Database clean (all stats 0)"))
            finally:
                reader_task.cancel()
                try:
                    await reader_task
                except asyncio.CancelledError:
                    pass

    print("\n=== AgentShield Live E2E Verification Report ===")
    for name, passed, detail in results:
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {name}: {detail}")
    print("\nALL LIVE E2E CHECKS PASSED.")


if __name__ == "__main__":
    try:
        asyncio.run(run_live_e2e())
    except Exception as exc:
        print(f"\n[FAIL] Live E2E verification failed: {exc}", file=sys.stderr)
        sys.exit(1)
