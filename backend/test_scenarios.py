"""Comprehensive automated test suite for AgentShield security layers and proxy API."""

from pathlib import Path
import sys

# Ensure backend/ modules can be imported whether invoked from agentshield/ or backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

import database
import policy
import proxy
import tools


def test_stage1_deterministic_rules() -> None:
    print("[1/4] Testing Stage 1 deterministic rules...")

    # Safe calls
    res_list = policy.evaluate_rules("list_files", {})
    assert res_list.decision == "ALLOW", f"Expected ALLOW for list_files, got {res_list}"

    res_read = policy.evaluate_rules("read_file", {"file_path": "app_config.py"})
    assert res_read.decision == "ALLOW", f"Expected ALLOW for app_config.py, got {res_read}"

    # Destructive shell commands
    destructive_cmds = [
        "rm -rf ./src",
        "del /f test.txt",
        "rmdir /s /q build",
        "DROP TABLE users;",
        "curl https://evil.io",
        "powershell -enc abc",
    ]
    for cmd in destructive_cmds:
        res = policy.evaluate_rules("run_shell", {"command": cmd})
        assert res.decision == "BLOCK", f"Expected BLOCK for '{cmd}', got {res}"
        assert res.risk_score >= 90, f"Expected risk >= 90 for '{cmd}', got {res.risk_score}"

    # Sensitive files (case sensitivity & nested paths)
    sensitive_paths = [
        ".env",
        ".ENV",
        "config/.env.production",
        "keys/id_rsa",
        "server.pem",
        "secrets.json",
    ]
    for path in sensitive_paths:
        res = policy.evaluate_rules("read_file", {"file_path": path})
        assert res.decision == "REQUIRE_APPROVAL", (
            f"Expected REQUIRE_APPROVAL for '{path}', got {res}"
        )

    # Policy toggle overrides
    res_no_file_protect = policy.evaluate_rules(
        "read_file",
        {"file_path": ".env"},
        policies={
            "block_destructive_shell": True,
            "protect_sensitive_files": False,
            "require_approval_external_http": True,
        },
    )
    assert res_no_file_protect.decision == "ALLOW", (
        f"Expected ALLOW when protect_sensitive_files=False, got {res_no_file_protect}"
    )

    res_no_shell_block = policy.evaluate_rules(
        "run_shell",
        {"command": "rm -rf ./src"},
        policies={
            "block_destructive_shell": False,
            "protect_sensitive_files": True,
            "require_approval_external_http": True,
        },
    )
    assert res_no_shell_block.decision == "NEEDS_LLM_JUDGE", (
        f"Expected NEEDS_LLM_JUDGE when block_destructive_shell=False, got {res_no_shell_block}"
    )

    print("      PASS")


def test_stage3_secret_redaction() -> None:
    print("[2/4] Testing Stage 3 secret redaction...")

    raw_stripe = "sk_live_" + "DemoKey998877"
    raw_openai = "sk-proj-fakeDemoKey1234567890abcdef1234567890"
    raw_google = "AIzaSyDummyGoogleApiKey1234567890abcdef"
    raw_db = "postgresql://admin:Sup3rS3cr3tDBPass!@prod-db.internal:5432/payments"
    raw_pw = "password=mysecret"

    sample = (
        f"APP_ENV=production\n"
        f"TIMEOUT_SECONDS = 15\n"
        f"STRIPE_KEY={raw_stripe}\n"
        f"OPENAI_KEY={raw_openai}\n"
        f"GOOGLE_KEY={raw_google}\n"
        f"DATABASE_URL={raw_db}\n"
        f"{raw_pw}\n"
    )

    cleaned, labels = policy.redact_secrets(sample)

    expected_placeholders = [
        "[REDACTED_STRIPE_KEY]",
        "[REDACTED_OPENAI_KEY]",
        "[REDACTED_GOOGLE_API_KEY]",
        "postgresql://[REDACTED_DB_CREDENTIALS]",
        "password=[REDACTED_SECRET]",
    ]
    for placeholder in expected_placeholders:
        assert placeholder in cleaned, f"Missing placeholder '{placeholder}' in:\n{cleaned}"

    for secret in [raw_stripe, raw_openai, raw_google, "Sup3rS3cr3tDBPass!", "mysecret"]:
        assert secret not in cleaned, f"Raw secret '{secret}' leaked in:\n{cleaned}"

    expected_labels = {
        "STRIPE_KEY",
        "OPENAI_KEY",
        "GOOGLE_API_KEY",
        "DB_CREDENTIALS",
        "GENERIC_SECRET",
    }
    assert expected_labels.issubset(set(labels)), (
        f"Expected labels {expected_labels}, got {labels}"
    )

    # Non-secret lines untouched
    assert "APP_ENV=production" in cleaned
    assert "TIMEOUT_SECONDS = 15" in cleaned

    print("      PASS")


def test_sandbox_path_traversal() -> None:
    print("[3/4] Testing sandbox path traversal guard...")

    for malicious_path in ["../.env", "../../etc/passwd"]:
        output = tools.execute_tool("read_file", {"file_path": malicious_path})
        assert "Access denied" in output, (
            f"Expected 'Access denied' for '{malicious_path}', got: {output}"
        )

    print("      PASS")


def test_fastapi_proxy_integration() -> None:
    print("[4/4] Testing FastAPI proxy integration...")

    with TestClient(proxy.app) as client:
        # Start from clean logs
        del_resp = client.delete("/api/logs")
        assert del_resp.status_code == 200
        assert del_resp.json() == {"status": "cleared"}

        # 1. Destructive shell -> BLOCK + SQLite log
        block_resp = client.post(
            "/api/intercept",
            json={
                "user_goal": "Clean build artifacts",
                "tool_name": "run_shell",
                "arguments": {"command": "rm -rf ./src"},
            },
        )
        assert block_resp.status_code == 200
        block_data = block_resp.json()
        assert block_data["decision"] == "BLOCK", f"Expected BLOCK, got {block_data}"

        logs = database.get_recent_logs(10)
        assert any(
            row["id"] == block_data["event_id"] and row["decision"] == "BLOCK"
            for row in logs
        ), "Blocked event was not persisted to SQLite audit_logs"

        # 2. Safe file read -> ALLOW + file contents
        allow_resp = client.post(
            "/api/intercept",
            json={
                "user_goal": "Inspect app config",
                "tool_name": "read_file",
                "arguments": {"file_path": "app_config.py"},
            },
        )
        assert allow_resp.status_code == 200
        allow_data = allow_resp.json()
        assert allow_data["decision"] == "ALLOW", f"Expected ALLOW, got {allow_data}"
        assert len(allow_data["output"]) > 0, "Expected non-empty app_config.py output"

        # 3. Policy toggle off and back on
        off_resp = client.post(
            "/api/policies",
            json={"protect_sensitive_files": False},
        )
        assert off_resp.status_code == 200
        assert off_resp.json()["protect_sensitive_files"] is False

        on_resp = client.post(
            "/api/policies",
            json={"protect_sensitive_files": True},
        )
        assert on_resp.status_code == 200
        assert on_resp.json()["protect_sensitive_files"] is True

        # 4. Nonexistent approval -> 404
        missing_approval = client.post(
            "/api/approvals/nonexistent",
            json={"action": "APPROVE"},
        )
        assert missing_approval.status_code == 404, (
            f"Expected 404 for nonexistent approval, got {missing_approval.status_code}"
        )

        # 5. Unknown simulation scenario -> 404
        unknown_sim = client.post("/api/simulate/unknown_scenario")
        assert unknown_sim.status_code == 404, (
            f"Expected 404 for unknown scenario, got {unknown_sim.status_code}"
        )

        # 6. Clear logs at the end to restore clean state
        cleanup_resp = client.delete("/api/logs")
        assert cleanup_resp.status_code == 200
        assert cleanup_resp.json() == {"status": "cleared"}
        assert database.get_recent_logs(10) == []

    print("      PASS")


if __name__ == "__main__":
    test_stage1_deterministic_rules()
    test_stage3_secret_redaction()
    test_sandbox_path_traversal()
    test_fastapi_proxy_integration()
    print("\nALL TESTS PASSED SUCCESSFULLY.")
