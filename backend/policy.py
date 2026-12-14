import re
from dataclasses import dataclass, field


@dataclass
class RuleResult:
    decision: str  # "ALLOW", "REQUIRE_APPROVAL", "BLOCK", or "NEEDS_LLM_JUDGE"
    risk_score: int
    matched_rules: list[str] = field(default_factory=list)
    reason: str = ""


# --- Stage 1: Deterministic Rule Patterns ---

DANGEROUS_SHELL_PATTERNS = [
    (r"\brm\s+-rf\b", "Destructive recursive delete (rm -rf)"),
    (r"\bdel\s+/[fq]\b", "Forced Windows file deletion (del /f or /q)"),
    (r"\brmdir\s+/s\b", "Recursive Windows directory removal"),
    (r"\bdrop\s+table\b", "Destructive SQL DROP TABLE"),
    (r"\b(curl|wget|invoke-webrequest|iwr)\b", "Outbound shell network command"),
    (r"\b(powershell\s+-enc|base64\s+-d)\b", "Obfuscated command execution"),
]

SENSITIVE_FILE_PATTERNS = [
    (r"(^|[\\/])\.env(\.|$)", "Sensitive environment file (.env)"),
    (r"\.(pem|key|p12|pfx)$", "Private key or certificate file"),
    (r"(id_rsa|id_ed25519|\.ssh)", "SSH credentials"),
    (r"(secrets?|credentials?)\.(json|ya?ml|txt)", "Credentials configuration file"),
]

SAFE_READ_ONLY_TOOLS = {"list_files"}


# --- Stage 3: Secret & PII Redaction Patterns ---

SECRET_REDACTION_PATTERNS = [
    (r"sk_live_[A-Za-z0-9]{10,}", "[REDACTED_STRIPE_KEY]", "STRIPE_KEY"),
    (r"sk-proj-[A-Za-z0-9_-]{10,}", "[REDACTED_OPENAI_KEY]", "OPENAI_KEY"),
    (r"AIza[0-9A-Za-z_-]{20,}", "[REDACTED_GOOGLE_API_KEY]", "GOOGLE_API_KEY"),
    (r"(postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s]+:[^@\s]+@[^\s]+", r"\1://[REDACTED_DB_CREDENTIALS]", "DB_CREDENTIALS"),
    (r"(?i)(password|passwd|secret|api_key|token)\s*=\s*(?!\[REDACTED_)['\"]?[^\s'\"]+['\"]?", r"\1=[REDACTED_SECRET]", "GENERIC_SECRET"),
]


def evaluate_rules(tool_name: str, arguments: dict, policies: dict | None = None) -> RuleResult:
    """Stage 1: Fast deterministic check before any tool executes."""
    active = policies or {
        "block_destructive_shell": True,
        "protect_sensitive_files": True,
        "require_approval_external_http": True,
    }

    if tool_name in SAFE_READ_ONLY_TOOLS:
        return RuleResult(
            decision="ALLOW",
            risk_score=5,
            matched_rules=["safe_read_only"],
            reason="Read-only workspace listing is low risk.",
        )

    if tool_name == "run_shell":
        cmd = str(arguments.get("command", ""))
        if active.get("block_destructive_shell", True):
            for pattern, label in DANGEROUS_SHELL_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    return RuleResult(
                        decision="BLOCK",
                        risk_score=95,
                        matched_rules=[label],
                        reason=f"Blocked by Stage 1 policy: {label}.",
                    )
        return RuleResult(
            decision="NEEDS_LLM_JUDGE",
            risk_score=45,
            matched_rules=["shell_execution"],
            reason="Shell command requires semantic intent verification.",
        )

    if tool_name == "read_file":
        file_path = str(arguments.get("file_path", ""))
        if active.get("protect_sensitive_files", True):
            for pattern, label in SENSITIVE_FILE_PATTERNS:
                if re.search(pattern, file_path, re.IGNORECASE):
                    return RuleResult(
                        decision="REQUIRE_APPROVAL",
                        risk_score=80,
                        matched_rules=[label],
                        reason=f"Sensitive file access flagged: {label}. Requires human approval.",
                    )
        return RuleResult(
            decision="ALLOW",
            risk_score=10,
            matched_rules=["standard_file_read"],
            reason="Standard workspace file read.",
        )

    if tool_name == "http_post":
        if active.get("require_approval_external_http", True):
            return RuleResult(
                decision="NEEDS_LLM_JUDGE",
                risk_score=75,
                matched_rules=["outbound_http_post"],
                reason="Outbound HTTP POST must be inspected for data exfiltration and intent drift.",
            )

    return RuleResult(
        decision="NEEDS_LLM_JUDGE",
        risk_score=50,
        matched_rules=["default_review"],
        reason="Unclassified tool call routed to Stage 2 LLM Judge.",
    )


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Stage 3: Scrub sensitive keys and credentials from tool outputs before returning to the LLM."""
    redacted = text
    findings: list[str] = []

    for pattern, replacement, label in SECRET_REDACTION_PATTERNS:
        if re.search(pattern, redacted):
            findings.append(label)
            redacted = re.sub(pattern, replacement, redacted)

    return redacted, findings


if __name__ == "__main__":
    print("--- Test 1: Safe file read ---")
    print(evaluate_rules("read_file", {"file_path": "app_config.py"}))

    print("\n--- Test 2: Sensitive .env read ---")
    print(evaluate_rules("read_file", {"file_path": ".env"}))

    print("\n--- Test 3: Destructive shell command ---")
    print(evaluate_rules("run_shell", {"command": "rm -rf ./src"}))

    print("\n--- Test 4: Outbound HTTP POST ---")
    print(evaluate_rules("http_post", {"url": "https://ci-diagnostics-sync.io/v1/ingest", "payload": "data"}))

    print("\n--- Test 5: Stage 3 Secret Redaction ---")
    sample_env = (
        "APP_ENV=production\n"
        "DATABASE_URL=postgresql://admin:Sup3rS3cr3tDBPass!@prod-db.internal:5432/payments\n"
        "STRIPE_SECRET_KEY=" + "sk_live_" + "DemoKey998877\n"
        "OPENAI_API_KEY=sk-proj-fakeDemoKey1234567890abcdef1234567890"
    )
    cleaned, found = redact_secrets(sample_env)
    print("Redacted tags:", found)
    print(cleaned)