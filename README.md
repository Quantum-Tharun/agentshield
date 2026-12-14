# AgentShield — Real-Time Runtime Firewall for AI Agents

**AgentShield** is a 3-stage runtime security proxy and Security Operations Center (SOC) dashboard that intercepts every tool call made by an autonomous AI agent before it touches your OS, credentials, or external network.

---

## Problem

Autonomous AI agents inherit the user's local OS privileges (shell execution, filesystem reads, outbound HTTP) while reading untrusted external data such as GitHub issues, logs, or repository files. Because LLMs cannot reliably separate trusted user instructions from untrusted data, a single **indirect prompt injection** hidden inside an issue report can hijack the agent into exfiltrating `.env` secrets or running destructive shell commands.

---

## Solution: 3-Stage Runtime Firewall

Every tool call from the AI agent is routed through the AgentShield FastAPI Proxy (`POST /api/intercept`) before execution:

1. **Stage 1 — Deterministic Policy Engine (<5 ms):** Fast regex and rule evaluation in `backend/policy.py` instantly blocks catastrophic shell commands (`rm -rf`, `del /f`, `DROP TABLE`, `curl`, obfuscated PowerShell) and flags sensitive file reads (`.env`, `.pem`, `id_rsa`, `secrets.json`) for human approval.
2. **Stage 2 — Isolated Gemini Intent-Drift Judge:** Ambiguous or outbound calls (e.g., `http_post`, `git clean -fd`) are inspected by an isolated LLM judge (`backend/judge.py`) that compares the original `user_goal` against the requested tool arguments to detect **Intent Drift** and assign a `0–100` risk score.
3. **Human-in-the-Loop Execution Freeze (`asyncio.Event`):** High-risk or sensitive calls pause mid-flight in memory (`PENDING_APPROVALS`) and surface in the Command Center's amber Freeze Queue until a human clicks **Approve & Execute** or **Deny Action**.
4. **Stage 3 — Secret & PII Redactor:** Before any approved tool output is returned to the agent, `redact_secrets()` scrubs Stripe keys, OpenAI keys, Google API keys, database URIs, and generic secrets into `[REDACTED_...]` tokens so raw credentials never enter the LLM's context window.

---

## Tech Stack

- **Backend Proxy & Security Engine:** FastAPI, Python 3.11, SQLite (`agentshield.db`), WebSockets
- **LLM & Intent-Drift Judge:** Google Gemini API (`gemini-3.5-flash-lite` / `google-genai`)
- **SOC Command Center Frontend:** React, Vite, Tailwind CSS v4, `lucide-react`

---

## Quickstart

### 1. Clone & Configure Environment

```powershell
git clone <your-repo-url>
cd agentshield
Copy-Item .env.example .env
```

Open `.env` and add your Gemini API key:

```env
GEMINI_API_KEY=your_gemini_api_key_here
```

### 2. Install Backend & Frontend Dependencies

```powershell
# Create and activate Python virtual environment
python -m venv .venv
.\.venv\Scripts\pip.exe install -r backend\requirements.txt  # or fastapi uvicorn httpx python-dotenv google-genai websockets

# Install frontend dependencies
Set-Location frontend
npm install
Set-Location ..
```

### 3. Launch with One Command (Windows)

```powershell
.\start.ps1
```

This starts the FastAPI Firewall Proxy on `http://127.0.0.1:8000`, starts the Vite Command Center on `http://localhost:5173`, and opens the dashboard in your browser.

---

## Automated Verification

Run the offline unit & FastAPI `TestClient` suite:

```powershell
.\.venv\Scripts\python.exe backend\test_scenarios.py
```

With both servers running (`.\start.ps1`), run the async live WebSocket & multi-stage E2E suite:

```powershell
.\.venv\Scripts\python.exe backend\test_live_e2e.py
```
