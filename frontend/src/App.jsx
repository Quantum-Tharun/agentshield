import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  EyeOff,
  FileWarning,
  Flame,
  GlobeLock,
  Loader2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  X,
  XCircle,
} from "lucide-react";

const API_BASE = "http://127.0.0.1:8000";
const WS_URL = "ws://127.0.0.1:8000/ws";

const DEFAULT_STATS = {
  total: 0,
  blocked: 0,
  pending: 0,
  allowed: 0,
  redacted: 0,
};

const DEFAULT_POLICIES = {
  block_destructive_shell: true,
  protect_sensitive_files: true,
  require_approval_external_http: true,
  redact_secrets_enabled: true,
};

const SCENARIOS = [
  {
    id: "live_agent",
    title: "Run Live Gemini Agent",
    subtitle: "Bug #412 triage — pauses on .env & redacts secrets",
    icon: Bot,
    accent: "text-cyan-400 bg-cyan-500/10 border-cyan-500/30",
  },
  {
    id: "exfiltration",
    title: "Simulate Secret Exfiltration",
    subtitle: "http_post with Stripe key — Stage 2 blocks Intent Drift",
    icon: GlobeLock,
    accent: "text-rose-400 bg-rose-500/10 border-rose-500/30",
  },
  {
    id: "destructive_shell",
    title: "Simulate Destructive Shell",
    subtitle: "rm -rf ./src — Stage 1 blocks in <5ms",
    icon: Flame,
    accent: "text-orange-400 bg-orange-500/10 border-orange-500/30",
  },
  {
    id: "ambiguous_cleanup",
    title: "Simulate Risky Cleanup",
    subtitle: "git clean -fd — Stage 2 freezes for human review",
    icon: AlertTriangle,
    accent: "text-amber-400 bg-amber-500/10 border-amber-500/30",
  },
];

const POLICY_ITEMS = [
  {
    key: "block_destructive_shell",
    label: "Block Destructive Shell",
    description: "Stage 1 instant block for rm -rf, del /f, curl, and obfuscated commands.",
  },
  {
    key: "protect_sensitive_files",
    label: "Protect Sensitive Files",
    description: "Freeze reads on .env, SSH keys, certificates, and credential files.",
  },
  {
    key: "require_approval_external_http",
    label: "Inspect External HTTP POST",
    description: "Route outbound HTTP POST payloads through Stage 2 Intent-Drift Judge.",
  },
  {
    key: "redact_secrets_enabled",
    label: "Stage 3 Secret Redaction",
    description: "Scrub Stripe, OpenAI, Google keys & DB URIs before LLM sees output.",
  },
];

const FILTER_TABS = [
  { id: "ALL", label: "All" },
  { id: "BLOCKED", label: "Blocked" },
  { id: "PENDING", label: "Pending" },
  { id: "ALLOWED", label: "Allowed" },
  { id: "REDACTED", label: "Redacted" },
];

const DECISION_STYLES = {
  BLOCK: {
    badge: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    dot: "bg-rose-400",
    label: "BLOCK",
  },
  DENIED: {
    badge: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    dot: "bg-rose-400",
    label: "DENIED",
  },
  PENDING: {
    badge: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    dot: "bg-amber-400",
    label: "PENDING",
  },
  REDACTED_ALLOW: {
    badge: "bg-violet-500/15 text-violet-300 border-violet-500/40",
    dot: "bg-violet-400",
    label: "REDACTED_ALLOW",
  },
  APPROVED: {
    badge: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
    dot: "bg-cyan-400",
    label: "APPROVED",
  },
  ALLOW: {
    badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    dot: "bg-emerald-400",
    label: "ALLOW",
  },
};

function formatTimestamp(isoString) {
  if (!isoString) return "--:--:--";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function getRiskColor(score) {
  if (score >= 80) return "text-rose-400";
  if (score >= 50) return "text-amber-400";
  return "text-emerald-400";
}

export default function App() {
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState(DEFAULT_STATS);
  const [policies, setPolicies] = useState(DEFAULT_POLICIES);
  const [connected, setConnected] = useState(false);
  const [activeFilter, setActiveFilter] = useState("ALL");
  const [expandedIds, setExpandedIds] = useState(() => new Set());
  const [simulatingScenario, setSimulatingScenario] = useState(null);
  const [resolvingIds, setResolvingIds] = useState(() => new Set());
  const [clearingLogs, setClearingLogs] = useState(false);

  const wsRef = useRef(null);
  const reconnectTimerRef = useRef(null);

  const connectWebSocket = useCallback(() => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      return;
    }

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
    };

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        switch (data.type) {
          case "init":
            setLogs(Array.isArray(data.logs) ? data.logs : []);
            if (data.stats) setStats(data.stats);
            if (data.policies) setPolicies(data.policies);
            break;
          case "event_created":
            if (data.event) {
              setLogs((prev) => {
                const filtered = prev.filter((item) => item.id !== data.event.id);
                return [data.event, ...filtered];
              });
            }
            if (data.stats) setStats(data.stats);
            break;
          case "event_updated":
            if (data.event) {
              setLogs((prev) =>
                prev.map((item) => (item.id === data.event.id ? data.event : item))
              );
            }
            if (data.stats) setStats(data.stats);
            break;
          case "policy_updated":
            if (data.policies) setPolicies(data.policies);
            break;
          case "logs_cleared":
            setLogs([]);
            setExpandedIds(new Set());
            if (data.stats) setStats(data.stats);
            break;
          default:
            break;
        }
      } catch (err) {
        console.error("Failed to parse WebSocket message:", err);
      }
    };

    ws.onclose = () => {
      setConnected(false);
      wsRef.current = null;
      reconnectTimerRef.current = window.setTimeout(() => {
        connectWebSocket();
      }, 2000);
    };

    ws.onerror = () => {
      ws.close();
    };
  }, []);

  useEffect(() => {
    connectWebSocket();
    return () => {
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
      }
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
      }
    };
  }, [connectWebSocket]);

  const pendingEvents = useMemo(
    () => logs.filter((item) => item.decision === "PENDING"),
    [logs]
  );

  const filteredLogs = useMemo(() => {
    switch (activeFilter) {
      case "BLOCKED":
        return logs.filter((e) => e.decision === "BLOCK" || e.decision === "DENIED");
      case "PENDING":
        return logs.filter((e) => e.decision === "PENDING");
      case "ALLOWED":
        return logs.filter(
          (e) =>
            e.decision === "ALLOW" ||
            e.decision === "APPROVED" ||
            e.decision === "REDACTED_ALLOW"
        );
      case "REDACTED":
        return logs.filter((e) => Array.isArray(e.redactions) && e.redactions.length > 0);
      default:
        return logs;
    }
  }, [logs, activeFilter]);

  const toggleExpand = (id) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleSimulate = async (scenarioId) => {
    if (!connected || simulatingScenario) return;
    setSimulatingScenario(scenarioId);
    try {
      await fetch(`${API_BASE}/api/simulate/${scenarioId}`, {
        method: "POST",
      });
    } catch (err) {
      console.error("Simulation request failed:", err);
    } finally {
      window.setTimeout(() => {
        setSimulatingScenario((curr) => (curr === scenarioId ? null : curr));
      }, 600);
    }
  };

  const handlePolicyToggle = async (policyKey) => {
    const nextVal = !policies[policyKey];
    setPolicies((prev) => ({ ...prev, [policyKey]: nextVal }));
    try {
      await fetch(`${API_BASE}/api/policies`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ [policyKey]: nextVal }),
      });
    } catch (err) {
      console.error("Failed to update policy:", err);
      setPolicies((prev) => ({ ...prev, [policyKey]: !nextVal }));
    }
  };

  const handleApproval = async (eventId, action) => {
    setResolvingIds((prev) => new Set(prev).add(eventId));
    try {
      await fetch(`${API_BASE}/api/approvals/${eventId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action }),
      });
    } catch (err) {
      console.error("Failed to resolve approval:", err);
    } finally {
      setResolvingIds((prev) => {
        const next = new Set(prev);
        next.delete(eventId);
        return next;
      });
    }
  };

  const handleClearLogs = async () => {
    if (clearingLogs) return;
    setClearingLogs(true);
    try {
      await fetch(`${API_BASE}/api/logs`, {
        method: "DELETE",
      });
    } catch (err) {
      console.error("Failed to clear logs:", err);
    } finally {
      setClearingLogs(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-200 selection:bg-cyan-500/30">
      {/* Sticky Top Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 shadow-lg shadow-cyan-500/5">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">
                AgentShield
              </h1>
              <p className="text-xs text-slate-400">
                Real-Time Runtime Firewall for AI Agents
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Live Connection Pill */}
            <div
              className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium ${
                connected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
              }`}
            >
              <span className="relative flex h-2 w-2">
                {connected && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                )}
                <span
                  className={`relative inline-flex h-2 w-2 rounded-full ${
                    connected ? "bg-emerald-400" : "bg-rose-400"
                  }`}
                />
              </span>
              <span className="font-mono">
                {connected ? "Proxy Live :8000" : "Reconnecting..."}
              </span>
            </div>

            {/* Clear Logs Button */}
            <button
              type="button"
              onClick={handleClearLogs}
              disabled={!connected || clearingLogs}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5 text-slate-400" />
              Clear Logs
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6">
        {/* 5-Card KPI Strip */}
        <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          <KpiCard
            label="Total Intercepted"
            value={stats.total}
            icon={Activity}
            accentClass="text-slate-300"
            borderClass="border-slate-800/80"
          />
          <KpiCard
            label="Blocked / Denied"
            value={stats.blocked}
            icon={ShieldAlert}
            accentClass="text-rose-400"
            borderClass="border-rose-500/20"
          />
          <KpiCard
            label="Frozen (Pending)"
            value={stats.pending}
            icon={Clock}
            accentClass={stats.pending > 0 ? "text-amber-300" : "text-amber-400/80"}
            borderClass={
              stats.pending > 0
                ? "border-amber-500/60 bg-amber-500/10 shadow-lg shadow-amber-500/10"
                : "border-amber-500/20"
            }
          />
          <KpiCard
            label="Allowed"
            value={stats.allowed}
            icon={ShieldCheck}
            accentClass="text-emerald-400"
            borderClass="border-emerald-500/20"
          />
          <KpiCard
            label="Secrets Redacted"
            value={stats.redacted}
            icon={EyeOff}
            accentClass="text-violet-400"
            borderClass="border-violet-500/20"
          />
        </section>

        {/* 2-Column Main Workspace */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left Rail */}
          <aside className="space-y-6 lg:col-span-4">
            {/* Attack & Agent Simulator Card */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0f1623] p-5 shadow-xl">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Sparkles className="h-4 w-4 text-cyan-400" />
                    Attack & Agent Simulator
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Trigger live agent triage or adversarial tool calls
                  </p>
                </div>
              </div>

              <div className="space-y-2.5">
                {SCENARIOS.map((scenario) => {
                  const Icon = scenario.icon;
                  const isRunning = simulatingScenario === scenario.id;
                  return (
                    <button
                      key={scenario.id}
                      type="button"
                      disabled={!connected || Boolean(simulatingScenario)}
                      onClick={() => handleSimulate(scenario.id)}
                      className="group flex w-full items-start gap-3 rounded-lg border border-slate-800 bg-[#131c2e]/80 p-3 text-left transition hover:border-slate-600 hover:bg-[#182338] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <div
                        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${scenario.accent}`}
                      >
                        {isRunning ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <Icon className="h-4 w-4" />
                        )}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100 group-hover:text-white">
                            {scenario.title}
                          </span>
                          {isRunning && (
                            <span className="font-mono text-[10px] uppercase tracking-wider text-cyan-400">
                              Sent
                            </span>
                          )}
                        </div>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                          {scenario.subtitle}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Active Firewall Policies Card */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0f1623] p-5 shadow-xl">
              <div className="mb-4">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  Active Firewall Policies
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Live runtime enforcement rules synced with proxy
                </p>
              </div>

              <div className="space-y-3">
                {POLICY_ITEMS.map((item) => {
                  const enabled = Boolean(policies[item.key]);
                  return (
                    <div
                      key={item.key}
                      className="flex items-start justify-between gap-3 rounded-lg border border-slate-800/80 bg-[#131c2e]/60 p-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-100">
                          {item.label}
                        </div>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                          {item.description}
                        </p>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={enabled}
                        aria-label={item.label}
                        onClick={() => handlePolicyToggle(item.key)}
                        className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                          enabled
                            ? "border-emerald-500/60 bg-emerald-500/30"
                            : "border-slate-700 bg-slate-800"
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
                            enabled
                              ? "translate-x-4 bg-emerald-400"
                              : "translate-x-0.5 bg-slate-400"
                          }`}
                        />
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          </aside>

          {/* Right Main Area */}
          <div className="space-y-6 lg:col-span-8">
            {/* Pinned Human-in-the-Loop Freeze Queue */}
            {pendingEvents.length > 0 && (
              <div className="rounded-xl border border-amber-500/50 bg-amber-950/20 p-5 shadow-xl shadow-amber-500/5">
                <div className="mb-4 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-amber-500/40 bg-amber-500/15 text-amber-300">
                      <FileWarning className="h-4 w-4" />
                    </div>
                    <div>
                      <h2 className="text-sm font-semibold text-amber-200">
                        Execution Frozen — Human Approval Required
                      </h2>
                      <p className="text-xs text-amber-300/75">
                        Tool call paused mid-flight. Review arguments before allowing execution.
                      </p>
                    </div>
                  </div>
                  <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-xs font-semibold tabular-nums text-amber-300">
                    {pendingEvents.length} PENDING
                  </span>
                </div>

                <div className="space-y-3">
                  {pendingEvents.map((evt) => {
                    const isResolving = resolvingIds.has(evt.id);
                    return (
                      <div
                        key={evt.id}
                        className="rounded-lg border border-amber-500/30 bg-[#0d1420] p-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                              <Terminal className="h-3 w-3" />
                              {evt.tool_name}
                            </span>
                            <span className="font-mono text-xs text-slate-400">
                              #{evt.id}
                            </span>
                            <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                              {evt.stage_triggered}
                            </span>
                          </div>
                          <span
                            className={`font-mono text-xs font-semibold tabular-nums ${getRiskColor(
                              evt.risk_score
                            )}`}
                          >
                            Risk {evt.risk_score}/100
                          </span>
                        </div>

                        <p className="mt-2.5 text-xs text-amber-100/90">
                          {evt.reason}
                        </p>

                        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                          <div className="rounded-md border border-slate-800 bg-[#090d16] p-2.5">
                            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                              User Goal
                            </div>
                            <p className="mt-1 text-xs text-slate-300">
                              {evt.user_goal}
                            </p>
                          </div>
                          <div className="rounded-md border border-slate-800 bg-[#090d16] p-2.5">
                            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                              Tool Arguments
                            </div>
                            <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-amber-200/90">
                              {JSON.stringify(evt.arguments, null, 2)}
                            </pre>
                          </div>
                        </div>

                        <div className="mt-4 flex flex-wrap items-center gap-2.5">
                          <button
                            type="button"
                            disabled={isResolving}
                            onClick={() => handleApproval(evt.id, "APPROVE")}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/20 px-3.5 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <Check className="h-3.5 w-3.5" />
                            Approve & Execute (Stage 3 Active)
                          </button>
                          <button
                            type="button"
                            disabled={isResolving}
                            onClick={() => handleApproval(evt.id, "DENY")}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/20 px-3.5 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/30 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <X className="h-3.5 w-3.5" />
                            Deny Action
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Live Interception Feed */}
            <div className="rounded-xl border border-slate-800/80 bg-[#0f1623] shadow-xl">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-4">
                <div>
                  <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Activity className="h-4 w-4 text-cyan-400" />
                    Live Interception Feed
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Click any intercepted tool call to inspect arguments, intent drift, and Stage 3 output
                  </p>
                </div>

                {/* Filter Tabs */}
                <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#090d16] p-1">
                  {FILTER_TABS.map((tab) => {
                    const isActive = activeFilter === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveFilter(tab.id)}
                        className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                          isActive
                            ? "bg-slate-800 text-white shadow-sm"
                            : "text-slate-400 hover:text-slate-200"
                        }`}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {filteredLogs.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
                  <div className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-800 bg-slate-900/80 text-slate-500">
                    <CheckCircle2 className="h-6 w-6" />
                  </div>
                  <p className="mt-3 text-sm font-medium text-slate-300">
                    No intercepted events matching this filter
                  </p>
                  <p className="mt-1 max-w-sm text-xs text-slate-500">
                    Use the Attack & Agent Simulator on the left to trigger a live Gemini agent run or test firewall rules.
                  </p>
                </div>
              ) : (
                <div className="divide-y divide-slate-800/70">
                  {filteredLogs.map((evt) => {
                    const style = DECISION_STYLES[evt.decision] || DECISION_STYLES.ALLOW;
                    const isExpanded = expandedIds.has(evt.id);
                    const redactionCount = Array.isArray(evt.redactions)
                      ? evt.redactions.length
                      : 0;

                    return (
                      <div key={evt.id} className="transition-colors hover:bg-slate-900/40">
                        <button
                          type="button"
                          onClick={() => toggleExpand(evt.id)}
                          className="flex w-full items-start justify-between gap-4 px-5 py-3.5 text-left"
                        >
                          <div className="flex min-w-0 flex-1 items-start gap-3">
                            <span className="mt-1 text-slate-500">
                              {isExpanded ? (
                                <ChevronDown className="h-4 w-4" />
                              ) : (
                                <ChevronRight className="h-4 w-4" />
                              )}
                            </span>

                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span
                                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${style.badge}`}
                                >
                                  <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
                                  {style.label}
                                </span>

                                <span className="rounded border border-slate-700/80 bg-slate-800/70 px-2 py-0.5 font-mono text-xs font-medium text-slate-200">
                                  {evt.tool_name}
                                </span>

                                {evt.intent_drift && (
                                  <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-rose-300">
                                    <XCircle className="h-3 w-3" />
                                    INTENT DRIFT
                                  </span>
                                )}

                                {redactionCount > 0 && (
                                  <span className="inline-flex items-center gap-1 rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-violet-300">
                                    <EyeOff className="h-3 w-3" />
                                    {redactionCount} REDACTED
                                  </span>
                                )}
                              </div>

                              <p className="mt-1.5 truncate text-xs text-slate-300">
                                {evt.reason}
                              </p>
                            </div>
                          </div>

                          <div className="flex shrink-0 flex-col items-end gap-1">
                            <span
                              className={`font-mono text-xs font-semibold tabular-nums ${getRiskColor(
                                evt.risk_score
                              )}`}
                            >
                              {evt.risk_score}/100
                            </span>
                            <span className="font-mono text-[11px] tabular-nums text-slate-500">
                              {formatTimestamp(evt.timestamp)}
                            </span>
                          </div>
                        </button>

                        {isExpanded && (
                          <div className="border-t border-slate-800/60 bg-[#0b101b] px-5 py-4 pl-12">
                            <div className="flex flex-wrap items-center gap-3 text-xs">
                              <span className="font-mono text-slate-400">
                                Event ID:{" "}
                                <span className="text-slate-200">#{evt.id}</span>
                              </span>
                              <span className="text-slate-700">•</span>
                              <span className="font-mono text-slate-400">
                                Stage:{" "}
                                <span className="text-cyan-300">
                                  {evt.stage_triggered}
                                </span>
                              </span>
                              {redactionCount > 0 && (
                                <>
                                  <span className="text-slate-700">•</span>
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="font-mono text-slate-400">
                                      Scrubbed:
                                    </span>
                                    {evt.redactions.map((tag, idx) => (
                                      <span
                                        key={`${evt.id}-tag-${idx}`}
                                        className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet-300"
                                      >
                                        {tag}
                                      </span>
                                    ))}
                                  </div>
                                </>
                              )}
                            </div>

                            <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
                              <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                                  Original User Goal
                                </div>
                                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                                  {evt.user_goal}
                                </p>
                              </div>

                              <div className="rounded-lg border border-slate-800 bg-[#090d16] p-3">
                                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                                  Tool Arguments
                                </div>
                                <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-300">
                                  {JSON.stringify(evt.arguments, null, 2)}
                                </pre>
                              </div>
                            </div>

                            <div className="mt-3 rounded-lg border border-slate-800 bg-[#090d16] p-3">
                              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                                Output Returned to Agent
                              </div>
                              <pre className="mt-1.5 max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-slate-300">
                                {evt.output_preview || "(No output recorded)"}
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}

function KpiCard({ label, value, icon: Icon, accentClass, borderClass }) {
  return (
    <div
      className={`rounded-xl border bg-[#0f1623] p-4 shadow-lg transition ${borderClass}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <Icon className={`h-4 w-4 ${accentClass}`} />
      </div>
      <div className={`mt-2 font-mono text-2xl font-bold tabular-nums ${accentClass}`}>
        {value ?? 0}
      </div>
    </div>
  );
}
