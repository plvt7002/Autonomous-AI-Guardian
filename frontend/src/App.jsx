import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  BarChart3,
  Clock,
  Command,
  Database,
  Home,
  Loader2,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  checkHealth,
  decidePlaybookAction,
  fetchAttackGraph,
  fetchBenchmarks,
  fetchMetrics,
  ingestPreset,
  ingestUpload,
  loadDemoSnapshot,
} from "./api.js";
import AttackGraphPanel from "./components/AttackGraphPanel.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import MetricsTab from "./components/MetricsTab.jsx";
import OverviewScreen from "./components/OverviewScreen.jsx";
import SoarPlaybookPanel from "./components/SoarPlaybookPanel.jsx";
import TimelineSummaryPanel from "./components/TimelineSummaryPanel.jsx";
import TraceLogo from "./components/TraceLogo.jsx";

const PRESETS = [
  { id: "mordor_real", label: "OTRF Mordor (Real)" },
  { id: "mordor_apt", label: "APT Replay (Simulated)" },
  { id: "cicids2017", label: "CIC-IDS2017 (IP-less CSV)" },
  { id: "unsw_nb15", label: "UNSW-NB15 (IP-less CSV)" },
];

const PRESET_IDS = new Set(PRESETS.map((p) => p.id));
const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function resolveDatasetKey(graphData) {
  const key = graphData?.dataset_key;
  if (key && (PRESET_IDS.has(key) || key === "upload")) return key;
  const label = String(graphData?.dataset_label || "").toLowerCase();
  if (label.includes("cic-ids") || label.includes("cicids")) return "cicids2017";
  if (label.includes("unsw")) return "unsw_nb15";
  if (label.includes("mordor")) return "mordor_real";
  if (label.includes("apt replay") || label.includes("multistage")) return "mordor_apt";
  if (label.startsWith("upload:")) return "upload";
  return "mordor_real";
}

function fmtMs(val) {
  if (val == null || Number.isNaN(Number(val))) return "0";
  return Number(val).toLocaleString(undefined, { maximumFractionDigits: 3 });
}

function deriveDatasetBadge(graphData) {
  const activeKey = resolveDatasetKey(graphData);
  const isIpless =
    graphData?.preset_category === "netflow_benchmark_ipless" ||
    activeKey === "cicids2017" ||
    activeKey === "unsw_nb15";
  if (isIpless) {
    return {
      label: "IP-LESS BENCHMARK",
      className: "border-white/[0.1] bg-white/[0.04] text-[#C5CBD6]",
      isIpless: true,
    };
  }
  if (graphData?.dataset_provenance === "simulated") {
    return {
      label: "SIMULATED",
      className: "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]",
      isIpless: false,
    };
  }
  if (graphData?.dataset_provenance === "upload") {
    return {
      label: "CUSTOM UPLOAD",
      className: "border-white/[0.1] bg-white/[0.04] text-[#C5CBD6]",
      isIpless: false,
    };
  }
  return {
    label: "REAL DATASET",
    className: "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]",
    isIpless: false,
  };
}

function deriveVerdict(graphData, isIpless) {
  const nodes = graphData?.nodes || [];
  if (!nodes.length) {
    return { text: "Standby — No active incident", dot: "bg-[#525866]" };
  }
  if (isIpless) {
    return {
      text: `${nodes.length.toLocaleString()} unlinked NetFlow clusters`,
      dot: "bg-[#9BA3B0]",
    };
  }
  let top = "LOW";
  for (const n of nodes) {
    const s = String(n.data?.severity || "LOW").toUpperCase();
    if ((SEVERITY_RANK[s] || 0) > (SEVERITY_RANK[top] || 0)) top = s;
  }
  if (top === "CRITICAL") {
    return { text: "Active Intrusion · Critical", dot: "bg-[#EF4444]" };
  }
  if (top === "HIGH") {
    return { text: "Elevated Threat · High", dot: "bg-[#F59E0B]" };
  }
  return { text: `Monitoring · ${top}`, dot: "bg-[#10B981]" };
}

export default function App() {
  // Default initial route to Overview product entry screen
  const [activeView, setActiveView] = useState("overview"); // "overview" | "workbench" | "timeline" | "soar" | "metrics"
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [preset, setPreset] = useState("mordor_real");
  const [backendOnline, setBackendOnline] = useState(null);
  const [usingSnapshot, setUsingSnapshot] = useState(false);
  const [snapshotCache, setSnapshotCache] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [toast, setToast] = useState(null);

  const [graphData, setGraphData] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [benchmarks, setBenchmarks] = useState([]);
  const [benchmarksLoading, setBenchmarksLoading] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [playTrigger, setPlayTrigger] = useState(0);
  const [focusRequest, setFocusRequest] = useState(null);

  const fileInputRef = useRef(null);

  function showToast(msg) {
    setToast(msg);
    setTimeout(() => setToast(null), 3200);
  }

  async function refreshAll() {
    const [g, m] = await Promise.all([fetchAttackGraph(), fetchMetrics()]);
    setGraphData(g);
    setMetrics(m);
    setPreset(resolveDatasetKey(g));
    return { g, m };
  }

  async function loadBenchmarksIfNeeded() {
    if (benchmarks.length > 0 || benchmarksLoading) return;
    setBenchmarksLoading(true);
    try {
      const res = await fetchBenchmarks();
      setBenchmarks(res.benchmarks || []);
    } catch {
      // ignore quietly
    } finally {
      setBenchmarksLoading(false);
    }
  }

  async function loadSnapshotFallback(preferredKey = "mordor_real") {
    const snap = snapshotCache || (await loadDemoSnapshot());
    setSnapshotCache(snap);
    const key = snap.presets?.[preferredKey]
      ? preferredKey
      : snap.default_preset || "mordor_real";
    const entry = snap.presets?.[key];
    if (entry) {
      setGraphData(entry.graph);
      setMetrics(entry.metrics);
      setPreset(key);
    }
    if (Array.isArray(snap.benchmarks) && snap.benchmarks.length > 0) {
      setBenchmarks(snap.benchmarks);
    }
    setUsingSnapshot(true);
    setBackendOnline(false);
    setError(null);
    return key;
  }

  // Initial load with offline snapshot fallback
  useEffect(() => {
    (async () => {
      setLoading(true);
      try {
        await checkHealth({ timeoutMs: 3500 });
        setBackendOnline(true);
        setUsingSnapshot(false);
        await ingestPreset("mordor_real", { timeoutMs: 8000 });
        await refreshAll();
      } catch {
        try {
          await loadSnapshotFallback("mordor_real");
        } catch (snapErr) {
          setBackendOnline(false);
          setError(`Backend unreachable and snapshot failed to load: ${snapErr.message}`);
        }
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  // Load live benchmarks lazily when opening Benchmarks view online
  useEffect(() => {
    if (activeView === "metrics" && backendOnline && !usingSnapshot) {
      loadBenchmarksIfNeeded();
    }
  }, [activeView, backendOnline, usingSnapshot]);

  // Global ⌘K / Ctrl+K shortcut
  useEffect(() => {
    function onKeyDown(e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  async function runPreset(targetPreset, { openWorkbench = false } = {}) {
    const chosen = PRESET_IDS.has(targetPreset) ? targetPreset : "mordor_real";
    if (openWorkbench) setActiveView("workbench");
    setLoading(true);
    setError(null);
    setSelectedNodeId(null);
    try {
      const res = await ingestPreset(chosen);
      await refreshAll();
      setBackendOnline(true);
      setUsingSnapshot(false);
      showToast(
        `Loaded ${chosen}: ${res.events_ingested.toLocaleString()} events · ${res.graph_stats.node_count.toLocaleString()} nodes (${fmtMs(res.total_runtime_ms)} ms)`
      );
    } catch (err) {
      if (snapshotCache?.presets?.[chosen] || chosen === "mordor_real" || chosen === "mordor_apt") {
        try {
          const loadedKey = await loadSnapshotFallback(chosen);
          showToast(`Cached snapshot loaded for ${loadedKey}`);
          return;
        } catch {
          // fall through
        }
      }
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleFileUpload(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    setActiveView("workbench");
    setLoading(true);
    setError(null);
    setSelectedNodeId(null);
    try {
      const content = await file.text();
      const res = await ingestUpload({ filename: file.name, content, parser: "auto" });
      await refreshAll();
      setBackendOnline(true);
      setUsingSnapshot(false);
      showToast(
        `Uploaded ${file.name} (${res.parser_used}): ${res.events_ingested.toLocaleString()} events`
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
      event.target.value = "";
    }
  }

  async function handlePlaybookDecision({ actionId, decision }) {
    setError(null);
    if (usingSnapshot) {
      // Optimistically update local snapshot view when API is waking
      setGraphData((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          playbook_actions: (prev.playbook_actions || []).map((a) =>
            a.action_id === actionId
              ? {
                  ...a,
                  status: decision === "approve" ? "SUCCESS" : "REJECTED",
                  approved_by: "soc_analyst (cached preview)",
                  result:
                    decision === "approve"
                      ? "Simulated in cached snapshot (API waking)"
                      : "Rejected in cached snapshot (API waking)",
                }
              : a
          ),
        };
      });
      showToast(
        decision === "approve"
          ? `Approved ${actionId} in cached preview`
          : `Rejected ${actionId} in cached preview`
      );
      return;
    }

    try {
      await decidePlaybookAction({ actionId, decision });
      await refreshAll();
      showToast(
        decision === "approve"
          ? `Approved & executed ${actionId}`
          : `Rejected ${actionId}`
      );
    } catch (err) {
      setError(err.message);
    }
  }

  const pendingCount = useMemo(
    () => (graphData?.playbook_actions || []).filter((a) => a.status === "PENDING_APPROVAL").length,
    [graphData]
  );
  const datasetBadge = useMemo(() => deriveDatasetBadge(graphData), [graphData]);
  const verdict = useMemo(
    () => deriveVerdict(graphData, datasetBadge.isIpless),
    [graphData, datasetBadge.isIpless]
  );
  const rc = graphData?.root_cause_summary;

  const navItems = [
    { id: "overview", label: "Overview", icon: Home },
    { id: "workbench", label: "Attack Graph", icon: Network },
    { id: "timeline", label: "Timeline & Report", icon: Clock },
    { id: "soar", label: "Containment Queue", icon: ShieldCheck, badge: pendingCount },
    { id: "metrics", label: "Benchmarks", icon: BarChart3 },
  ];

  const hiddenUploadInput = (
    <input
      ref={fileInputRef}
      type="file"
      accept=".csv,.json,.jsonl,.ndjson"
      onChange={handleFileUpload}
      className="hidden"
    />
  );

  // Overview Screen (Default Initial Route)
  if (activeView === "overview") {
    return (
      <>
        {hiddenUploadInput}
        <OverviewScreen
          backendOnline={backendOnline}
          usingSnapshot={usingSnapshot}
          loading={loading}
          onOpenWorkbench={() => setActiveView("workbench")}
          onOpenBenchmarks={() => setActiveView("metrics")}
          onLaunchPreset={(id) => runPreset(id, { openWorkbench: true })}
          onTriggerUpload={() => fileInputRef.current?.click()}
        />
        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          nodes={graphData?.nodes || []}
          presets={PRESETS}
          activePreset={preset}
          onNavigate={setActiveView}
          onSelectPreset={(id) => runPreset(id, { openWorkbench: true })}
          onSelectNode={(nodeId) => {
            setActiveView("workbench");
            setSelectedNodeId(nodeId);
            setFocusRequest({ nodeId, nonce: Date.now() });
          }}
          onPlayKillChain={() => {
            setActiveView("workbench");
            setPlayTrigger(Date.now());
          }}
          onTriggerUpload={() => fileInputRef.current?.click()}
        />
      </>
    );
  }

  // Persistent Left-Rail SaaS Shell
  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#090A0C] text-[#E6E8EC]">
      {hiddenUploadInput}

      {/* Left Sidebar Rail (220px collapsible, compact so API Online never clips on 1280×800) */}
      <aside
        className={`flex h-screen shrink-0 flex-col overflow-hidden border-r border-white/[0.08] bg-[#0F1115] transition-all duration-150 ${
          sidebarCollapsed ? "w-[56px]" : "w-[220px]"
        }`}
      >
        {/* Brand Header */}
        <div className="flex h-11 shrink-0 items-center justify-between border-b border-white/[0.08] px-3">
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => setActiveView("overview")}
              className="flex items-center gap-2 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] rounded"
            >
              <TraceLogo className="h-5 w-5" />
              <span className="text-[13px] font-semibold tracking-tight text-white">TRACE</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setSidebarCollapsed((v) => !v)}
            className="rounded p-1 text-[#6B7280] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="min-h-0 flex-1 space-y-0.5 overflow-y-auto p-2">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveView(item.id)}
                title={sidebarCollapsed ? item.label : undefined}
                className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-[12.5px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                  active
                    ? "bg-[#6366F1]/15 text-white"
                    : "text-[#9BA3B0] hover:bg-[#1E222B] hover:text-white"
                }`}
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      active ? "text-[#A5B4FC]" : "text-[#6B7280]"
                    }`}
                  />
                  {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                </span>
                {!sidebarCollapsed && item.badge != null && (
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[9.5px] font-medium ${
                      item.badge > 0
                        ? "bg-[#F59E0B]/15 text-[#FCD34D] border border-[#F59E0B]/25"
                        : "bg-white/[0.04] text-[#6B7280]"
                    }`}
                  >
                    {item.badge.toLocaleString()}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer: Dataset Switcher, Upload, Status, ⌘K */}
        <div className="shrink-0 space-y-1.5 border-t border-white/[0.08] px-2.5 py-2">
          {!sidebarCollapsed ? (
            <>
              <div>
                <label className="mb-1 flex items-center gap-1 text-[9.5px] font-medium uppercase tracking-wider text-[#6B7280]">
                  <Database className="h-3 w-3" />
                  Dataset
                </label>
                <select
                  value={preset}
                  disabled={loading}
                  onChange={(e) => runPreset(e.target.value)}
                  className="w-full rounded-md border border-white/[0.08] bg-[#161920] px-2 py-1.5 text-[11.5px] font-medium text-[#E6E8EC] focus:border-[#6366F1]/60 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-60"
                >
                  {PRESETS.map((p) => (
                    <option key={p.id} value={p.id} className="bg-[#161920] text-[#E6E8EC]">
                      {p.label}
                    </option>
                  ))}
                  {preset === "upload" && (
                    <option value="upload" disabled className="bg-[#161920] text-[#9BA3B0]">
                      {graphData?.dataset_label || "Custom Upload"}
                    </option>
                  )}
                </select>
              </div>

              <button
                type="button"
                disabled={loading}
                onClick={() => fileInputRef.current?.click()}
                className="flex w-full items-center justify-center gap-1.5 rounded-md border border-white/[0.08] bg-[#161920] px-2.5 py-1.5 text-[11.5px] font-medium text-[#C5CBD6] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-50"
              >
                <Upload className="h-3.5 w-3.5 text-[#8B93A1]" />
                Upload JSON/CSV
              </button>

              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="flex w-full items-center justify-between rounded-md border border-white/[0.08] bg-[#090A0C] px-2.5 py-1.5 text-[11.5px] text-[#8B93A1] transition-colors duration-150 hover:border-white/[0.16] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              >
                <span className="flex items-center gap-1.5">
                  <Command className="h-3 w-3" />
                  Command
                </span>
                <kbd className="font-mono text-[10px] text-[#6B7280]">⌘K</kbd>
              </button>

              <div className="flex items-center gap-1.5 px-1 pt-0.5 font-mono text-[10px] text-[#6B7280]">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    backendOnline === true
                      ? "bg-[#10B981]"
                      : usingSnapshot
                      ? "bg-[#F59E0B]"
                      : "bg-[#EF4444]"
                  }`}
                />
                <span className="truncate">
                  {backendOnline === true
                    ? "API Online"
                    : usingSnapshot
                    ? "Cached Snapshot"
                    : "API Offline"}
                </span>
              </div>
            </>
          ) : (
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="flex w-full items-center justify-center rounded-md border border-white/[0.08] bg-[#161920] p-2 text-[#8B93A1] hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              title="Command Palette (⌘K)"
              aria-label="Command Palette"
            >
              <Command className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Compact Single-Row Top Verdict Strip (min-w-0 prevents right button clipping) */}
        <header className="flex h-11 shrink-0 items-center justify-between gap-2 overflow-hidden border-b border-white/[0.08] bg-[#0F1115]/90 px-4">
          <div className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
            <span
              className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[9.5px] font-medium uppercase tracking-wide ${datasetBadge.className}`}
            >
              {datasetBadge.label}
            </span>

            <span className="flex shrink-0 items-center gap-1.5 text-[12px] font-medium text-white">
              <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${verdict.dot}`} />
              <span>{verdict.text}</span>
            </span>

            {!datasetBadge.isIpless && (rc?.patient_zero_host || rc?.initial_attacker_ip) && (
              <span className="hidden min-w-0 truncate border-l border-white/[0.08] pl-2.5 font-mono text-[10.5px] text-[#8B93A1] lg:inline">
                {rc?.patient_zero_host && (
                  <>
                    PZ: <span className="text-[#E6E8EC]">{rc.patient_zero_host}</span>
                  </>
                )}
                {rc?.patient_zero_host && rc?.initial_attacker_ip && (
                  <span className="mx-1.5 text-white/15">·</span>
                )}
                {rc?.initial_attacker_ip && (
                  <>
                    Src: <span className="text-[#FCA5A5]">{rc.initial_attacker_ip}</span>
                  </>
                )}
              </span>
            )}

            {usingSnapshot && (
              <span className="hidden shrink-0 items-center gap-1.5 rounded-full border border-[#F59E0B]/25 bg-[#F59E0B]/10 px-2 py-0.5 font-mono text-[9.5px] font-medium text-[#FCD34D] xl:inline-flex">
                <span className="h-1.5 w-1.5 rounded-full bg-[#F59E0B]" />
                Cached Snapshot · API Waking
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {loading && (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[#6366F1]" />
            )}

            {datasetBadge.isIpless ? (
              <span className="rounded-md border border-white/[0.08] bg-[#161920] px-2.5 py-1 font-mono text-[10px] text-[#9BA3B0]">
                Benchmark Mode · No Pivot Entities
              </span>
            ) : (
              <button
                type="button"
                onClick={() => setActiveView("soar")}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11.5px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                  pendingCount > 0
                    ? "border-[#F59E0B]/30 bg-[#F59E0B]/10 text-[#FCD34D] hover:bg-[#F59E0B]/20"
                    : "border-white/[0.08] bg-[#161920] text-[#C5CBD6] hover:bg-[#1E222B] hover:text-white"
                }`}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Review Containment ({pendingCount.toLocaleString()})
              </button>
            )}
          </div>
        </header>

        {/* Inline Error / Toast Strip */}
        {error && (
          <div className="flex shrink-0 items-center gap-2 border-b border-[#EF4444]/25 bg-[#EF4444]/10 px-4 py-2 text-[12px] text-[#FCA5A5]">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">{error}</span>
          </div>
        )}

        {toast && !error && (
          <div className="flex shrink-0 items-center justify-between border-b border-[#10B981]/25 bg-[#10B981]/10 px-4 py-1.5 font-mono text-[11px] text-[#6EE7B7]">
            <span>{toast}</span>
          </div>
        )}

        {/* Active Workspace View */}
        {activeView === "workbench" && (
          <AttackGraphPanel
            graphData={graphData}
            metrics={metrics}
            selectedNodeId={selectedNodeId}
            onSelectNode={setSelectedNodeId}
            playbookActions={graphData?.playbook_actions || []}
            onDecidePlaybook={handlePlaybookDecision}
            playTrigger={playTrigger}
            focusRequest={focusRequest}
          />
        )}

        {activeView === "timeline" && (
          <TimelineSummaryPanel
            graphData={graphData}
            selectedNodeId={selectedNodeId}
            onSelectNode={setSelectedNodeId}
            onJumpToGraph={(nodeId) => {
              setActiveView("workbench");
              if (nodeId) {
                setSelectedNodeId(nodeId);
                setFocusRequest({ nodeId, nonce: Date.now() });
              }
            }}
          />
        )}

        {activeView === "soar" && (
          <SoarPlaybookPanel
            actions={graphData?.playbook_actions || []}
            onDecide={handlePlaybookDecision}
          />
        )}

        {activeView === "metrics" && (
          <MetricsTab
            metrics={metrics}
            benchmarks={benchmarks}
            benchmarksLoading={benchmarksLoading}
          />
        )}
      </div>

      {/* ⌘K Command Palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        nodes={graphData?.nodes || []}
        presets={PRESETS}
        activePreset={preset}
        onNavigate={setActiveView}
        onSelectPreset={(id) => runPreset(id, { openWorkbench: true })}
        onSelectNode={(nodeId) => {
          setActiveView("workbench");
          setSelectedNodeId(nodeId);
          setFocusRequest({ nodeId, nonce: Date.now() });
        }}
        onPlayKillChain={() => {
          setActiveView("workbench");
          setPlayTrigger(Date.now());
        }}
        onTriggerUpload={() => fileInputRef.current?.click()}
      />
    </div>
  );
}
