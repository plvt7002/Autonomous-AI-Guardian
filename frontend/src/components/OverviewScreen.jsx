import React from "react";
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Database,
  Globe,
  KeyRound,
  ShieldAlert,
  Terminal,
  Upload,
} from "lucide-react";
import TraceLogo from "./TraceLogo.jsx";

const SOURCES = [
  { label: "Firewall", sub: "NetFlow / Perimeter", icon: ShieldAlert },
  { label: "Auth", sub: "Kerberos / Logons", icon: KeyRound },
  { label: "DNS", sub: "Beacons / Queries", icon: Globe },
  { label: "Endpoint", sub: "Sysmon / Processes", icon: Terminal },
];

const PIPELINE_METRICS = [
  { value: "190.8x", label: "Peak Compression" },
  { value: "2.1 ms", label: "Mordor Core (CLI Bench)" },
  { value: "0", label: "Fabricated Edges" },
  { value: "SQLite", label: "Backed SOAR" },
];

const LAUNCHER_CARDS = [
  {
    id: "mordor_real",
    title: "OTRF Mordor",
    tag: "Real",
    tagClass: "bg-[#10B981]/10 text-[#6EE7B7] border-[#10B981]/25",
    description:
      "Windows Sysmon & Security JSON capture with real host, account, and IP telemetry for causal DAG reconstruction.",
    stats: "506 events → 32 nodes · 53 edges",
    mode: "Full Attack-Path + SOAR",
  },
  {
    id: "mordor_apt",
    title: "Multi-Source APT",
    tag: "Simulated",
    tagClass: "bg-[#F59E0B]/10 text-[#FCD34D] border-[#F59E0B]/25",
    description:
      "7-stage intrusion burst mixed with background noise to validate end-to-end correlation, narrative, and containment.",
    stats: "5,395 events → 88 nodes · 156 edges",
    mode: "Full Attack-Path + SOAR",
  },
  {
    id: "cicids2017",
    title: "CIC-IDS2017",
    tag: "NetFlow Benchmark",
    tagClass: "bg-white/[0.05] text-[#C5CBD6] border-white/[0.1]",
    description:
      "Balanced slice across 7 official capture CSVs. IP-less export evaluates clustering & rule-aligned MITRE agreement.",
    stats: "3,713 events → 14 clusters · 0 edges",
    mode: "IP-less CSV · No fabricated links",
  },
  {
    id: "unsw_nb15",
    title: "UNSW-NB15",
    tag: "NetFlow Benchmark",
    tagClass: "bg-white/[0.05] text-[#C5CBD6] border-white/[0.1]",
    description:
      "Official UNSW testing-set CSV split. Measures alert storm compression and MITRE tactic coverage without IP columns.",
    stats: "3,244 events → 14 clusters · 0 edges",
    mode: "IP-less CSV · No fabricated links",
  },
];

export default function OverviewScreen({
  backendOnline,
  usingSnapshot,
  loading,
  onOpenWorkbench,
  onOpenBenchmarks,
  onLaunchPreset,
  onTriggerUpload,
}) {
  return (
    <div className="min-h-screen bg-[#090A0C] text-[#E6E8EC]">
      {/* Slim Sticky Header */}
      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#090A0C]/90 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-[1200px] items-center justify-between px-6">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2.5">
              <TraceLogo className="h-6 w-6" />
              <span className="text-[13px] font-semibold tracking-tight text-white">TRACE</span>
            </div>

            <nav className="hidden items-center gap-1 sm:flex">
              <button
                type="button"
                className="rounded-md bg-white/[0.06] px-3 py-1.5 text-[12.5px] font-medium text-white transition-colors duration-150"
              >
                Overview
              </button>
              <button
                type="button"
                onClick={onOpenWorkbench}
                className="rounded-md px-3 py-1.5 text-[12.5px] font-medium text-[#9BA3B0] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              >
                Workbench
              </button>
              <button
                type="button"
                onClick={onOpenBenchmarks}
                className="rounded-md px-3 py-1.5 text-[12.5px] font-medium text-[#9BA3B0] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              >
                Benchmarks
              </button>
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {usingSnapshot ? (
              <span className="hidden items-center gap-1.5 rounded-full border border-[#F59E0B]/25 bg-[#F59E0B]/10 px-2.5 py-1 font-mono text-[10px] font-medium text-[#FCD34D] md:inline-flex">
                <span className="h-1.5 w-1.5 rounded-full bg-[#F59E0B]" />
                Cached Snapshot · API Waking
              </span>
            ) : (
              <span className="hidden items-center gap-1.5 font-mono text-[10.5px] text-[#8B93A1] md:inline-flex">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    backendOnline === true
                      ? "bg-[#10B981]"
                      : backendOnline === false
                      ? "bg-[#F59E0B]"
                      : "bg-[#525866]"
                  }`}
                />
                {backendOnline === true
                  ? "Engine Online"
                  : backendOnline === false
                  ? "Snapshot Mode"
                  : "Connecting"}
              </span>
            )}

            <button
              type="button"
              onClick={onOpenWorkbench}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#6366F1] px-3.5 py-1.5 text-[12.5px] font-medium text-white transition-colors duration-150 hover:bg-[#5558E6] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#6366F1]/70 focus-visible:ring-offset-2 focus-visible:ring-offset-[#090A0C]"
            >
              Open Workbench
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      {/* Hero Section — tightened to fit headline, pipeline, and metrics above 1440×900 fold */}
      <main className="mx-auto max-w-[1200px] px-6 pb-12 pt-8 md:pt-10">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-3.5 inline-flex items-center gap-2 rounded-full border border-white/[0.08] bg-[#161920] px-3 py-1 font-mono text-[10px] text-[#9BA3B0]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#6366F1]" />
            Telemetry Reconstruction &amp; Autonomous Correlation Engine
          </div>

          <h1 className="text-balance text-3xl font-semibold tracking-tight text-white sm:text-[38px] sm:leading-[1.1]">
            Turn Alert Storms Into Proven Attack Paths.
          </h1>

          <p className="mx-auto mt-3 max-w-xl text-[14px] leading-relaxed text-[#9BA3B0]">
            TRACE collapses noisy firewall, auth, DNS, and endpoint telemetry into deterministic MITRE kill-chain DAGs with analyst-approved containment.
          </p>
        </div>

        {/* Minimal SVG/HTML Pipeline Visual + Real Benchmark Metrics */}
        <div className="mt-7 rounded-xl border border-white/[0.08] bg-[#0F1115] p-5 md:p-6">
          <div className="grid grid-cols-1 items-center gap-4 lg:grid-cols-[1.55fr_40px_1fr_40px_1.05fr]">
            {/* 4 Telemetry Sources */}
            <div className="grid grid-cols-2 gap-2">
              {SOURCES.map((src) => {
                const Icon = src.icon;
                return (
                  <div
                    key={src.label}
                    className="flex items-center gap-2.5 rounded-lg border border-white/[0.08] bg-[#161920] px-3 py-2.5"
                  >
                    <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-white/[0.06] bg-[#0F1115] text-[#9BA3B0]">
                      <Icon className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-[12px] font-medium text-[#E6E8EC]">{src.label}</div>
                      <div className="whitespace-nowrap text-[10.5px] text-[#8B93A1]">{src.sub}</div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Connector SVG */}
            <div className="hidden items-center justify-center lg:flex">
              <svg viewBox="0 0 40 24" className="h-6 w-10 text-white/20" fill="none">
                <path d="M2 12H35" stroke="currentColor" strokeWidth="1.2" strokeDasharray="3 3" />
                <path d="M30 7L36 12L30 17" stroke="#6366F1" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>

            {/* Correlation Engine Node */}
            <div className="rounded-lg border border-[#6366F1]/35 bg-[#161920] px-4 py-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[9.5px] font-medium uppercase tracking-wider text-[#A5B4FC]">
                  Causal DAG Engine
                </span>
                <Database className="h-3.5 w-3.5 text-[#6366F1]" />
              </div>
              <div className="mt-1 text-[13px] font-medium text-white">
                Entity-Aware Correlation
              </div>
              <div className="mt-1 font-mono text-[10px] text-[#8B93A1]">
                IP · Host · User · Process pivots
              </div>
            </div>

            {/* Connector SVG */}
            <div className="hidden items-center justify-center lg:flex">
              <svg viewBox="0 0 40 24" className="h-6 w-10 text-white/20" fill="none">
                <path d="M2 12H35" stroke="currentColor" strokeWidth="1.2" strokeDasharray="3 3" />
                <path d="M30 7L36 12L30 17" stroke="#10B981" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>

            {/* Kill Chain & Containment Output */}
            <div className="rounded-lg border border-white/[0.08] bg-[#161920] px-4 py-3">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[9.5px] font-medium uppercase tracking-wider text-[#6EE7B7]">
                  Proven Chain + SOAR
                </span>
                <CheckCircle2 className="h-3.5 w-3.5 text-[#10B981]" />
              </div>
              <div className="mt-2 flex items-center gap-1 font-mono text-[9.5px] text-[#C5CBD6]">
                {["S1", "S2", "S3", "S4", "S5", "S6", "S7"].map((st, idx) => (
                  <span
                    key={st}
                    className={`rounded border px-1.5 py-0.5 ${
                      idx >= 4
                        ? "border-[#EF4444]/30 bg-[#EF4444]/10 text-[#FCA5A5]"
                        : idx >= 2
                        ? "border-[#F59E0B]/30 bg-[#F59E0B]/10 text-[#FCD34D]"
                        : "border-white/[0.08] bg-white/[0.04] text-[#9BA3B0]"
                    }`}
                  >
                    {st}
                  </span>
                ))}
              </div>
              <div className="mt-1.5 font-mono text-[10px] text-[#8B93A1]">
                Human-in-the-loop containment
              </div>
            </div>
          </div>

          {/* 4 Verified Metrics Row */}
          <div className="mt-5 grid grid-cols-2 gap-4 border-t border-white/[0.08] pt-4 sm:grid-cols-4">
            {PIPELINE_METRICS.map((m) => (
              <div key={m.label}>
                <div className="font-mono text-[18px] font-semibold tracking-tight text-white">
                  {m.value}
                </div>
                <div className="mt-0.5 text-[11px] text-[#8B93A1]">{m.label}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Investigation Launcher Cards */}
        <section className="mt-7">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-[14px] font-semibold text-white">
                Interactive Investigation Launchers
              </h2>
              <p className="mt-0.5 text-[12.5px] text-[#8B93A1]">
                Select a dataset to open directly inside the 3-pane Investigation Workbench.
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenBenchmarks}
              className="hidden items-center gap-1 text-[12px] font-medium text-[#9BA3B0] transition-colors duration-150 hover:text-white sm:inline-flex"
            >
              Compare Benchmarks
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-5">
            {LAUNCHER_CARDS.map((card) => (
              <button
                key={card.id}
                type="button"
                disabled={loading}
                onClick={() => onLaunchPreset(card.id)}
                className="group flex flex-col rounded-xl border border-white/[0.08] bg-[#161920] p-4 text-left transition-all duration-150 hover:border-[#6366F1]/50 hover:bg-[#1E222B] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-60"
              >
                <div className="mb-3 flex items-center justify-between gap-2">
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[9.5px] font-medium ${card.tagClass}`}
                  >
                    {card.tag}
                  </span>
                  <ArrowUpRight className="h-3.5 w-3.5 text-[#6B7280] transition-colors duration-150 group-hover:text-[#6366F1]" />
                </div>

                <h3 className="text-[13.5px] font-semibold text-white">{card.title}</h3>
                <p className="mt-1.5 flex-1 text-[12px] leading-relaxed text-[#8B93A1]">
                  {card.description}
                </p>

                <div className="mt-4 border-t border-white/[0.06] pt-2.5">
                  <div className="font-mono text-[10px] text-[#C5CBD6]">{card.stats}</div>
                  <div className="mt-0.5 text-[10.5px] text-[#6B7280]">{card.mode}</div>
                </div>
              </button>
            ))}

            {/* Upload Custom JSON/CSV Card */}
            <button
              type="button"
              disabled={loading}
              onClick={onTriggerUpload}
              className="group flex flex-col items-start rounded-xl border border-dashed border-white/[0.14] bg-[#0F1115] p-4 text-left transition-all duration-150 hover:border-[#6366F1]/60 hover:bg-[#161920] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-60"
            >
              <div className="mb-3 flex h-8 w-8 items-center justify-center rounded-lg border border-white/[0.08] bg-[#161920] text-[#9BA3B0] transition-colors duration-150 group-hover:border-[#6366F1]/40 group-hover:text-[#A5B4FC]">
                <Upload className="h-4 w-4" />
              </div>

              <h3 className="text-[13.5px] font-semibold text-white">Upload Custom Log</h3>
              <p className="mt-1.5 flex-1 text-[12px] leading-relaxed text-[#8B93A1]">
                Ingest your own JSON, JSONL, or CSV telemetry. Parser auto-detects Mordor, CIC-IDS2017, UNSW-NB15, or normalized streams.
              </p>

              <div className="mt-4 border-t border-white/[0.06] pt-2.5 font-mono text-[10px] text-[#9BA3B0] group-hover:text-white">
                .json · .jsonl · .csv →
              </div>
            </button>
          </div>
        </section>
      </main>
    </div>
  );
}
