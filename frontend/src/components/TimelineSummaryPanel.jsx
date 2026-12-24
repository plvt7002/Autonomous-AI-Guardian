import React from "react";
import { ArrowUpRight, Bot, Clock, Globe, Radar, Server, Target, User } from "lucide-react";
import { getSeverityColor, SEVERITY_BADGES } from "../mitreColors.js";

function formatTimestamp(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  } catch {
    return iso;
  }
}

function classifyPrincipal(name) {
  const s = String(name || "").trim();
  const upper = s.toUpperCase();
  if (
    upper === "SYSTEM" ||
    upper.startsWith("NT AUTHORITY\\") ||
    upper.includes("LOCAL SERVICE") ||
    upper.includes("NETWORK SERVICE")
  ) {
    return "SYSTEM";
  }
  if (s.endsWith("$")) {
    return "MACHINE";
  }
  return "USER";
}

function AccountsCard({ items = [] }) {
  return (
    <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3.5">
      <div className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#6B7280]">
        <User className="h-3.5 w-3.5 shrink-0 text-[#8B93A1]" />
        Impacted Accounts &amp; Principals
      </div>
      <div className="flex flex-wrap gap-1.5 font-mono text-[10.5px]">
        {items.length ? (
          items.map((item) => {
            const kind = classifyPrincipal(item);
            const isHuman = kind === "USER";
            return (
              <span
                key={item}
                className={`inline-flex items-center gap-1 break-all rounded border px-1.5 py-0.5 ${
                  isHuman
                    ? "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]"
                    : "border-white/[0.08] bg-[#161920] text-[#9BA3B0]"
                }`}
              >
                <span>{item}</span>
                <span
                  className={`rounded px-1 text-[8.5px] font-semibold uppercase ${
                    isHuman
                      ? "bg-[#F59E0B]/15 text-[#FDE68A]"
                      : "bg-white/[0.06] text-[#6B7280]"
                  }`}
                >
                  {kind}
                </span>
              </span>
            );
          })
        ) : (
          <span className="text-[#525866]">None observed</span>
        )}
      </div>
    </div>
  );
}
function EntityCard({ title, icon: Icon, items = [], tone = "neutral" }) {
  const pillClass =
    tone === "critical"
      ? "border-[#EF4444]/25 bg-[#EF4444]/10 text-[#FCA5A5]"
      : tone === "warning"
      ? "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]"
      : "border-white/[0.08] bg-[#0F1115] text-[#C5CBD6]";

  return (
    <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3.5">
      <div className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#6B7280]">
        <Icon className="h-3.5 w-3.5 shrink-0 text-[#8B93A1]" />
        {title}
      </div>
      <div className="flex flex-wrap gap-1.5 font-mono text-[10.5px]">
        {items.length ? (
          items.map((item) => (
            <span key={item} className={`break-all rounded border px-1.5 py-0.5 ${pillClass}`}>
              {item}
            </span>
          ))
        ) : (
          <span className="text-[#525866]">None observed</span>
        )}
      </div>
    </div>
  );
}

export default function TimelineSummaryPanel({
  graphData,
  selectedNodeId,
  onSelectNode,
  onJumpToGraph,
}) {
  const rc = graphData?.root_cause_summary;
  const timeline = graphData?.timeline || [];

  return (
    <div className="flex-1 overflow-y-auto p-5 pb-10">
      <div className="mx-auto grid max-w-[1440px] grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Left: Copilot Root-Cause Narrative Card */}
        <section className="flex min-w-0 flex-col gap-4 xl:col-span-5">
          <div className="rounded-xl border border-white/[0.08] bg-[#161920] p-5 pb-6">
            <div className="mb-3.5 flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/[0.08] bg-[#0F1115] text-[#9BA3B0]">
                  <Bot className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-[12.5px] font-semibold text-white">
                    Incident Narrative Report
                  </h2>
                  <p className="mt-0.5 text-[11px] text-[#8B93A1]">
                    {rc?.narrative_disclosure || "Evidence-bounded synthesis from correlated clusters"}
                  </p>
                </div>
              </div>
              {rc && (
                <span
                  className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[10px] font-medium uppercase ${
                    rc.narrative_mode === "llm"
                      ? "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]"
                      : "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]"
                  }`}
                  title={rc.narrative_provider || ""}
                >
                  {rc.narrative_mode === "llm" ? "LLM" : "Offline Template"}
                </span>
              )}
            </div>

            <div className="rounded-lg border border-white/[0.06] bg-[#0F1115] p-4">
              <p className="text-[13px] leading-relaxed text-[#E6E8EC]">
                {rc?.narrative ||
                  "Select a dataset or upload telemetry to synthesize an evidence-bounded incident narrative."}
              </p>
            </div>

            {rc && (
              <div className="mt-4 space-y-3">
                <div className="grid grid-cols-2 gap-2.5 text-[11px]">
                  <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-[#6B7280]">
                      Patient Zero
                    </div>
                    <div className="mt-1 truncate font-mono text-[12px] text-white">
                      {rc.patient_zero_host || "Unknown"}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-[#6B7280]">
                      Initial Attacker IP
                    </div>
                    <div className="mt-1 truncate font-mono text-[12px] text-[#FCA5A5]">
                      {rc.initial_attacker_ip || "Unknown"}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-[#6B7280]">
                      First Seen
                    </div>
                    <div className="mt-1 font-mono text-[10.5px] text-[#C5CBD6]">
                      {formatTimestamp(rc.first_seen)}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-lg border border-white/[0.08] bg-[#0F1115] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-[#6B7280]">
                      Last Seen
                    </div>
                    <div className="mt-1 font-mono text-[10.5px] text-[#C5CBD6]">
                      {formatTimestamp(rc.last_seen)}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <EntityCard
                    title="Attacker IPs"
                    icon={Target}
                    items={rc.attacker_ips || []}
                    tone="critical"
                  />
                  <EntityCard
                    title="Exfil Destinations"
                    icon={Globe}
                    items={rc.exfil_destinations || []}
                    tone="critical"
                  />
                  <EntityCard
                    title="Compromised Hosts"
                    icon={Server}
                    items={rc.compromised_hosts || []}
                    tone="neutral"
                  />
                  <AccountsCard items={rc.compromised_users || []} />
                </div>

                {(rc.c2_indicators || []).length > 0 && (
                  <EntityCard
                    title="C2 / DNS Indicators"
                    icon={Radar}
                    items={(rc.c2_indicators || []).slice(0, 8)}
                    tone="neutral"
                  />
                )}
              </div>
            )}
          </div>
        </section>

        {/* Right: Chronological Attack-Stage Timeline */}
        <section className="flex min-w-0 flex-col overflow-hidden rounded-xl border border-white/[0.08] bg-[#161920] xl:col-span-7">
          <div className="flex items-center justify-between border-b border-white/[0.08] px-5 py-3.5">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[#8B93A1]" />
              <h2 className="text-[12.5px] font-semibold text-white">
                Chronological Attack-Stage Timeline
              </h2>
            </div>
            <span className="font-mono text-[11px] text-[#8B93A1]">
              {timeline.length.toLocaleString()} events
            </span>
          </div>

          <div className="flex-1 overflow-y-auto p-4 pb-6">
            {timeline.length === 0 ? (
              <p className="py-12 text-center text-[12px] text-[#6B7280]">
                No timeline events yet. Select a dataset or upload telemetry.
              </p>
            ) : (
              <div className="relative space-y-2 before:absolute before:bottom-3 before:left-[13px] before:top-3 before:w-px before:bg-white/[0.08]">
                {timeline.map((item) => {
                  const dotColor = getSeverityColor(item.severity);
                  const isActive = item.cluster_id === selectedNodeId;
                  return (
                    <div key={item.cluster_id} className="relative pl-8">
                      <span
                        className="absolute left-[9px] top-3.5 h-[9px] w-[9px] rounded-full border-2 border-[#161920]"
                        style={{ backgroundColor: dotColor }}
                      />
                      <button
                        type="button"
                        onClick={() => onSelectNode(item.cluster_id)}
                        className={`group w-full rounded-lg border px-3.5 py-2.5 text-left transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                          isActive
                            ? "border-[#6366F1]/50 bg-[#6366F1]/10"
                            : "border-white/[0.06] bg-[#0F1115] hover:border-white/[0.14] hover:bg-[#1E222B]"
                        }`}
                      >
                        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="rounded border border-white/[0.08] bg-[#161920] px-1.5 py-0.5 font-mono text-[9.5px] font-medium text-[#C5CBD6]">
                              #{item.step} · S{item.stage}
                            </span>
                            <span className="font-mono text-[10.5px] font-medium text-[#E6E8EC]">
                              {item.mitre_technique || "UNMAPPED"}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-medium ${
                                SEVERITY_BADGES[item.severity] || SEVERITY_BADGES.LOW
                              }`}
                            >
                              {item.severity}
                            </span>
                          </div>
                          <span className="font-mono text-[10px] text-[#6B7280]">
                            {formatTimestamp(item.timestamp)}
                          </span>
                        </div>

                        <div className="flex items-center justify-between gap-2">
                          <p className="truncate text-[12.5px] font-medium text-white">
                            {item.raw_signature}
                          </p>
                          {onJumpToGraph && (
                            <span
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectNode(item.cluster_id);
                                onJumpToGraph(item.cluster_id);
                              }}
                              className="hidden shrink-0 items-center gap-0.5 font-mono text-[10px] text-[#A5B4FC] opacity-0 transition-opacity duration-150 group-hover:opacity-100 sm:inline-flex"
                            >
                              Graph <ArrowUpRight className="h-3 w-3" />
                            </span>
                          )}
                        </div>

                        <div className="mt-1.5 flex flex-wrap items-center gap-2.5 font-mono text-[10px] text-[#8B93A1]">
                          <span className="uppercase text-[#6B7280]">{item.source_type}</span>
                          {item.src_ip && <span>src={item.src_ip}</span>}
                          {item.host && <span className="text-[#C5CBD6]">host={item.host}</span>}
                          {item.user && <span className="text-[#FCD34D]">user={item.user}</span>}
                          <span className="ml-auto text-[#6B7280]">
                            ×{Number(item.event_count ?? 0).toLocaleString()} raw
                          </span>
                        </div>
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
