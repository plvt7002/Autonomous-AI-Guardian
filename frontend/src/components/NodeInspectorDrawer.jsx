import React, { useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  ChevronRight,
  Clock,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { SEVERITY_BADGES } from "../mitreColors.js";

function MetaRow({ label, value, mono = true }) {
  if (value == null || value === "") return null;
  return (
    <div className="flex items-start justify-between gap-3 border-b border-white/[0.06] py-1.5 text-[11.5px] last:border-0">
      <span className="shrink-0 text-[#6B7280]">{label}</span>
      <span className={`break-all text-right text-[#E6E8EC] ${mono ? "font-mono text-[11px]" : ""}`}>
        {value}
      </span>
    </div>
  );
}

function formatUtc(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + "Z";
  } catch {
    return iso;
  }
}

export default function NodeInspectorDrawer({
  node,
  edges = [],
  playbookActions = [],
  onDecidePlaybook,
  onClose,
  onCollapse,
}) {
  const [busyId, setBusyId] = useState(null);

  const d = node?.data || {};
  const incoming = useMemo(
    () => (node ? edges.filter((e) => e.target === node.id) : []),
    [edges, node]
  );
  const outgoing = useMemo(
    () => (node ? edges.filter((e) => e.source === node.id) : []),
    [edges, node]
  );

  // Match SOAR actions whose target matches this node's IP, host, or user
  const matchingActions = useMemo(() => {
    if (!node) return [];
    const entities = new Set(
      [d.src_ip, d.dst_ip, d.host, d.user]
        .filter(Boolean)
        .map((v) => String(v).trim().toLowerCase())
    );
    if (entities.size === 0) return [];
    return playbookActions.filter((a) =>
      entities.has(String(a.target || "").trim().toLowerCase())
    );
  }, [node, d.src_ip, d.dst_ip, d.host, d.user, playbookActions]);

  if (!node) return null;

  async function handleAction(actionId, decision) {
    if (!onDecidePlaybook) return;
    setBusyId(actionId);
    try {
      await onDecidePlaybook({ actionId, decision });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <aside className="flex h-full w-full flex-col overflow-hidden border-l border-white/[0.08] bg-[#0F1115]">
      {/* Drawer Header */}
      <div className="flex items-start justify-between gap-2 border-b border-white/[0.08] px-4 py-3.5">
        <div className="min-w-0">
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-white/[0.08] bg-[#161920] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#C5CBD6]">
              Stage {d.stage}
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                SEVERITY_BADGES[d.severity] || SEVERITY_BADGES.LOW
              }`}
            >
              {d.severity}
            </span>
            {d.on_critical_path && (
              <span className="rounded border border-[#EF4444]/25 bg-[#EF4444]/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#FCA5A5]">
                Critical Path
              </span>
            )}
          </div>
          <h3 className="text-[13.5px] font-semibold leading-snug text-white">
            {d.label}
          </h3>
        </div>
        <div className="flex shrink-0 items-center gap-0.5">
          {onCollapse && (
            <button
              type="button"
              onClick={onCollapse}
              className="rounded p-1 text-[#6B7280] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              aria-label="Collapse inspector"
              title="Collapse"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-[#6B7280] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
            aria-label="Close inspector"
            title="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-4 py-4">
        {/* Section A: Summary & MITRE Technique Metadata */}
        <section>
          <h4 className="mb-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#6B7280]">
            Summary &amp; MITRE Metadata
          </h4>
          <div className="rounded-lg border border-white/[0.08] bg-[#161920] px-3 py-1">
            <MetaRow label="Tactic" value={d.mitre_tactic || d.stage_name} mono={false} />
            <MetaRow label="Technique ID" value={d.mitre_technique || "UNMAPPED"} />
            <MetaRow label="Telemetry Source" value={String(d.source_type || "—").toUpperCase()} />
            <MetaRow label="Action" value={d.action} />
            <MetaRow label="Raw Events" value={Number(d.event_count ?? 0).toLocaleString()} />
            <MetaRow label="First Seen" value={formatUtc(d.first_seen)} />
            <MetaRow label="Last Seen" value={formatUtc(d.last_seen)} />
          </div>
        </section>

        {/* Section B: Normalized Raw Evidence Preview */}
        <section>
          <h4 className="mb-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#6B7280]">
            Normalized Raw Evidence
          </h4>
          <div className="rounded-lg border border-white/[0.08] bg-[#161920] px-3 py-1">
            <MetaRow label="Cluster ID" value={node.id.slice(0, 16)} />
            <MetaRow label="Source IP" value={d.src_ip || "Not present"} />
            <MetaRow label="Destination IP" value={d.dst_ip || "Not present"} />
            <MetaRow label="Host" value={d.host || "Not present"} />
            <MetaRow label="Account" value={d.user || "Not present"} />
            {d.process_name && <MetaRow label="Process" value={d.process_name} />}
          </div>

          {/* Causal Links */}
          <div className="mt-2.5 rounded-lg border border-white/[0.08] bg-[#161920] p-3">
            <div className="mb-2 flex items-center justify-between font-mono text-[10px] text-[#8B93A1]">
              <span>Incoming ({incoming.length.toLocaleString()})</span>
              <span>Outgoing ({outgoing.length.toLocaleString()})</span>
            </div>
            {incoming.length === 0 && outgoing.length === 0 ? (
              <p className="text-[11.5px] text-[#6B7280]">
                No entity-pivot edges connected to this cluster.
              </p>
            ) : (
              <div className="space-y-1.5">
                {incoming.map((e) => (
                  <div
                    key={e.id}
                    className="rounded border border-white/[0.06] bg-[#0F1115] px-2.5 py-1.5 font-mono text-[10px]"
                  >
                    <div className="flex items-center justify-between gap-2 text-[#E6E8EC]">
                      <span className="truncate">← {e.label}</span>
                      {e.data?.confidence != null && (
                        <span className="shrink-0 text-[#9BA3B0]">
                          {Math.round(Number(e.data.confidence) * 100)}%
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate text-[9.5px] text-[#6B7280]">
                      {(e.data?.pivot_entities || []).join(", ") || "temporal"}
                      {e.data?.time_delta_s != null ? ` · +${e.data.time_delta_s}s` : ""}
                    </div>
                  </div>
                ))}
                {outgoing.map((e) => (
                  <div
                    key={e.id}
                    className="rounded border border-white/[0.06] bg-[#0F1115] px-2.5 py-1.5 font-mono text-[10px]"
                  >
                    <div className="flex items-center justify-between gap-2 text-[#E6E8EC]">
                      <span className="truncate">→ {e.label}</span>
                      {e.data?.confidence != null && (
                        <span className="shrink-0 text-[#9BA3B0]">
                          {Math.round(Number(e.data.confidence) * 100)}%
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate text-[9.5px] text-[#6B7280]">
                      {(e.data?.pivot_entities || []).join(", ") || "temporal"}
                      {e.data?.time_delta_s != null ? ` · +${e.data.time_delta_s}s` : ""}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* Section C: Inline Containment Actions */}
        <section>
          <div className="mb-2 flex items-center justify-between">
            <h4 className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-[#6B7280]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#8B93A1]" />
              Inline Containment
            </h4>
            <span className="font-mono text-[10px] text-[#6B7280]">
              {matchingActions.length.toLocaleString()} linked
            </span>
          </div>

          {matchingActions.length === 0 ? (
            <div className="rounded-lg border border-dashed border-white/[0.08] bg-[#161920]/60 px-3 py-3.5 text-[11.5px] text-[#6B7280]">
              No SOAR playbook actions matched this node&apos;s IP, host, or account entities.
            </div>
          ) : (
            <div className="space-y-2">
              {matchingActions.map((act) => {
                const isPending = act.status === "PENDING_APPROVAL";
                const isSuccess = act.status === "SUCCESS";
                const isBusy = busyId === act.action_id;
                return (
                  <div
                    key={act.action_id}
                    className="rounded-lg border border-white/[0.08] bg-[#161920] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-white">
                        {act.action_type}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-medium ${
                          isPending
                            ? "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]"
                            : isSuccess
                            ? "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]"
                            : "border-white/[0.08] bg-white/[0.04] text-[#9BA3B0]"
                        }`}
                      >
                        {isPending ? (
                          <Clock className="h-2.5 w-2.5" />
                        ) : isSuccess ? (
                          <CheckCircle2 className="h-2.5 w-2.5" />
                        ) : (
                          <XCircle className="h-2.5 w-2.5" />
                        )}
                        {isPending ? "PENDING" : isSuccess ? "EXECUTED" : "REJECTED"}
                      </span>
                    </div>

                    <div className="mt-1 font-mono text-[10.5px] text-[#9BA3B0]">
                      Target: <span className="text-[#E6E8EC]">{act.target}</span>
                    </div>

                    {act.result && (
                      <p className="mt-1.5 text-[11px] leading-snug text-[#6B7280]">
                        {act.result}
                      </p>
                    )}

                    {isPending && (
                      <div className="mt-2.5 flex items-center gap-2">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleAction(act.action_id, "approve")}
                          className="inline-flex flex-1 items-center justify-center gap-1 rounded-md bg-[#10B981]/15 px-2.5 py-1.5 text-[11px] font-medium text-[#6EE7B7] ring-1 ring-inset ring-[#10B981]/30 transition-colors duration-150 hover:bg-[#10B981]/25 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-50"
                        >
                          <Check className="h-3 w-3" />
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleAction(act.action_id, "reject")}
                          className="inline-flex flex-1 items-center justify-center gap-1 rounded-md bg-[#EF4444]/10 px-2.5 py-1.5 text-[11px] font-medium text-[#FCA5A5] ring-1 ring-inset ring-[#EF4444]/25 transition-colors duration-150 hover:bg-[#EF4444]/20 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-50"
                        >
                          <X className="h-3 w-3" />
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </aside>
  );
}
