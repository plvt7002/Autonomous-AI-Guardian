import React, { useEffect, useMemo, useState } from "react";
import { Check, CheckCircle2, Clock, Search, ShieldCheck, X, XCircle } from "lucide-react";
import { SEVERITY_BADGES } from "../mitreColors.js";

const ACTION_DEFAULT_SEVERITY = {
  BLOCK_IP: "CRITICAL",
  ISOLATE_HOST: "CRITICAL",
  DISABLE_USER: "HIGH",
  MFA_REQUIRED: "MEDIUM",
  NOTIFY: "LOW",
};

const ACTION_PRIORITY = {
  ISOLATE_HOST: 5,
  BLOCK_IP: 4,
  DISABLE_USER: 3,
  MFA_REQUIRED: 2,
  NOTIFY: 1,
};

const STATUS_PRIORITY = {
  PENDING_APPROVAL: 3,
  SUCCESS: 2,
  REJECTED: 1,
};

const SEV_PRIORITY = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const ACTION_IMPACT_RISK = {
  BLOCK_IP: {
    impact: "Block external ingress",
    risk: "LOW",
    riskClass: "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]",
  },
  ISOLATE_HOST: {
    impact: "Contain lateral spread",
    risk: "HIGH",
    riskClass: "border-[#EF4444]/25 bg-[#EF4444]/10 text-[#FCA5A5]",
  },
  DISABLE_USER: {
    impact: "Revoke account access",
    risk: "MED",
    riskClass: "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]",
  },
  MFA_REQUIRED: {
    impact: "Block credential replay",
    risk: "LOW",
    riskClass: "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]",
  },
  NOTIFY: {
    impact: "Alert triage queue",
    risk: "NONE",
    riskClass: "border-white/[0.08] bg-white/[0.04] text-[#9BA3B0]",
  },
};

const STATUS_STYLE = {
  PENDING_APPROVAL: {
    icon: Clock,
    className: "text-[#FCD34D] bg-[#F59E0B]/10 border-[#F59E0B]/25",
    label: "Pending",
  },
  SUCCESS: {
    icon: CheckCircle2,
    className: "text-[#6EE7B7] bg-[#10B981]/10 border-[#10B981]/25",
    label: "Executed",
  },
  REJECTED: {
    icon: XCircle,
    className: "text-[#9BA3B0] bg-white/[0.04] border-white/[0.08]",
    label: "Rejected",
  },
};

export default function SoarPlaybookPanel({ actions = [], onDecide }) {
  const counts = useMemo(() => {
    let pending = 0;
    let executed = 0;
    let rejected = 0;
    for (const a of actions) {
      if (a.status === "PENDING_APPROVAL") pending++;
      else if (a.status === "SUCCESS") executed++;
      else if (a.status === "REJECTED") rejected++;
    }
    return { pending, executed, rejected };
  }, [actions]);

  const [busyId, setBusyId] = useState(null);
  const [filter, setFilter] = useState(() => (counts.pending > 0 ? "PENDING_APPROVAL" : "ALL"));
  const [query, setQuery] = useState("");

  // Re-default cleanly if dataset changes from empty to pending actions
  useEffect(() => {
    if (filter === "PENDING_APPROVAL" && counts.pending === 0 && actions.length > 0) {
      setFilter("ALL");
    }
  }, [counts.pending, actions.length]); // eslint-disable-line react-hooks/exhaustive-deps

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return actions
      .filter((a) => {
        if (filter === "PENDING_APPROVAL" && a.status !== "PENDING_APPROVAL") return false;
        if (filter === "EXECUTED" && a.status !== "SUCCESS") return false;
        if (filter === "REJECTED" && a.status !== "REJECTED") return false;
        if (!q) return true;
        return (
          String(a.action_type || "").toLowerCase().includes(q) ||
          String(a.target || "").toLowerCase().includes(q) ||
          String(a.result || "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const stDiff = (STATUS_PRIORITY[b.status] || 0) - (STATUS_PRIORITY[a.status] || 0);
        if (stDiff !== 0) return stDiff;
        const actDiff = (ACTION_PRIORITY[b.action_type] || 0) - (ACTION_PRIORITY[a.action_type] || 0);
        if (actDiff !== 0) return actDiff;
        const sevA = a.severity || ACTION_DEFAULT_SEVERITY[a.action_type] || "MEDIUM";
        const sevB = b.severity || ACTION_DEFAULT_SEVERITY[b.action_type] || "MEDIUM";
        return (SEV_PRIORITY[sevB] || 0) - (SEV_PRIORITY[sevA] || 0);
      });
  }, [actions, filter, query]);

  async function handleDecision(actionId, decision) {
    setBusyId(actionId);
    try {
      await onDecide({ actionId, decision });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="flex-1 overflow-y-auto p-4 pb-8">
      <div className="mx-auto max-w-[1440px] overflow-hidden rounded-xl border border-white/[0.08] bg-[#161920]">
        {/* Header + Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-white/[0.08] px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/[0.08] bg-[#0F1115] text-[#9BA3B0]">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-[13px] font-semibold text-white">Containment Queue</h2>
              <p className="font-mono text-[10.5px] text-[#8B93A1]">
                {counts.pending.toLocaleString()} pending · {counts.executed.toLocaleString()} executed · {counts.rejected.toLocaleString()} rejected
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Accessible filter pills */}
            <div className="flex items-center gap-1 rounded-md border border-white/[0.08] bg-[#0F1115] p-1">
              {[
                { id: "PENDING_APPROVAL", label: `Pending (${counts.pending.toLocaleString()})` },
                { id: "ALL", label: `All (${actions.length.toLocaleString()})` },
                { id: "EXECUTED", label: `Executed (${counts.executed.toLocaleString()})` },
                { id: "REJECTED", label: `Rejected (${counts.rejected.toLocaleString()})` },
              ].map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`rounded px-2 py-1 font-mono text-[10px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                    filter === tab.id
                      ? "bg-[#6366F1]/15 text-white"
                      : "text-[#8B93A1] hover:bg-[#1E222B] hover:text-white"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6B7280]" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter target…"
                className="w-40 rounded-md border border-white/[0.08] bg-[#0F1115] py-1 pl-8 pr-2.5 text-[11.5px] text-white placeholder-[#6B7280] focus:border-[#6366F1]/60 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              />
            </div>
          </div>
        </div>

        {/* Compact Full-Fit Table (fits cleanly in 1280px–1440px with zero Decision cutoff) */}
        <div className="overflow-x-auto">
          <table className="w-full table-auto border-collapse text-left text-[11.5px]">
            <thead>
              <tr className="border-b border-white/[0.08] bg-[#0F1115] font-mono text-[9.5px] uppercase tracking-wider text-[#6B7280]">
                <th className="whitespace-nowrap px-3 py-2.5 font-medium">Action</th>
                <th className="whitespace-nowrap px-2.5 py-2.5 font-medium">Sev</th>
                <th className="whitespace-nowrap px-2.5 py-2.5 font-medium">Target</th>
                <th className="whitespace-nowrap px-2.5 py-2.5 font-medium">Expected Impact</th>
                <th className="whitespace-nowrap px-2.5 py-2.5 font-medium">Risk</th>
                <th className="whitespace-nowrap px-2.5 py-2.5 font-medium">Status</th>
                <th className="hidden px-2.5 py-2.5 font-medium xl:table-cell">Detail</th>
                <th className="whitespace-nowrap px-3 py-2.5 text-right font-medium">Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {visible.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-[12px] text-[#6B7280]">
                    {actions.length === 0
                      ? "No SOAR containment actions staged for the active dataset (IP-less NetFlow benchmarks do not expose pivotable entities)."
                      : "No containment actions match the current filter."}
                  </td>
                </tr>
              ) : (
                visible.map((act) => {
                  const st = STATUS_STYLE[act.status] || STATUS_STYLE.PENDING_APPROVAL;
                  const StIcon = st.icon;
                  const isPending = act.status === "PENDING_APPROVAL";
                  const isBusy = busyId === act.action_id;
                  const sev = act.severity || ACTION_DEFAULT_SEVERITY[act.action_type] || "MEDIUM";
                  const ir = ACTION_IMPACT_RISK[act.action_type] || ACTION_IMPACT_RISK.NOTIFY;

                  return (
                    <tr
                      key={act.action_id}
                      className="transition-colors duration-100 hover:bg-[#1E222B]"
                    >
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <span className="inline-block rounded border border-white/[0.08] bg-[#0F1115] px-1.5 py-0.5 font-mono text-[10px] font-medium text-white">
                          {act.action_type}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2.5">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-medium ${
                            SEVERITY_BADGES[sev] || SEVERITY_BADGES.MEDIUM
                          }`}
                        >
                          {sev}
                        </span>
                      </td>
                      <td
                        className="max-w-[180px] truncate px-2.5 py-2.5 font-mono text-[11px] text-[#E6E8EC]"
                        title={act.target}
                      >
                        {act.target}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2.5 text-[11px] text-[#9BA3B0]">
                        {ir.impact}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2.5">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-medium ${ir.riskClass}`}
                        >
                          {ir.risk}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2.5">
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-medium ${st.className}`}
                        >
                          <StIcon className="h-2.5 w-2.5" />
                          {st.label}
                        </span>
                      </td>
                      <td
                        className="hidden max-w-[190px] truncate px-2.5 py-2.5 text-[11px] text-[#8B93A1] xl:table-cell"
                        title={act.result || "Awaiting analyst authorization"}
                      >
                        {act.result || "Awaiting analyst authorization"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-right">
                        {isPending ? (
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleDecision(act.action_id, "approve")}
                              className="inline-flex items-center gap-1 rounded border border-[#10B981]/30 bg-[#10B981]/15 px-2 py-1 text-[10.5px] font-medium text-[#6EE7B7] transition-colors duration-150 hover:bg-[#10B981]/25 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-50"
                            >
                              <Check className="h-3 w-3" />
                              Approve
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleDecision(act.action_id, "reject")}
                              className="inline-flex items-center gap-1 rounded border border-[#EF4444]/25 bg-[#EF4444]/10 px-2 py-1 text-[10.5px] font-medium text-[#FCA5A5] transition-colors duration-150 hover:bg-[#EF4444]/20 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] disabled:opacity-50"
                            >
                              <X className="h-3 w-3" />
                              Reject
                            </button>
                          </div>
                        ) : (
                          <span className="font-mono text-[10px] text-[#525866]">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
