import React from "react";
import { Handle, Position } from "@xyflow/react";
import { Globe, KeyRound, ShieldAlert, Terminal } from "lucide-react";
import { getSeverityColor } from "../mitreColors.js";

const SOURCE_ICON = {
  firewall: ShieldAlert,
  auth: KeyRound,
  dns: Globe,
  endpoint: Terminal,
};

export function StageHeaderNode({ data }) {
  return (
    <div className="pointer-events-none select-none w-[264px] border-b border-white/[0.1] pb-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[10.5px] font-semibold uppercase tracking-wider text-[#9BA3B0]">
          S{data.stage} · {data.label}
        </span>
        <span className="font-mono text-[10px] text-[#6B7280]">
          {Number(data.count ?? 0).toLocaleString()}
        </span>
      </div>
    </div>
  );
}

export default function AttackStageNode({ data, selected }) {
  const Icon = SOURCE_ICON[data.source_type] || ShieldAlert;
  const sevColor = getSeverityColor(data.severity);
  const dimmed = Boolean(data._dimmed);
  const isSpotlight = Boolean(data._playbackState === "active" || data._edgeHighlighted);
  const activeBorder = selected || isSpotlight;

  const entityLabel = data.host || data.user || data.src_ip || null;

  return (
    <div
      className={`relative w-[264px] overflow-hidden rounded-lg border bg-[#161920] transition-all duration-200 ${
        activeBorder
          ? "border-[#6366F1] ring-2 ring-[#6366F1]/70"
          : "border-white/[0.1] hover:border-white/[0.22]"
      }`}
      style={{
        opacity: dimmed ? 0.35 : 1,
        borderLeftWidth: "3px",
        borderLeftColor: activeBorder ? "#6366F1" : sevColor,
        boxShadow: activeBorder
          ? "0 10px 26px rgba(0, 0, 0, 0.6)"
          : "0 2px 10px rgba(0, 0, 0, 0.4)",
      }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2 !w-2 !border-[#0B0C0E] !bg-[#64748B]"
      />

      <div className="px-3 py-2.5">
        {/* Top metadata row */}
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5">
            <Icon className="h-3.5 w-3.5 shrink-0 text-[#9BA3B0]" />
            <span className="truncate font-mono text-[10px] font-medium text-[#8B93A1]">
              S{data.stage} · {String(data.source_type || "telemetry").toUpperCase()}
            </span>
          </div>
          <span className="shrink-0 rounded border border-white/[0.1] bg-[#0F1115] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#E6E8EC]">
            {data.mitre_technique || "UNMAPPED"}
          </span>
        </div>

        {/* Readable 13px signature title */}
        <p
          className="truncate text-[13px] font-medium leading-snug text-white"
          title={data.label}
        >
          {data.label}
        </p>

        {/* Bottom entity & raw count row */}
        <div className="mt-2 flex items-center justify-between gap-2 border-t border-white/[0.06] pt-1.5">
          <span className="truncate font-mono text-[10.5px] text-[#9BA3B0]" title={entityLabel || ""}>
            {entityLabel || data.mitre_tactic || data.stage_name}
          </span>
          <span className="shrink-0 font-mono text-[10.5px] text-[#8B93A1]">
            ×{Number(data.event_count ?? 0).toLocaleString()}
          </span>
        </div>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!h-2 !w-2 !border-[#0B0C0E] !bg-[#64748B]"
      />
    </div>
  );
}
