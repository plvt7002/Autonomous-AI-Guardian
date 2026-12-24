import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  BarChart3,
  Clock,
  CornerDownLeft,
  Database,
  Home,
  Network,
  Play,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";

export default function CommandPalette({
  open,
  onClose,
  nodes = [],
  presets = [],
  activePreset,
  onNavigate,
  onSelectPreset,
  onSelectNode,
  onPlayKillChain,
  onTriggerUpload,
}) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIdx(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = [
      {
        id: "nav-overview",
        group: "Navigation",
        label: "Go to Overview",
        hint: "Product launcher",
        icon: Home,
        action: () => onNavigate("overview"),
      },
      {
        id: "nav-graph",
        group: "Navigation",
        label: "Go to Attack Graph",
        hint: "3-pane workbench",
        icon: Network,
        action: () => onNavigate("workbench"),
      },
      {
        id: "nav-timeline",
        group: "Navigation",
        label: "Go to Timeline & Report",
        hint: "Copilot narrative",
        icon: Clock,
        action: () => onNavigate("timeline"),
      },
      {
        id: "nav-soar",
        group: "Navigation",
        label: "Go to Containment Queue",
        hint: "SOAR approvals",
        icon: ShieldCheck,
        action: () => onNavigate("soar"),
      },
      {
        id: "nav-benchmarks",
        group: "Navigation",
        label: "Go to Benchmarks",
        hint: "Cross-dataset table",
        icon: BarChart3,
        action: () => onNavigate("metrics"),
      },
      {
        id: "act-play",
        group: "Actions",
        label: "Play Kill-Chain",
        hint: "Step-by-step stage playback",
        icon: Play,
        action: () => onPlayKillChain(),
      },
      {
        id: "act-upload",
        group: "Actions",
        label: "Upload Custom JSON / CSV",
        hint: "Ingest telemetry file",
        icon: Upload,
        action: () => onTriggerUpload(),
      },
      ...presets.map((p) => ({
        id: `preset-${p.id}`,
        group: "Datasets",
        label: `Switch to ${p.label}`,
        hint: p.id === activePreset ? "Active" : p.id,
        icon: Database,
        action: () => onSelectPreset(p.id),
      })),
    ];

    const matchingNodes = nodes
      .filter((n) => {
        if (!q) return false;
        const d = n.data || {};
        return [d.label, d.host, d.user, d.src_ip, d.dst_ip, d.mitre_technique, d.mitre_tactic]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(q));
      })
      .slice(0, 12)
      .map((n) => {
        const d = n.data || {};
        return {
          id: `node-${n.id}`,
          group: "Graph Nodes",
          label: d.label || n.id,
          hint: [d.mitre_technique, d.host || d.src_ip || d.user].filter(Boolean).join(" · "),
          monoHint: true,
          icon: Network,
          action: () => onSelectNode(n.id),
        };
      });

    const filteredBase = q
      ? list.filter(
          (i) =>
            i.label.toLowerCase().includes(q) ||
            i.group.toLowerCase().includes(q) ||
            String(i.hint || "").toLowerCase().includes(q)
        )
      : list;

    return [...matchingNodes, ...filteredBase];
  }, [query, nodes, presets, activePreset, onNavigate, onSelectPreset, onSelectNode, onPlayKillChain, onTriggerUpload]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open) return undefined;
    function onKeyDown(e) {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIdx((i) => (items.length ? (i + 1) % items.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIdx((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
      } else if (e.key === "Enter" && items[activeIdx]) {
        e.preventDefault();
        items[activeIdx].action();
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, items, activeIdx, onClose]);

  if (!open) return null;

  const grouped = [];
  let lastGroup = null;
  items.forEach((item, idx) => {
    if (item.group !== lastGroup) {
      grouped.push({ type: "header", label: item.group });
      lastGroup = item.group;
    }
    grouped.push({ type: "item", item, idx });
  });

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 px-4 pt-[12vh] backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[560px] overflow-hidden rounded-xl border border-white/[0.1] bg-[#161920] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-white/[0.08] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[#6B7280]" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, switch dataset, or search IP / host / MITRE ID…"
            className="w-full bg-transparent text-[13px] text-white placeholder-[#6B7280] focus:outline-none"
          />
          <kbd className="rounded border border-white/[0.08] bg-[#0F1115] px-1.5 py-0.5 font-mono text-[10px] text-[#8B93A1]">
            ESC
          </kbd>
        </div>

        <div className="max-h-[340px] overflow-y-auto p-1.5">
          {grouped.length === 0 ? (
            <div className="px-3 py-8 text-center text-[12px] text-[#6B7280]">
              No matching views, datasets, or nodes.
            </div>
          ) : (
            grouped.map((entry, i) => {
              if (entry.type === "header") {
                return (
                  <div
                    key={`h-${entry.label}-${i}`}
                    className="px-2.5 pb-1 pt-2.5 text-[10px] font-medium uppercase tracking-wider text-[#6B7280]"
                  >
                    {entry.label}
                  </div>
                );
              }
              const { item, idx } = entry;
              const Icon = item.icon;
              const isSelected = idx === activeIdx;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => {
                    item.action();
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left text-[12.5px] transition-colors duration-100 ${
                    isSelected
                      ? "bg-[#6366F1]/15 text-white"
                      : "text-[#C5CBD6] hover:bg-[#1E222B]"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Icon
                      className={`h-3.5 w-3.5 shrink-0 ${
                        isSelected ? "text-[#A5B4FC]" : "text-[#6B7280]"
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {item.hint && (
                      <span
                        className={`max-w-[190px] truncate text-[10.5px] text-[#6B7280] ${
                          item.monoHint ? "font-mono" : ""
                        }`}
                      >
                        {item.hint}
                      </span>
                    )}
                    {isSelected && <CornerDownLeft className="h-3 w-3 text-[#6366F1]" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-white/[0.08] bg-[#0F1115] px-4 py-2 font-mono text-[10px] text-[#6B7280]">
          <span>↑↓ navigate · ↵ select</span>
          <span>⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
