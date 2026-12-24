import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  useReactFlow,
} from "@xyflow/react";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Focus,
  Info,
  Maximize2,
  Network,
  Pause,
  Play,
  SkipBack,
  SkipForward,
  X,
} from "lucide-react";
import AttackStageNode, { StageHeaderNode } from "./AttackStageNode.jsx";
import NodeInspectorDrawer from "./NodeInspectorDrawer.jsx";

const nodeTypes = {
  attackStageNode: AttackStageNode,
  stageHeaderNode: StageHeaderNode,
};

const STAGE_LABELS = {
  1: "Discovery",
  2: "Execution",
  3: "C2",
  4: "Cred Access",
  5: "Lateral",
  6: "Persistence",
  7: "Exfiltration",
};

const SOURCE_ORDER = ["endpoint", "auth", "firewall", "dns"];
const SOURCE_LABEL = {
  endpoint: "Endpoint",
  auth: "Auth",
  firewall: "Firewall",
  dns: "DNS",
};

const LANE_WIDTH = 320;
const ROW_HEIGHT = 128;
const HEADER_Y = 0;
const FIRST_NODE_Y = 44;

function isMappedNode(n) {
  const tech = String(n?.data?.mitre_technique || "").trim().toUpperCase();
  return tech.length > 0 && tech !== "UNMAPPED";
}

function fmtNum(val, opts) {
  if (val == null || Number.isNaN(Number(val))) return "—";
  return Number(val).toLocaleString(undefined, opts);
}

function computeSwimlaneLayout(subsetNodes) {
  const byStage = new Map();
  for (const n of subsetNodes) {
    const st = Number(n.data?.stage ?? 0);
    if (!byStage.has(st)) byStage.set(st, []);
    byStage.get(st).push(n);
  }

  const sortedStages = Array.from(byStage.keys()).sort((a, b) => a - b);
  const laidOutNodes = [];
  const headerNodes = [];

  sortedStages.forEach((stage, laneIdx) => {
    const colNodes = byStage.get(stage).slice().sort((a, b) => {
      const critDiff = Number(Boolean(b.data?.on_critical_path)) - Number(Boolean(a.data?.on_critical_path));
      if (critDiff !== 0) return critDiff;
      const mappedDiff = Number(isMappedNode(b)) - Number(isMappedNode(a));
      if (mappedDiff !== 0) return mappedDiff;
      const ta = String(a.data?.first_seen || "");
      const tb = String(b.data?.first_seen || "");
      if (ta !== tb) return ta.localeCompare(tb);
      return String(a.id).localeCompare(String(b.id));
    });

    const x = laneIdx * LANE_WIDTH;
    headerNodes.push({
      id: `__lane_header_s${stage}`,
      type: "stageHeaderNode",
      position: { x, y: HEADER_Y },
      draggable: false,
      selectable: false,
      focusable: false,
      data: {
        stage,
        label: STAGE_LABELS[stage] || `Stage ${stage}`,
        count: colNodes.length,
      },
    });

    colNodes.forEach((n, rowIdx) => {
      laidOutNodes.push({
        ...n,
        position: { x, y: FIRST_NODE_Y + rowIdx * ROW_HEIGHT },
      });
    });
  });

  return { laidOutNodes, headerNodes, sortedStages };
}

function FitController({ fitKey, fitNonce }) {
  const { fitView } = useReactFlow();

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      fitView({ padding: 0.2, maxZoom: 1.15, duration: 250 });
    });
    return () => cancelAnimationFrame(id);
  }, [fitKey, fitNonce, fitView]);

  return null;
}

export default function AttackGraphPanel({
  graphData,
  metrics = null,
  selectedNodeId,
  onSelectNode,
  playbookActions = [],
  onDecidePlaybook,
  playTrigger = 0,
  focusRequest = null,
}) {
  const rawNodes = graphData?.nodes || [];
  const rawEdges = graphData?.edges || [];
  const datasetId = graphData?.dataset_key || graphData?.dataset_label || "";

  const [navCollapsed, setNavCollapsed] = useState(false);
  const [inspectorCollapsed, setInspectorCollapsed] = useState(false);
  const [criticalOnly, setCriticalOnly] = useState(
    () => rawNodes.length > 0 && rawEdges.length > 0
  );
  const [unmappedOpen, setUnmappedOpen] = useState(false);
  const [selectedEdgeId, setSelectedEdgeId] = useState(null);
  const [playbackIndex, setPlaybackIndex] = useState(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [fitNonce, setFitNonce] = useState(0);

  const lastAutoSelectedRef = useRef("");
  const nodeItemRefs = useRef({});

  // Reset cleanly on dataset change (Critical Path default ON whenever graph has edges)
  useEffect(() => {
    setPlaybackIndex(null);
    setIsPlaying(false);
    setSelectedEdgeId(null);
    setUnmappedOpen(false);
    setCriticalOnly(rawEdges.length > 0);
    setFitNonce((n) => n + 1);
  }, [datasetId, rawEdges.length]);

  const soarTargetSet = useMemo(() => {
    const s = new Set();
    for (const a of playbookActions) {
      if (a.target) s.add(String(a.target).trim().toLowerCase());
    }
    return s;
  }, [playbookActions]);

  // Auto-select first critical-path mapped node once per dataset (preferring one with SOAR actions)
  useEffect(() => {
    if (!rawNodes.length || !datasetId) return;
    if (lastAutoSelectedRef.current === datasetId) return;
    lastAutoSelectedRef.current = datasetId;
    if (selectedNodeId) return;

    const hasSoar = (n) => {
      const d = n.data || {};
      return [d.src_ip, d.dst_ip, d.host, d.user]
        .filter(Boolean)
        .some((v) => soarTargetSet.has(String(v).trim().toLowerCase()));
    };

    const sortedCandidates = [...rawNodes].sort((a, b) => {
      const critDiff = Number(Boolean(b.data?.on_critical_path)) - Number(Boolean(a.data?.on_critical_path));
      if (critDiff !== 0) return critDiff;
      const soarDiff = Number(hasSoar(b)) - Number(hasSoar(a));
      if (soarDiff !== 0) return soarDiff;
      const mappedDiff = Number(isMappedNode(b)) - Number(isMappedNode(a));
      if (mappedDiff !== 0) return mappedDiff;
      return Number(a.data?.stage ?? 0) - Number(b.data?.stage ?? 0);
    });

    if (sortedCandidates[0]) {
      onSelectNode(sortedCandidates[0].id);
      setInspectorCollapsed(false);
    }
  }, [datasetId, rawNodes, soarTargetSet, selectedNodeId, onSelectNode]);

  // Multi-source mix badges from rawNodes
  const sourceCounts = useMemo(() => {
    const counts = {};
    for (const n of rawNodes) {
      const src = String(n.data?.source_type || "").toLowerCase();
      if (src) counts[src] = (counts[src] || 0) + 1;
    }
    return counts;
  }, [rawNodes]);

  // Filter subset & build strict left-to-right swimlane layout
  const { laidOutNodes, headerNodes, sortedStages, visibleIdSet } = useMemo(() => {
    let subset = rawNodes;
    if (criticalOnly && rawEdges.length > 0) {
      const crit = rawNodes.filter((n) => n.data?.on_critical_path);
      if (crit.length > 0) subset = crit;
    }
    const { laidOutNodes: ln, headerNodes: hn, sortedStages: ss } = computeSwimlaneLayout(subset);
    return {
      laidOutNodes: ln,
      headerNodes: hn,
      sortedStages: ss,
      visibleIdSet: new Set(ln.map((n) => n.id)),
    };
  }, [rawNodes, rawEdges.length, criticalOnly]);

  // Kill-Chain Navigator: STRICTLY ascending by stage (S1 → S7), mapped first, UNMAPPED collapsed
  const { mappedNavNodes, unmappedNavNodes } = useMemo(() => {
    const mapped = [];
    const unmapped = [];
    for (const n of rawNodes) {
      if (isMappedNode(n)) mapped.push(n);
      else unmapped.push(n);
    }
    const sortByStageAsc = (a, b) => {
      const sa = Number(a.data?.stage ?? 0);
      const sb = Number(b.data?.stage ?? 0);
      if (sa !== sb) return sa - sb;
      const critDiff = Number(Boolean(b.data?.on_critical_path)) - Number(Boolean(a.data?.on_critical_path));
      if (critDiff !== 0) return critDiff;
      return String(a.data?.first_seen || "").localeCompare(String(b.data?.first_seen || ""));
    };
    mapped.sort(sortByStageAsc);
    unmapped.sort(sortByStageAsc);
    return { mappedNavNodes: mapped, unmappedNavNodes: unmapped };
  }, [rawNodes]);

  const activePlaybackStage =
    playbackIndex != null && sortedStages[playbackIndex] != null
      ? sortedStages[playbackIndex]
      : null;

  // Primary spotlight node for the active playback stage (used for Story Bar & Navigator scroll)
  const playbackSpotlightNode = useMemo(() => {
    if (activePlaybackStage == null) return null;
    return (
      laidOutNodes.find(
        (n) => n.data?.stage === activePlaybackStage && n.data?.on_critical_path && isMappedNode(n)
      ) ||
      laidOutNodes.find((n) => n.data?.stage === activePlaybackStage && isMappedNode(n)) ||
      laidOutNodes.find((n) => n.data?.stage === activePlaybackStage) ||
      null
    );
  }, [activePlaybackStage, laidOutNodes]);

  // External Play trigger from ⌘K Command Palette
  useEffect(() => {
    if (!playTrigger || !sortedStages.length) return;
    setPlaybackIndex(0);
    setIsPlaying(true);
    setFitNonce((n) => n + 1);
  }, [playTrigger, sortedStages.length]);

  // External focus request (Timeline jump / ⌘K search)
  useEffect(() => {
    if (!focusRequest?.nodeId) return;
    if (!visibleIdSet.has(focusRequest.nodeId)) {
      setCriticalOnly(false);
    }
    setSelectedEdgeId(null);
    setInspectorCollapsed(false);
    setFitNonce((n) => n + 1);
  }, [focusRequest, visibleIdSet]);

  // Guided Spotlight Playback timer (keeps entire graph visible, never pans off-screen!)
  useEffect(() => {
    if (!isPlaying || sortedStages.length === 0) return undefined;
    const timer = setInterval(() => {
      setPlaybackIndex((prev) => {
        if (prev == null) return 0;
        if (prev >= sortedStages.length - 1) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 1500);
    return () => clearInterval(timer);
  }, [isPlaying, sortedStages.length]);

  // Sync navigator highlight & scroll cleanly (WITHOUT hijacking canvas camera!)
  useEffect(() => {
    if (!playbackSpotlightNode) return;
    onSelectNode(playbackSpotlightNode.id);
    setSelectedEdgeId(null);
    const el = nodeItemRefs.current[playbackSpotlightNode.id];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [playbackSpotlightNode]); // eslint-disable-line react-hooks/exhaustive-deps

  const selectedEdge = useMemo(
    () => rawEdges.find((e) => e.id === selectedEdgeId) || null,
    [rawEdges, selectedEdgeId]
  );

  const selectedEdgeEndpoints = useMemo(() => {
    if (!selectedEdge) return null;
    const src = rawNodes.find((n) => n.id === selectedEdge.source);
    const tgt = rawNodes.find((n) => n.id === selectedEdge.target);
    return { src, tgt };
  }, [selectedEdge, rawNodes]);

  const { nodes, edges } = useMemo(() => {
    const nodeStageMap = new Map(laidOutNodes.map((n) => [n.id, n.data?.stage]));
    const edgePairIds = selectedEdge ? new Set([selectedEdge.source, selectedEdge.target]) : null;

    const styledNodes = laidOutNodes.map((n) => {
      const st = n.data?.stage;
      const isSpotlightStage = activePlaybackStage != null && st === activePlaybackStage;
      const isDimmedByPlayback = activePlaybackStage != null && st !== activePlaybackStage;
      const isDimmedByEdge = edgePairIds != null && !edgePairIds.has(n.id);

      return {
        ...n,
        selected: n.id === selectedNodeId,
        data: {
          ...n.data,
          _playbackState: isSpotlightStage ? "active" : undefined,
          _edgeHighlighted: edgePairIds?.has(n.id) || false,
          _dimmed: isDimmedByPlayback || isDimmedByEdge,
        },
      };
    });

    const styledEdges = rawEdges
      .filter((e) => visibleIdSet.has(e.source) && visibleIdSet.has(e.target))
      .map((e) => {
        const isCrit = Boolean(e.data?.on_critical_path);
        const isEdgeSelected = e.id === selectedEdgeId;
        const tgtStage = nodeStageMap.get(e.target);

        let color = isCrit ? "#EF4444" : "#475569";
        let strokeWidth = isCrit ? 2.2 : 1.3;
        let opacity = 1;
        let animated = false;
        let strokeDasharray;

        if (activePlaybackStage != null && tgtStage != null) {
          if (tgtStage === activePlaybackStage) {
            color = "#6366F1";
            strokeWidth = 2.6;
            animated = true;
            strokeDasharray = "6 4";
            opacity = 1;
          } else {
            opacity = 0.25;
          }
        }

        if (selectedEdgeId && !isEdgeSelected) {
          opacity = 0.2;
        }
        if (isEdgeSelected) {
          color = "#6366F1";
          strokeWidth = 2.8;
          animated = true;
          strokeDasharray = "6 4";
          opacity = 1;
        }

        return {
          ...e,
          selected: isEdgeSelected,
          animated,
          style: {
            stroke: color,
            strokeWidth,
            opacity,
            strokeDasharray,
            cursor: "pointer",
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color,
            width: 15,
            height: 15,
          },
        };
      });

    return {
      nodes: [...headerNodes, ...styledNodes],
      edges: styledEdges,
    };
  }, [
    laidOutNodes,
    headerNodes,
    visibleIdSet,
    rawEdges,
    selectedNodeId,
    selectedEdge,
    selectedEdgeId,
    activePlaybackStage,
  ]);

  const selectedNode = useMemo(
    () => rawNodes.find((n) => n.id === selectedNodeId) || null,
    [rawNodes, selectedNodeId]
  );

  function handleNodeSelect(id) {
    setSelectedEdgeId(null);
    onSelectNode(id);
    if (id) {
      if (!visibleIdSet.has(id)) {
        setCriticalOnly(false);
      }
      setInspectorCollapsed(false);
    }
  }

  function handleEdgeSelect(edge) {
    onSelectNode(null);
    setSelectedEdgeId(edge?.id || null);
  }

  function handleTogglePlay() {
    if (!sortedStages.length) return;
    if (isPlaying) {
      setIsPlaying(false);
      return;
    }
    if (playbackIndex == null || playbackIndex >= sortedStages.length - 1) {
      setPlaybackIndex(0);
    }
    setIsPlaying(true);
    setFitNonce((n) => n + 1);
  }

  function handlePrevStep() {
    if (!sortedStages.length) return;
    setIsPlaying(false);
    setPlaybackIndex((prev) => {
      if (prev == null || prev <= 0) return 0;
      return prev - 1;
    });
  }

  function handleNextStep() {
    if (!sortedStages.length) return;
    setIsPlaying(false);
    setPlaybackIndex((prev) => {
      if (prev == null) return 0;
      if (prev >= sortedStages.length - 1) return prev;
      return prev + 1;
    });
  }

  function handleShowAll() {
    setIsPlaying(false);
    setPlaybackIndex(null);
    setSelectedEdgeId(null);
    setFitNonce((n) => n + 1);
  }

  function handleSwitchMode(isCrit) {
    setCriticalOnly(isCrit);
    setPlaybackIndex(null);
    setIsPlaying(false);
    setSelectedEdgeId(null);
    setFitNonce((n) => n + 1);
  }

  function renderNavNodeButton(n) {
    const d = n.data || {};
    const active = n.id === selectedNodeId;
    const isSpotlight = activePlaybackStage != null && d.stage === activePlaybackStage;
    const isCrit = Boolean(d.on_critical_path);
    const dotColor = active || isSpotlight
      ? "#6366F1"
      : d.severity === "CRITICAL"
      ? "#EF4444"
      : d.severity === "HIGH"
      ? "#F59E0B"
      : "#64748B";
    return (
      <button
        key={n.id}
        ref={(el) => {
          if (el) nodeItemRefs.current[n.id] = el;
          else delete nodeItemRefs.current[n.id];
        }}
        type="button"
        onClick={() => handleNodeSelect(n.id)}
        className={`w-full rounded-md border px-2.5 py-1.5 text-left transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
          active || isSpotlight
            ? "border-[#6366F1]/55 bg-[#6366F1]/12"
            : "border-transparent hover:bg-[#1E222B]"
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="flex min-w-0 items-center gap-1.5 font-mono text-[10px] text-[#8B93A1]">
            <span
              className="h-1.5 w-1.5 shrink-0 rounded-full"
              style={{ backgroundColor: dotColor }}
            />
            <span className="truncate">
              S{d.stage} · {d.mitre_technique || "UNMAPPED"}
            </span>
          </span>
          <div className="flex shrink-0 items-center gap-1">
            {isCrit && (
              <span className="h-1.5 w-1.5 rounded-full bg-[#EF4444]" title="Critical path" />
            )}
            <span className="font-mono text-[9.5px] text-[#6B7280]">
              {fmtNum(d.event_count ?? 0)}
            </span>
          </div>
        </div>
        <div className="mt-0.5 truncate text-[12px] font-medium text-[#E6E8EC]">
          {d.label}
        </div>
        {(d.host || d.user || d.src_ip) && (
          <div className="truncate font-mono text-[10px] text-[#6B7280]">
            {d.host || d.user || d.src_ip}
          </div>
        )}
      </button>
    );
  }

  if (!rawNodes.length) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center bg-[#090A0C] p-8 text-center">
        <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-white/[0.08] bg-[#161920]">
          <Network className="h-5 w-5 text-[#6B7280]" />
        </div>
        <h3 className="text-[13.5px] font-medium text-white">No Attack Graph Loaded</h3>
        <p className="mt-1 max-w-sm text-[12px] text-[#8B93A1]">
          Choose a dataset from the sidebar or press{" "}
          <kbd className="rounded border border-white/[0.1] bg-[#161920] px-1.5 py-0.5 font-mono text-[10px] text-[#C5CBD6]">
            ⌘K
          </kbd>{" "}
          to launch an investigation.
        </p>
      </div>
    );
  }

  const showInspector = Boolean(selectedNode && !inspectorCollapsed);
  const isIpless = rawEdges.length === 0;
  const fitKey = `${datasetId}:${criticalOnly ? "crit" : "full"}:${laidOutNodes.length}`;

  const ac = metrics?.alert_compression || {};
  const rt = metrics?.correlation_runtime || {};
  const clusterMs = Number(rt.clustering_runtime_ms ?? 0);
  const graphMs = Number(rt.graph_runtime_ms ?? 0);
  const liveCoreMs = Number(rt.core_correlation_ms ?? clusterMs + graphMs);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-[#090A0C]">
      {/* Clean 36px Telemetry Strip (NO cryptic redundant S1..S7 pill clutter) */}
      <div className="flex h-9 shrink-0 items-center justify-between gap-2 overflow-x-auto border-b border-white/[0.08] bg-[#0F1115] px-3">
        <div className="flex shrink-0 items-center gap-2">
          {/* Alert Compression Pill */}
          <div className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#161920] px-2 py-0.5 font-mono text-[10.5px] text-[#C5CBD6]">
            <span className="text-white">{fmtNum(ac.raw_event_count ?? 0)}</span>
            <span className="text-[#6B7280]">raw →</span>
            <span className="text-white">{fmtNum(ac.cluster_count ?? rawNodes.length)}</span>
            <span className="text-[#6B7280]">clusters</span>
            <span className="text-white/15">·</span>
            <span className="text-[#6EE7B7]">
              {fmtNum(ac.compression_pct ?? 0, { maximumFractionDigits: 1 })}% reduced
            </span>
            <span className="text-white/15">·</span>
            <span className="text-[#FCD34D]">
              {liveCoreMs.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ms core
            </span>
          </div>

          {/* Multi-Source Mix Pills */}
          <div className="hidden items-center gap-1 md:flex">
            {SOURCE_ORDER.filter((s) => (sourceCounts[s] || 0) > 0).map((s) => (
              <span
                key={s}
                className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#161920] px-1.5 py-0.5 font-mono text-[10px] text-[#9BA3B0]"
              >
                <span>{SOURCE_LABEL[s]}</span>
                <span className="text-white">{sourceCounts[s].toLocaleString()}</span>
              </span>
            ))}
          </div>
        </div>

        {/* Right toolbar: Fit Graph button */}
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => setFitNonce((n) => n + 1)}
            className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-[#161920] px-2 py-0.5 text-[11px] font-medium text-[#E6E8EC] transition-colors duration-150 hover:bg-[#1E222B] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
            title="Fit entire graph in viewport"
          >
            <Maximize2 className="h-3 w-3 text-[#9BA3B0]" />
            Fit Graph
          </button>
        </div>
      </div>

      {/* 3-Pane Investigation Body */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        {/* Pane 1: Left Kill-Chain Navigator (252px, strictly ascending S1 → S7) */}
        {!navCollapsed ? (
          <aside className="flex w-[252px] shrink-0 flex-col border-r border-white/[0.08] bg-[#0F1115]">
            <div className="flex items-center justify-between border-b border-white/[0.08] px-3 py-2">
              <span className="text-[10.5px] font-semibold uppercase tracking-wider text-[#9BA3B0]">
                Kill-Chain Navigator
              </span>
              <button
                type="button"
                onClick={() => setNavCollapsed(true)}
                className="rounded p-1 text-[#6B7280] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
                title="Collapse navigator"
                aria-label="Collapse navigator"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Mode Toggle + Play / Step */}
            <div className="space-y-2 border-b border-white/[0.08] p-2.5">
              {!isIpless && (
                <div className="grid grid-cols-2 gap-1 rounded-md border border-white/[0.08] bg-[#090A0C] p-0.5">
                  <button
                    type="button"
                    onClick={() => handleSwitchMode(true)}
                    className={`inline-flex items-center justify-center gap-1 rounded px-2 py-1 text-[11px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                      criticalOnly
                        ? "bg-[#6366F1]/20 text-white"
                        : "text-[#8B93A1] hover:text-white"
                    }`}
                  >
                    <Focus className="h-3 w-3" />
                    Critical Path
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSwitchMode(false)}
                    className={`inline-flex items-center justify-center rounded px-2 py-1 text-[11px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                      !criticalOnly
                        ? "bg-[#6366F1]/20 text-white"
                        : "text-[#8B93A1] hover:text-white"
                    }`}
                  >
                    Full Graph
                  </button>
                </div>
              )}

              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={handleTogglePlay}
                  className={`inline-flex flex-1 items-center justify-center gap-1 rounded-md border px-2 py-1.5 text-[11px] font-medium transition-colors duration-150 focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1] ${
                    isPlaying
                      ? "border-[#6366F1]/50 bg-[#6366F1]/20 text-white"
                      : "border-white/[0.08] bg-[#161920] text-[#C5CBD6] hover:bg-[#1E222B]"
                  }`}
                >
                  {isPlaying ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                  {isPlaying ? "Pause" : "Play"}
                </button>
                <button
                  type="button"
                  onClick={handleNextStep}
                  className="inline-flex flex-1 items-center justify-center gap-1 rounded-md border border-white/[0.08] bg-[#161920] px-2 py-1.5 text-[11px] font-medium text-[#C5CBD6] transition-colors duration-150 hover:bg-[#1E222B] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
                >
                  <SkipForward className="h-3 w-3" />
                  Step
                </button>
              </div>
            </div>

            {/* Strictly Stage-Ordered Mapped List + Collapsed UNMAPPED Footer */}
            <div className="min-h-0 flex-1 overflow-y-auto p-2">
              <div className="space-y-0.5">
                {mappedNavNodes.map((n) => renderNavNodeButton(n))}
              </div>

              {unmappedNavNodes.length > 0 && (
                <div className="mt-3 border-t border-white/[0.08] pt-2">
                  <button
                    type="button"
                    onClick={() => setUnmappedOpen((v) => !v)}
                    className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-[10.5px] font-medium text-[#8B93A1] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
                  >
                    <span>
                      Unmapped Supporting ({unmappedNavNodes.length.toLocaleString()})
                    </span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 transition-transform duration-150 ${
                        unmappedOpen ? "rotate-180" : ""
                      }`}
                    />
                  </button>
                  {unmappedOpen && (
                    <div className="mt-1 space-y-0.5">
                      {unmappedNavNodes.map((n) => renderNavNodeButton(n))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </aside>
        ) : (
          <div className="flex w-9 shrink-0 flex-col items-center border-r border-white/[0.08] bg-[#0F1115] pt-2.5">
            <button
              type="button"
              onClick={() => setNavCollapsed(false)}
              className="rounded p-1.5 text-[#8B93A1] transition-colors duration-150 hover:bg-[#1E222B] hover:text-white focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
              title="Expand Kill-Chain Navigator"
              aria-label="Expand Kill-Chain Navigator"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* Pane 2: Center React Flow Canvas */}
        <div className="relative min-w-0 flex-1 bg-[#0B0C0E]">
          {/* Subtle top-left count badge */}
          <div className="pointer-events-none absolute left-3 top-3 z-10 flex items-center gap-2 rounded-md border border-white/[0.08] bg-[#161920]/90 px-2.5 py-1 font-mono text-[10.5px] text-[#9BA3B0] backdrop-blur">
            <span className="text-[#E6E8EC]">{laidOutNodes.length.toLocaleString()}</span>
            <span>
              {criticalOnly && !isIpless ? `/ ${rawNodes.length.toLocaleString()} nodes` : "nodes"}
            </span>
            <span className="text-white/15">·</span>
            <span className="text-[#E6E8EC]">{edges.length.toLocaleString()}</span>
            <span>edges</span>
          </div>

          {/* Hint pill when inspector and edge drawer are closed */}
          {!showInspector && !selectedEdge && (
            <div className="pointer-events-none absolute right-3 top-3 z-10 hidden items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#161920]/90 px-2.5 py-1 text-[11px] text-[#9BA3B0] backdrop-blur sm:inline-flex">
              <Info className="h-3 w-3 text-[#6366F1]" />
              Click any node or edge to inspect evidence &amp; approve containment
            </div>
          )}

          {/* Restore Inspector button when collapsed */}
          {selectedNode && inspectorCollapsed && (
            <button
              type="button"
              onClick={() => setInspectorCollapsed(false)}
              className="absolute right-3 top-3 z-10 inline-flex items-center gap-1 rounded-md border border-white/[0.1] bg-[#161920] px-2.5 py-1.5 text-[11px] font-medium text-[#E6E8EC] transition-colors duration-150 hover:bg-[#1E222B] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#6366F1]"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Inspector
            </button>
          )}

          <ReactFlow
            colorMode="dark"
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onNodeClick={(_, node) => {
              if (node.type === "stageHeaderNode") return;
              handleNodeSelect(node.id);
            }}
            onEdgeClick={(_, edge) => handleEdgeSelect(edge)}
            onPaneClick={() => {
              onSelectNode(null);
              setSelectedEdgeId(null);
            }}
            fitView
            fitViewOptions={{ padding: 0.2, maxZoom: 1.15 }}
            minZoom={0.18}
            maxZoom={1.8}
            proOptions={{ hideAttribution: true }}
          >
            <FitController fitKey={fitKey} fitNonce={fitNonce} />
            <Background
              variant={BackgroundVariant.Dots}
              color="rgba(255,255,255,0.08)"
              gap={22}
              size={1}
            />
            <Controls showInteractive={false} />
            {/* Show MiniMap ONLY in Full Graph mode with bright solid semantic fills */}
            {!criticalOnly && (
              <MiniMap
                pannable
                zoomable
                style={{ backgroundColor: "#161920", width: 168, height: 108 }}
                nodeColor={(n) => {
                  if (n.type === "stageHeaderNode") return "transparent";
                  if (n.id === selectedNodeId || n.data?._playbackState === "active") {
                    return "#6366F1";
                  }
                  const sev = String(n.data?.severity || "").toUpperCase();
                  if (sev === "CRITICAL") return "#EF4444";
                  if (sev === "HIGH") return "#F59E0B";
                  return "#64748B";
                }}
                nodeStrokeColor="#0F1115"
                nodeStrokeWidth={2}
                maskColor="rgba(9,10,12,0.72)"
              />
            )}
          </ReactFlow>

          {/* Guided Spotlight Story Bar (shown during Play/Step) */}
          {activePlaybackStage != null && playbackSpotlightNode && (
            <div className="absolute bottom-3 left-1/2 z-20 flex max-w-[92%] -translate-x-1/2 items-center gap-2 rounded-lg border border-white/[0.12] bg-[#161920]/95 px-3 py-2 text-[11.5px] shadow-2xl backdrop-blur">
              <div className="min-w-0 truncate">
                <span className="font-mono font-semibold text-[#A5B4FC]">
                  Step {playbackIndex + 1}/{sortedStages.length}
                </span>
                <span className="mx-1.5 text-white/20">·</span>
                <span className="font-medium text-white">
                  {STAGE_LABELS[activePlaybackStage] || `Stage ${activePlaybackStage}`}
                </span>
                <span className="mx-1.5 text-white/20">·</span>
                <span className="font-mono text-[#E6E8EC]">
                  {playbackSpotlightNode.data?.mitre_technique || "UNMAPPED"}
                </span>
                {playbackSpotlightNode.data?.host && (
                  <span className="ml-1.5 font-mono text-[#9BA3B0]">
                    on {playbackSpotlightNode.data.host}
                  </span>
                )}
              </div>

              <div className="flex shrink-0 items-center gap-1 border-l border-white/[0.08] pl-2">
                <button
                  type="button"
                  onClick={handlePrevStep}
                  disabled={playbackIndex <= 0}
                  className="rounded p-1 text-[#C5CBD6] hover:bg-[#1E222B] disabled:opacity-35"
                  title="Previous stage"
                  aria-label="Previous stage"
                >
                  <SkipBack className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={handleTogglePlay}
                  className="rounded bg-[#6366F1]/20 p-1 text-white hover:bg-[#6366F1]/35"
                  title={isPlaying ? "Pause" : "Play"}
                  aria-label={isPlaying ? "Pause" : "Play"}
                >
                  {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                </button>
                <button
                  type="button"
                  onClick={handleNextStep}
                  disabled={playbackIndex >= sortedStages.length - 1}
                  className="rounded p-1 text-[#C5CBD6] hover:bg-[#1E222B] disabled:opacity-35"
                  title="Next stage"
                  aria-label="Next stage"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={handleShowAll}
                  className="ml-1 rounded border border-white/[0.1] bg-[#0F1115] px-2 py-0.5 text-[10.5px] font-medium text-[#C5CBD6] hover:bg-[#1E222B] hover:text-white"
                >
                  Show All
                </button>
              </div>
            </div>
          )}

          {/* Edge Pivot Rationale Overlay */}
          {selectedEdge && !showInspector && (
            <div className="absolute right-3 top-3 z-20 w-[308px] rounded-lg border border-[#6366F1]/40 bg-[#161920]/95 p-3.5 text-[12px] shadow-xl backdrop-blur">
              <div className="mb-2 flex items-start justify-between gap-2">
                <div>
                  <div className="font-mono text-[9.5px] uppercase tracking-wider text-[#A5B4FC]">
                    Causal Edge Rationale
                  </div>
                  <div className="mt-0.5 font-mono text-[12px] font-medium text-white">
                    {selectedEdge.label || selectedEdge.data?.reason || "Entity Pivot"}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedEdgeId(null)}
                  className="rounded p-1 text-[#6B7280] hover:bg-[#1E222B] hover:text-white"
                  aria-label="Close edge rationale"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>

              {selectedEdgeEndpoints && (
                <div className="mb-2.5 space-y-1 rounded-md border border-white/[0.06] bg-[#0F1115] px-2.5 py-2 font-mono text-[10px]">
                  <div className="truncate text-[#C5CBD6]">
                    <span className="text-[#6B7280]">From:</span> S{selectedEdgeEndpoints.src?.data?.stage}{" "}
                    {selectedEdgeEndpoints.src?.data?.label}
                  </div>
                  <div className="truncate text-[#C5CBD6]">
                    <span className="text-[#6B7280]">To:</span> S{selectedEdgeEndpoints.tgt?.data?.stage}{" "}
                    {selectedEdgeEndpoints.tgt?.data?.label}
                  </div>
                </div>
              )}

              <div className="mb-2">
                <div className="mb-1 flex items-center justify-between font-mono text-[10px]">
                  <span className="text-[#8B93A1]">Confidence</span>
                  <span className="text-white">
                    {selectedEdge.data?.confidence != null
                      ? `${Math.round(Number(selectedEdge.data.confidence) * 100)}% (${selectedEdge.data.confidence})`
                      : "—"}
                  </span>
                </div>
                {selectedEdge.data?.confidence != null && (
                  <div className="h-1 w-full overflow-hidden rounded-full bg-white/[0.08]">
                    <div
                      className="h-full rounded-full bg-[#6366F1]"
                      style={{
                        width: `${Math.min(100, Math.round(Number(selectedEdge.data.confidence) * 100))}%`,
                      }}
                    />
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-1">
                {(selectedEdge.data?.pivot_entities || []).map((p) => (
                  <span
                    key={p}
                    className="rounded border border-white/[0.08] bg-[#0F1115] px-1.5 py-0.5 font-mono text-[10px] text-[#C5CBD6]"
                  >
                    {p}
                  </span>
                ))}
              </div>

              <div className="mt-2 flex items-center justify-between font-mono text-[10px] text-[#6B7280]">
                <span>Δt +{selectedEdge.data?.time_delta_s ?? 0}s</span>
                <span>Stage Δ +{selectedEdge.data?.stage_delta ?? 0}</span>
                {selectedEdge.data?.on_critical_path && (
                  <span className="text-[#FCA5A5]">Critical Path</span>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Pane 3: Right Contextual Inspector & Inline Containment Drawer (360px) */}
        {showInspector && (
          <div className="w-[360px] shrink-0">
            <NodeInspectorDrawer
              node={selectedNode}
              edges={rawEdges}
              playbookActions={playbookActions}
              onDecidePlaybook={onDecidePlaybook}
              onCollapse={() => setInspectorCollapsed(true)}
              onClose={() => onSelectNode(null)}
            />
          </div>
        )}
      </div>
    </div>
  );
}
