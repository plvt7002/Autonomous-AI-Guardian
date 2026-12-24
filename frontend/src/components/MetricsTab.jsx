import React from "react";
import { Activity, CheckCircle2, Gauge, Layers, Loader2, ShieldAlert, Timer } from "lucide-react";

function fmtNum(val, opts) {
  if (val == null || Number.isNaN(Number(val))) return "—";
  return Number(val).toLocaleString(undefined, opts);
}

function fmtMs(val) {
  if (val == null || Number.isNaN(Number(val))) return "0";
  return Number(val).toLocaleString(undefined, { maximumFractionDigits: 3 });
}

function liveCoreLabel(val) {
  if (val == null || Number.isNaN(Number(val))) return "0";
  return Number(val).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function MetricCard({ title, value, subtitle, icon: Icon, pct, segments, barColor = "bg-[#6366F1]" }) {
  return (
    <div className="flex flex-col rounded-xl border border-white/[0.08] bg-[#161920] p-5">
      <div className="mb-3 flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-[#8B93A1]">
          {title}
        </span>
        <Icon className="h-4 w-4 shrink-0 text-[#6B7280]" />
      </div>
      <div className="font-mono text-[24px] font-semibold tracking-tight text-white">
        {value}
      </div>
      <p className="mt-1 font-mono text-[11px] text-[#6B7280]">{subtitle}</p>
      {Array.isArray(segments) && segments.length > 0 ? (
        <div className="mt-auto pt-4">
          <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
            {segments.map((seg) => (
              <div
                key={seg.label}
                title={`${seg.label}: ${fmtMs(seg.value)} ms`}
                className={`h-full transition-all duration-300 ${seg.color}`}
                style={{ width: `${Math.max(0, seg.pct)}%` }}
              />
            ))}
          </div>
        </div>
      ) : typeof pct === "number" ? (
        <div className="mt-auto pt-4">
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
            <div
              className={`h-full rounded-full transition-all duration-300 ${barColor}`}
              style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default function MetricsTab({ metrics, benchmarks = [], benchmarksLoading = false }) {
  if (!metrics) {
    return (
      <div className="flex flex-1 items-center justify-center p-8 text-[12.5px] text-[#6B7280]">
        Select a dataset to inspect validation benchmarks.
      </div>
    );
  }

  const ac = metrics.alert_compression || {};
  const sr = metrics.attack_stage_recall || {};
  const ma = metrics.mitre_mapping_accuracy || {};
  const rt = metrics.correlation_runtime || {};
  const gs = metrics.graph_stats || {};
  const sc = metrics.soar_containment || {};

  const stageLabel = sr.metric_label || "Attack-Stage Recall";
  const clusterMs = Number(rt.clustering_runtime_ms ?? 0);
  const graphMs = Number(rt.graph_runtime_ms ?? 0);
  const coreMs = Number(rt.core_correlation_ms ?? clusterMs + graphMs);
  const soarMs = Number(rt.soar_runtime_ms ?? 0);
  const validationMs = Number(rt.validation_runtime_ms ?? 0);
  const totalMs = Number(rt.total_correlation_runtime_ms ?? 0);
  const overheadMs = Number(
    rt.overhead_runtime_ms ?? Math.max(0, totalMs - clusterMs - graphMs - soarMs - validationMs)
  );
  const denom = totalMs > 0 ? totalMs : Math.max(1, coreMs + soarMs + validationMs + overheadMs);

  const runtimeSegments = [
    { label: "Clustering", value: clusterMs, pct: (clusterMs / denom) * 100, color: "bg-[#6366F1]" },
    { label: "Graph DAG", value: graphMs, pct: (graphMs / denom) * 100, color: "bg-[#818CF8]" },
    { label: "SOAR", value: soarMs, pct: (soarMs / denom) * 100, color: "bg-[#10B981]" },
    { label: "Eval", value: validationMs, pct: (validationMs / denom) * 100, color: "bg-[#F59E0B]" },
    { label: "API Overhead", value: overheadMs, pct: (overheadMs / denom) * 100, color: "bg-[#525866]" },
  ];

  const activeKey = metrics.dataset_key || "";
  const fallbackRows = [
    {
      key: activeKey || "active",
      dataset: metrics.dataset_label || "Active Dataset",
      provenance: metrics.dataset_provenance || "real",
      raw_alerts: ac.raw_event_count ?? 0,
      clustered_incidents: ac.cluster_count ?? 0,
      signal_clusters: ac.signal_clusters ?? 0,
      noise_clusters: ac.noise_clusters ?? 0,
      alert_compression_ratio: ac.compression_ratio ?? 0,
      alert_compression_pct: ac.compression_pct ?? 0,
      stage_metric_label: stageLabel,
      is_independent_ground_truth: sr.is_independent_ground_truth,
      stage_recall_pct: sr.stage_recall_pct,
      stages_matched_count: (sr.matched_stages || []).length,
      stages_expected_count: (sr.expected_stages || []).length,
      mitre_accuracy_pct: ma.accuracy_pct,
      mitre_exact_matches: ma.exact_matches ?? 0,
      mitre_labeled_events: ma.labeled_events ?? 0,
      correlation_runtime_ms: coreMs,
      graph_nodes: gs.node_count ?? 0,
      graph_edges: gs.edge_count ?? 0,
    },
  ];
  // Overlay live core runtime onto the active row so Graph bar, KPI card, and table match identically
  const tableRows = (benchmarks.length > 0 ? benchmarks : fallbackRows).map((row) =>
    row.key && row.key === activeKey
      ? { ...row, correlation_runtime_ms: coreMs }
      : row
  );

  return (
    <div className="flex-1 overflow-y-auto p-5 pb-10">
      <div className="mx-auto max-w-[1440px] space-y-4">
        {/* Top 4 Benchmark Cards (never duplicated elsewhere on this screen) */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          <MetricCard
            title="Alert Compression Ratio"
            value={ac.compression_ratio ? `${fmtNum(ac.compression_ratio, { maximumFractionDigits: 2 })}x` : "—"}
            subtitle={`${fmtNum(ac.raw_event_count ?? 0)} raw → ${fmtNum(ac.cluster_count ?? 0)} clusters (${fmtNum(ac.compression_pct ?? 0, { maximumFractionDigits: 2 })}%)`}
            icon={Layers}
            pct={ac.compression_pct}
            barColor="bg-[#6366F1]"
          />
          <MetricCard
            title={stageLabel}
            value={sr.stage_recall_pct != null ? `${fmtNum(sr.stage_recall_pct, { maximumFractionDigits: 2 })}%` : "N/A"}
            subtitle={
              sr.is_independent_ground_truth
                ? `${fmtNum((sr.matched_stages || []).length)}/${fmtNum((sr.expected_stages || []).length)} GT stages · Independent ground truth`
                : `${fmtNum((sr.matched_stages || []).length)}/${fmtNum((sr.expected_stages || []).length)} MITRE-mapped stages · Excludes unmapped OS events`
            }
            icon={CheckCircle2}
            pct={sr.stage_recall_pct}
            barColor="bg-[#10B981]"
          />
          <MetricCard
            title="MITRE Mapping Agreement (Rule-Aligned)"
            value={ma.accuracy_pct != null ? `${fmtNum(ma.accuracy_pct, { maximumFractionDigits: 2 })}%` : "N/A"}
            subtitle={`${fmtNum(ma.exact_matches ?? 0)} / ${fmtNum(ma.labeled_events ?? 0)} exact · Parser-to-mapper ATT&CK v14.1`}
            icon={ShieldAlert}
            pct={ma.accuracy_pct}
            barColor="bg-[#F59E0B]"
          />
          <MetricCard
            title="End-to-End API Runtime"
            value={`${fmtMs(totalMs)} ms`}
            subtitle={`Core ${liveCoreLabel(coreMs)} · SOAR ${fmtMs(soarMs)} · Eval ${fmtMs(validationMs)} · OH ${fmtMs(overheadMs)} ms`}
            icon={Timer}
            segments={runtimeSegments}
          />
        </div>

        {/* 4-Row Cross-Dataset Benchmark Comparison Table */}
        <div className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#161920]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] px-5 py-3.5">
            <div>
              <h2 className="text-[13px] font-semibold text-white">
                Cross-Dataset Benchmark Comparison
              </h2>
              <p className="mt-0.5 text-[11.5px] text-[#8B93A1]">
                Core correlation (Cluster + Graph) evaluated identically across all 4 datasets. MITRE agreement reflects deterministic parser-to-mapper ATT&amp;CK v14.1 validation.
              </p>
            </div>
            {benchmarksLoading && (
              <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-[#8B93A1]">
                <Loader2 className="h-3 w-3 animate-spin" /> Loading benchmarks…
              </span>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse text-left text-[12px]">
              <thead>
                <tr className="border-b border-white/[0.08] bg-[#0F1115] font-mono text-[10px] uppercase tracking-wider text-[#6B7280]">
                  <th className="px-4 py-2.5 font-medium">Dataset</th>
                  <th className="px-4 py-2.5 font-medium">Provenance</th>
                  <th className="px-4 py-2.5 text-right font-medium">Raw Alerts</th>
                  <th className="px-4 py-2.5 text-right font-medium">Clusters (Sig / Noise)</th>
                  <th className="px-4 py-2.5 text-right font-medium">Nodes / Edges</th>
                  <th className="px-4 py-2.5 text-right font-medium">Compression</th>
                  <th className="px-4 py-2.5 text-right font-medium">Stage Coverage</th>
                  <th className="px-4 py-2.5 text-right font-medium">MITRE Agreement (Rule-Aligned)</th>
                  <th className="px-4 py-2.5 text-right font-medium">Core Runtime (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {tableRows.map((row) => {
                  const isActive = row.key && row.key === activeKey;
                  return (
                    <tr
                      key={row.key || row.dataset}
                      className={`transition-colors duration-100 ${
                        isActive ? "bg-[#6366F1]/[0.07]" : "hover:bg-[#1E222B]"
                      }`}
                    >
                      <td className="px-4 py-3 font-medium text-white">
                        <div className="flex items-center gap-2">
                          <span>{row.short_label || row.dataset}</span>
                          {isActive && (
                            <span className="rounded border border-[#6366F1]/35 bg-[#6366F1]/15 px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase text-[#C7D2FE]">
                              Active
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-medium uppercase ${
                            row.provenance === "simulated"
                              ? "border-[#F59E0B]/25 bg-[#F59E0B]/10 text-[#FCD34D]"
                              : "border-[#10B981]/25 bg-[#10B981]/10 text-[#6EE7B7]"
                          }`}
                        >
                          {row.provenance || "real"}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#E6E8EC]">
                        {fmtNum(row.raw_alerts)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#E6E8EC]">
                        {fmtNum(row.clustered_incidents)}{" "}
                        <span className="text-[#6B7280]">
                          ({fmtNum(row.signal_clusters)} / {fmtNum(row.noise_clusters)})
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#E6E8EC]">
                        {fmtNum(row.graph_nodes)}{" "}
                        <span className="text-[#6B7280]">/ {fmtNum(row.graph_edges)}</span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#C5CBD6]">
                        {row.alert_compression_ratio
                          ? `${fmtNum(row.alert_compression_ratio, { maximumFractionDigits: 2 })}x`
                          : "—"}{" "}
                        <span className="text-[#6B7280]">
                          ({fmtNum(row.alert_compression_pct ?? 0, { maximumFractionDigits: 2 })}%)
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#6EE7B7]">
                        {row.stage_recall_pct != null
                          ? `${fmtNum(row.stage_recall_pct, { maximumFractionDigits: 2 })}%`
                          : "N/A"}{" "}
                        <span className="text-[#6B7280]">
                          ({fmtNum(row.stages_matched_count)}/{fmtNum(row.stages_expected_count)}{" "}
                          {row.is_independent_ground_truth ? "GT" : "preserv."})
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[#FCD34D]">
                        {row.mitre_accuracy_pct != null
                          ? `${fmtNum(row.mitre_accuracy_pct, { maximumFractionDigits: 2 })}%`
                          : "N/A"}{" "}
                        <span className="text-[#6B7280]">
                          ({fmtNum(row.mitre_exact_matches)}/{fmtNum(row.mitre_labeled_events)})
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-white">
                        {liveCoreLabel(row.correlation_runtime_ms)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* 3 Detail Breakdown Panels */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          <div className="rounded-xl border border-white/[0.08] bg-[#161920] p-5">
            <div className="mb-3 flex items-center gap-2 text-[11.5px] font-semibold text-white">
              <Gauge className="h-4 w-4 text-[#8B93A1]" /> Noise Suppression
            </div>
            <dl className="space-y-2 text-[12px]">
              {[
                ["Raw Events Ingested", fmtNum(ac.raw_event_count)],
                ["After Sliding-Window Dedup", fmtNum(ac.deduplicated_event_count)],
                ["Dedup Reduction", `${fmtNum(ac.dedup_reduction_pct ?? 0, { maximumFractionDigits: 2 })}%`],
                ["Final Signal Clusters", fmtNum(ac.signal_clusters)],
                ["Suppressed Noise Clusters", fmtNum(ac.noise_clusters)],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between border-b border-white/[0.06] pb-2 last:border-0 last:pb-0">
                  <dt className="text-[#8B93A1]">{k}</dt>
                  <dd className="font-mono font-medium text-white">{v ?? "—"}</dd>
                </div>
              ))}
            </dl>
          </div>

          <div className="rounded-xl border border-white/[0.08] bg-[#161920] p-5">
            <div className="mb-3 flex items-center gap-2 text-[11.5px] font-semibold text-white">
              <Activity className="h-4 w-4 text-[#8B93A1]" /> Causal Graph Topology
            </div>
            <dl className="space-y-2 text-[12px]">
              {[
                ["Signal Graph Nodes", fmtNum(gs.node_count)],
                ["Causal Edges Inferred", fmtNum(gs.edge_count)],
                ["Acyclic (Valid DAG)", gs.is_dag ? "Yes" : "No"],
                ["Critical Path Length", fmtNum(gs.longest_path_length)],
                ["Connected Components", fmtNum(gs.connected_components)],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between border-b border-white/[0.06] pb-2 last:border-0 last:pb-0">
                  <dt className="text-[#8B93A1]">{k}</dt>
                  <dd className="font-mono font-medium text-white">{v ?? "—"}</dd>
                </div>
              ))}
            </dl>
          </div>

          <div className="rounded-xl border border-white/[0.08] bg-[#161920] p-5">
            <div className="mb-3 flex items-center gap-2 text-[11.5px] font-semibold text-white">
              <ShieldAlert className="h-4 w-4 text-[#8B93A1]" /> Runtime &amp; SOAR Breakdown
            </div>
            <dl className="space-y-2 text-[12px]">
              {[
                ["Clustering + Graph (Core)", `${fmtMs(coreMs)} ms (${fmtMs(clusterMs)} + ${fmtMs(graphMs)})`],
                ["SOAR Evaluation", `${fmtMs(soarMs)} ms`],
                ["MITRE & Stage Validation", `${fmtMs(validationMs)} ms`],
                ["API / Copilot Overhead", `${fmtMs(overheadMs)} ms`],
                ["Total End-to-End API Runtime", `${fmtMs(totalMs)} ms`],
                ["Actions / Blocked / Isolated / Disabled", `${fmtNum(sc.total_chain_actions ?? 0)} / ${fmtNum(sc.blocked_ips_count ?? 0)} / ${fmtNum(sc.isolated_hosts_count ?? 0)} / ${fmtNum(sc.disabled_users_count ?? 0)}`],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between gap-2 border-b border-white/[0.06] pb-2 last:border-0 last:pb-0">
                  <dt className="text-[#8B93A1]">{k}</dt>
                  <dd className="font-mono font-medium text-white">{v ?? "—"}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </div>
    </div>
  );
}
