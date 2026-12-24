// Restrained enterprise semantic palette:
//   Critical Red    #EF4444
//   Warning Amber   #F59E0B
//   Healthy Emerald #10B981
//   Brand Accent    #6366F1 (strictly for active selection, focus rings, primary CTAs)
//   Low-strain dark neutrals for non-critical metadata

const NEUTRAL = {
  border: "#3F4552",
  bg: "rgba(255, 255, 255, 0.04)",
  text: "#9BA3B0",
  badge: "bg-white/[0.04] text-[#C5CBD6] border-white/[0.08]",
  dot: "#6B7280",
};

const CRITICAL = {
  border: "#EF4444",
  bg: "rgba(239, 68, 68, 0.10)",
  text: "#FCA5A5",
  badge: "bg-[#EF4444]/10 text-[#FCA5A5] border-[#EF4444]/25",
  dot: "#EF4444",
};

const WARNING = {
  border: "#F59E0B",
  bg: "rgba(245, 158, 11, 0.10)",
  text: "#FCD34D",
  badge: "bg-[#F59E0B]/10 text-[#FCD34D] border-[#F59E0B]/25",
  dot: "#F59E0B",
};

export function getSeverityColor(severity) {
  const s = String(severity || "").toUpperCase();
  if (s === "CRITICAL") return "#EF4444";
  if (s === "HIGH" || s === "MEDIUM") return "#F59E0B";
  return "#525866";
}

export function getTacticStyle(tactic, stage) {
  const st = Number(stage || 0);
  const tac = String(tactic || "").toLowerCase();
  if (tac.includes("exfil") || tac.includes("impact") || st === 7) return CRITICAL;
  if (tac.includes("lateral") || tac.includes("credential") || tac.includes("command") || st === 4 || st === 5) {
    return WARNING;
  }
  return NEUTRAL;
}

export const SEVERITY_BADGES = {
  CRITICAL: "bg-[#EF4444]/10 text-[#FCA5A5] border-[#EF4444]/25",
  HIGH: "bg-[#F59E0B]/10 text-[#FCD34D] border-[#F59E0B]/25",
  MEDIUM: "bg-[#F59E0B]/[0.07] text-[#FDE68A] border-[#F59E0B]/20",
  LOW: "bg-white/[0.04] text-[#9BA3B0] border-white/[0.08]",
};

export const LEGEND_TACTICS = [
  { stage: 1, name: "Discovery" },
  { stage: 2, name: "Initial Access" },
  { stage: 3, name: "Command & Control" },
  { stage: 4, name: "Credential Access" },
  { stage: 5, name: "Lateral Movement" },
  { stage: 6, name: "Persistence" },
  { stage: 7, name: "Exfiltration" },
];
