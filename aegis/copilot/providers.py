"""LLM Provider abstraction layer with deterministic offline template and external HTTP adapters."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
import uuid
import httpx

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.copilot.guardrails import format_report_markdown, validate_incident_report
from aegis.copilot.prompt import SYSTEM_PROMPT
from aegis.copilot.schemas import IncidentContext, IncidentReport

logger = get_logger("copilot.providers")


class BaseLLMProvider(ABC):
    """Abstract interface for Copilot report generation backends."""

    @abstractmethod
    def generate_report(self, context: IncidentContext, prompt: str) -> IncidentReport:
        """Generate a structured IncidentReport from an IncidentContext."""
        pass


class OfflineTemplateProvider(BaseLLMProvider):
    """Deterministic, zero-dependency offline report generator.

    Transforms structured AEGIS telemetry into an evidence-bounded, human-readable
    analyst report without external network calls or non-deterministic hallucinations.
    """

    def __init__(self):
        self.provider_name = "offline_template"

    def generate_report(self, context: IncidentContext, prompt: str = "") -> IncidentReport:
        """Construct structured report deterministically from context facts."""
        is_fraud = context.category == "FRAUD_RING" or context.fraud is not None

        if is_fraud:
            report = self._build_fraud_report(context)
        else:
            report = self._build_network_report(context)

        # Validate against guardrails
        is_valid, notes = validate_incident_report(report, context)
        report.is_valid = is_valid
        report.validation_notes = notes
        report.raw_markdown = format_report_markdown(report)
        return report

    def _build_network_report(self, ctx: IncidentContext) -> IncidentReport:
        """Build deterministic report for Network Intrusion and Anomaly alerts."""
        det = ctx.detection
        attack_type = det.get("attack_type", ctx.title)
        conf_pct = f"{ctx.confidence_score * 100:.1f}%"
        src_ip = ctx.threat_intel.get("source_ip") if ctx.threat_intel else None
        dst_ip = ctx.threat_intel.get("destination_ip") if ctx.threat_intel else None

        # 1. Executive Summary
        src_desc = f" originating from host `{src_ip}`" if src_ip else ""
        exec_summary = (
            f"AEGIS Autonomous Detection Engine identified a high-confidence {ctx.severity} severity "
            f"security event: **{attack_type}**{src_desc}. "
            f"Deterministic ML classifiers evaluated this activity with a {conf_pct} confidence score. "
            f"Mitigation playbooks have been triggered in accordance with configured SOC safety policies."
        )

        # 2. Detection Summary
        det_method = det.get("detection_method", ctx.source)
        anom_score = f" (anomaly score: {det['anomaly_score']:.4f})" if "anomaly_score" in det else ""
        det_summary = (
            f"The event was classified as **{det.get('verdict', 'SUSPICIOUS')}** via `{det_method}` "
            f"with an empirical confidence score of {conf_pct}{anom_score}. "
            f"Detection telemetry was processed through the multi-stage feature extraction pipeline."
        )

        # 3. Observed Evidence (Strict Telemetry Facts)
        evidence = [
            f"Attack Vector: {attack_type}",
            f"Detection Confidence: {conf_pct}",
            f"Alert Source Module: {ctx.source}",
        ]
        if src_ip:
            evidence.append(f"Source IP (demo context): {src_ip}")
        if dst_ip:
            evidence.append(f"Target Destination IP (demo context): {dst_ip}")
        if "top_contributing_features" in det and isinstance(det["top_contributing_features"], list):
            feats = det["top_contributing_features"]
            feat_strs = []
            for f in feats[:4]:
                if isinstance(f, dict):
                    fname = f.get("feature_name") or f.get("feature", "feat")
                    fval = f.get("score") if f.get("score") is not None else f.get("shap_value", 0.0)
                    feat_strs.append(f"{fname}: {float(fval):+.4f}")
                else:
                    feat_strs.append(str(f))
            if feat_strs:
                evidence.append(f"Top SHAP Attributions: {', '.join(feat_strs)}")

        # 4. Analyst Interpretation (Cautious Derived Explanation)
        interpretation = (
            f"The detected telemetry exhibits characteristics consistent with {attack_type}. "
            "Active host exploitation or secondary payload delivery was not established from current network flow telemetry."
        )

        # 5. Threat Intelligence
        if ctx.threat_intel:
            ti = ctx.threat_intel
            rep = ti.get("reputation_score")
            rep_str = f"Reputation score: {rep}/100 (demo context)" if rep is not None else "Reputation score: Not available in telemetry"
            actors = ", ".join(ti.get("threat_actors", []))
            actors_str = f"Associated Threat Actors (illustrative): {actors}" if actors else "Associated Threat Actors: None identified in local intelligence"
            iocs = ", ".join(ti.get("ioc_matches", []))
            iocs_str = f"Matched IOCs: {iocs}" if iocs else "Matched IOCs: None in active cache"
            source_desc = "Local SQLite Cache" if ti.get("cached") else "Threat Intelligence Engine"
            ti_summary = f"{rep_str}. {iocs_str}. {actors_str}. Source: {source_desc}."
        else:
            ti_summary = "Threat intelligence enrichment not available in AEGIS telemetry."

        # 6. MITRE Context
        if ctx.mitre_attack:
            mitre_entries = []
            for m in ctx.mitre_attack:
                mitre_entries.append(
                    f"`{m.get('technique_id')}` - **{m.get('technique_name')}** (Tactic: {m.get('tactic_name', 'Unknown')})"
                )
            mitre_summary = "Mapped MITRE ATT&CK Techniques:\n" + "\n".join(f"- {e}" for e in mitre_entries)
        else:
            mitre_summary = "MITRE ATT&CK mapping: Not available / not directly established by current telemetry."

        # 7. Impact & Risk
        impact = (
            f"Severity is assessed as **{ctx.severity}**. The observed {attack_type} pattern indicates "
            "potential network reconnaissance or probing activity. "
            "Immediate exposure is constrained by automated perimeter defense actions."
        )

        # 8. Current Response
        soar_actions = ctx.soar.get("actions", [])
        if soar_actions:
            action_descs = []
            for a in soar_actions:
                action_descs.append(f"**{a.get('action_type')}** on `{a.get('target')}` (Status: `{a.get('status')}`)")
            pb_matched = ", ".join(ctx.soar.get("playbooks_matched", [])) or "default_policy"
            resp_summary = f"Triggered SOAR Playbook(s): `{pb_matched}`.\nExecuted / Staged Actions: " + "; ".join(action_descs)
        else:
            resp_summary = "No automated SOAR actions executed for this alert."

        # 9. Analyst Next Steps
        next_steps = [
            f"Verify source endpoint `{src_ip or 'traffic origin'}` against perimeter firewall logs.",
            "Review associated network flow captures for secondary connection attempts.",
            "Confirm that automated containment actions remain effective in the local sandbox store.",
            "Correlate event timestamp with authentication logs on targeted destination assets.",
        ]

        # 10. Limitations & Provenance Disclosure
        limitations = [
            "Dataset provenance: Flow metrics originate from historical CIC-IDS2017 NetFlow records (source file preserved).",
            "Illustrative demo context: Endpoint IP addresses, threat actor tags, and reputation scores are synthetic enrichments attached for SOC demonstration.",
            "Timestamps represent local demo replay and processing times, not original network capture times.",
            "Encrypted application layer payload contents were not inspected by flow telemetry.",
            "Threat actor attribution is unconfirmed without external host forensic artifacts.",
            "Telemetry reflects local network sensor vantage point in an isolated sandbox environment.",
        ]

        return IncidentReport(
            report_id=f"rep-{uuid.uuid4().hex[:12]}",
            alert_id=ctx.alert_id,
            generated_at=datetime.now(timezone.utc),
            provider=self.provider_name,
            is_valid=True,
            executive_summary=exec_summary,
            detection_summary=det_summary,
            observed_evidence=evidence,
            evidence_breakdown=evidence,
            analyst_interpretation=interpretation,
            threat_intelligence=ti_summary,
            mitre_context=mitre_summary,
            impact_and_risk=impact,
            current_response=resp_summary,
            recommended_analyst_next_steps=next_steps,
            limitations_and_missing_info=limitations,
        )

    def _build_fraud_report(self, ctx: IncidentContext) -> IncidentReport:
        """Build deterministic report for Coordinated Fraud Ring / Graph Syndicate alerts."""
        fr = ctx.fraud or {}
        ring_id = fr.get("ring_id", "ring-cluster-unknown")
        score_pct = f"{ctx.confidence_score * 100:.1f}%"
        accs = fr.get("member_accounts", [])
        devs = fr.get("shared_devices", [])
        ips = fr.get("shared_ips", [])
        merchs = fr.get("merchants", [])
        total_amt = fr.get("total_amount", 0.0)
        backend = fr.get("backend", "graphsage")

        # 1. Executive Summary
        exec_summary = (
            f"AEGIS Fraud Analytics Engine detected a coordinated multi-account syndicate (**{ring_id}**) "
            f"involving {len(accs)} interconnected accounts, {len(devs)} shared hardware devices, "
            f"and {len(ips)} shared IP addresses with a total transacted volume of ${total_amt:,.2f}. "
            f"Graph-based risk scoring assessed this cluster at **{ctx.severity}** risk ({score_pct} confidence)."
        )

        # 2. Detection Summary
        det_summary = (
            f"Graph-based risk scoring was executed using the `{backend}` detector backend. "
            f"The account cluster was isolated via bipartite projection over shared hardware identifiers "
            f"and proxy network endpoints, generating a composite risk score of {score_pct}."
        )

        # 3. Observed Evidence (Strict Telemetry Facts)
        evidence = [
            f"Syndicate Cluster ID: {ring_id}",
            f"Composite Fraud Risk Score: {score_pct}",
            f"Member Accounts ({len(accs)}): {', '.join(accs[:6])}{' (+more)' if len(accs) > 6 else ''}",
            f"Shared Physical Devices ({len(devs)}): {', '.join(devs)}",
            f"Shared IP Endpoints ({len(ips)}): {', '.join(ips)}",
            f"Target Merchants ({len(merchs)}): {', '.join(merchs)}",
            f"Total Transacted Amount: ${total_amt:,.2f} across {fr.get('transaction_count', len(accs))} operations",
        ]
        for ev in fr.get("evidence", []):
            evidence.append(f"Topology Proof: {ev}")

        # 4. Analyst Interpretation (Derived Cautious Assessment)
        interpretation = (
            f"Graph connectivity demonstrates that {len(accs)} separate accounts share {len(devs)} hardware device(s) "
            f"and {len(ips)} IP address(es) to conduct transactions totaling ${total_amt:,.2f}. "
            "This structural overlap indicates coordinated multi-account connectivity. "
            "Criminal intent, synthetic identity fraud, or money laundering is not established solely from telemetry "
            "and requires manual review by the organization's fraud and compliance team."
        )

        # 5. Threat Intelligence
        if ips:
            ti_summary = (
                f"Shared IP endpoints ({', '.join(ips)}) were checked against local network intelligence. "
                "Endpoint reuse across multiple disparate account tokens was observed in the entity graph."
            )
        else:
            ti_summary = "Threat intelligence enrichment not available in AEGIS telemetry."

        # 6. MITRE Context (Explicitly unmapped for pure financial fraud rings without network exploitation)
        if ctx.mitre_attack:
            mitre_entries = []
            for m in ctx.mitre_attack:
                mitre_entries.append(
                    f"`{m.get('technique_id')}` - **{m.get('technique_name')}** (Tactic: {m.get('tactic_name', 'Unknown')})"
                )
            mitre_summary = "Mapped MITRE ATT&CK Techniques:\n" + "\n".join(f"- {e}" for e in mitre_entries)
        else:
            mitre_summary = "MITRE ATT&CK mapping: Not available / not directly established by current telemetry."

        # 7. Impact & Risk
        impact = (
            f"Monetary transacted volume across {len(merchs)} merchant endpoint(s) is ${total_amt:,.2f}. "
            "Rapid multi-account transacting across common devices presents operational and chargeback risk."
        )

        # 8. Current Response
        soar_actions = ctx.soar.get("actions", [])
        action_descs = []
        for a in soar_actions:
            action_descs.append(f"**{a.get('action_type')}** on `{a.get('target')}` (Status: `{a.get('status')}`)")
        resp_summary = (
            "Automated Step-Up MFA Challenge (`MFA_REQUIRED`) executed in sandbox. "
            f"Account Freeze (`FREEZE_ACCOUNT`) staged as `PENDING_APPROVAL` awaiting fraud specialist review.\n"
            + ("Actions: " + "; ".join(action_descs) if action_descs else "")
        )

        # 9. Analyst Next Steps (Advisory without legal mandate assertions)
        next_steps = [
            f"Review entity graph visualization for syndicate cluster `{ring_id}` in the SOC dashboard.",
            f"Inspect and approve pending `FREEZE_ACCOUNT` action for primary account `{fr.get('primary_account', 'primary')}` if containment is warranted.",
            "Verify device fingerprints with merchant anti-fraud records to evaluate secondary account links.",
            "Consider review by the organization's fraud and compliance team to determine if formal reporting is warranted.",
        ]

        # 10. Limitations
        limitations = [
            "Cardholder identity verification relies on issuer banking records not stored in AEGIS.",
            "Off-chain or external P2P settlement channels outside the observed transaction stream are unconfirmed.",
        ]

        return IncidentReport(
            report_id=f"rep-{uuid.uuid4().hex[:12]}",
            alert_id=ctx.alert_id,
            generated_at=datetime.now(timezone.utc),
            provider=self.provider_name,
            is_valid=True,
            executive_summary=exec_summary,
            detection_summary=det_summary,
            observed_evidence=evidence,
            evidence_breakdown=evidence,
            analyst_interpretation=interpretation,
            threat_intelligence=ti_summary,
            mitre_context=mitre_summary,
            impact_and_risk=impact,
            current_response=resp_summary,
            recommended_analyst_next_steps=next_steps,
            limitations_and_missing_info=limitations,
        )


class MockLLMProvider(BaseLLMProvider):
    """Simulated LLM Provider returning JSON responses for testing and prompt injection evaluation."""

    def __init__(self, should_fail: bool = False, timeout_delay: float = 0.0):
        self.provider_name = "mock_llm"
        self.should_fail = should_fail
        self.timeout_delay = timeout_delay
        self.offline_fallback = OfflineTemplateProvider()

    def generate_report(self, context: IncidentContext, prompt: str = "") -> IncidentReport:
        if self.should_fail:
            raise RuntimeError("Simulated upstream LLM provider failure.")

        # Generate base report from template, then mark provider as mock_llm
        report = self.offline_fallback.generate_report(context, prompt)
        report.provider = self.provider_name
        report.raw_markdown = format_report_markdown(report)
        return report


class HttpLLMProvider(BaseLLMProvider):
    """Configurable HTTP LLM Provider for OpenAI-compatible REST endpoints or generic LLMs."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        api_url: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ):
        settings = get_settings()
        self.api_key = api_key or settings.COPILOT_API_KEY
        self.model = model or settings.COPILOT_MODEL
        self.api_url = api_url or settings.COPILOT_API_URL or "https://api.openai.com/v1/chat/completions"
        self.timeout_seconds = timeout_seconds or settings.COPILOT_TIMEOUT_SECONDS
        self.provider_name = f"http_llm ({self.model})"
        self.offline_fallback = OfflineTemplateProvider()

    def generate_report(self, context: IncidentContext, prompt: str) -> IncidentReport:
        """Call external LLM via HTTP and parse structured JSON into IncidentReport."""
        if not self.api_key or not self.api_key.strip():
            logger.warning("[COPILOT_NO_KEY] No API key configured; falling back to deterministic offline template.")
            return self.offline_fallback.generate_report(context, prompt)

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.1,
        }

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(self.api_url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()

            content_str = data["choices"][0]["message"]["content"]
            parsed_json = json.loads(content_str)

            evidence_items = (
                parsed_json.get("observed_evidence")
                or parsed_json.get("evidence_breakdown", [])
            )

            report = IncidentReport(
                report_id=f"rep-{uuid.uuid4().hex[:12]}",
                alert_id=context.alert_id,
                generated_at=datetime.now(timezone.utc),
                provider=self.provider_name,
                is_valid=True,
                executive_summary=parsed_json.get("executive_summary", ""),
                detection_summary=parsed_json.get("detection_summary", ""),
                observed_evidence=evidence_items,
                evidence_breakdown=evidence_items,
                analyst_interpretation=parsed_json.get("analyst_interpretation", ""),
                threat_intelligence=parsed_json.get("threat_intelligence", ""),
                mitre_context=parsed_json.get("mitre_context", ""),
                impact_and_risk=parsed_json.get("impact_and_risk", ""),
                current_response=parsed_json.get("current_response", ""),
                recommended_analyst_next_steps=parsed_json.get("recommended_analyst_next_steps", []),
                limitations_and_missing_info=parsed_json.get("limitations_and_missing_info", []),
            )

            is_valid, notes = validate_incident_report(report, context)
            report.is_valid = is_valid
            report.validation_notes = notes
            if not is_valid:
                logger.warning(f"[COPILOT_GUARDRAIL_FAIL] LLM report failed guardrails: {notes}. Returning fallback.")
                fallback = self.offline_fallback.generate_report(context, prompt)
                fallback.validation_notes.extend(notes)
                fallback.validation_notes.append("Active report generated via offline fallback due to LLM guardrail violation.")
                return fallback

            report.raw_markdown = format_report_markdown(report)
            return report

        except Exception as e:
            logger.warning(f"[COPILOT_HTTP_ERROR] External LLM call failed ({e}). Falling back to offline template.")
            fallback = self.offline_fallback.generate_report(context, prompt)
            fallback.validation_notes.append(f"Fallback triggered due to upstream provider error: {str(e)}")
            return fallback
