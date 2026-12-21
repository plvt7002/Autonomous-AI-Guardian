"""Threat Intelligence and MITRE ATT&CK Alert Enricher implementing BaseEnricher interface."""

from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.interfaces.enricher import BaseEnricher
from aegis.intelligence.attack_mapping import convert_to_alert_mitre_mappings, map_attack_to_mitre
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.ioc import extract_iocs_from_alert, filter_queryable_iocs
from aegis.intelligence.otx import OTXClient
from aegis.intelligence.schemas import ThreatIntelResult, ThreatVerdict
from aegis.intelligence.severity import calculate_alert_severity
from aegis.schemas.alert import Alert, AlertStatus, ThreatIntelContext

logger = get_logger("intelligence.enrich")


class ThreatIntelEnricher(BaseEnricher):
    """Enriches AEGIS alerts with Threat Intelligence (Local Cache + OTX) and MITRE ATT&CK mappings."""

    def __init__(
        self,
        cache: Optional[SQLiteIOCCache] = None,
        otx_client: Optional[OTXClient] = None,
        allow_private_queries: Optional[bool] = None,
    ):
        super().__init__(name="threat_intel_enricher")
        settings = get_settings()
        self.cache = cache or SQLiteIOCCache.get_instance()
        self.otx_client = otx_client or OTXClient()
        self.allow_private_queries = (
            allow_private_queries if allow_private_queries is not None else settings.QUERY_PRIVATE_IPS_EXTERNALLY
        )

        # Pre-seed demo intelligence if cache is empty
        if self.cache.count() == 0:
            self.cache.seed_demo_intelligence()

    def enrich(self, alert: Alert) -> Alert:
        """Enrich an input Alert with IOC reputation, MITRE techniques, and composite severity.

        Guarantees:
          - Never drops or raises exceptions that would break the pipeline.
          - Preserves alert_id, event_id, detection confidence, and raw event data.
          - Calculates and records accurate enrichment latency in milliseconds.
        """
        t_start = time.perf_counter()
        t_enrich_dt = datetime.now(timezone.utc)

        try:
            # 1. Extract IOCs from alert metadata and raw event
            extracted_iocs = extract_iocs_from_alert(alert)
            logger.debug(f"[ENRICH_STARTED] alert_id={alert.id} extracted_iocs={len(extracted_iocs)}")

            # 2. Query threat intelligence for each IOC
            ti_results: List[ThreatIntelResult] = []
            for ioc in extracted_iocs:
                ti_res = None

                # Step 2a: Check Local Cache First
                cached_res = self.cache.lookup_ioc(ioc.value)
                if cached_res is not None:
                    ti_res = cached_res
                else:
                    # Step 2b: Query OTX if queryable (not private, or private explicitly allowed)
                    if not ioc.is_private or self.allow_private_queries:
                        ti_res = self.otx_client.lookup(ioc.value, ioc_type=ioc.type)
                        # If meaningful result obtained, save to local cache
                        if ti_res.verdict not in [ThreatVerdict.UNAVAILABLE, ThreatVerdict.UNKNOWN]:
                            self.cache.store_ioc(ti_res)
                    else:
                        # Private IP skipped for external query
                        ti_res = ThreatIntelResult(
                            ioc=ioc.value,
                            ioc_type=ioc.type,
                            verdict=ThreatVerdict.UNKNOWN,
                            confidence=0.5,
                            source="LOCAL_FILTER",
                            evidence=["RFC 1918 / Private IP skipped for external threat intelligence queries."],
                        )

                if ti_res is not None:
                    ti_results.append(ti_res)

            # 3. Map MITRE ATT&CK Techniques
            attack_type = alert.metadata.get("attack_type")
            if not attack_type and alert.title:
                if ":" in alert.title:
                    attack_type = alert.title.split(":", 1)[1].strip()
                else:
                    attack_type = alert.title

            verdict_str = alert.metadata.get("verdict", "known_attack")
            features_dict = alert.raw_event or {}
            mitre_mappings = map_attack_to_mitre(
                attack_type=attack_type,
                verdict=verdict_str,
                features=features_dict,
            )

            # 4. Calculate Composite Severity Score (0-100)
            anomaly_score = float(alert.metadata.get("anomaly_score", 0.0))
            detection_confidence = float(alert.confidence_score)

            severity_calc = calculate_alert_severity(
                verdict=verdict_str,
                detection_confidence=detection_confidence,
                anomaly_score=anomaly_score,
                threat_intel_results=ti_results,
                mitre_mappings=mitre_mappings,
            )

            # 5. Measure Latency
            t_end = time.perf_counter()
            enrichment_latency_ms = round(max(0.0, (t_end - t_start) * 1000.0), 2)

            # 6. Assemble Enriched Alert Fields
            alert.status = AlertStatus.ENRICHED
            alert.severity = severity_calc.level

            # Update MITRE mappings
            if mitre_mappings:
                alert.mitre_attack = convert_to_alert_mitre_mappings(mitre_mappings)

            # Update Threat Intel Context
            src_ip = None
            dst_ip = None
            domain = None
            file_hash = None
            reputation_score = None
            threat_actors: List[str] = []
            ioc_matches: List[str] = []
            is_cached = False

            for res in ti_results:
                if res.ioc_type == "ipv4":
                    if not src_ip:
                        src_ip = res.ioc
                    elif not dst_ip:
                        dst_ip = res.ioc
                elif res.ioc_type == "domain":
                    domain = res.ioc
                elif res.ioc_type in ["sha256", "md5"]:
                    file_hash = res.ioc

                if res.threat_actors:
                    for ta in res.threat_actors:
                        if ta not in threat_actors:
                            threat_actors.append(ta)

                if res.evidence:
                    for ev in res.evidence:
                        ioc_matches.append(f"[{res.ioc}] {ev}")

                if res.cached or "LOCAL" in res.source:
                    is_cached = True

            # Derive reputation score
            if ti_results:
                primary_verdict = ti_results[0].verdict
                if primary_verdict == ThreatVerdict.MALICIOUS:
                    reputation_score = round(ti_results[0].confidence * 100.0, 1)
                elif primary_verdict == ThreatVerdict.SUSPICIOUS:
                    reputation_score = 65.0
                elif primary_verdict == ThreatVerdict.BENIGN:
                    reputation_score = 5.0
                else:
                    reputation_score = 50.0

            alert.threat_intel = ThreatIntelContext(
                source_ip=src_ip or alert.metadata.get("src_ip"),
                destination_ip=dst_ip or alert.metadata.get("dst_ip"),
                domain=domain,
                file_hash=file_hash,
                reputation_score=reputation_score,
                threat_actors=threat_actors,
                ioc_matches=ioc_matches,
                cached=is_cached,
            )

            # Record Enrichment Metadata
            alert.metadata["enrichment"] = {
                "status": "success",
                "severity_score": severity_calc.score,
                "severity_level": severity_calc.level.value,
                "severity_formula": severity_calc.formula,
                "severity_breakdown": severity_calc.breakdown,
                "enrichment_timestamp": t_enrich_dt.isoformat(),
                "enrichment_latency_ms": enrichment_latency_ms,
                "iocs_extracted_count": len(extracted_iocs),
                "threat_intel_results": [r.model_dump() for r in ti_results],
                "mitre_techniques": [m.model_dump() for m in mitre_mappings],
            }

            # Update streaming latency tracking if present
            if "streaming" in alert.metadata and isinstance(alert.metadata["streaming"], dict):
                alert.metadata["streaming"]["t_enrich"] = t_enrich_dt.isoformat()
                alert.metadata["streaming"]["enrichment_latency_ms"] = enrichment_latency_ms

            logger.info(
                f"[ALERT_ENRICHED] alert_id={alert.id} severity={alert.severity.value} "
                f"score={severity_calc.score}/100 iocs={len(ti_results)} latency={enrichment_latency_ms:.2f}ms"
            )

        except Exception as e:
            logger.error(f"[ENRICHMENT_ERROR] Enrichment failed for alert_id={alert.id}: {e}", exc_info=True)
            alert.metadata["enrichment_error"] = str(e)
            alert.metadata["enrichment_status"] = "failed"

        return alert


def enrich_alert(alert: Alert) -> Alert:
    """Convenience functional interface for enriching an Alert object."""
    enricher = ThreatIntelEnricher()
    return enricher.enrich(alert)
