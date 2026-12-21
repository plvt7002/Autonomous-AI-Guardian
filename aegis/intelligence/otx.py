"""AlienVault OTX (Open Threat Exchange) client and threat intelligence adapter."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import httpx

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.intelligence.schemas import ThreatIntelResult, ThreatVerdict

logger = get_logger("intelligence.otx")

OTX_BASE_URL = "https://otx.alienvault.com/api/v1/indicators"


class OTXClient:
    """Optional AlienVault OTX API client with explicit timeouts and offline resilience."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        enabled: Optional[bool] = None,
        timeout_seconds: Optional[float] = None,
    ):
        settings = get_settings()
        self.api_key = api_key or settings.OTX_API_KEY
        self.enabled = enabled if enabled is not None else settings.OTX_ENABLED
        self.timeout_seconds = timeout_seconds or settings.OTX_TIMEOUT_SECONDS

    def lookup(self, ioc_value: str, ioc_type: str = "ipv4") -> ThreatIntelResult:
        """Perform a threat intelligence lookup against AlienVault OTX.

        Returns ThreatIntelResult with standardized verdict and evidence.
        Never throws unhandled exceptions; returns UNAVAILABLE or UNKNOWN on errors.
        """
        clean_ioc = ioc_value.strip()

        # 1. Check if disabled or missing API key
        if not self.enabled:
            logger.debug(f"OTX lookup skipped for '{clean_ioc}': OTX is disabled.")
            return ThreatIntelResult(
                ioc=clean_ioc,
                ioc_type=ioc_type,
                verdict=ThreatVerdict.UNAVAILABLE,
                confidence=0.0,
                source="AlienVault_OTX",
                evidence=["AlienVault OTX lookup skipped (OTX_ENABLED is False)."],
            )

        if not self.api_key:
            logger.debug(f"OTX lookup skipped for '{clean_ioc}': No API key configured.")
            return ThreatIntelResult(
                ioc=clean_ioc,
                ioc_type=ioc_type,
                verdict=ThreatVerdict.UNAVAILABLE,
                confidence=0.0,
                source="AlienVault_OTX",
                evidence=["AlienVault OTX lookup skipped (OTX_API_KEY is not set)."],
            )

        # 2. Determine OTX endpoint section
        section = self._map_ioc_type_to_section(ioc_type)
        if not section:
            return ThreatIntelResult(
                ioc=clean_ioc,
                ioc_type=ioc_type,
                verdict=ThreatVerdict.UNAVAILABLE,
                confidence=0.0,
                source="AlienVault_OTX",
                evidence=[f"Unsupported IOC type '{ioc_type}' for OTX lookup."],
            )

        url = f"{OTX_BASE_URL}/{section}/{clean_ioc}/general"
        headers = {
            "X-OTX-API-KEY": self.api_key,
            "Accept": "application/json",
            "User-Agent": "AEGIS-Threat-Intelligence-Agent/1.0",
        }

        # 3. Execute HTTP Request with explicit timeout
        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                response = client.get(url, headers=headers)

                if response.status_code == 200:
                    data = response.json()
                    return self._parse_otx_response(clean_ioc, ioc_type, data)
                elif response.status_code == 404:
                    return ThreatIntelResult(
                        ioc=clean_ioc,
                        ioc_type=ioc_type,
                        verdict=ThreatVerdict.UNKNOWN,
                        confidence=0.5,
                        source="AlienVault_OTX",
                        evidence=["Indicator not found in AlienVault OTX pulses."],
                        pulse_count=0,
                    )
                elif response.status_code in [401, 403]:
                    logger.warning("AlienVault OTX authentication failed (invalid API key).")
                    return ThreatIntelResult(
                        ioc=clean_ioc,
                        ioc_type=ioc_type,
                        verdict=ThreatVerdict.UNAVAILABLE,
                        confidence=0.0,
                        source="AlienVault_OTX",
                        evidence=["OTX API authentication failed (HTTP 401/403)."],
                    )
                else:
                    logger.warning(f"AlienVault OTX returned HTTP status {response.status_code} for {clean_ioc}.")
                    return ThreatIntelResult(
                        ioc=clean_ioc,
                        ioc_type=ioc_type,
                        verdict=ThreatVerdict.UNAVAILABLE,
                        confidence=0.0,
                        source="AlienVault_OTX",
                        evidence=[f"OTX API returned error status {response.status_code}."],
                    )

        except httpx.TimeoutException:
            logger.warning(f"AlienVault OTX lookup timed out after {self.timeout_seconds}s for '{clean_ioc}'.")
            return ThreatIntelResult(
                ioc=clean_ioc,
                ioc_type=ioc_type,
                verdict=ThreatVerdict.UNAVAILABLE,
                confidence=0.0,
                source="AlienVault_OTX",
                evidence=[f"OTX request timed out after {self.timeout_seconds}s."],
            )
        except Exception as e:
            logger.warning(f"AlienVault OTX connection error for '{clean_ioc}': {type(e).__name__}")
            return ThreatIntelResult(
                ioc=clean_ioc,
                ioc_type=ioc_type,
                verdict=ThreatVerdict.UNAVAILABLE,
                confidence=0.0,
                source="AlienVault_OTX",
                evidence=[f"OTX connection error: {type(e).__name__}"],
            )

    def _map_ioc_type_to_section(self, ioc_type: str) -> Optional[str]:
        """Map normalized IOC type to OTX API endpoint path section."""
        ioc_map = {
            "ipv4": "IPv4",
            "ipv6": "IPv6",
            "domain": "domain",
            "hostname": "hostname",
            "url": "url",
            "md5": "file",
            "sha1": "file",
            "sha256": "file",
        }
        return ioc_map.get(ioc_type.lower())

    def _parse_otx_response(self, ioc: str, ioc_type: str, data: Dict[str, Any]) -> ThreatIntelResult:
        """Parse raw OTX JSON into normalized ThreatIntelResult."""
        pulse_info = data.get("pulse_info", {})
        pulse_count = pulse_info.get("count", 0)
        pulses = pulse_info.get("pulses", [])

        threat_actors: List[str] = []
        tags: List[str] = []
        evidence: List[str] = []

        for pulse in pulses[:10]:
            name = pulse.get("name")
            if name:
                evidence.append(f"OTX Pulse: {name}")
            adversary = pulse.get("adversary")
            if adversary and adversary not in threat_actors:
                threat_actors.append(adversary)
            for t in pulse.get("tags", []):
                if t and t not in tags:
                    tags.append(t)

        # Verdict calculation based on OTX pulse counts
        if pulse_count >= 5:
            verdict = ThreatVerdict.MALICIOUS
            confidence = min(0.98, 0.70 + (pulse_count * 0.02))
        elif pulse_count >= 1:
            verdict = ThreatVerdict.SUSPICIOUS
            confidence = 0.65
        else:
            verdict = ThreatVerdict.BENIGN if data.get("reputation", 0) == 0 else ThreatVerdict.UNKNOWN
            confidence = 0.50
            evidence.append("No active malicious threat pulses recorded in OTX.")

        return ThreatIntelResult(
            ioc=ioc,
            ioc_type=ioc_type,
            verdict=verdict,
            confidence=round(confidence, 2),
            source="AlienVault_OTX",
            evidence=evidence,
            threat_actors=threat_actors,
            tags=tags,
            pulse_count=pulse_count,
            checked_at=datetime.now(timezone.utc),
            cached=False,
            raw_details={"pulse_count": pulse_count, "reputation": data.get("reputation")},
        )
