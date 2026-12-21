"""IOC (Indicator of Compromise) extraction, normalization, and validation."""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from aegis.config.logging import get_logger
from aegis.intelligence.schemas import IOCRecord, IOCType
from aegis.schemas.alert import Alert

logger = get_logger("intelligence.ioc")

# Regex pattern for basic IPv4 format check
IPV4_REGEX = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
MD5_REGEX = re.compile(r"^[a-fA-F0-9]{32}$")
DOMAIN_REGEX = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


def is_ip_private_or_reserved(ip_str: str) -> bool:
    """Check whether an IP address is private (RFC 1918), loopback, link-local, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


def is_valid_ipv4(val: str) -> bool:
    """Validate whether a string is a valid IPv4 address."""
    if not IPV4_REGEX.match(val):
        return False
    try:
        ipaddress.IPv4Address(val)
        return True
    except ValueError:
        return False


def is_valid_ipv6(val: str) -> bool:
    """Validate whether a string is a valid IPv6 address."""
    try:
        ipaddress.IPv6Address(val)
        return True
    except ValueError:
        return False


def extract_iocs_from_dict(data: Dict[str, Any], source_label: str = "event_data") -> List[IOCRecord]:
    """Extract structured IOCs from a dictionary (e.g. metadata or raw_event)."""
    iocs: List[IOCRecord] = []
    seen: Set[Tuple[str, str]] = set()

    def _add_ioc(ioc_type: str, raw_val: Any, field_name: str, confidence: float = 1.0) -> None:
        if not raw_val or not isinstance(raw_val, str):
            return
        val = raw_val.strip()
        if not val:
            return

        # Canonicalize
        norm_type = ioc_type
        is_private = False

        if norm_type in [IOCType.IPV4.value, "ip", "src_ip", "dst_ip"]:
            if is_valid_ipv4(val):
                norm_type = IOCType.IPV4.value
                is_private = is_ip_private_or_reserved(val)
            elif is_valid_ipv6(val):
                norm_type = IOCType.IPV6.value
                is_private = is_ip_private_or_reserved(val)
            else:
                return
        elif norm_type == IOCType.DOMAIN.value:
            val = val.lower()
            if not DOMAIN_REGEX.match(val):
                return
        elif norm_type in [IOCType.SHA256.value, "sha256", "file_hash"]:
            val = val.lower()
            if SHA256_REGEX.match(val):
                norm_type = IOCType.SHA256.value
            elif MD5_REGEX.match(val):
                norm_type = IOCType.MD5.value
            else:
                return

        key = (norm_type, val.lower())
        if key not in seen:
            seen.add(key)
            iocs.append(
                IOCRecord(
                    type=norm_type,
                    value=val,
                    source=f"{source_label}.{field_name}",
                    confidence=confidence,
                    is_private=is_private,
                )
            )

    # 1. Check IP fields
    for k in ["src_ip", "source_ip", "src", "client_ip", "attacker_ip"]:
        if k in data:
            _add_ioc(IOCType.IPV4.value, data[k], k, confidence=1.0)

    for k in ["dst_ip", "destination_ip", "dst", "server_ip", "target_ip", "victim_ip"]:
        if k in data:
            _add_ioc(IOCType.IPV4.value, data[k], k, confidence=1.0)

    # 2. Check Domain / Hostname fields
    for k in ["domain", "hostname", "host", "sni", "query"]:
        if k in data:
            _add_ioc(IOCType.DOMAIN.value, data[k], k, confidence=0.95)

    # 3. Check URL fields
    for k in ["url", "uri", "request_url", "http_uri"]:
        if k in data:
            _add_ioc(IOCType.URL.value, data[k], k, confidence=0.95)

    # 4. Check Hash fields
    for k in ["file_hash", "sha256", "md5", "hash", "sha1"]:
        if k in data:
            _add_ioc(IOCType.SHA256.value, data[k], k, confidence=1.0)

    return iocs


def extract_iocs_from_alert(alert: Alert) -> List[IOCRecord]:
    """Extract all distinct structured IOCs from an Alert object and its metadata."""
    all_iocs: List[IOCRecord] = []
    seen: Set[Tuple[str, str]] = set()

    # 1. Extract from alert.threat_intel if pre-populated
    if alert.threat_intel:
        if alert.threat_intel.source_ip:
            all_iocs.extend(extract_iocs_from_dict({"src_ip": alert.threat_intel.source_ip}, "threat_intel"))
        if alert.threat_intel.destination_ip:
            all_iocs.extend(extract_iocs_from_dict({"dst_ip": alert.threat_intel.destination_ip}, "threat_intel"))
        if alert.threat_intel.domain:
            all_iocs.extend(extract_iocs_from_dict({"domain": alert.threat_intel.domain}, "threat_intel"))
        if alert.threat_intel.file_hash:
            all_iocs.extend(extract_iocs_from_dict({"file_hash": alert.threat_intel.file_hash}, "threat_intel"))

    # 2. Extract from alert.metadata (and nested network_context / streaming metadata)
    if alert.metadata:
        all_iocs.extend(extract_iocs_from_dict(alert.metadata, "metadata"))
        if "network_context" in alert.metadata and isinstance(alert.metadata["network_context"], dict):
            all_iocs.extend(extract_iocs_from_dict(alert.metadata["network_context"], "metadata.network_context"))

    # 3. Extract from alert.raw_event
    if alert.raw_event:
        all_iocs.extend(extract_iocs_from_dict(alert.raw_event, "raw_event"))

    # Deduplicate across all sources
    unique_iocs: List[IOCRecord] = []
    for ioc in all_iocs:
        key = (ioc.type, ioc.value.lower())
        if key not in seen:
            seen.add(key)
            unique_iocs.append(ioc)

    return unique_iocs


def filter_queryable_iocs(iocs: List[IOCRecord], allow_private: bool = False) -> List[IOCRecord]:
    """Filter IOC list based on whether private/internal IPs should be queried externally."""
    if allow_private:
        return iocs
    return [ioc for ioc in iocs if not ioc.is_private]
