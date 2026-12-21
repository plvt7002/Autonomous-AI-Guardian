"""AEGIS Threat Intelligence, IOC Extraction, MITRE ATT&CK Mapping, and Severity Scoring."""

from aegis.intelligence.attack_mapping import (
    MITRE_ATTACK_CATALOG,
    convert_to_alert_mitre_mappings,
    map_attack_to_mitre,
)
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.enrich import ThreatIntelEnricher, enrich_alert
from aegis.intelligence.ioc import extract_iocs_from_alert, extract_iocs_from_dict, filter_queryable_iocs
from aegis.intelligence.otx import OTXClient
from aegis.intelligence.schemas import (
    IOCRecord,
    IOCType,
    MitreTechniqueMapping,
    SeverityCalculation,
    ThreatIntelResult,
    ThreatVerdict,
)
from aegis.intelligence.severity import calculate_alert_severity

__all__ = [
    "ThreatIntelEnricher",
    "enrich_alert",
    "SQLiteIOCCache",
    "OTXClient",
    "map_attack_to_mitre",
    "convert_to_alert_mitre_mappings",
    "calculate_alert_severity",
    "extract_iocs_from_alert",
    "extract_iocs_from_dict",
    "filter_queryable_iocs",
    "IOCRecord",
    "IOCType",
    "ThreatIntelResult",
    "ThreatVerdict",
    "MitreTechniqueMapping",
    "SeverityCalculation",
    "MITRE_ATTACK_CATALOG",
]
