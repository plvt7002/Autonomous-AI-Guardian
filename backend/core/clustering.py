"""Sliding-window deduplication and entity-temporal alert clustering.

Collapses high-volume homogeneous and heterogeneous SOC alert storms from
``NormalizedSecurityEvent`` streams into concise, deterministic ``AlertCluster``
objects while preserving every raw ``event_id``, elevating severity to the
maximum observed level, and keeping distinct attack stages and entities intact.
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from backend.schemas.events import NormalizedSecurityEvent

SEVERITY_RANK: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Lowercased signature markers indicative of routine/scanner/benign telemetry.
# Only applied when severity is LOW or MEDIUM so HIGH/CRITICAL alerts are never
# suppressed as noise.
_NOISE_SIGNATURE_MARKERS: Tuple[str, ...] = (
    "benign",
    "nessus",
    "qualys",
    "openvas",
    "vulnerability probe",
    "vulnerability scan",
    "routine process",
    "nxdomain",
    "opportunistic",
    "normal logon",
)

_MAX_METADATA_ENTITIES = 25


class AlertCluster(BaseModel):
    """Correlated cluster produced by deduplication and entity-temporal grouping."""

    model_config = ConfigDict(str_strip_whitespace=True)

    cluster_id: str = Field(..., min_length=1, description="Deterministic SHA-256 cluster identifier")
    source_types: List[str] = Field(default_factory=list)
    primary_source_type: str
    raw_signature: str
    action: str
    severity: str = Field(..., description="Maximum severity seen: LOW < MEDIUM < HIGH < CRITICAL")
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    process_name: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    event_count: int = Field(..., ge=1)
    deduplicated_count: int = Field(..., ge=1, description="Number of Stage A dedup buckets merged")
    event_ids: List[str] = Field(default_factory=list)
    is_noise_cluster: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class CompressionStats(BaseModel):
    """Telemetry compression and performance metrics for a clustering run."""

    raw_event_count: int = Field(..., ge=0)
    deduplicated_event_count: int = Field(..., ge=0)
    cluster_count: int = Field(..., ge=0)
    dedup_reduction_pct: float = 0.0
    compression_ratio: float = 0.0
    compression_pct: float = 0.0
    window_seconds: int = Field(..., ge=0)
    runtime_ms: float = Field(..., ge=0.0)
    noise_clusters: int = Field(..., ge=0)
    signal_clusters: int = Field(..., ge=0)
    by_source_type: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)


class ClusteringResult(BaseModel):
    """Output bundle containing clustered alerts and compression statistics."""

    clusters: List[AlertCluster] = Field(default_factory=list)
    stats: CompressionStats


@dataclass
class _DedupBucket:
    """Internal mutable accumulator for Stage A sliding-window deduplication."""

    source_type: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    host: Optional[str]
    user: Optional[str]
    raw_signature: str
    action: str
    severity: str
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    first_seen: datetime
    last_seen: datetime
    has_scanner_flag: bool = False
    event_ids: List[str] = field(default_factory=list)
    process_names: Counter = field(default_factory=Counter)
    severities: Counter = field(default_factory=Counter)
    tactics: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    datasets: set = field(default_factory=set)

    def add_event(self, event: NormalizedSecurityEvent) -> None:
        ev_severity = str(event.severity).upper()
        if SEVERITY_RANK.get(ev_severity, 0) > SEVERITY_RANK.get(self.severity, 0):
            self.severity = ev_severity
            # Prefer MITRE enrichment from the highest-severity event when present.
            if event.mitre_tactic:
                self.mitre_tactic = event.mitre_tactic
            if event.mitre_technique:
                self.mitre_technique = event.mitre_technique
        else:
            if not self.mitre_tactic and event.mitre_tactic:
                self.mitre_tactic = event.mitre_tactic
            if not self.mitre_technique and event.mitre_technique:
                self.mitre_technique = event.mitre_technique

        if event.timestamp < self.first_seen:
            self.first_seen = event.timestamp
        if event.timestamp > self.last_seen:
            self.last_seen = event.timestamp

        if event.process_name:
            self.process_names[event.process_name] += 1
        self.severities[ev_severity] += 1
        if event.mitre_tactic:
            self.tactics.append(event.mitre_tactic)
        if event.mitre_technique:
            self.techniques.append(event.mitre_technique)
        if event.dataset:
            self.datasets.add(event.dataset)
        if event.metadata and event.metadata.get("scanner"):
            self.has_scanner_flag = True

        self.event_ids.append(event.event_id)


@dataclass
class _ClusterAccumulator:
    """Internal mutable accumulator for Stage B entity-temporal clustering."""

    stage_b_key: Tuple[Any, ...]
    raw_signature: str
    is_noise: bool
    first_seen: datetime
    last_seen: datetime
    severity: str
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    deduplicated_count: int = 0
    event_ids: List[str] = field(default_factory=list)
    source_types: Counter = field(default_factory=Counter)
    actions: Counter = field(default_factory=Counter)
    severities: Counter = field(default_factory=Counter)
    src_ips: Counter = field(default_factory=Counter)
    dst_ips: Counter = field(default_factory=Counter)
    hosts: Counter = field(default_factory=Counter)
    users: Counter = field(default_factory=Counter)
    process_names: Counter = field(default_factory=Counter)
    tactics: set = field(default_factory=set)
    techniques: set = field(default_factory=set)
    datasets: set = field(default_factory=set)

    def add_bucket(self, bucket: _DedupBucket) -> None:
        self.deduplicated_count += 1
        self.event_ids.extend(bucket.event_ids)
        self.source_types[bucket.source_type] += len(bucket.event_ids)
        self.actions[bucket.action] += len(bucket.event_ids)
        self.severities.update(bucket.severities)

        if SEVERITY_RANK.get(bucket.severity, 0) > SEVERITY_RANK.get(self.severity, 0):
            self.severity = bucket.severity
            if bucket.mitre_tactic:
                self.mitre_tactic = bucket.mitre_tactic
            if bucket.mitre_technique:
                self.mitre_technique = bucket.mitre_technique
        else:
            if not self.mitre_tactic and bucket.mitre_tactic:
                self.mitre_tactic = bucket.mitre_tactic
            if not self.mitre_technique and bucket.mitre_technique:
                self.mitre_technique = bucket.mitre_technique

        if bucket.first_seen < self.first_seen:
            self.first_seen = bucket.first_seen
        if bucket.last_seen > self.last_seen:
            self.last_seen = bucket.last_seen

        if bucket.src_ip:
            self.src_ips[bucket.src_ip] += len(bucket.event_ids)
        if bucket.dst_ip:
            self.dst_ips[bucket.dst_ip] += len(bucket.event_ids)
        if bucket.host:
            self.hosts[bucket.host] += len(bucket.event_ids)
        if bucket.user:
            self.users[bucket.user] += len(bucket.event_ids)
        self.process_names.update(bucket.process_names)

        self.tactics.update(bucket.tactics)
        self.techniques.update(bucket.techniques)
        self.datasets.update(bucket.datasets)


def _most_common_deterministic(counter: Counter) -> Optional[str]:
    """Return the highest-count item, tie-breaking lexicographically."""
    if not counter:
        return None
    return min(counter.items(), key=lambda item: (-item[1], item[0]))[0]


def _bucket_entities(bucket: _DedupBucket) -> List[Tuple[str, str]]:
    """Extract normalized typed correlation entities (ip, host, user) from a bucket."""
    entities: List[Tuple[str, str]] = []
    if bucket.src_ip:
        entities.append(("ip", bucket.src_ip.lower()))
    if bucket.dst_ip:
        entities.append(("ip", bucket.dst_ip.lower()))
    if bucket.host:
        entities.append(("host", bucket.host.lower()))
    if bucket.user:
        entities.append(("user", bucket.user.lower()))
    return entities


def _shares_entity_with_elevated(
    bucket: _DedupBucket,
    elevated_index: Dict[Tuple[str, str], List[Tuple[datetime, datetime]]],
    window_delta: timedelta,
) -> bool:
    """Return True if a LOW-severity bucket shares an entity with an elevated alert in the window."""
    for entity_key in _bucket_entities(bucket):
        intervals = elevated_index.get(entity_key)
        if not intervals:
            continue
        low_start = bucket.first_seen
        low_end = bucket.last_seen
        for elev_start, elev_end in intervals:
            if low_start <= elev_end + window_delta and low_end >= elev_start - window_delta:
                return True
    return False


def _is_noise_bucket(
    bucket: _DedupBucket,
    elevated_index: Optional[Dict[Tuple[str, str], List[Tuple[datetime, datetime]]]] = None,
    entity_window_seconds: int = 900,
) -> bool:
    """Classify a Stage A bucket as routine/noise vs signal/attack.

    LOW-severity buckets are only suppressed when they do NOT share an entity
    (src_ip, dst_ip, host, user) with any MEDIUM/HIGH/CRITICAL alert in the
    same correlation window.
    """
    severity = bucket.severity.upper()
    if bucket.has_scanner_flag and severity != "CRITICAL":
        return True
    sig_lower = bucket.raw_signature.lower()
    if severity == "LOW":
        if any(marker in sig_lower for marker in _NOISE_SIGNATURE_MARKERS):
            return True
        if elevated_index and _shares_entity_with_elevated(
            bucket, elevated_index, timedelta(seconds=entity_window_seconds)
        ):
            # Preserve entity-linked LOW-severity telemetry so stealthy follow-on
            # activity on an active host/IP/user is not dropped.
            return False
        return True
    if severity == "MEDIUM":
        if any(marker in sig_lower for marker in _NOISE_SIGNATURE_MARKERS):
            return True
    return False


def _entity_anchor(bucket: _DedupBucket) -> Tuple[Optional[str], Optional[str]]:
    """Select the entity correlation anchor for signal/attack buckets."""
    if bucket.src_ip and bucket.host:
        return (bucket.src_ip, bucket.host)
    if bucket.host and bucket.user:
        return (bucket.host, bucket.user)
    if bucket.src_ip or bucket.host:
        return (bucket.src_ip, bucket.host)
    return (bucket.host, bucket.user)


def _make_cluster_id(
    stage_b_key: Tuple[Any, ...],
    first_seen: datetime,
    last_seen: datetime,
    sorted_event_ids: List[str],
) -> str:
    """Build a deterministic SHA-256 cluster identifier."""
    digest_input = "|".join(
        [
            repr(stage_b_key),
            first_seen.isoformat(),
            last_seen.isoformat(),
            ",".join(sorted_event_ids),
        ]
    )
    digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
    return f"clu-{digest}"


class AlertClusterer:
    """Two-stage sliding-window deduplicator and entity-temporal clusterer."""

    def __init__(self, window_seconds: int = 300, entity_window_seconds: int = 900) -> None:
        if window_seconds < 0:
            raise ValueError("window_seconds must be >= 0")
        if entity_window_seconds < 0:
            raise ValueError("entity_window_seconds must be >= 0")
        self.window_seconds = window_seconds
        self.entity_window_seconds = entity_window_seconds

    def cluster(self, events: Sequence[NormalizedSecurityEvent]) -> ClusteringResult:
        """Deduplicate and cluster normalized security events deterministically."""
        start_ns = time.perf_counter_ns()

        if not events:
            runtime_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            return ClusteringResult(
                clusters=[],
                stats=CompressionStats(
                    raw_event_count=0,
                    deduplicated_event_count=0,
                    cluster_count=0,
                    dedup_reduction_pct=0.0,
                    compression_ratio=0.0,
                    compression_pct=0.0,
                    window_seconds=self.window_seconds,
                    runtime_ms=runtime_ms,
                    noise_clusters=0,
                    signal_clusters=0,
                    by_source_type={},
                    by_severity={},
                ),
            )

        # Step 1: Deterministic chronological sort.
        sorted_events = sorted(events, key=lambda ev: (ev.timestamp, ev.event_id))

        # Step 2: Stage A — Sliding-window deduplication.
        dedup_buckets: List[_DedupBucket] = []
        active_buckets: Dict[Tuple[Any, ...], _DedupBucket] = {}

        for event in sorted_events:
            source_type = str(event.source_type)
            dedup_key = (
                source_type,
                event.src_ip,
                event.dst_ip,
                event.host,
                event.user,
                event.raw_signature,
                event.action,
            )

            existing = active_buckets.get(dedup_key)
            if (
                existing is not None
                and (event.timestamp - existing.last_seen).total_seconds() <= self.window_seconds
            ):
                existing.add_event(event)
                continue

            ev_severity = str(event.severity).upper()
            bucket = _DedupBucket(
                source_type=source_type,
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                host=event.host,
                user=event.user,
                raw_signature=event.raw_signature,
                action=event.action,
                severity=ev_severity,
                mitre_tactic=event.mitre_tactic,
                mitre_technique=event.mitre_technique,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                has_scanner_flag=bool(event.metadata and event.metadata.get("scanner")),
                event_ids=[event.event_id],
                process_names=Counter({event.process_name: 1}) if event.process_name else Counter(),
                severities=Counter({ev_severity: 1}),
                tactics=[event.mitre_tactic] if event.mitre_tactic else [],
                techniques=[event.mitre_technique] if event.mitre_technique else [],
                datasets={event.dataset} if event.dataset else set(),
            )
            active_buckets[dedup_key] = bucket
            dedup_buckets.append(bucket)

        # Ensure deterministic Stage B input order across merged Stage A buckets.
        dedup_buckets.sort(key=lambda b: (b.first_seen, b.last_seen, b.event_ids[0]))

        # Step 3: Stage B — Entity-temporal clustering.
        # Build an entity->time-interval index of all MEDIUM/HIGH/CRITICAL buckets
        # so LOW-severity alerts sharing an entity within the correlation window
        # are preserved instead of unconditionally suppressed.
        elevated_index: Dict[Tuple[str, str], List[Tuple[datetime, datetime]]] = defaultdict(list)
        for bucket in dedup_buckets:
            if bucket.severity.upper() in ("MEDIUM", "HIGH", "CRITICAL") and not (
                bucket.has_scanner_flag and bucket.severity.upper() != "CRITICAL"
            ):
                for entity_key in _bucket_entities(bucket):
                    elevated_index[entity_key].append((bucket.first_seen, bucket.last_seen))

        accumulators: List[_ClusterAccumulator] = []
        active_clusters: Dict[Tuple[Any, ...], _ClusterAccumulator] = {}

        for bucket in dedup_buckets:
            is_noise = _is_noise_bucket(
                bucket,
                elevated_index=elevated_index,
                entity_window_seconds=self.entity_window_seconds,
            )
            if is_noise:
                stage_b_key: Tuple[Any, ...] = (
                    "noise",
                    bucket.source_type,
                    bucket.raw_signature,
                    bucket.action,
                )
            else:
                stage_b_key = (
                    "signal",
                    bucket.source_type,
                    bucket.raw_signature,
                    bucket.mitre_technique,
                    _entity_anchor(bucket),
                )

            existing_cluster = active_clusters.get(stage_b_key)
            if (
                existing_cluster is not None
                and (bucket.first_seen - existing_cluster.last_seen).total_seconds()
                <= self.entity_window_seconds
            ):
                existing_cluster.add_bucket(bucket)
                continue

            acc = _ClusterAccumulator(
                stage_b_key=stage_b_key,
                raw_signature=bucket.raw_signature,
                is_noise=is_noise,
                first_seen=bucket.first_seen,
                last_seen=bucket.last_seen,
                severity=bucket.severity,
                mitre_tactic=bucket.mitre_tactic,
                mitre_technique=bucket.mitre_technique,
            )
            acc.add_bucket(bucket)
            active_clusters[stage_b_key] = acc
            accumulators.append(acc)

        # Step 4: Materialize AlertCluster models with deterministic IDs.
        clusters: List[AlertCluster] = []
        by_source_type: Counter = Counter()
        by_severity: Counter = Counter()
        noise_count = 0
        signal_count = 0

        for acc in accumulators:
            sorted_ids = sorted(acc.event_ids)
            source_types = sorted(acc.source_types.keys())
            primary_source_type = _most_common_deterministic(acc.source_types) or source_types[0]
            action = _most_common_deterministic(acc.actions) or ""
            cluster_id = _make_cluster_id(acc.stage_b_key, acc.first_seen, acc.last_seen, sorted_ids)

            if acc.is_noise:
                noise_count += 1
            else:
                signal_count += 1

            by_source_type[primary_source_type] += 1
            by_severity[acc.severity] += 1

            clusters.append(
                AlertCluster(
                    cluster_id=cluster_id,
                    source_types=source_types,
                    primary_source_type=primary_source_type,
                    raw_signature=acc.raw_signature,
                    action=action,
                    severity=acc.severity,
                    mitre_tactic=acc.mitre_tactic,
                    mitre_technique=acc.mitre_technique,
                    src_ip=_most_common_deterministic(acc.src_ips),
                    dst_ip=_most_common_deterministic(acc.dst_ips),
                    host=_most_common_deterministic(acc.hosts),
                    user=_most_common_deterministic(acc.users),
                    process_name=_most_common_deterministic(acc.process_names),
                    first_seen=acc.first_seen,
                    last_seen=acc.last_seen,
                    event_count=len(sorted_ids),
                    deduplicated_count=acc.deduplicated_count,
                    event_ids=sorted_ids,
                    is_noise_cluster=acc.is_noise,
                    metadata={
                        "window_seconds": self.window_seconds,
                        "entity_window_seconds": self.entity_window_seconds,
                        "unique_src_ips": len(acc.src_ips),
                        "unique_dst_ips": len(acc.dst_ips),
                        "unique_hosts": len(acc.hosts),
                        "unique_users": len(acc.users),
                        "src_ips": sorted(acc.src_ips.keys())[:_MAX_METADATA_ENTITIES],
                        "hosts": sorted(acc.hosts.keys())[:_MAX_METADATA_ENTITIES],
                        "users": sorted(acc.users.keys())[:_MAX_METADATA_ENTITIES],
                        "mitre_tactics": sorted(acc.tactics),
                        "mitre_techniques": sorted(acc.techniques),
                        "severities": dict(sorted(acc.severities.items())),
                        "actions": dict(sorted(acc.actions.items())),
                        "datasets": sorted(acc.datasets),
                    },
                )
            )

        clusters.sort(key=lambda c: (c.first_seen, c.last_seen, c.cluster_id))

        raw_count = len(sorted_events)
        dedup_count = len(dedup_buckets)
        cluster_count = len(clusters)

        dedup_reduction_pct = round((1.0 - (dedup_count / raw_count)) * 100.0, 2)
        compression_ratio = round(raw_count / cluster_count, 2) if cluster_count else 0.0
        compression_pct = round((1.0 - (cluster_count / raw_count)) * 100.0, 2)
        runtime_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)

        stats = CompressionStats(
            raw_event_count=raw_count,
            deduplicated_event_count=dedup_count,
            cluster_count=cluster_count,
            dedup_reduction_pct=dedup_reduction_pct,
            compression_ratio=compression_ratio,
            compression_pct=compression_pct,
            window_seconds=self.window_seconds,
            runtime_ms=runtime_ms,
            noise_clusters=noise_count,
            signal_clusters=signal_count,
            by_source_type=dict(sorted(by_source_type.items())),
            by_severity=dict(sorted(by_severity.items())),
        )

        return ClusteringResult(clusters=clusters, stats=stats)


def cluster_events(
    events: Sequence[NormalizedSecurityEvent],
    window_seconds: int = 300,
    entity_window_seconds: int = 900,
) -> ClusteringResult:
    """Convenience wrapper around ``AlertClusterer.cluster``."""
    return AlertClusterer(
        window_seconds=window_seconds,
        entity_window_seconds=entity_window_seconds,
    ).cluster(events)
