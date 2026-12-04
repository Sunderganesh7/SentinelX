"""
Threat Intelligence service integrating VirusTotal v3 and AbuseIPDB v2.
Includes strict indicator validation (SSRF prevention), SQLite TTL caching,
and graceful handling of missing keys, timeouts, rate limits, and errors.
"""

import asyncio
import ipaddress
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Literal

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import settings
from backend.models import ThreatIntelCache
from backend.schemas import ProviderThreatResult

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")

_VT_BASE = "https://www.virustotal.com/api/v3"
_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


class SlidingWindowRateLimiter:
    """Thread/async-safe per-client sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client_key: str, now_ts: float | None = None) -> bool:
        now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
        cutoff = now - self.window_seconds
        q = self._hits[client_key]
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True


def validate_public_ip(raw_ip: str) -> str:
    """Validate an IPv4/IPv6 string and ensure it is globally routable (SSRF guard)."""
    candidate = raw_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError("Invalid IP address format") from exc
    if not ip_obj.is_global:
        raise ValueError("Only public, globally routable IP addresses are permitted")
    return str(ip_obj)


def validate_domain(raw_domain: str) -> str:
    """Validate a domain name strictly (rejects URLs, paths, ports, IPs)."""
    candidate = raw_domain.strip().lower().rstrip(".")
    if not candidate or not _DOMAIN_RE.match(candidate):
        raise ValueError("Invalid domain format")
    return candidate


def validate_file_hash(raw_hash: str) -> str:
    """Validate MD5 (32), SHA-1 (40), or SHA-256 (64) hexadecimal file hash."""
    candidate = raw_hash.strip().lower()
    if not _HASH_RE.match(candidate):
        raise ValueError("Invalid file hash format (expected MD5, SHA-1, or SHA-256)")
    return candidate


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _get_cached_result(
    db: Session,
    indicator: str,
    indicator_type: Literal["ip", "domain", "hash"],
    provider: Literal["virustotal", "abuseipdb"],
) -> ProviderThreatResult | None:
    row = db.scalar(
        select(ThreatIntelCache).where(
            ThreatIntelCache.indicator == indicator,
            ThreatIntelCache.indicator_type == indicator_type,
            ThreatIntelCache.provider == provider,
        )
    )
    if row is None:
        return None
    if _as_utc(row.expires_at) <= _now_utc():
        return None

    return ProviderThreatResult(
        indicator=row.indicator,
        indicator_type=row.indicator_type,
        provider=row.provider,
        verdict=row.verdict,
        reputation_or_abuse_score=row.score,
        detection_counts=json.loads(row.detection_counts_json) if row.detection_counts_json else None,
        last_analysis_info=json.loads(row.last_analysis_info_json) if row.last_analysis_info_json else None,
        report_url=row.report_url,
        lookup_timestamp=_as_utc(row.lookup_timestamp),
        provider_status=row.provider_status,
        cached=True,
        error=row.error,
    )


def _save_cached_result(db: Session, result: ProviderThreatResult) -> None:
    """Persist only definitive provider outcomes ('ok' or 'not_found') in SQLite cache."""
    if result.provider_status not in ("ok", "not_found"):
        return

    ttl = max(int(settings.threat_intel_cache_ttl_seconds), 0)
    if ttl == 0:
        return

    expires_at = _now_utc() + timedelta(seconds=ttl)
    det_json = json.dumps(result.detection_counts) if result.detection_counts is not None else None
    info_json = json.dumps(result.last_analysis_info) if result.last_analysis_info is not None else None

    existing = db.scalar(
        select(ThreatIntelCache).where(
            ThreatIntelCache.indicator == result.indicator,
            ThreatIntelCache.indicator_type == result.indicator_type,
            ThreatIntelCache.provider == result.provider,
        )
    )
    if existing:
        existing.verdict = result.verdict
        existing.score = result.reputation_or_abuse_score
        existing.detection_counts_json = det_json
        existing.last_analysis_info_json = info_json
        existing.report_url = result.report_url
        existing.provider_status = result.provider_status
        existing.error = result.error
        existing.lookup_timestamp = result.lookup_timestamp
        existing.expires_at = expires_at
    else:
        db.add(
            ThreatIntelCache(
                indicator=result.indicator,
                indicator_type=result.indicator_type,
                provider=result.provider,
                verdict=result.verdict,
                score=result.reputation_or_abuse_score,
                detection_counts_json=det_json,
                last_analysis_info_json=info_json,
                report_url=result.report_url,
                provider_status=result.provider_status,
                error=result.error,
                lookup_timestamp=result.lookup_timestamp,
                expires_at=expires_at,
            )
        )
    db.commit()


def _vt_verdict_from_stats(stats: dict | None) -> Literal["malicious", "suspicious", "clean", "unknown"]:
    if not stats:
        return "unknown"
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    if malicious > 0:
        return "malicious"
    if suspicious > 0:
        return "suspicious"
    if harmless > 0 or undetected > 0:
        return "clean"
    return "unknown"


def _vt_report_url(indicator: str, indicator_type: Literal["ip", "domain", "hash"]) -> str:
    gui_map = {"ip": "ip-address", "domain": "domain", "hash": "file"}
    return f"https://www.virustotal.com/gui/{gui_map[indicator_type]}/{indicator}"


async def query_virustotal(
    indicator: str,
    indicator_type: Literal["ip", "domain", "hash"],
    client: httpx.AsyncClient | None = None,
) -> ProviderThreatResult:
    """Query VirusTotal v3 API for an IP, domain, or file hash."""
    now = _now_utc()
    api_key = (settings.virustotal_api_key or "").strip()
    if not api_key:
        return ProviderThreatResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider="virustotal",
            verdict="unknown",
            report_url=_vt_report_url(indicator, indicator_type),
            lookup_timestamp=now,
            provider_status="unconfigured",
            error="VIRUSTOTAL_API_KEY is not configured",
        )

    endpoint_map = {
        "ip": f"{_VT_BASE}/ip_addresses/{indicator}",
        "domain": f"{_VT_BASE}/domains/{indicator}",
        "hash": f"{_VT_BASE}/files/{indicator}",
    }
    url = endpoint_map[indicator_type]
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds)
    try:
        resp = await http.get(url, headers=headers)
        if resp.status_code == 404:
            return ProviderThreatResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider="virustotal",
                verdict="unknown",
                report_url=_vt_report_url(indicator, indicator_type),
                lookup_timestamp=now,
                provider_status="not_found",
                error="Indicator not found in VirusTotal",
            )
        if resp.status_code == 429:
            return ProviderThreatResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider="virustotal",
                verdict="unknown",
                report_url=_vt_report_url(indicator, indicator_type),
                lookup_timestamp=now,
                provider_status="rate_limited",
                error="VirusTotal API rate limit exceeded (HTTP 429)",
            )
        if resp.status_code >= 400:
            return ProviderThreatResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider="virustotal",
                verdict="unknown",
                report_url=_vt_report_url(indicator, indicator_type),
                lookup_timestamp=now,
                provider_status="error",
                error=f"VirusTotal returned HTTP {resp.status_code}",
            )

        body = resp.json()
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats")
        detection_counts = (
            {k: int(v) for k, v in stats.items() if isinstance(v, (int, float))}
            if isinstance(stats, dict)
            else None
        )
        reputation = attrs.get("reputation")
        score = float(reputation) if isinstance(reputation, (int, float)) else None

        last_analysis_info = {}
        for key in ("last_analysis_date", "country", "asn", "as_owner", "meaningful_name", "type_description"):
            if key in attrs and attrs[key] is not None:
                last_analysis_info[key] = attrs[key]

        return ProviderThreatResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider="virustotal",
            verdict=_vt_verdict_from_stats(detection_counts),
            reputation_or_abuse_score=score,
            detection_counts=detection_counts,
            last_analysis_info=last_analysis_info or None,
            report_url=_vt_report_url(indicator, indicator_type),
            lookup_timestamp=now,
            provider_status="ok",
        )
    except httpx.TimeoutException:
        return ProviderThreatResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider="virustotal",
            verdict="unknown",
            report_url=_vt_report_url(indicator, indicator_type),
            lookup_timestamp=now,
            provider_status="timeout",
            error="VirusTotal request timed out",
        )
    except (httpx.RequestError, ValueError):
        return ProviderThreatResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider="virustotal",
            verdict="unknown",
            report_url=_vt_report_url(indicator, indicator_type),
            lookup_timestamp=now,
            provider_status="error",
            error="VirusTotal network or response parsing failure",
        )
    finally:
        if owns_client:
            await http.aclose()


def _abuseipdb_verdict(score: float | None, total_reports: int | None) -> Literal["malicious", "suspicious", "clean", "unknown"]:
    if score is None:
        return "unknown"
    if score >= 50:
        return "malicious"
    if score >= 15 or (total_reports is not None and total_reports > 0 and score > 0):
        return "suspicious"
    return "clean"


async def query_abuseipdb(
    ip: str,
    client: httpx.AsyncClient | None = None,
) -> ProviderThreatResult:
    """Query AbuseIPDB v2 check endpoint for a public IP address."""
    now = _now_utc()
    report_url = f"https://www.abuseipdb.com/check/{ip}"
    api_key = (settings.abuseipdb_api_key or "").strip()
    if not api_key:
        return ProviderThreatResult(
            indicator=ip,
            indicator_type="ip",
            provider="abuseipdb",
            verdict="unknown",
            report_url=report_url,
            lookup_timestamp=now,
            provider_status="unconfigured",
            error="ABUSEIPDB_API_KEY is not configured",
        )

    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""}

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds)
    try:
        resp = await http.get(_ABUSEIPDB_URL, headers=headers, params=params)
        if resp.status_code == 404:
            return ProviderThreatResult(
                indicator=ip,
                indicator_type="ip",
                provider="abuseipdb",
                verdict="unknown",
                report_url=report_url,
                lookup_timestamp=now,
                provider_status="not_found",
                error="IP not found in AbuseIPDB",
            )
        if resp.status_code == 429:
            return ProviderThreatResult(
                indicator=ip,
                indicator_type="ip",
                provider="abuseipdb",
                verdict="unknown",
                report_url=report_url,
                lookup_timestamp=now,
                provider_status="rate_limited",
                error="AbuseIPDB API rate limit exceeded (HTTP 429)",
            )
        if resp.status_code >= 400:
            return ProviderThreatResult(
                indicator=ip,
                indicator_type="ip",
                provider="abuseipdb",
                verdict="unknown",
                report_url=report_url,
                lookup_timestamp=now,
                provider_status="error",
                error=f"AbuseIPDB returned HTTP {resp.status_code}",
            )

        body = resp.json()
        data = body.get("data") or {}
        raw_score = data.get("abuseConfidenceScore")
        score = float(raw_score) if isinstance(raw_score, (int, float)) else None
        total_reports = data.get("totalReports")
        distinct_users = data.get("numDistinctUsers")

        detection_counts = {}
        if isinstance(total_reports, int):
            detection_counts["total_reports"] = total_reports
        if isinstance(distinct_users, int):
            detection_counts["num_distinct_users"] = distinct_users

        last_analysis_info = {}
        for key in ("lastReportedAt", "countryCode", "isp", "usageType", "domain", "isWhitelisted"):
            if key in data and data[key] is not None:
                last_analysis_info[key] = data[key]

        return ProviderThreatResult(
            indicator=ip,
            indicator_type="ip",
            provider="abuseipdb",
            verdict=_abuseipdb_verdict(score, total_reports if isinstance(total_reports, int) else None),
            reputation_or_abuse_score=score,
            detection_counts=detection_counts or None,
            last_analysis_info=last_analysis_info or None,
            report_url=report_url,
            lookup_timestamp=now,
            provider_status="ok",
        )
    except httpx.TimeoutException:
        return ProviderThreatResult(
            indicator=ip,
            indicator_type="ip",
            provider="abuseipdb",
            verdict="unknown",
            report_url=report_url,
            lookup_timestamp=now,
            provider_status="timeout",
            error="AbuseIPDB request timed out",
        )
    except (httpx.RequestError, ValueError):
        return ProviderThreatResult(
            indicator=ip,
            indicator_type="ip",
            provider="abuseipdb",
            verdict="unknown",
            report_url=report_url,
            lookup_timestamp=now,
            provider_status="error",
            error="AbuseIPDB network or response parsing failure",
        )
    finally:
        if owns_client:
            await http.aclose()


async def lookup_ip(db: Session, raw_ip: str) -> tuple[str, list[ProviderThreatResult]]:
    """Validate public IP, check SQLite cache, and query VirusTotal + AbuseIPDB."""
    ip = validate_public_ip(raw_ip)

    vt_cached = _get_cached_result(db, ip, "ip", "virustotal")
    ab_cached = _get_cached_result(db, ip, "ip", "abuseipdb")

    async with httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds) as client:
        tasks = []
        if vt_cached is None:
            tasks.append(("vt", query_virustotal(ip, "ip", client=client)))
        if ab_cached is None:
            tasks.append(("ab", query_abuseipdb(ip, client=client)))

        fetched = {}
        if tasks:
            coro_results = await asyncio.gather(*(t[1] for t in tasks))
            for (tag, _), res in zip(tasks, coro_results):
                fetched[tag] = res
                _save_cached_result(db, res)

    vt_res = vt_cached or fetched["vt"]
    ab_res = ab_cached or fetched["ab"]
    return ip, [vt_res, ab_res]


async def lookup_domain(db: Session, raw_domain: str) -> tuple[str, list[ProviderThreatResult]]:
    """Validate domain, check SQLite cache, and query VirusTotal."""
    domain = validate_domain(raw_domain)
    cached = _get_cached_result(db, domain, "domain", "virustotal")
    if cached is not None:
        return domain, [cached]

    res = await query_virustotal(domain, "domain")
    _save_cached_result(db, res)
    return domain, [res]


async def lookup_hash(db: Session, raw_hash: str) -> tuple[str, list[ProviderThreatResult]]:
    """Validate MD5/SHA1/SHA256 hash, check SQLite cache, and query VirusTotal."""
    file_hash = validate_file_hash(raw_hash)
    cached = _get_cached_result(db, file_hash, "hash", "virustotal")
    if cached is not None:
        return file_hash, [cached]

    res = await query_virustotal(file_hash, "hash")
    _save_cached_result(db, res)
    return file_hash, [res]
