"""
Live connectivity & configuration health verifier for SentinelX external APIs:
Gemini, VirusTotal v3, and AbuseIPDB v2.
Caches probe results for 60s to avoid wasting API quota and never exposes keys.
"""

import asyncio
import time
from typing import Any

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from backend.config import reload_settings, settings

_HEALTH_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_CACHE_TTL_SECONDS = 60.0

_GEMINI_FALLBACKS = ("gemini-flash-lite-latest", "gemini-3.1-flash-lite")


def _probe_gemini_sync() -> dict[str, Any]:
    api_key = (settings.gemini_api_key or "").strip()
    model_name = settings.gemini_model
    if not api_key:
        return {"status": "missing_key", "label": "API key missing", "model": model_name, "detail": "GEMINI_API_KEY is empty"}

    candidates = [model_name] + [m for m in _GEMINI_FALLBACKS if m != model_name]
    client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=12000))

    for idx, m in enumerate(candidates):
        try:
            client.models.generate_content(
                model=m,
                contents="Reply with one word: OK",
            )
            note = "Configured and working" if m == model_name else f"Working via fallback ({m})"
            return {"status": "working", "label": "Configured and working", "model": m, "detail": note}
        except genai_errors.APIError as exc:
            code = getattr(exc, "code", None)
            if code in (401, 403):
                return {"status": "auth_failed", "label": "Authentication failed", "model": m, "detail": f"HTTP {code}"}
            if code == 429:
                return {"status": "rate_limited", "label": "Rate limit exceeded", "model": m, "detail": "HTTP 429"}
            if code in (404, 503) and idx < len(candidates) - 1:
                continue
            if code == 404:
                return {"status": "endpoint_unavailable", "label": "Model or endpoint unavailable", "model": m, "detail": "HTTP 404"}
            return {"status": "service_unavailable", "label": "Service unavailable", "model": m, "detail": f"HTTP {code or 'error'}"}
        except Exception:
            return {"status": "service_unavailable", "label": "Service unavailable", "model": m, "detail": "Connection error"}

    return {"status": "service_unavailable", "label": "Service unavailable", "model": model_name, "detail": "All candidate models unavailable"}


async def _probe_virustotal() -> dict[str, Any]:
    api_key = (settings.virustotal_api_key or "").strip()
    if not api_key:
        return {"status": "missing_key", "label": "API key missing", "detail": "VIRUSTOTAL_API_KEY is empty"}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                headers={"x-apikey": api_key, "Accept": "application/json"},
            )
        if r.status_code == 200:
            return {"status": "working", "label": "Configured and working", "detail": "HTTP 200 OK"}
        if r.status_code in (401, 403):
            return {"status": "auth_failed", "label": "Authentication failed", "detail": f"HTTP {r.status_code}"}
        if r.status_code == 429:
            return {"status": "rate_limited", "label": "Rate limit exceeded", "detail": "HTTP 429"}
        if r.status_code == 404:
            return {"status": "endpoint_unavailable", "label": "Model or endpoint unavailable", "detail": "HTTP 404"}
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": f"HTTP {r.status_code}"}
    except httpx.TimeoutException:
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": "Request timed out"}
    except httpx.RequestError:
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": "Network error"}


async def _probe_abuseipdb() -> dict[str, Any]:
    api_key = (settings.abuseipdb_api_key or "").strip()
    if not api_key:
        return {"status": "missing_key", "label": "API key missing", "detail": "ABUSEIPDB_API_KEY is empty"}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90},
                headers={"Key": api_key, "Accept": "application/json"},
            )
        if r.status_code == 200:
            return {"status": "working", "label": "Configured and working", "detail": "HTTP 200 OK"}
        if r.status_code in (401, 403):
            return {"status": "auth_failed", "label": "Authentication failed", "detail": f"HTTP {r.status_code}"}
        if r.status_code == 429:
            return {"status": "rate_limited", "label": "Rate limit exceeded", "detail": "HTTP 429"}
        if r.status_code == 404:
            return {"status": "endpoint_unavailable", "label": "Model or endpoint unavailable", "detail": "HTTP 404"}
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": f"HTTP {r.status_code}"}
    except httpx.TimeoutException:
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": "Request timed out"}
    except httpx.RequestError:
        return {"status": "service_unavailable", "label": "Service unavailable", "detail": "Network error"}


async def verify_all_integrations(force: bool = False) -> dict[str, Any]:
    """Verify real connectivity of Gemini, VirusTotal, and AbuseIPDB independently."""
    reload_settings()
    now = time.monotonic()
    if not force and _HEALTH_CACHE["data"] is not None and (now - float(_HEALTH_CACHE["ts"])) < _CACHE_TTL_SECONDS:
        return _HEALTH_CACHE["data"]

    gemini_res, vt_res, abuse_res = await asyncio.gather(
        asyncio.to_thread(_probe_gemini_sync),
        _probe_virustotal(),
        _probe_abuseipdb(),
    )
    payload = {
        "gemini": gemini_res,
        "virustotal": vt_res,
        "abuseipdb": abuse_res,
    }
    _HEALTH_CACHE["ts"] = now
    _HEALTH_CACHE["data"] = payload
    return payload
