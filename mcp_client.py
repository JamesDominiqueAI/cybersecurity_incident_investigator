from __future__ import annotations

import json
from collections import OrderedDict
from time import time
from typing import Any, Dict, Optional

from logs_server import (
    GetEventsByIPRequest,
    GetEventsByTypeRequest,
    GetRecentEventsRequest,
    get_recent_security_events,
    get_security_events_by_ip,
    get_security_events_by_type,
)
from network_server import (
    GeoLocationRequest,
    NetworkFlowRequest,
    ThreatIntelRequest,
    analyze_network_anomalies,
    get_ip_geolocation,
    get_network_flows,
    get_network_threat_intelligence,
)


class MCPClientError(RuntimeError):
    pass


class MCPClient:
    """Thin wrapper around the local MCP tool surface."""

    def __init__(self, cache_ttl_seconds: int = 120, cache_size: int = 256):
        self.cache_ttl_seconds = cache_ttl_seconds
        self.cache_size = cache_size
        self._cache: "OrderedDict[str, tuple[float, Any]]" = OrderedDict()

    async def get_recent_security_events(self, hours: int = 24) -> list[dict]:
        cache_key = self._cache_key("get_recent_security_events", hours=hours)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_recent_security_events(GetRecentEventsRequest(hours=hours))
        return self._store_cached(cache_key, self._parse_json(payload, "get_recent_security_events"))

    async def get_security_events_by_ip(self, ip_address: str) -> list[dict]:
        cache_key = self._cache_key("get_security_events_by_ip", ip_address=ip_address)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_security_events_by_ip(GetEventsByIPRequest(ip_address=ip_address))
        return self._store_cached(cache_key, self._parse_json(payload, "get_security_events_by_ip"))

    async def get_security_events_by_type(self, event_type: str) -> list[dict]:
        cache_key = self._cache_key("get_security_events_by_type", event_type=event_type)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_security_events_by_type(GetEventsByTypeRequest(event_type=event_type))
        return self._store_cached(cache_key, self._parse_json(payload, "get_security_events_by_type"))

    async def get_network_threat_intelligence(self, ip_address: str) -> dict:
        cache_key = self._cache_key("get_network_threat_intelligence", ip_address=ip_address)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_network_threat_intelligence(ThreatIntelRequest(ip_address=ip_address))
        return self._store_cached(cache_key, self._parse_json(payload, "get_network_threat_intelligence"))

    async def get_network_flows(
        self,
        source_ip: Optional[str] = None,
        target_ip: Optional[str] = None,
        time_range_hours: int = 24,
    ) -> dict:
        cache_key = self._cache_key(
            "get_network_flows",
            source_ip=source_ip,
            target_ip=target_ip,
            time_range_hours=time_range_hours,
        )
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_network_flows(
            NetworkFlowRequest(
                source_ip=source_ip,
                target_ip=target_ip,
                time_range_hours=time_range_hours,
            )
        )
        return self._store_cached(cache_key, self._parse_json(payload, "get_network_flows"))

    async def analyze_network_anomalies(
        self,
        source_ip: Optional[str] = None,
        target_ip: Optional[str] = None,
        time_range_hours: int = 24,
    ) -> dict:
        cache_key = self._cache_key(
            "analyze_network_anomalies",
            source_ip=source_ip,
            target_ip=target_ip,
            time_range_hours=time_range_hours,
        )
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await analyze_network_anomalies(
            NetworkFlowRequest(
                source_ip=source_ip,
                target_ip=target_ip,
                time_range_hours=time_range_hours,
            )
        )
        return self._store_cached(cache_key, self._parse_json(payload, "analyze_network_anomalies"))

    async def get_ip_geolocation(self, ip_address: str) -> dict:
        cache_key = self._cache_key("get_ip_geolocation", ip_address=ip_address)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached
        payload = await get_ip_geolocation(GeoLocationRequest(ip_address=ip_address))
        return self._store_cached(cache_key, self._parse_json(payload, "get_ip_geolocation"))

    def _parse_json(self, payload: Any, operation: str) -> Any:
        if isinstance(payload, str) and payload.startswith("Error"):
            raise MCPClientError(f"{operation} failed: {payload}")
        if isinstance(payload, str) and payload.startswith("Invalid"):
            raise MCPClientError(f"{operation} failed: {payload}")
        try:
            return json.loads(payload)
        except Exception as exc:
            raise MCPClientError(f"{operation} returned non-JSON payload: {payload}") from exc

    def _cache_key(self, operation: str, **kwargs: Any) -> str:
        normalized = json.dumps(kwargs, sort_keys=True, default=str)
        return f"{operation}:{normalized}"

    def _get_cached(self, cache_key: str) -> Any:
        entry = self._cache.get(cache_key)
        if entry is None:
            return None
        created_at, value = entry
        if (time() - created_at) > self.cache_ttl_seconds:
            self._cache.pop(cache_key, None)
            return None
        self._cache.move_to_end(cache_key)
        return value

    def _store_cached(self, cache_key: str, value: Any) -> Any:
        self._cache[cache_key] = (time(), value)
        self._cache.move_to_end(cache_key)
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)
        return value
