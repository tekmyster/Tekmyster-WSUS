from __future__ import annotations

from wsus_research_server.auth import permission_for_request
from wsus_research_server.store import Store
from wsus_research_server.traffic import classify_traffic


def test_traffic_classification_boundaries() -> None:
    assert classify_traffic("wsus", "/ClientWebService/client.asmx") == "client"
    assert classify_traffic("wsus", "/Content/abc.cab", "Microsoft BITS/7.8") == "client"
    assert classify_traffic("wsus", "/ui/computers", "Mozilla/5.0") == "visitor"
    assert classify_traffic("wsus", "/health", "curl/8.0") == "system"
    assert classify_traffic("wsus", "/ui-api/v1/hosts", "Mozilla/5.0") == "administrative"
    assert classify_traffic("admin", "/api/v1/hosts", "automation") == "administrative"


def test_traffic_events_are_partitioned_and_paginated(tmp_path) -> None:
    store = Store(str(tmp_path / "traffic.sqlite3"))
    try:
        for traffic_class in ("client", "administrative", "visitor", "system"):
            store.record_traffic_event(
                traffic_class=traffic_class,
                listener="wsus" if traffic_class != "administrative" else "admin",
                method="GET",
                path=f"/{traffic_class}",
                client_address="10.0.0.1",
                user_agent="test-agent",
                status=200,
                duration_ms=1.25,
                correlation_id=f"correlation-{traffic_class}",
                actor="test-admin" if traffic_class == "administrative" else None,
                authenticated=traffic_class == "administrative",
            )
        page = store.query_traffic_events(
            1,
            10,
            "",
            "created_at",
            "desc",
            {},
            traffic_class="visitor",
        )
        assert page["total"] == 1
        assert page["items"][0]["traffic_class"] == "visitor"
        assert page["items"][0]["authenticated"] is False
        assert store.verify_traffic_chain()["valid"] is True
    finally:
        store.close()


def test_traffic_chain_detects_persisted_tampering(tmp_path) -> None:
    store = Store(str(tmp_path / "traffic-tamper.sqlite3"))
    try:
        event_id = store.record_traffic_event(
            traffic_class="visitor",
            listener="wsus",
            method="GET",
            path="/ui/",
            client_address="10.0.0.2",
            user_agent="browser",
            status=200,
            duration_ms=2.0,
            correlation_id="tamper-test",
        )
        with store._lock, store._conn:
            store._conn.execute(
                "UPDATE traffic_events SET path = '/changed' WHERE id = ?", (event_id,)
            )
        result = store.verify_traffic_chain()
        assert result["valid"] is False
        assert result["first_invalid_event_id"] == event_id
    finally:
        store.close()


def test_traffic_api_requires_audit_read_permission() -> None:
    assert permission_for_request("GET", "/api/v1/traffic/client") == "audit:read"
    assert permission_for_request("GET", "/ui-api/v1/traffic/visitors") == "audit:read"
