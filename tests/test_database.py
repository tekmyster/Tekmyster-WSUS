from wsus_research_server.database import _returns_generated_id


def test_generated_id_detection_is_limited_to_auto_increment_tables() -> None:
    assert _returns_generated_id("INSERT INTO clients (client_address) VALUES (?)") is True
    assert _returns_generated_id("INSERT INTO synchronization_runs (state) VALUES (?)") is True
    assert _returns_generated_id("INSERT INTO compliance_snapshots (scope_type) VALUES (?)")
    assert _returns_generated_id("INSERT INTO report_exports (state) VALUES (?)")
    assert _returns_generated_id("INSERT INTO report_schedules (name) VALUES (?)")
    assert _returns_generated_id("INSERT INTO approval_templates (name) VALUES (?)")
    assert (
        _returns_generated_id("INSERT INTO group_policy_change_transactions (state) VALUES (?)")
        is True
    )
    assert (
        _returns_generated_id(
            "INSERT INTO synchronization_metadata (update_id, revision_number) VALUES (?, ?)"
        )
        is False
    )
    assert _returns_generated_id("INSERT INTO synchronization_state (upstream) VALUES (?)") is False
    assert _returns_generated_id("INSERT INTO management_updates (id) VALUES (?)") is False
