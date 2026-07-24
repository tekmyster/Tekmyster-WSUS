import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "fixtures" / "golden" / "windows-server-2025-protocol-2.90.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def test_server_2025_evidence_is_internally_consistent() -> None:
    evidence = json.loads(EVIDENCE.read_text(encoding="utf-8"))

    assert evidence["schema_version"] == "wsus-research-compatibility-evidence-v1"
    assert evidence["client"]["os_build"] == "10.0.26100.32230"
    assert evidence["client"]["wua_version"] in evidence["client"]["user_agent"]
    assert "Client-Protocol/2.90" in evidence["client"]["user_agent"]

    cold = evidence["cold_scan"]
    warm = evidence["warm_scan"]
    assert cold["result_code"] == warm["result_code"] == 2
    assert len(cold["operations"]) == len(cold["http_statuses"]) == 9
    assert len(warm["operations"]) == len(warm["http_statuses"]) == 4
    assert set(cold["http_statuses"] + warm["http_statuses"]) == {200}
    assert cold["operations"][0] == "GetConfig"
    assert cold["operations"][-1] == "GetExtendedUpdateInfo"
    assert "GetConfig" not in warm["operations"]
    assert "GetExtendedUpdateInfo" not in warm["operations"]
    assert warm["operations"].count("SyncUpdates") == 2

    for bundle in (cold["capture_bundle"], warm["combined_capture_bundle"]):
        assert SHA256.fullmatch(bundle["sha256"])
        assert bundle["size"] > 1_000_000

    rollback = evidence["rollback"]
    assert rollback["state"] == "rolled_back"
    assert set(rollback["policy_values_absent"]) == {
        "WUServer",
        "WUStatusServer",
        "UseWUServer",
    }
    assert rollback["hosts_mapping_absent"] is True
    assert rollback["temporary_certificate_absent"] is True


def test_server_2025_evidence_has_stable_content_hash() -> None:
    digest = hashlib.sha256(EVIDENCE.read_bytes()).hexdigest()
    assert SHA256.fullmatch(digest)


def test_supported_client_matrix_has_compact_hashed_evidence() -> None:
    evidence_files = sorted((ROOT / "fixtures" / "golden").glob("windows-*.json"))
    clients = {}
    protocols = set()
    for path in evidence_files:
        evidence = json.loads(path.read_text(encoding="utf-8"))
        assert evidence["schema_version"] == "wsus-research-compatibility-evidence-v1"
        client = evidence["client"]
        clients[client["name"]] = path.name
        match = re.search(r"Client-Protocol/([^\s]+)", client["user_agent"])
        assert match
        protocols.add(match.group(1))
        rollback = evidence["rollback"]
        assert rollback.get("verified") is True or rollback.get("state") == "rolled_back"

        if "cold_scan" in evidence:
            cold = evidence["cold_scan"]
            warm = evidence["warm_scan"]
            assert cold["operations"][0] == "GetConfig"
            assert "SyncUpdates" in cold["operations"]
            assert "SyncUpdates" in warm["operations"]
            assert set(cold["http_statuses"] + warm["http_statuses"]) == {200}
        if "capture_bundle" in evidence:
            assert SHA256.fullmatch(evidence["capture_bundle"]["sha256"])
            assert evidence["capture_bundle"]["size"] > 1_000_000
        for artifact in evidence.get("artifacts", []):
            assert SHA256.fullmatch(artifact["sha256"])
            assert artifact["size"] > 0

    assert set(clients) == {
        "WSUSLAB-SRV01",
        "WUACLIENT2016",
        "WUACLIENT2022",
        "WUACLIENT2025",
        "WUACLIENT10",
        "WUACLIENT11",
    }
    assert protocols == {"1.40", "2.0", "2.32", "2.50", "2.90"}
