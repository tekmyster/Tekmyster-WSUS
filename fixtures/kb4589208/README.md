# KB4589208 research fixture

This directory records provenance only. The Microsoft package and extracted metadata are intentionally kept under ignored `work/` storage.

Prepare and verify the fixture with:

```powershell
.\scripts\prepare-kb4589208-research-fixture.ps1
```

Add `-StageContent` only when a controlled content-download experiment is intended. Runtime catalog loading still requires an explicit `--metadata-fixture` path, and deployment requires an explicit `--approve-update-id` value.

The fixture preserves Microsoft-authored core, extended, and localized fragments from the package's nested `WSUSSCAN.cab`. Compact revision IDs and approval/deployment state are server-owned research configuration. No package is installed by the preparation script.
