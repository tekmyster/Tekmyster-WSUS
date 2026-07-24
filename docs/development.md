# Development

## Setup

```powershell
python -m pip install --requirement requirements-dev.txt
```

## Common Checks

```powershell
python -m ruff check wsus_research_server tests scripts/validate_repository.py scripts/import_experiment_management_evidence.py tools/admin_cli.py tools/differential_compare.py
python -m ruff format --check wsus_research_server tests scripts/validate_repository.py scripts/import_experiment_management_evidence.py tools/admin_cli.py tools/differential_compare.py
python -m mypy wsus_research_server
python scripts/validate_repository.py
python -m pytest -q
python -m pip check
python -m pip_audit --requirement requirements.txt
```

## Container Smoke

```bash
./scripts/linux-compat-smoke.sh .
```

## Contribution Rules

- Keep public claims tied to evidence.
- Preserve the existing Python package and command names unless a dedicated migration is planned.
- Update docs when configuration, ports, compatibility, or deployment behavior changes.
- Never commit secrets, certificates, database dumps, downloaded content, or raw evidence captures.
