# Contributing

Thank you for helping improve Tekmyster WSUS for Linux.

This project is beta software with a deliberately narrow compatibility boundary. Contributions should preserve that honesty: do not broaden support claims unless the code, tests, and compatibility evidence prove the claim.

## Good First Contributions

- Documentation fixes.
- Reproducible compatibility reports.
- Tests for existing protocol behavior.
- Clear bug reports with logs, configuration redacted, and exact client versions.
- Small fixes that improve safety, validation, or operational clarity.

## Development Setup

```powershell
python -m pip install --requirement requirements-dev.txt
python -m pytest -q
python -m ruff check wsus_research_server tests scripts/validate_repository.py
python -m mypy wsus_research_server
```

Linux/container smoke testing:

```bash
./scripts/linux-compat-smoke.sh .
```

## Pull Request Expectations

- Keep changes focused.
- Add or update tests for behavior changes.
- Update documentation when behavior, configuration, compatibility, or operations change.
- Redact secrets, client identifiers, private hostnames, raw capture bodies, and update evidence that should not be public.
- Do not commit `.env`, certificates, private keys, database dumps, downloaded update content, or raw evidence captures.

## Compatibility Claims

Only mark a platform, Windows client version, WUA build, update class, or deployment mode as tested when there is reproducible evidence in the repository. Use "planned", "experimental", or "unverified" for everything else.

## Trademark Language

Use "WSUS-compatible" when describing protocol goals. Do not imply Microsoft endorsement, sponsorship, certification, or affiliation.
