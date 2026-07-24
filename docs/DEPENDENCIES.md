# Dependency Inventory

Python support range: `>=3.13,<3.14`.

## Direct Runtime

| Package | Version | Purpose | License | Security boundary |
|---|---:|---|---|---|
| FastAPI | 0.139.2 | Administrative ASGI application and OpenAPI | MIT | Admin listener only |
| Pydantic | 2.13.4 | Administrative write-payload validation | MIT | Rejects invalid structured input |
| Uvicorn | 0.51.0 | Loopback administrative ASGI server | BSD-3-Clause | Separate admin listener |

## Direct Development

| Package | Version | Purpose | License |
|---|---:|---|---|
| httpx2 | 2.7.0 | FastAPI/Starlette ASGI test client backend | BSD-3-Clause |
| pytest | 9.1.1 | Primary test runner; also executes the unittest-compatible suite | MIT |
| Hypothesis | 6.156.4 | Bounded property tests for arbitrary payload and XML safety behavior | MPL-2.0 |
| Ruff | 0.15.20 | Deterministic formatting and lint checks | MIT |
| mypy | 2.3.0 | Static type checking for the backend boundary | MIT |
| pip-audit | 2.10.1 | Runtime dependency vulnerability audit | Apache-2.0 |

## Material Transitive

| Package | Observed version | Purpose | License |
|---|---:|---|---|
| Starlette | 1.3.1 | ASGI framework beneath FastAPI | BSD-3-Clause |
| httpcore2 | 2.7.0 | Test HTTP transport | BSD-3-Clause |
| AnyIO | 4.14.2 | ASGI concurrency support | MIT |

Versions are pinned in `requirements.txt`, `requirements-dev.txt`, and `pyproject.toml`. The WSUS-facing listener, SOAP parser, SQLite store, TLS termination, and content server otherwise use the Python standard library.
