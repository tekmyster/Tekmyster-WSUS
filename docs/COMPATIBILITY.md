# Compatibility

Tekmyster WSUS 0.9.0-beta.2 is beta software with a narrow tested compatibility boundary. Unknown means untested, not failed.

## Validated Matrix

| Client | OS | Build | WUA | Protocol | Result | Last verified |
|---|---|---:|---|---|---|---|
| WSUSLAB-SRV01 | Windows Server 2019 Datacenter x64 | 17763 | Installed `10.0.17763.9020`; observed UA `10.0.10011.16384` | 2.0 | KB4589208 discovery, download, install, reboot, and post-install zero applicability | 2026-07-16 |
| WUACLIENT2016 | Windows Server 2016 Datacenter Evaluation x64 | 14393.693 | Installed `10.0.14393.594`; observed UA `10.0.10011.16384` | 1.40 | Clean-state and warm managed-server scans completed with COM result code 2; 13 initial SOAP exchanges returned HTTP 200; exact rollback verified | 2026-07-16 |
| WUACLIENT2022 | Windows Server 2022 Datacenter Evaluation x64 | 20348.587 | Installed `10.0.20348.502`; observed UA `10.0.10011.16384` | 2.50 | Initial cold/warm scans passed; a post-refresh repeat added six HTTP-200 exchanges and again verified exact rollback | 2026-07-16 |
| WUACLIENT2025 | Windows Server 2025 Datacenter Evaluation x64 | 26100.32230 | `1451.2512.5042.0` | 2.90 | Cold and warm managed-server scans completed with COM result code 2; all 13 SOAP exchanges returned HTTP 200; exact rollback verified | 2026-07-16 |
| WUACLIENT10 | Windows 10 Enterprise LTSC 2021 Evaluation x64 | 19044.1288 | Installed `10.0.19041.1288`; observed UA `10.0.10011.16384` | 2.32 | Cold and warm scans completed; all 11 SOAP exchanges returned HTTP 200; exact rollback verified | 2026-07-16 |
| WUACLIENT11 | Windows 11 Enterprise 25H2 Evaluation x64 | 26200.6584 | `1450.2508.4042.0` | 2.90 | Cold and warm scans completed; all 7 SOAP exchanges returned HTTP 200; exact rollback verified | 2026-07-16 |

## Validated Update

| KB | Update identity | Revision | Payload result |
|---|---|---:|---|
| KB4589208 | `6ff42e10-9088-4141-af0e-826fa7eee8c5` | 501 | Authentic Microsoft CAB downloaded and installed with HRESULT 0 |

## Server Runtime

| Runtime | Result |
|---|---|
| Windows 11 workstation, Python 3.13 | Automated suite, PostgreSQL 17, PowerShell, and live lab workflows passed |
| Debian 13 x64, Python 3.13.5 | Automated suite passed |
| Docker `python:3.13-slim`, unprivileged read-only container | Listener/auth smoke passed, restart count 0 |

## Unknown Or Unsupported

- Windows releases and patch levels outside the six exact matrix rows above, non-x64 architectures, and other WUA builds.
- Multiple simultaneous clients and target groups.
- Drivers, feature upgrades, multi-file payloads, express packages, uninstall actions, and third-party updates.
- General products/classifications, supersedence, deadlines, and approval conflicts.
- Replica/downstream deployment and reporting rollup workflows; metadata-only Microsoft synchronization is separately validated.
- Broad reporting/compliance semantics.

No compatibility should be inferred from a matching SOAP version alone. The supported-build matrix below is the published compatibility contract; raw validation captures and internal research fixtures are not part of the runtime distribution.

Tekmyster WSUS for Linux is an independent open-source project. It is not affiliated with, endorsed by, or sponsored by Microsoft. Microsoft, Windows, Windows Server, Windows Update, and WSUS may be trademarks of Microsoft Corporation.
