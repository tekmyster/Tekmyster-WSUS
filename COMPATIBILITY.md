# Compatibility

Tekmyster WSUS 0.9.0-beta.4 is beta software with a narrow tested compatibility boundary.

The detailed compatibility matrix is maintained in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). That file is the source of truth for tested Windows clients, WUA versions, protocol versions, runtime environments, and known unknowns.

## Summary

Validated client workflows currently include exact builds of:

- Windows Server 2016.
- Windows Server 2019.
- Windows Server 2022.
- Windows Server 2025.
- Windows 10 Enterprise LTSC 2021.
- Windows 11 Enterprise 25H2.

One end-to-end update install workflow is validated for KB4589208 on Windows Server 2019.

## Important Limitations

- Compatibility is not implied for nearby patch levels or other WUA builds.
- General Windows fleets are not proven.
- Drivers, feature upgrades, express packages, uninstall actions, third-party updates, and replica/downstream server workflows are not supported as proven capabilities.
- Production use is not recommended.

Unknown means untested, not failed.
