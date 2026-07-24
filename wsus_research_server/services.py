from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock

from .auth import AuthenticationService
from .config import Settings
from .deployments import DeploymentManager, DeploymentProvider, build_deployment_provider
from .directory import DirectoryProvider, build_directory_provider
from .group_policy_providers import (
    DisabledGroupPolicyWriteProvider,
    GroupPolicyWriteProvider,
    PowerShellGroupPolicyWriteProvider,
)
from .offline_catalog import OfflineCatalog
from .plugins import PluginRegistry
from .store import Store
from .synchronization import SynchronizationProvider


@dataclass
class Services:
    settings: Settings
    store: Store
    wsus_registry: PluginRegistry
    admin_registry: PluginRegistry
    catalog: OfflineCatalog | None = None
    synchronization: SynchronizationProvider | None = None
    base_catalog: OfflineCatalog | None = None
    authentication: AuthenticationService | None = None
    group_policy_write: GroupPolicyWriteProvider | None = None
    directory: DirectoryProvider | None = None
    deployment_provider: DeploymentProvider | None = None
    deployments: DeploymentManager | None = None
    _directory_sync_lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.directory is None:
            self.directory = build_directory_provider(self.settings)
        if self.authentication is None:
            self.authentication = AuthenticationService(self.settings, self.store, self.directory)
        if self.deployment_provider is None:
            self.deployment_provider = build_deployment_provider(self.settings)
        if self.deployments is None:
            self.deployments = DeploymentManager(self.store, self.deployment_provider)
        if self.group_policy_write is None:
            if self.settings.group_policy_write_enabled:
                self.group_policy_write = PowerShellGroupPolicyWriteProvider(
                    enabled=True,
                    domain=self.settings.group_policy_domain,
                    server=self.settings.group_policy_server,
                    authorized_targets=self.settings.group_policy_authorized_targets,
                    backup_dir=self.settings.group_policy_backup_dir,
                    executable=self.settings.group_policy_powershell_executable,
                )
            else:
                self.group_policy_write = DisabledGroupPolicyWriteProvider()
        if self.catalog is not None:
            self.base_catalog = self.catalog
            self.store.sync_management_catalog(self.catalog.management_records())
        self.refresh_catalog()

    def refresh_catalog(self) -> None:
        self.catalog = OfflineCatalog.merge_synchronization_records(
            self.store.synchronization_catalog_records(selected_only=True),
            self.base_catalog,
        )

    def plugin_inventory(self) -> list[dict[str, object]]:
        inventory = self.wsus_registry.list_plugins() + self.admin_registry.list_plugins()
        return sorted(inventory, key=lambda item: str(item["name"]))

    def sync_directory(self, actor: str) -> dict[str, object]:
        if not self._directory_sync_lock.acquire(blocking=False):
            raise RuntimeError("directory synchronization is already running")
        try:
            assert self.directory is not None
            try:
                inventory = self.directory.inventory()
            except Exception as exc:
                self.store.record_directory_sync_failure(
                    actor, f"{type(exc).__name__}: {str(exc)[:1000]}"
                )
                raise
            return self.store.apply_directory_inventory(inventory, actor)
        finally:
            self._directory_sync_lock.release()

    def reconfigure_directory(self, settings: Settings) -> None:
        self.settings = settings
        self.directory = build_directory_provider(settings)
        self.authentication = AuthenticationService(settings, self.store, self.directory)
