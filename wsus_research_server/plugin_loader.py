from __future__ import annotations

import importlib
from typing import Any

from .plugins import PluginRegistry

PLUGIN_API_VERSION = "1"
LISTENERS = {"wsus", "admin"}


def load_external_plugins(
    wsus_registry: PluginRegistry,
    admin_registry: PluginRegistry,
    optional_modules: tuple[str, ...],
    required_modules: tuple[str, ...],
) -> None:
    required = set(required_modules)
    ordered = sorted(set(optional_modules) | required)
    for module_name in ordered:
        is_required = module_name in required
        try:
            module = importlib.import_module(module_name)
            metadata = _metadata(module_name, getattr(module, "PLUGIN_METADATA", None))
            registry = admin_registry if metadata["listener"] == "admin" else wsus_registry
            staging = PluginRegistry()
            staging.add_plugin(
                name=metadata["name"],
                description=metadata["description"],
                version=metadata["version"],
                api_version=metadata["api_version"],
                source=module_name,
            )
            register = getattr(module, "register", None)
            if not callable(register):
                raise ValueError("plugin module must expose callable register(registry)")
            register(staging)
            registry.merge(staging)
        except Exception as exc:
            if is_required:
                raise RuntimeError(
                    f"Required plugin failed to load: {module_name}: {type(exc).__name__}: {exc}"
                ) from exc
            _record_optional_failure(wsus_registry, module_name, exc)


def _metadata(module_name: str, value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("PLUGIN_METADATA must be a dictionary")
    required = {"name", "description", "version", "api_version", "listener"}
    missing = sorted(required - set(value))
    if missing:
        raise ValueError(f"PLUGIN_METADATA missing fields: {', '.join(missing)}")
    metadata = {key: str(value[key]).strip() for key in required}
    if not all(metadata.values()):
        raise ValueError("PLUGIN_METADATA fields must be non-empty")
    if metadata["api_version"] != PLUGIN_API_VERSION:
        raise ValueError(
            f"unsupported plugin api_version {metadata['api_version']!r}; "
            f"expected {PLUGIN_API_VERSION!r}"
        )
    if metadata["listener"] not in LISTENERS:
        raise ValueError("PLUGIN_METADATA listener must be wsus or admin")
    return metadata


def _record_optional_failure(registry: PluginRegistry, module_name: str, exc: Exception) -> None:
    name = f"failed:{module_name}"
    registry.add_plugin(
        name=name,
        description="Optional external plugin failed during deterministic startup loading.",
        version="unknown",
        api_version=PLUGIN_API_VERSION,
        source=module_name,
        status="failed_optional",
        error=f"{type(exc).__name__}: {exc}",
    )
