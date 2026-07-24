from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .http_types import Handler

HOOK_API_VERSION = "1"
HOOK_NAMES = {
    "wsus_endpoint",
    "admin_endpoint",
    "request_preprocess",
    "response_postprocess",
    "soap_handler",
    "metadata_import",
    "metadata_transform",
    "approval_policy",
    "client_classification",
    "content_retrieval",
    "content_verification",
    "reporting_process",
    "capture_export",
    "replay_match",
    "replay_transform",
    "experiment",
    "metrics",
    "authentication",
    "experimental_protocol",
}

HookHandler = Callable[..., Any]


@dataclass(frozen=True)
class HookRegistration:
    name: str
    plugin: str
    handler: HookHandler
    hook_api_version: str
    order: int


@dataclass
class PluginInfo:
    name: str
    description: str
    version: str = "built-in"
    api_version: str = "1"
    source: str = "built-in"
    status: str = "loaded"
    error: str | None = None
    order: int = 0
    routes: list[str] = field(default_factory=list)
    hooks: list[str] = field(default_factory=list)


class PluginRegistry:
    def __init__(self):
        self.routes: dict[tuple[str, str], Handler] = {}
        self.prefix_routes: list[tuple[str, str, Handler]] = []
        self.plugins: dict[str, PluginInfo] = {}
        self.hooks: dict[str, list[HookRegistration]] = {name: [] for name in sorted(HOOK_NAMES)}
        self._next_order = 0

    def add_plugin(
        self,
        name: str,
        description: str,
        version: str = "built-in",
        api_version: str = "1",
        source: str = "built-in",
        status: str = "loaded",
        error: str | None = None,
    ) -> None:
        if name in self.plugins:
            raise ValueError(f"Duplicate plugin name: {name}")
        self.plugins[name] = PluginInfo(
            name=name,
            description=description,
            version=version,
            api_version=api_version,
            source=source,
            status=status,
            error=error,
            order=self._next_order,
        )
        self._next_order += 1

    def add_route(self, method: str, path: str, handler: Handler, plugin: str) -> None:
        key = (method.upper(), path)
        if plugin not in self.plugins:
            raise ValueError(f"Plugin must be registered before adding routes: {plugin}")
        if key in self.routes:
            raise ValueError(f"Duplicate route: {key[0]} {key[1]}")
        self.routes[key] = handler
        self.plugins[plugin].routes.append(f"{method.upper()} {path}")

    def add_prefix_route(self, method: str, prefix: str, handler: Handler, plugin: str) -> None:
        if plugin not in self.plugins:
            raise ValueError(f"Plugin must be registered before adding routes: {plugin}")
        if any(item[0] == method.upper() and item[1] == prefix for item in self.prefix_routes):
            raise ValueError(f"Duplicate prefix route: {method.upper()} {prefix}")
        self.prefix_routes.append((method.upper(), prefix, handler))
        self.plugins[plugin].routes.append(f"{method.upper()} {prefix}*")

    def resolve(self, method: str, path: str) -> Handler | None:
        key = (method.upper(), path)
        if key in self.routes:
            return self.routes[key]
        for route_method, prefix, handler in self.prefix_routes:
            if route_method == method.upper() and path.startswith(prefix):
                return handler
        return None

    def add_hook(
        self,
        name: str,
        handler: HookHandler,
        plugin: str,
        hook_api_version: str = HOOK_API_VERSION,
    ) -> None:
        if plugin not in self.plugins:
            raise ValueError(f"Plugin must be registered before adding hooks: {plugin}")
        if name not in HOOK_NAMES:
            raise ValueError(f"Unsupported hook name: {name}")
        if hook_api_version != HOOK_API_VERSION:
            raise ValueError(
                f"Unsupported hook API version {hook_api_version!r}; expected {HOOK_API_VERSION!r}"
            )
        registrations = self.hooks[name]
        registration = HookRegistration(
            name=name,
            plugin=plugin,
            handler=handler,
            hook_api_version=hook_api_version,
            order=len(registrations),
        )
        registrations.append(registration)
        self.plugins[plugin].hooks.append(f"{name}@{hook_api_version}")

    def run_hooks(self, name: str, *args: Any, **kwargs: Any) -> list[Any]:
        if name not in HOOK_NAMES:
            raise ValueError(f"Unsupported hook name: {name}")
        return [item.handler(*args, **kwargs) for item in self.hooks[name]]

    def hook_inventory(self) -> list[dict[str, object]]:
        return [
            {
                "name": item.name,
                "plugin": item.plugin,
                "hook_api_version": item.hook_api_version,
                "order": item.order,
            }
            for name in sorted(self.hooks)
            for item in self.hooks[name]
        ]

    def list_plugins(self) -> list[dict[str, object]]:
        return [
            info.__dict__ for info in sorted(self.plugins.values(), key=lambda item: item.order)
        ]

    def merge(self, other: "PluginRegistry") -> None:
        duplicate_plugins = set(self.plugins) & set(other.plugins)
        duplicate_routes = set(self.routes) & set(other.routes)
        duplicate_prefixes = {(method, prefix) for method, prefix, _ in self.prefix_routes} & {
            (method, prefix) for method, prefix, _ in other.prefix_routes
        }
        if duplicate_plugins:
            raise ValueError(f"Duplicate plugin names: {sorted(duplicate_plugins)}")
        if duplicate_routes:
            raise ValueError(f"Duplicate routes: {sorted(duplicate_routes)}")
        if duplicate_prefixes:
            raise ValueError(f"Duplicate prefix routes: {sorted(duplicate_prefixes)}")
        for info in sorted(other.plugins.values(), key=lambda item: item.order):
            self.add_plugin(
                info.name,
                info.description,
                info.version,
                info.api_version,
                info.source,
                info.status,
                info.error,
            )
            self.plugins[info.name].routes = list(info.routes)
            self.plugins[info.name].hooks = list(info.hooks)
        self.routes.update(other.routes)
        self.prefix_routes.extend(other.prefix_routes)
        for name, registrations in other.hooks.items():
            for item in registrations:
                self.hooks[name].append(
                    HookRegistration(
                        name=item.name,
                        plugin=item.plugin,
                        handler=item.handler,
                        hook_api_version=item.hook_api_version,
                        order=len(self.hooks[name]),
                    )
                )
