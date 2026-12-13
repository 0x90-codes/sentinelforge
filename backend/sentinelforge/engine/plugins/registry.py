"""Plugin registry with duplicate protection and entry-point discovery."""

from __future__ import annotations

from importlib.metadata import entry_points

from sentinelforge.core.errors import PluginFailure
from sentinelforge.core.logging import get_logger
from sentinelforge.engine.plugins.base import Plugin, PluginMetadata

log = get_logger("plugins")


class PluginRegistry:
    ENTRY_POINT_GROUP = "sentinelforge.plugins"

    def __init__(self) -> None:
        self._plugins: dict[str, Plugin] = {}

    def register(self, plugin: Plugin) -> None:
        metadata: PluginMetadata = plugin.metadata
        metadata.validate()
        if metadata.id in self._plugins:
            raise PluginFailure(f"plugin already registered: {metadata.id}")
        self._plugins[metadata.id] = plugin

    def unregister(self, plugin_id: str) -> None:
        self._plugins.pop(plugin_id, None)

    def get(self, plugin_id: str) -> Plugin:
        try:
            return self._plugins[plugin_id]
        except KeyError as exc:
            raise PluginFailure(f"unknown plugin: {plugin_id}") from exc

    def all(self) -> list[Plugin]:
        return sorted(
            self._plugins.values(), key=lambda item: (item.metadata.order, item.metadata.id)
        )

    def ids(self) -> list[str]:
        return [plugin.metadata.id for plugin in self.all()]

    def describe(self) -> list[dict[str, object]]:
        return [plugin.describe() for plugin in self.all()]

    def load_entry_points(self) -> int:
        """Register third-party plugins exposed as ``sentinelforge.plugins`` entry points."""
        loaded = 0
        try:
            discovered = entry_points(group=self.ENTRY_POINT_GROUP)
        except Exception:  # pragma: no cover - platform specific metadata issues
            log.warning("entry_point_discovery_failed")
            return 0
        for entry in discovered:
            try:
                factory = entry.load()
                plugin = factory() if callable(factory) else factory
                if not isinstance(plugin, Plugin):
                    raise PluginFailure(f"{entry.name} did not produce a Plugin instance")
                self.register(plugin)
                loaded += 1
            except Exception as exc:
                log.error("entry_point_load_failed", extra={"entry": entry.name, "error": str(exc)})
        return loaded

    def select(self, requested: list[str] | None) -> list[Plugin]:
        if not requested:
            return self.all()
        unknown = sorted(set(requested) - set(self._plugins))
        if unknown:
            raise PluginFailure(f"unknown plugin(s): {', '.join(unknown)}")
        wanted = set(requested)
        return [plugin for plugin in self.all() if plugin.metadata.id in wanted]


def build_default_registry() -> PluginRegistry:
    from sentinelforge.engine.plugins.content_security_policy import CSPPlugin
    from sentinelforge.engine.plugins.cookies import CookieSecurityPlugin
    from sentinelforge.engine.plugins.cors import CorsPolicyPlugin
    from sentinelforge.engine.plugins.dependencies import DependencyAuditPlugin
    from sentinelforge.engine.plugins.directory_listing import DirectoryListingPlugin
    from sentinelforge.engine.plugins.disclosure import InformationDisclosurePlugin
    from sentinelforge.engine.plugins.headers import SecurityHeadersPlugin
    from sentinelforge.engine.plugins.misconfiguration import MisconfigurationPlugin
    from sentinelforge.engine.plugins.tls import TlsConfigurationPlugin

    registry = PluginRegistry()
    for plugin in (
        SecurityHeadersPlugin(),
        TlsConfigurationPlugin(),
        CookieSecurityPlugin(),
        CorsPolicyPlugin(),
        CSPPlugin(),
        MisconfigurationPlugin(),
        InformationDisclosurePlugin(),
        DirectoryListingPlugin(),
        DependencyAuditPlugin(),
    ):
        registry.register(plugin)
    registry.load_entry_points()
    return registry
