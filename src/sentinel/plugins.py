"""Detector plugin extensibility.

A detector plugin is any object with a ``name``, a ``vuln_class`` and an
``analyze(context)`` method returning a list of finding dicts. Plugins
can be registered directly, discovered through the ``sentinel.detectors``
entry point group, or loaded from a directory of .py modules that expose
a ``register(registry)`` hook. Plugin failures are isolated: one broken
detector never takes down a run.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import itertools
import sys
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable


@runtime_checkable
class DetectorPluginProtocol(Protocol):
    """Structural type every detector plugin satisfies."""

    name: str
    vuln_class: str

    def analyze(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        ...


class DetectorPlugin:
    """Convenience base class for detector plugins.

    Subclasses set ``name`` and ``vuln_class`` and implement
    ``analyze``. The context dict is whatever the orchestrator passes:
    typically scope, target sheet, source files and recon results.
    """

    name: str = "unnamed"
    vuln_class: str = "generic"

    def analyze(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        raise NotImplementedError(
            f"{type(self).__name__} must implement analyze()")


class _FunctionPlugin:
    """Adapter so a plain function can be registered as a detector."""

    def __init__(self, name: str, vuln_class: str,
                 func: Callable[[dict[str, Any]], list[dict[str, Any]]]):
        self.name = name
        self.vuln_class = vuln_class
        self._func = func

    def analyze(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        return self._func(context)


_module_counter = itertools.count()


class PluginRegistry:
    """Registry of detector plugins with error isolating execution."""

    def __init__(self) -> None:
        self._plugins: dict[str, Any] = {}

    # -- registration -----------------------------------------------------
    def register(self, plugin: Any, name: str | None = None,
                 vuln_class: str = "generic") -> Any:
        """Register a plugin instance, class or plain function.

        Classes are instantiated with no arguments. Functions need an
        explicit ``name`` (or fall back to ``__name__``). Registering a
        name that already exists replaces the previous plugin.
        """
        if isinstance(plugin, type):
            plugin = plugin()
        if callable(plugin) and not hasattr(plugin, "analyze"):
            plugin = _FunctionPlugin(
                name or getattr(plugin, "__name__", "unnamed"),
                vuln_class, plugin)
        plugin_name = name or getattr(plugin, "name", None)
        if not plugin_name:
            raise ValueError("plugin requires a name")
        if not callable(getattr(plugin, "analyze", None)):
            raise ValueError(
                f"plugin {plugin_name!r} has no callable analyze()")
        if not getattr(plugin, "vuln_class", None):
            plugin.vuln_class = vuln_class
        plugin.name = str(plugin_name)
        self._plugins[plugin.name] = plugin
        return plugin

    def unregister(self, name: str) -> bool:
        return self._plugins.pop(name, None) is not None

    def get(self, name: str) -> Any | None:
        return self._plugins.get(name)

    def names(self) -> list[str]:
        return sorted(self._plugins)

    def list_plugins(self) -> list[dict[str, str]]:
        return [{"name": p.name, "vuln_class": p.vuln_class}
                for p in (self._plugins[n] for n in self.names())]

    def __len__(self) -> int:
        return len(self._plugins)

    def __contains__(self, name: str) -> bool:
        return name in self._plugins

    # -- discovery ----------------------------------------------------------
    def _absorb(self, loaded: Any, source: str,
                summary: dict[str, Any]) -> None:
        """Register whatever an entry point or module handed back."""
        if loaded is None:
            return
        if callable(loaded) and not hasattr(loaded, "analyze") \
                and not isinstance(loaded, type):
            # A register(registry) hook.
            before = set(self._plugins)
            loaded(self)
            summary["loaded"].extend(sorted(set(self._plugins) - before))
            return
        plugin = self.register(loaded)
        summary["loaded"].append(plugin.name)

    def load_entrypoints(
            self, group: str = "sentinel.detectors") -> dict[str, Any]:
        """Load plugins from installed package entry points.

        Each entry point may resolve to a plugin instance, a plugin
        class, or a ``register(registry)`` callable. Failures are
        collected, never raised.
        """
        summary: dict[str, Any] = {"loaded": [], "errors": []}
        try:
            entry_points = importlib.metadata.entry_points()
            if hasattr(entry_points, "select"):
                selected = entry_points.select(group=group)
            else:  # very old importlib.metadata shape
                selected = entry_points.get(group, [])  # type: ignore[attr-defined]
        except Exception as exc:
            summary["errors"].append(
                {"source": group, "error": f"entry point scan failed: {exc}"})
            return summary
        for entry_point in selected:
            try:
                self._absorb(entry_point.load(),
                             f"entrypoint:{entry_point.name}", summary)
            except Exception as exc:
                summary["errors"].append(
                    {"source": f"entrypoint:{entry_point.name}",
                     "error": str(exc)})
        return summary

    def load_directory(self, path: str | Path) -> dict[str, Any]:
        """Load .py plugin modules from a directory.

        Each module should expose ``register(registry)``; as a fallback a
        module level ``PLUGIN``/``DETECTOR`` object or DetectorPlugin
        subclasses defined in the module are registered. Files starting
        with an underscore are skipped. Errors are isolated per file.
        """
        summary: dict[str, Any] = {"loaded": [], "errors": []}
        directory = Path(path)
        if not directory.is_dir():
            summary["errors"].append(
                {"source": str(directory),
                 "error": "plugin directory does not exist"})
            return summary
        for file in sorted(directory.glob("*.py")):
            if file.name.startswith("_"):
                continue
            module_name = (
                f"sentinel_plugin_{file.stem}_{next(_module_counter)}")
            try:
                spec = importlib.util.spec_from_file_location(
                    module_name, file)
                if spec is None or spec.loader is None:
                    raise ImportError(f"cannot load {file}")
                module = importlib.util.module_from_spec(spec)
                sys.modules[module_name] = module
                spec.loader.exec_module(module)
                self._absorb_module(module, str(file), summary)
            except Exception as exc:
                summary["errors"].append(
                    {"source": str(file), "error": str(exc)})
        return summary

    def _absorb_module(self, module: Any, source: str,
                       summary: dict[str, Any]) -> None:
        hook = getattr(module, "register", None)
        if callable(hook):
            before = set(self._plugins)
            hook(self)
            summary["loaded"].extend(sorted(set(self._plugins) - before))
            return
        for attr in ("PLUGIN", "DETECTOR", "plugin", "detector"):
            candidate = getattr(module, attr, None)
            if candidate is not None:
                self._absorb(candidate, source, summary)
                return
        found = False
        for value in vars(module).values():
            if isinstance(value, type) \
                    and issubclass(value, DetectorPlugin) \
                    and value is not DetectorPlugin \
                    and value.__module__ == module.__name__:
                self._absorb(value, source, summary)
                found = True
        if not found:
            summary["errors"].append({
                "source": source,
                "error": "module exposes no register(registry) hook, "
                         "PLUGIN object or DetectorPlugin subclass",
            })

    # -- execution ----------------------------------------------------------
    def run_all(self, context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run every plugin; isolate failures into the result.

        Returns {findings, errors, plugins_run}. Findings are dicts with
        detector and vuln_class filled in from the plugin when the
        plugin did not set them.
        """
        ctx = dict(context or {})
        findings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        plugins_run: list[str] = []
        for name in self.names():
            plugin = self._plugins[name]
            plugins_run.append(name)
            try:
                produced = plugin.analyze(ctx)
            except Exception as exc:
                errors.append({"plugin": name, "error": str(exc)})
                continue
            if produced is None:
                continue
            try:
                items = list(produced)
            except TypeError:
                errors.append({
                    "plugin": name,
                    "error": "analyze() did not return an iterable",
                })
                continue
            for item in items:
                if hasattr(item, "to_dict") and not isinstance(item, dict):
                    item = item.to_dict()
                if not isinstance(item, dict):
                    errors.append({
                        "plugin": name,
                        "error": f"finding is not a dict: {type(item).__name__}",
                    })
                    continue
                finding = dict(item)
                finding.setdefault("detector", name)
                finding.setdefault("vuln_class", plugin.vuln_class)
                findings.append(finding)
        return {"findings": findings, "errors": errors,
                "plugins_run": plugins_run}
