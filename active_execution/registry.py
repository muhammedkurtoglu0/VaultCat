from __future__ import annotations

import importlib.util
import inspect
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from active_execution.context import ExecutionContext


class RiskLevel(str, Enum):
    PASSIVE = "passive"
    ACTIVE_READ = "active-read"
    STATE_CHANGING = "state-changing"


RISK_LEVEL_ORDER = {
    RiskLevel.PASSIVE: 0,
    RiskLevel.ACTIVE_READ: 1,
    RiskLevel.STATE_CHANGING: 2,
}


@dataclass(frozen=True)
class ExecutionModuleMetadata:
    id: str
    title: str
    description: str
    risk_level: RiskLevel = RiskLevel.PASSIVE
    requires_target: bool = True
    requires_token: bool = False
    modifies_state: bool = False
    default_enabled: bool = True
    capability_paths: tuple[str, ...] = field(default_factory=tuple)
    tags: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _validate_module_id(self.id))
        object.__setattr__(self, "title", _validate_non_empty(self.title, "title"))
        object.__setattr__(self, "description", _validate_non_empty(self.description, "description"))
        object.__setattr__(self, "risk_level", coerce_risk_level(self.risk_level))
        object.__setattr__(self, "capability_paths", _normalize_tuple(self.capability_paths))
        object.__setattr__(self, "tags", _normalize_tuple(self.tags))

        if self.modifies_state and self.risk_level is not RiskLevel.STATE_CHANGING:
            raise ValueError("state-changing modules must use RiskLevel.STATE_CHANGING")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "risk_level": self.risk_level.value,
            "requires_target": self.requires_target,
            "requires_token": self.requires_token,
            "modifies_state": self.modifies_state,
            "default_enabled": self.default_enabled,
            "capability_paths": list(self.capability_paths),
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ExecutionResult:
    module_id: str
    status: str
    findings: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    evidence: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "module_id", _validate_module_id(self.module_id))
        object.__setattr__(self, "status", _validate_non_empty(self.status, "status"))
        object.__setattr__(self, "findings", tuple(dict(finding) for finding in self.findings))
        object.__setattr__(self, "evidence", dict(self.evidence))

    @property
    def ok(self) -> bool:
        return self.status.lower() in {"ok", "pass", "completed"}

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "module_id": self.module_id,
            "status": self.status,
            "findings": [dict(finding) for finding in self.findings],
            "evidence": dict(self.evidence),
        }
        if self.error:
            data["error"] = self.error
        return data


class BaseExecutionModule(ABC):
    metadata: ExecutionModuleMetadata

    def __init__(self, metadata: ExecutionModuleMetadata | None = None) -> None:
        if metadata is not None:
            self.metadata = metadata

        if not hasattr(self, "metadata"):
            raise ValueError(f"{self.__class__.__name__} must define execution module metadata")

        self.metadata = _coerce_metadata(self.metadata)

    @property
    def module_id(self) -> str:
        return self.metadata.id

    @property
    def risk_level(self) -> RiskLevel:
        return self.metadata.risk_level

    def validate_context(self, context: ExecutionContext) -> None:
        if self.metadata.requires_target and not context.vault_addr:
            raise ValueError(f"{self.module_id} requires a Vault target")
        if self.metadata.requires_token and not context.has_token:
            raise ValueError(f"{self.module_id} requires a Vault token")

    def can_run(self, context: ExecutionContext) -> bool:
        try:
            self.validate_context(context)
        except ValueError:
            return False
        return self.is_applicable(context)

    def is_applicable(self, context: ExecutionContext) -> bool:
        return True

    @abstractmethod
    def execute(self, context: ExecutionContext) -> ExecutionResult:
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:
        return self.metadata.to_dict()


class ModuleRegistry:
    def __init__(self, modules: Iterable[BaseExecutionModule] | None = None) -> None:
        self._modules: dict[str, BaseExecutionModule] = {}
        if modules:
            for module in modules:
                self.register(module)

    def register(self, module: BaseExecutionModule) -> BaseExecutionModule:
        if not isinstance(module, BaseExecutionModule):
            raise TypeError("module must be an instance of BaseExecutionModule")

        module_id = module.module_id
        if module_id in self._modules:
            raise ValueError(f"execution module already registered: {module_id}")

        self._modules[module_id] = module
        return module

    def unregister(self, module_id: str) -> BaseExecutionModule:
        normalized_id = _validate_module_id(module_id)
        try:
            return self._modules.pop(normalized_id)
        except KeyError as error:
            raise KeyError(f"execution module is not registered: {normalized_id}") from error

    def get(self, module_id: str) -> BaseExecutionModule:
        normalized_id = _validate_module_id(module_id)
        try:
            return self._modules[normalized_id]
        except KeyError as error:
            raise KeyError(f"execution module is not registered: {normalized_id}") from error

    def has(self, module_id: str) -> bool:
        return _validate_module_id(module_id) in self._modules

    def all(self) -> tuple[BaseExecutionModule, ...]:
        return tuple(self._modules[module_id] for module_id in sorted(self._modules))

    def metadata(self) -> tuple[ExecutionModuleMetadata, ...]:
        return tuple(module.metadata for module in self.all())

    def default_enabled(self) -> tuple[BaseExecutionModule, ...]:
        return tuple(module for module in self.all() if module.metadata.default_enabled)

    def discover_modules(self, modules_dir: str) -> tuple[BaseExecutionModule, ...]:
        directory = Path(modules_dir).expanduser().resolve()
        if not directory.exists():
            raise FileNotFoundError(f"execution modules directory does not exist: {directory}")
        if not directory.is_dir():
            raise NotADirectoryError(f"execution modules path is not a directory: {directory}")

        discovered: list[BaseExecutionModule] = []
        for module_file in sorted(directory.glob("*.py")):
            if module_file.name.startswith("_"):
                continue

            imported_module = _import_module_file(module_file)
            for _, module_class in inspect.getmembers(imported_module, inspect.isclass):
                if module_class is BaseExecutionModule:
                    continue
                if not issubclass(module_class, BaseExecutionModule):
                    continue
                if inspect.isabstract(module_class):
                    continue
                if module_class.__module__ != imported_module.__name__:
                    continue

                instance = module_class()
                self.register(instance)
                discovered.append(instance)

        return tuple(discovered)

    def filter(
        self,
        *,
        max_risk: RiskLevel | str | None = None,
        default_only: bool = False,
        tags: Iterable[str] | None = None,
    ) -> tuple[BaseExecutionModule, ...]:
        max_level = coerce_risk_level(max_risk) if max_risk is not None else None
        required_tags = {str(tag).strip().lower() for tag in tags or [] if str(tag).strip()}

        modules = []
        for module in self.all():
            if default_only and not module.metadata.default_enabled:
                continue
            if max_level is not None and RISK_LEVEL_ORDER[module.risk_level] > RISK_LEVEL_ORDER[max_level]:
                continue
            if required_tags and not required_tags.issubset({tag.lower() for tag in module.metadata.tags}):
                continue
            modules.append(module)
        return tuple(modules)

    def runnable(
        self,
        context: ExecutionContext,
        *,
        max_risk: RiskLevel | str | None = None,
        default_only: bool = False,
        tags: Iterable[str] | None = None,
    ) -> tuple[BaseExecutionModule, ...]:
        return tuple(
            module
            for module in self.filter(max_risk=max_risk, default_only=default_only, tags=tags)
            if module.can_run(context)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "modules": [module.to_dict() for module in self.all()],
        }


def coerce_risk_level(value: RiskLevel | str) -> RiskLevel:
    if isinstance(value, RiskLevel):
        return value

    normalized = str(value).strip().lower()
    for risk_level in RiskLevel:
        if risk_level.value == normalized:
            return risk_level
    raise ValueError(f"unsupported risk level: {value}")


def _coerce_metadata(value: ExecutionModuleMetadata | dict[str, Any]) -> ExecutionModuleMetadata:
    if isinstance(value, ExecutionModuleMetadata):
        return value
    if isinstance(value, dict):
        return ExecutionModuleMetadata(**value)
    raise TypeError("metadata must be ExecutionModuleMetadata or a dictionary")


def _validate_module_id(module_id: str) -> str:
    normalized = _validate_non_empty(module_id, "module_id").strip().lower()
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
    if any(character not in allowed for character in normalized):
        raise ValueError(
            "module_id may only contain lowercase letters, numbers, dots, underscores, and hyphens"
        )
    if normalized.startswith((".", "-", "_")) or normalized.endswith((".", "-", "_")):
        raise ValueError("module_id cannot start or end with punctuation")
    return normalized


def _validate_non_empty(value: str, field_name: str) -> str:
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"{field_name} is required")
    return normalized


def _normalize_tuple(values: Iterable[str]) -> tuple[str, ...]:
    normalized = []
    for value in values:
        item = str(value or "").strip()
        if item and item not in normalized:
            normalized.append(item)
    return tuple(normalized)


def _import_module_file(module_file: Path) -> Any:
    module_name = f"active_execution_autoload.{module_file.stem}_{abs(hash(str(module_file)))}"
    spec = importlib.util.spec_from_file_location(module_name, module_file)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not build import spec for execution module: {module_file}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
