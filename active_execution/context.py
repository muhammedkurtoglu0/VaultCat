from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class MountInfo:
    """Normalized metadata for a discovered Vault mount."""

    path: str
    type: str | None = None
    accessor: str | None = None
    description: str | None = None
    options: dict[str, Any] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"path": self.path}
        if self.type:
            data["type"] = self.type
        if self.accessor:
            data["accessor"] = self.accessor
        if self.description:
            data["description"] = self.description
        if self.options:
            data["options"] = dict(self.options)
        if self.config:
            data["config"] = dict(self.config)
        return data


@dataclass(frozen=True)
class CapabilityResult:
    """Capabilities observed for a single Vault path."""

    path: str
    capabilities: tuple[str, ...] = field(default_factory=tuple)

    def has_any(self, required: set[str] | tuple[str, ...] | list[str]) -> bool:
        normalized_required = {str(capability).lower() for capability in required}
        return bool(set(self.capabilities).intersection(normalized_required))

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "capabilities": list(self.capabilities),
        }


@dataclass
class ExecutionContext:
    """Runtime state shared by active execution modules.

    The raw Vault token is intentionally kept out of serialized snapshots so the
    context can be safely passed to planners, reports, and logs.
    """

    vault_addr: str
    token: str | None = None
    namespace: str | None = None
    mounts: dict[str, MountInfo] = field(default_factory=dict)
    capabilities: dict[str, CapabilityResult] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        self.vault_addr = _normalize_vault_addr(self.vault_addr)
        if self.namespace is not None:
            self.namespace = self.namespace.strip("/") or None

        self.mounts = {
            _normalize_mount_path(path): _coerce_mount_info(path, mount)
            for path, mount in self.mounts.items()
        }
        self.capabilities = {
            _normalize_vault_path(path): _coerce_capability_result(path, result)
            for path, result in self.capabilities.items()
        }
        self.findings = [dict(finding) for finding in self.findings]
        self.metadata = dict(self.metadata)

    @property
    def has_token(self) -> bool:
        return bool(self.token)

    def vault_api_url(self, path: str) -> str:
        normalized_path = _normalize_vault_path(path)
        return f"{self.vault_addr}/v1/{normalized_path}"

    def vault_headers(self, include_token: bool = True) -> dict[str, str]:
        headers: dict[str, str] = {}
        if include_token and self.token:
            headers["X-Vault-Token"] = self.token
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        return headers

    def add_mount(
        self,
        path: str,
        mount_type: str | None = None,
        accessor: str | None = None,
        description: str | None = None,
        options: dict[str, Any] | None = None,
        config: dict[str, Any] | None = None,
    ) -> MountInfo:
        normalized_path = _normalize_mount_path(path)
        mount = MountInfo(
            path=normalized_path,
            type=mount_type,
            accessor=accessor,
            description=description,
            options=dict(options or {}),
            config=dict(config or {}),
        )
        self.mounts[normalized_path] = mount
        return mount

    def get_mount(self, path: str) -> MountInfo | None:
        return self.mounts.get(_normalize_mount_path(path))

    def add_capabilities(
        self,
        path: str,
        capabilities: list[str] | tuple[str, ...] | set[str],
    ) -> CapabilityResult:
        normalized_path = _normalize_vault_path(path)
        result = CapabilityResult(
            path=normalized_path,
            capabilities=_normalize_capabilities(capabilities),
        )
        self.capabilities[normalized_path] = result
        return result

    def get_capabilities(self, path: str) -> tuple[str, ...]:
        result = self.capabilities.get(_normalize_vault_path(path))
        if not result:
            return ()
        return result.capabilities

    def has_capability(self, path: str, capability: str) -> bool:
        return capability.lower() in self.get_capabilities(path)

    def has_any_capability(
        self,
        path: str,
        capabilities: list[str] | tuple[str, ...] | set[str],
    ) -> bool:
        result = self.capabilities.get(_normalize_vault_path(path))
        return result.has_any(capabilities) if result else False

    def add_finding(
        self,
        severity: str,
        title: str,
        description: str,
        evidence: str | None = None,
        module: str | None = None,
        target: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        finding: dict[str, Any] = {
            "severity": severity.upper(),
            "title": title,
            "description": description,
            "target": target or self.vault_addr,
        }
        if evidence:
            finding["evidence"] = evidence
        if module:
            finding["module"] = module
        if extra:
            finding.update(dict(extra))

        existing = self.find_equivalent_finding(finding)
        if existing:
            return existing

        self.findings.append(finding)
        return finding

    def find_equivalent_finding(self, finding: dict[str, Any]) -> dict[str, Any] | None:
        key = _finding_key(finding)
        for existing in self.findings:
            if _finding_key(existing) == key:
                return existing
        return None

    def merge_findings(self, findings: list[dict[str, Any]]) -> None:
        for finding in findings:
            self.add_finding(
                severity=str(finding.get("severity", "INFO")),
                title=str(finding.get("title", "Untitled finding")),
                description=str(finding.get("description", "")),
                evidence=finding.get("evidence"),
                module=finding.get("module"),
                target=finding.get("target"),
                extra={
                    key: value
                    for key, value in finding.items()
                    if key not in {"severity", "title", "description", "evidence", "module", "target"}
                },
            )

    def planner_snapshot(self) -> dict[str, Any]:
        return self.to_dict(include_sensitive=False)

    def to_dict(self, include_sensitive: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "vault_addr": self.vault_addr,
            "namespace": self.namespace,
            "has_token": self.has_token,
            "mounts": {
                path: mount.to_dict()
                for path, mount in sorted(self.mounts.items())
            },
            "capabilities": {
                path: result.to_dict()
                for path, result in sorted(self.capabilities.items())
            },
            "findings": [dict(finding) for finding in self.findings],
            "metadata": dict(self.metadata),
            "created_at": self.created_at.isoformat(),
        }
        if include_sensitive:
            data["token"] = self.token
        elif self.token:
            data["token"] = mask_secret(self.token)
        return data


def mask_secret(value: str | None, visible_prefix: int = 4, visible_suffix: int = 4) -> str | None:
    if value is None:
        return None

    secret = str(value)
    if not secret:
        return ""
    if len(secret) <= visible_prefix + visible_suffix:
        return "*" * len(secret)
    return f"{secret[:visible_prefix]}...{secret[-visible_suffix:]}"


def _normalize_vault_addr(vault_addr: str) -> str:
    if not vault_addr or not str(vault_addr).strip():
        raise ValueError("vault_addr is required")
    return str(vault_addr).strip().rstrip("/")


def _normalize_vault_path(path: str) -> str:
    normalized = str(path or "").strip().lstrip("/")
    if not normalized:
        raise ValueError("Vault path is required")
    return normalized


def _normalize_mount_path(path: str) -> str:
    normalized = _normalize_vault_path(path).rstrip("/")
    return f"{normalized}/"


def _normalize_capabilities(capabilities: list[str] | tuple[str, ...] | set[str]) -> tuple[str, ...]:
    return tuple(sorted({str(capability).lower() for capability in capabilities if capability}))


def _coerce_mount_info(path: str, value: MountInfo | dict[str, Any]) -> MountInfo:
    if isinstance(value, MountInfo):
        if value.path == _normalize_mount_path(path):
            return value
        return MountInfo(
            path=_normalize_mount_path(path),
            type=value.type,
            accessor=value.accessor,
            description=value.description,
            options=dict(value.options),
            config=dict(value.config),
        )

    if not isinstance(value, dict):
        raise TypeError("mount values must be MountInfo instances or dictionaries")

    return MountInfo(
        path=_normalize_mount_path(value.get("path") or path),
        type=value.get("type"),
        accessor=value.get("accessor"),
        description=value.get("description"),
        options=dict(value.get("options") or {}),
        config=dict(value.get("config") or {}),
    )


def _coerce_capability_result(path: str, value: CapabilityResult | dict[str, Any] | list[str]) -> CapabilityResult:
    if isinstance(value, CapabilityResult):
        if value.path == _normalize_vault_path(path):
            return value
        return CapabilityResult(
            path=_normalize_vault_path(path),
            capabilities=_normalize_capabilities(value.capabilities),
        )

    if isinstance(value, dict):
        return CapabilityResult(
            path=_normalize_vault_path(value.get("path") or path),
            capabilities=_normalize_capabilities(value.get("capabilities") or []),
        )

    if isinstance(value, list):
        return CapabilityResult(
            path=_normalize_vault_path(path),
            capabilities=_normalize_capabilities(value),
        )

    raise TypeError("capability values must be CapabilityResult instances, dictionaries, or lists")


def _finding_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    return (
        finding.get("severity"),
        finding.get("title"),
        finding.get("module"),
        finding.get("target"),
        finding.get("evidence"),
    )
