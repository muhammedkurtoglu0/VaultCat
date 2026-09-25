from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping

from active_execution.context import ExecutionContext, mask_secret
from active_execution.registry import ModuleRegistry


MAX_FINDINGS_FOR_PLANNER = 50
SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "credential",
    "client_token",
    "accessor",
)
VAULT_TOKEN_PATTERN = re.compile(r"\b(hvs|hvb|hvc|s)\.[A-Za-z0-9._=-]{8,}\b")


@dataclass(frozen=True)
class ExecutionPlanStep:
    module_id: str
    reason: str
    params: dict[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "module_id", _require_string(self.module_id, "module_id"))
        object.__setattr__(self, "reason", _require_string(self.reason, "reason"))
        if not isinstance(self.params, dict):
            raise TypeError("params must be a dictionary")
        object.__setattr__(self, "params", _sanitize_json_object(self.params))

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExecutionPlanStep":
        if not isinstance(value, Mapping):
            raise TypeError("plan step must be a dictionary")

        missing = [field_name for field_name in ("module_id", "reason", "params") if field_name not in value]
        if missing:
            raise ValueError(f"plan step missing required field(s): {', '.join(missing)}")

        return cls(
            module_id=value["module_id"],
            reason=value["reason"],
            params=value["params"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": self.module_id,
            "reason": self.reason,
            "params": dict(self.params),
        }


@dataclass(frozen=True)
class ExecutionPlan:
    steps: list[ExecutionPlanStep] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.steps, list):
            raise TypeError("steps must be a list")
        object.__setattr__(self, "steps", [
            step if isinstance(step, ExecutionPlanStep) else ExecutionPlanStep.from_dict(step)
            for step in self.steps
        ])

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExecutionPlan":
        if not isinstance(value, Mapping):
            raise TypeError("execution plan must be a dictionary")
        if "steps" not in value:
            raise ValueError("execution plan missing required field: steps")
        if not isinstance(value["steps"], list):
            raise TypeError("execution plan steps must be a list")
        return cls(steps=value["steps"])

    @classmethod
    def from_json(cls, value: str) -> "ExecutionPlan":
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid execution plan JSON: {error}") from error
        return cls.from_dict(parsed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "steps": [step.to_dict() for step in self.steps],
        }

    def to_engine_steps(self) -> list[dict[str, Any]]:
        return [
            {
                "module_id": step.module_id,
                "reason": step.reason,
                "parameters": dict(step.params),
            }
            for step in self.steps
        ]

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def normalize_context_for_planner(
    context: ExecutionContext,
    registry: ModuleRegistry | None = None,
    max_findings: int = MAX_FINDINGS_FOR_PLANNER,
) -> dict[str, Any]:
    snapshot = context.planner_snapshot()
    exported: dict[str, Any] = {
        "vault_addr": snapshot.get("vault_addr"),
        "namespace": snapshot.get("namespace"),
        "has_token": bool(snapshot.get("has_token")),
        "token": snapshot.get("token"),
        "created_at": snapshot.get("created_at"),
        "mounts": list((snapshot.get("mounts") or {}).values()),
        "capabilities": list((snapshot.get("capabilities") or {}).values()),
        "findings": _normalize_findings(snapshot.get("findings") or [], max_findings=max_findings),
        "metadata": _redact_value(snapshot.get("metadata") or {}),
    }

    if registry is not None:
        exported["available_modules"] = [
            module.to_dict()
            for module in registry.all()
        ]

    return _json_safe(exported)


def export_context_json_for_planner(
    context: ExecutionContext,
    registry: ModuleRegistry | None = None,
    indent: int | None = 2,
    max_findings: int = MAX_FINDINGS_FOR_PLANNER,
) -> str:
    return json.dumps(
        normalize_context_for_planner(context, registry=registry, max_findings=max_findings),
        ensure_ascii=False,
        indent=indent,
    )


def validate_execution_plan(value: Mapping[str, Any] | str) -> ExecutionPlan:
    if isinstance(value, str):
        return ExecutionPlan.from_json(value)
    return ExecutionPlan.from_dict(value)


def _normalize_findings(findings: list[dict[str, Any]], max_findings: int) -> list[dict[str, Any]]:
    normalized = []
    for finding in findings[:max_findings]:
        if not isinstance(finding, Mapping):
            continue
        normalized.append({
            "severity": str(finding.get("severity", "INFO")),
            "title": str(finding.get("title", "")),
            "description": str(finding.get("description", "")),
            "evidence": _redact_value(finding.get("evidence", "")),
            "module": str(finding.get("module", "")),
            "target": str(finding.get("target", "")),
        })
    return normalized


def _require_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{field_name} is required")
    return normalized


def _sanitize_json_object(value: dict[str, Any]) -> dict[str, Any]:
    return _json_safe(_redact_value(value))


def _redact_value(value: Any, key_name: str = "") -> Any:
    if _is_sensitive_key(key_name):
        return mask_secret(str(value)) if value is not None else None

    if isinstance(value, Mapping):
        return {
            str(key): _redact_value(item, str(key))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item, key_name) for item in value]
    if isinstance(value, tuple):
        return [_redact_value(item, key_name) for item in value]
    if isinstance(value, str):
        return _redact_sensitive_string(value)
    return value


def _json_safe(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [_json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _is_sensitive_key(key_name: str) -> bool:
    normalized = key_name.lower()
    return any(fragment in normalized for fragment in SENSITIVE_KEY_FRAGMENTS)


def _redact_sensitive_string(value: str) -> str:
    return VAULT_TOKEN_PATTERN.sub(lambda match: mask_secret(match.group(0)) or "", value)
