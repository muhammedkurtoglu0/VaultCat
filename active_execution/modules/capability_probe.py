from __future__ import annotations

from typing import Any, Iterable

import requests

from active_execution.context import ExecutionContext
from active_execution.registry import (
    BaseExecutionModule,
    ExecutionModuleMetadata,
    ExecutionResult,
    RiskLevel,
)


MODULE_ID = "capability.audit"
DEFAULT_TIMEOUT = 5
RISKY_CAPABILITIES = {"create", "update", "patch", "delete", "sudo", "root", "write"}
DEFAULT_CAPABILITY_PATHS = (
    "sys/*",
    "sys/policies/acl/*",
    "auth/*",
    "auth/token/*",
    "identity/*",
    "database/config/*",
    "database/roles/*",
    "database/static-roles/*",
    "database/creds/*",
    "secret/data/*",
    "secret/metadata/*",
    "kv/data/*",
    "kv/metadata/*",
)
CONTEXT_PATH_KEYS = (
    "capability_paths",
    "active_capability_paths",
    "requested_capability_paths",
)


class CapabilityProbeModule(BaseExecutionModule):
    metadata = ExecutionModuleMetadata(
        id=MODULE_ID,
        title="Token capability audit",
        description="Queries sys/capabilities-self for selected Vault paths and reports risky token capabilities.",
        risk_level=RiskLevel.ACTIVE_READ,
        requires_target=True,
        requires_token=True,
        modifies_state=False,
        default_enabled=True,
        capability_paths=("sys/capabilities-self",),
        tags=("capability", "privilege", "active-read", "medium"),
    )

    def __init__(
        self,
        paths: Iterable[str] | None = None,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__()
        self.paths = _normalize_paths(paths or ())
        self.timeout = timeout

    def execute(self, context: ExecutionContext) -> ExecutionResult:
        self.validate_context(context)

        audit_paths = self._resolve_paths(context)
        if not audit_paths:
            result = ExecutionResult(
                module_id=self.module_id,
                status="skipped",
                evidence={
                    "success": False,
                    "reason": "no capability paths were available",
                },
            )
            context.add_finding(
                severity="LOW",
                title="Capability audit skipped",
                description="The capability probe did not receive any Vault paths to audit.",
                evidence="paths_checked: 0",
                module=self.module_id,
            )
            return result

        url = context.vault_api_url("sys/capabilities-self")
        try:
            response = requests.post(
                url,
                headers=context.vault_headers(),
                json={"paths": audit_paths},
                timeout=self.timeout,
            )
        except requests.RequestException as error:
            result = ExecutionResult(
                module_id=self.module_id,
                status="error",
                error=str(error),
                evidence={
                    "success": False,
                    "endpoint": "/v1/sys/capabilities-self",
                    "error_type": error.__class__.__name__,
                    "paths": audit_paths,
                },
            )
            context.add_finding(
                severity="LOW",
                title="Capability audit request failed",
                description="The active execution module could not query token capabilities.",
                evidence=f"endpoint: /v1/sys/capabilities-self; error: {error}",
                module=self.module_id,
            )
            return result

        payload = _safe_json(response)
        if response.status_code != 200:
            error_text = _extract_error(payload) or response.text[:200]
            result = ExecutionResult(
                module_id=self.module_id,
                status="error",
                error=error_text,
                evidence={
                    "success": False,
                    "endpoint": "/v1/sys/capabilities-self",
                    "status_code": response.status_code,
                    "paths": audit_paths,
                },
            )
            context.add_finding(
                severity="LOW",
                title="Capability audit was not authorized",
                description="Vault did not return capability data for the supplied token.",
                evidence=f"endpoint: /v1/sys/capabilities-self; status_code: {response.status_code}; error: {error_text}",
                module=self.module_id,
            )
            return result

        capability_results = _extract_capability_results(payload, audit_paths)
        for result in capability_results:
            context.add_capabilities(result["path"], result["capabilities"])

        risky_results = [
            result
            for result in capability_results
            if set(result["capabilities"]).intersection(RISKY_CAPABILITIES)
        ]

        findings = tuple(
            context.add_finding(
                severity=_capability_severity(result["capabilities"]),
                title="Risky Vault token capability observed",
                description="The supplied token has write-like, delete, sudo, or root capability on an audited Vault path.",
                evidence=_format_capability_evidence(result),
                module=self.module_id,
            )
            for result in risky_results
        )

        if not risky_results:
            findings = (
                context.add_finding(
                    severity="PASS",
                    title="No risky token capabilities observed",
                    description="The audited paths did not return write-like, delete, sudo, or root capabilities.",
                    evidence=f"endpoint: /v1/sys/capabilities-self; paths_checked: {len(audit_paths)}",
                    module=self.module_id,
                ),
            )

        return ExecutionResult(
            module_id=self.module_id,
            status="ok",
            findings=findings,
            evidence={
                "success": True,
                "endpoint": "/v1/sys/capabilities-self",
                "status_code": response.status_code,
                "paths_checked": len(audit_paths),
                "risky_paths": len(risky_results),
                "capabilities": capability_results,
            },
        )

    def _resolve_paths(self, context: ExecutionContext) -> list[str]:
        paths = list(self.paths)
        for key in CONTEXT_PATH_KEYS:
            paths.extend(_normalize_paths(context.metadata.get(key) or ()))
        if not paths:
            paths.extend(DEFAULT_CAPABILITY_PATHS)
        return _normalize_paths(paths)


def _safe_json(response: requests.Response) -> dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _extract_capability_results(payload: dict[str, Any], requested_paths: list[str]) -> list[dict[str, Any]]:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    if not isinstance(data, dict):
        data = {}

    if "capabilities" in data and len(requested_paths) == 1:
        return [{
            "path": requested_paths[0],
            "capabilities": _normalize_capabilities(data.get("capabilities")),
        }]

    results = []
    for path in requested_paths:
        capabilities = data.get(path)
        if capabilities is None:
            capabilities = data.get(path.lstrip("/"))
        results.append({
            "path": path,
            "capabilities": _normalize_capabilities(capabilities),
        })
    return results


def _capability_severity(capabilities: list[str]) -> str:
    capability_set = set(capabilities)
    if capability_set.intersection({"root", "sudo"}):
        return "CRITICAL"
    if "delete" in capability_set:
        return "HIGH"
    if capability_set.intersection({"create", "update", "patch", "write"}):
        return "HIGH"
    return "MEDIUM"


def _format_capability_evidence(result: dict[str, Any]) -> str:
    risky = sorted(set(result["capabilities"]).intersection(RISKY_CAPABILITIES))
    capabilities = ", ".join(result["capabilities"]) or "<none>"
    risky_text = ", ".join(risky) or "<none>"
    return (
        f"endpoint: /v1/sys/capabilities-self; "
        f"path: {result['path']}; "
        f"capabilities: {capabilities}; "
        f"risky_capabilities: {risky_text}"
    )


def _extract_error(payload: dict[str, Any]) -> str | None:
    errors = payload.get("errors")
    if isinstance(errors, list):
        return "; ".join(str(error) for error in errors if error)
    if isinstance(errors, str):
        return errors
    return None


def _normalize_paths(paths: Iterable[Any]) -> list[str]:
    normalized = []
    for path in paths:
        clean_path = str(path or "").strip().lstrip("/")
        if clean_path and clean_path not in normalized:
            normalized.append(clean_path)
    return normalized


def _normalize_capabilities(capabilities: Any) -> list[str]:
    if not capabilities:
        return []
    if not isinstance(capabilities, list):
        capabilities = [capabilities]
    return sorted({str(capability).lower() for capability in capabilities if str(capability)})
