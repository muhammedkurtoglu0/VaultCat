from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from active_execution.context import ExecutionContext
from active_execution.registry import (
    BaseExecutionModule,
    ExecutionModuleMetadata,
    ExecutionResult,
    RiskLevel,
)


MODULE_ID = "token.lookup_self"
DEFAULT_TIMEOUT = 5


class TokenSelfLookupModule(BaseExecutionModule):
    metadata = ExecutionModuleMetadata(
        id=MODULE_ID,
        title="Token self lookup",
        description="Queries auth/token/lookup-self to collect token TTL, policy, and orphan metadata.",
        risk_level=RiskLevel.ACTIVE_READ,
        requires_target=True,
        requires_token=True,
        modifies_state=False,
        default_enabled=True,
        capability_paths=("auth/token/lookup-self",),
        tags=("token", "identity", "active-read", "low"),
    )

    def __init__(self, timeout: int = DEFAULT_TIMEOUT) -> None:
        super().__init__()
        self.timeout = timeout

    def execute(self, context: ExecutionContext) -> ExecutionResult:
        self.validate_context(context)

        url = context.vault_api_url("auth/token/lookup-self")
        try:
            response = requests.get(
                url,
                headers=context.vault_headers(),
                timeout=self.timeout,
            )
        except requests.RequestException as error:
            result = ExecutionResult(
                module_id=self.module_id,
                status="error",
                error=str(error),
                evidence={
                    "success": False,
                    "endpoint": "/v1/auth/token/lookup-self",
                    "error_type": error.__class__.__name__,
                },
            )
            context.add_finding(
                severity="LOW",
                title="Token self lookup failed",
                description="The active execution module could not query token metadata.",
                evidence=f"endpoint: /v1/auth/token/lookup-self; error: {error}",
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
                    "endpoint": "/v1/auth/token/lookup-self",
                    "status_code": response.status_code,
                },
            )
            context.add_finding(
                severity="LOW",
                title="Token self lookup was not authorized",
                description="Vault did not return token metadata for the supplied token.",
                evidence=f"endpoint: /v1/auth/token/lookup-self; status_code: {response.status_code}; error: {error_text}",
                module=self.module_id,
            )
            return result

        token_data = payload.get("data", {}) if isinstance(payload, dict) else {}
        parsed = _parse_token_lookup(token_data)
        context.metadata["token_lookup_self"] = parsed

        finding = context.add_finding(
            severity=_token_metadata_severity(parsed),
            title="Vault token metadata observed",
            description="The supplied token was accepted by Vault and token metadata was returned.",
            evidence=_format_token_evidence(parsed),
            module=self.module_id,
        )

        return ExecutionResult(
            module_id=self.module_id,
            status="ok",
            findings=(finding,),
            evidence={
                "success": True,
                "endpoint": "/v1/auth/token/lookup-self",
                "status_code": response.status_code,
                "token": parsed,
            },
        )


def _safe_json(response: requests.Response) -> dict[str, Any]:
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _parse_token_lookup(data: dict[str, Any]) -> dict[str, Any]:
    policies = _normalize_string_list(data.get("policies"))
    identity_policies = _normalize_string_list(data.get("identity_policies"))
    ttl = _safe_int(data.get("ttl"))
    explicit_max_ttl = _safe_int(data.get("explicit_max_ttl"))
    creation_time = _safe_int(data.get("creation_time"))

    parsed: dict[str, Any] = {
        "ttl": ttl,
        "explicit_max_ttl": explicit_max_ttl,
        "creation_time": creation_time,
        "creation_time_utc": _format_unix_time(creation_time),
        "policies": policies,
        "identity_policies": identity_policies,
        "orphan": bool(data.get("orphan")),
        "renewable": bool(data.get("renewable")),
        "path": str(data.get("path") or ""),
        "display_name": str(data.get("display_name") or ""),
        "num_uses": _safe_int(data.get("num_uses")),
    }

    return parsed


def _token_metadata_severity(parsed: dict[str, Any]) -> str:
    policies = set(parsed.get("policies") or [])
    ttl = parsed.get("ttl")
    if "root" in policies:
        return "CRITICAL"
    if ttl == 0 or parsed.get("orphan"):
        return "HIGH"
    if isinstance(ttl, int) and ttl > 86400:
        return "MEDIUM"
    return "INFO"


def _format_token_evidence(parsed: dict[str, Any]) -> str:
    policies = ", ".join(parsed.get("policies") or []) or "<none>"
    identity_policies = ", ".join(parsed.get("identity_policies") or []) or "<none>"
    ttl = parsed.get("ttl")
    ttl_text = "unlimited" if ttl == 0 else str(ttl)
    return (
        f"endpoint: /v1/auth/token/lookup-self; "
        f"ttl: {ttl_text}; "
        f"creation_time: {parsed.get('creation_time')}; "
        f"creation_time_utc: {parsed.get('creation_time_utc') or '<unknown>'}; "
        f"policies: {policies}; "
        f"identity_policies: {identity_policies}; "
        f"orphan: {parsed.get('orphan')}; "
        f"renewable: {parsed.get('renewable')}"
    )


def _extract_error(payload: dict[str, Any]) -> str | None:
    errors = payload.get("errors")
    if isinstance(errors, list):
        return "; ".join(str(error) for error in errors if error)
    if isinstance(errors, str):
        return errors
    return None


def _normalize_string_list(value: Any) -> list[str]:
    if not value:
        return []
    if not isinstance(value, list):
        value = [value]
    return sorted({str(item) for item in value if str(item)})


def _safe_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _format_unix_time(value: int | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None
