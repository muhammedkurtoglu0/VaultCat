from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from active_execution.context import ExecutionContext
from active_execution.registry import (
    BaseExecutionModule,
    ExecutionResult,
    ModuleRegistry,
    RiskLevel,
    coerce_risk_level,
    RISK_LEVEL_ORDER,
)


APPROVAL_ACCEPT_VALUES = {"y", "yes", "evet", "e", "onay", "confirm"}


@dataclass(frozen=True)
class PlanStep:
    module_id: str
    reason: str | None = None
    parameters: dict[str, Any] | None = None

    @classmethod
    def from_value(cls, value: str | Mapping[str, Any]) -> "PlanStep":
        if isinstance(value, str):
            module_id = value.strip()
            if not module_id:
                raise ValueError("plan step module_id is required")
            return cls(module_id=module_id)

        if not isinstance(value, Mapping):
            raise TypeError("plan steps must be module_id strings or dictionaries")

        module_id = str(value.get("module_id") or value.get("id") or "").strip()
        if not module_id:
            raise ValueError("plan step dictionary must include module_id")

        parameters = value.get("parameters", value.get("params"))
        if parameters is not None and not isinstance(parameters, Mapping):
            raise TypeError("plan step parameters must be a dictionary when provided")

        reason = value.get("reason")
        return cls(
            module_id=module_id,
            reason=str(reason).strip() if reason else None,
            parameters=dict(parameters) if parameters else None,
        )


class ActiveExecutionEngine:
    def __init__(
        self,
        registry: ModuleRegistry,
        max_risk: RiskLevel | str = RiskLevel.ACTIVE_READ,
        confirm_active: bool = False,
    ) -> None:
        if not isinstance(registry, ModuleRegistry):
            raise TypeError("registry must be a ModuleRegistry instance")

        self.registry = registry
        self.max_risk = coerce_risk_level(max_risk)
        self.confirm_active = bool(confirm_active)

    def execute_step(self, module_id: str, context: ExecutionContext) -> ExecutionResult:
        try:
            module = self._get_module(module_id)
        except Exception as error:
            result = ExecutionResult(
                module_id=_safe_result_module_id(module_id),
                status="error",
                error=str(error),
                evidence={
                    "reason": "execution module could not be loaded from registry",
                    "requested_module_id": str(module_id),
                    "error_type": error.__class__.__name__,
                },
            )
            context.metadata.setdefault("active_execution_results", []).append(result.to_dict())
            context.add_finding(
                severity="MEDIUM",
                title="Active execution module lookup failed",
                description="The active execution engine could not find or load the requested module.",
                evidence=_format_result_evidence(result),
                module="active_execution_engine",
                target=context.vault_addr,
                extra={
                    "execution_module": result.module_id,
                    "execution_status": result.status,
                },
            )
            return result

        risk_result = self._enforce_risk_limit(module, context)
        if risk_result:
            return risk_result

        approval_result = self._enforce_state_changing_approval(module, context)
        if approval_result:
            return approval_result

        if not module.can_run(context):
            return self._blocked_result(
                module,
                context,
                reason="module prerequisites were not satisfied",
                status="skipped",
            )

        try:
            result = module.execute(context)
        except Exception as error:
            result = ExecutionResult(
                module_id=module.module_id,
                status="error",
                error=str(error),
                evidence={
                    "reason": "module execution raised an exception",
                    "error_type": error.__class__.__name__,
                },
            )

        self._record_result(context, module, result)
        return result

    def execute_plan(
        self,
        plan_steps: Iterable[str | Mapping[str, Any]],
        context: ExecutionContext,
    ) -> list[ExecutionResult]:
        results: list[ExecutionResult] = []

        for raw_step in plan_steps:
            try:
                step = PlanStep.from_value(raw_step)
                result = self.execute_step(step.module_id, context)
            except Exception as error:
                result = ExecutionResult(
                    module_id="plan.invalid_step",
                    status="error",
                    error=str(error),
                    evidence={
                        "reason": "plan step could not be executed",
                        "step": repr(raw_step),
                        "error_type": error.__class__.__name__,
                    },
                )
                context.add_finding(
                    severity="LOW",
                    title="Active execution plan step failed",
                    description="The active execution engine could not parse or run one plan step.",
                    evidence=f"step: {repr(raw_step)}; error: {error}",
                    module="active_execution_engine",
                )

            results.append(result)

        return results

    def _get_module(self, module_id: str) -> BaseExecutionModule:
        return self.registry.get(module_id)

    def _enforce_risk_limit(
        self,
        module: BaseExecutionModule,
        context: ExecutionContext,
    ) -> ExecutionResult | None:
        if RISK_LEVEL_ORDER[module.risk_level] <= RISK_LEVEL_ORDER[self.max_risk]:
            return None

        return self._blocked_result(
            module,
            context,
            reason=(
                f"module risk level '{module.risk_level.value}' exceeds "
                f"engine max risk '{self.max_risk.value}'"
            ),
        )

    def _enforce_state_changing_approval(
        self,
        module: BaseExecutionModule,
        context: ExecutionContext,
    ) -> ExecutionResult | None:
        if module.risk_level is not RiskLevel.STATE_CHANGING and not module.metadata.modifies_state:
            return None

        if self.confirm_active:
            return None

        if self._prompt_for_state_changing_approval(module):
            return None

        return self._blocked_result(
            module,
            context,
            reason="state-changing module was not confirmed by the user",
        )

    def _prompt_for_state_changing_approval(self, module: BaseExecutionModule) -> bool:
        prompt = (
            f"Active module '{module.module_id}' may change Vault state. "
            "Type 'yes' to continue: "
        )
        try:
            answer = input(prompt)
        except (EOFError, KeyboardInterrupt):
            return False

        return answer.strip().lower() in APPROVAL_ACCEPT_VALUES

    def _blocked_result(
        self,
        module: BaseExecutionModule,
        context: ExecutionContext,
        reason: str,
        status: str = "blocked",
    ) -> ExecutionResult:
        result = ExecutionResult(
            module_id=module.module_id,
            status=status,
            evidence={
                "reason": reason,
                "risk_level": module.risk_level.value,
                "max_risk": self.max_risk.value,
                "modifies_state": module.metadata.modifies_state,
            },
        )
        self._record_result(context, module, result)
        return result

    def _record_result(
        self,
        context: ExecutionContext,
        module: BaseExecutionModule,
        result: ExecutionResult,
    ) -> None:
        if result.findings:
            context.merge_findings(list(result.findings))

        context.metadata.setdefault("active_execution_results", []).append(result.to_dict())

        if result.status in {"blocked", "skipped", "error"}:
            context.add_finding(
                severity="LOW" if result.status != "error" else "MEDIUM",
                title=f"Active execution module {result.status}",
                description=f"The active execution engine did not complete module '{module.module_id}'.",
                evidence=_format_result_evidence(result),
                module="active_execution_engine",
                target=context.vault_addr,
                extra={
                    "execution_module": module.module_id,
                    "execution_status": result.status,
                },
            )


def _format_result_evidence(result: ExecutionResult) -> str:
    evidence_parts = []
    for key, value in result.evidence.items():
        evidence_parts.append(f"{key}: {value}")
    if result.error:
        evidence_parts.append(f"error: {result.error}")
    return "; ".join(evidence_parts) if evidence_parts else f"status: {result.status}"


def _safe_result_module_id(module_id: Any) -> str:
    normalized = str(module_id or "").strip().lower()
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
    safe = "".join(character if character in allowed else "_" for character in normalized)
    safe = safe.strip("._-")
    return safe or "unknown_module"
