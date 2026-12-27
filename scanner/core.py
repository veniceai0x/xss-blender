from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode, urlparse

from .browser import BrowserValidator, Observation
from .scope import LoopbackHttpClient, ScopeError, ensure_loopback_url


@dataclass(frozen=True)
class Case:
    name: str
    kind: str
    path: str
    severity: str
    remediation: str


@dataclass(frozen=True)
class CaseResult:
    name: str
    kind: str
    path: str
    severity: str
    status: str
    remediation: str
    canary: str | None = None
    replayed: bool = False
    evidence: dict[str, object] | None = None


CASES = (
    Case(
        name="reflected-query",
        kind="reflected",
        path="/reflected",
        severity="medium",
        remediation="HTML-escape the query value at the output sink and validate the expected input type.",
    ),
    Case(
        name="stored-comment",
        kind="stored",
        path="/stored",
        severity="high",
        remediation="Escape stored comments when rendering them and avoid inserting untrusted strings as HTML.",
    ),
    Case(
        name="dom-hash",
        kind="dom",
        path="/dom",
        severity="high",
        remediation="Use textContent instead of innerHTML for the location hash, or sanitize with a trusted allowlist.",
    ),
    Case(
        name="safe-control",
        kind="safe",
        path="/safe",
        severity="high",
        remediation="Restore contextual output encoding if this control page executes injected markup.",
    ),
)


def _payload(kind: str, token: str) -> str:
    if kind == "dom":
        return (
            f'<img src=x onerror="window.__xssBlenderCanary=\'{token}\';'
            f'document.documentElement.setAttribute(\'data-xss-blender-canary\',\'{token}\')">'
        )
    return (
        f'<script>window.__xssBlenderCanary="{token}";'
        f'document.documentElement.setAttribute("data-xss-blender-canary","{token}");</script>'
    )


def _observation_dict(observation: Observation) -> dict[str, object]:
    value: dict[str, object] = {
        "executed": observation.executed,
        "canary": observation.canary,
        "dom_canary": observation.dom_canary,
    }
    if observation.error:
        value["error"] = observation.error
    return value


def _result(
    case: Case,
    status: str,
    token: str | None = None,
    replayed: bool = False,
    evidence: dict[str, object] | None = None,
) -> CaseResult:
    return CaseResult(
        name=case.name,
        kind=case.kind,
        path=case.path,
        severity=case.severity,
        status=status,
        remediation=case.remediation,
        canary=token,
        replayed=replayed,
        evidence=evidence,
    )


def _evaluate_injection(
    case: Case,
    validator: BrowserValidator,
    injected_url: str,
    token: str,
) -> CaseResult:
    first = validator.observe(injected_url, token)
    if first.error:
        return _result(case, "error", evidence={"initial": _observation_dict(first)})
    if not first.executed:
        status = "control_passed" if case.kind == "safe" else "not_detected"
        return _result(case, status, evidence={"initial": _observation_dict(first)})
    replay = validator.observe(injected_url, token)
    evidence = {
        "initial": _observation_dict(first),
        "replay": _observation_dict(replay),
    }
    if replay.error:
        return _result(case, "error", token, evidence=evidence)
    if not replay.executed:
        return _result(case, "inconclusive", token, evidence=evidence)
    status = "control_failed" if case.kind == "safe" else "vulnerable"
    return _result(case, status, token, replayed=True, evidence=evidence)


def _run_case(
    base_url: str,
    case: Case,
    validator: BrowserValidator,
    client: LoopbackHttpClient,
) -> CaseResult:
    token = uuid.uuid4().hex
    baseline = validator.observe(base_url + case.path, token)
    if baseline.error:
        return _result(case, "error", evidence={"baseline": _observation_dict(baseline)})
    if baseline.executed:
        return _result(
            case,
            "error",
            evidence={"baseline": _observation_dict(baseline), "error": "Baseline executed the canary"},
        )
    comment_id: int | None = None
    try:
        if case.kind == "stored":
            payload = _payload(case.kind, token)
            status, body = client.request(
                "POST",
                base_url + "/api/comments",
                data=urlencode({"comment": payload}).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if status != 200:
                return _result(case, "error", evidence={"error": f"Comment creation returned {status}"})
            comment_id = int(json.loads(body)["id"])
            injected_url = base_url + case.path
        elif case.kind == "dom":
            payload = _payload(case.kind, token)
            injected_url = f"{base_url}{case.path}#{quote(payload, safe='')}"
        else:
            payload = _payload(case.kind, token)
            injected_url = f"{base_url}{case.path}?{urlencode({'message': payload})}"
        return _evaluate_injection(case, validator, injected_url, token)
    finally:
        if comment_id is not None:
            try:
                client.request("DELETE", base_url + f"/api/comments?id={comment_id}")
            except Exception:
                pass


def _run_cases(
    base_url: str,
    cases: tuple[Case, ...],
    validator: BrowserValidator,
) -> list[CaseResult]:
    client = LoopbackHttpClient()
    results: list[CaseResult] = []
    for case in cases:
        try:
            results.append(_run_case(base_url, case, validator, client))
        except Exception as error:
            results.append(_result(case, "error", evidence={"error": str(error)}))
    return results


def run_scan(
    target: str,
    cases: tuple[Case, ...] = CASES,
    validator: BrowserValidator | None = None,
) -> list[CaseResult]:
    ensure_loopback_url(target)
    parsed = urlparse(target)
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ScopeError("The scan target must be a loopback origin without a path, query, or fragment")
    base_url = target.rstrip("/")
    if validator is not None:
        return _run_cases(base_url, cases, validator)
    with BrowserValidator() as active_validator:
        return _run_cases(base_url, cases, active_validator)


def _is_finding(result: CaseResult) -> bool:
    return result.status in {"vulnerable", "control_failed"} and result.replayed and bool(result.canary)


def write_reports(
    results: list[CaseResult],
    target: str,
    output_directory: str | Path,
) -> tuple[Path, Path]:
    output = Path(output_directory)
    output.mkdir(parents=True, exist_ok=True)
    findings = [result for result in results if _is_finding(result)]
    summary = {
        "cases": len(results),
        "findings": len(findings),
        "controls_passed": sum(result.status == "control_passed" for result in results),
        "errors": sum(result.status == "error" for result in results),
    }
    report = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "scope": "loopback-only",
        "summary": summary,
        "findings": [asdict(result) for result in findings],
        "cases": [asdict(result) for result in results],
    }
    json_path = output / "report.json"
    markdown_path = output / "report.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Xss Blender scan report",
        "",
        f"Target: `{target}`",
        "",
        "Scope: loopback only. Reflection without execution is not reported as a finding.",
        "",
        f"Cases: {summary['cases']} | Findings: {summary['findings']} | Controls passed: {summary['controls_passed']} | Errors: {summary['errors']}",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No proven XSS findings.")
    for finding in findings:
        lines.extend(
            [
                f"### {finding.name} ({finding.severity})",
                "",
                f"- Path: `{finding.path}`",
                f"- Canary: `{finding.canary}`",
                "- Execution proof: the browser global and DOM marker matched in both isolated contexts.",
                f"- Remediation: {finding.remediation}",
                "",
            ]
        )
    lines.extend(["## Case status", "", "| Case | Status | Replay proven |", "| --- | --- | --- |"])
    for result in results:
        lines.append(f"| {result.name} | {result.status} | {'yes' if result.replayed else 'no'} |")
    lines.append("")
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path
