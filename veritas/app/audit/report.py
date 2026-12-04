"""Stage 3 — Report Synthesizer (architecture §7.1, §8).
Deterministic aggregation of the stored findings + audit trail into the
standardized deliverable: a **Veritas Compliance Report** (§8 fixed schema).
There is one source of truth — the standardized JSON artifact stored encrypted
via the StorageBackend on completion — and two renderings derived from it
(JSON itself, and a human Markdown view via ``to_markdown``). No drift is
possible because Markdown (and the download endpoint's ?format=md) is always
rendered from the same JSON.

Report assembly is fully deterministic: it reads the already-persisted findings
and never invokes the LLM, so regeneration is idempotent and re-download is
free (no re-run, no third-party spend).

Block C part 1 (client-grade reporting) is additive to the §8 body — no field is
removed or renamed:

  * ``executive_summary`` — verdict, risk posture, counts by severity, top risks
    and the scope/framing note (indicators from scoped rule sets based on
    ISO 27001 / PCI-DSS controls; no certification or independent-review claim).
  * ``remediation_roadmap`` — one prioritized action per raised indicator, each
    carrying rule id, control reference and effort.
  * per finding: ``control_reference``, ``category``, ``check_type`` and a
    ``confidence`` {score, basis} block (rule ↔ control mapping + confidence).

Wording is deliberate: the artifacts describe *indicators* produced by scoped
rule sets. They never describe "ISO 27001 findings" and never claim
certification, independent review or external validation.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone
from .llm import LLMClient

REPORT_VERSION = "v0.1"
SCHEMA_VERSION = 1
REPORT_TEMPLATE_ID = "report-synth-v1"
AGENT = "report_synthesizer"
REPORT_ARTIFACT_SUFFIX = ".report.json"

# §8 summary buckets must line up with the findings.status CHECK constraint.
_STATUS_KEYS = ("passed", "failed", "needs_review", "info")

# --- Block C: client-grade reporting (executive summary, roadmap, confidence) --
SEVERITY_ORDER = ("high", "medium", "low", "info")

# Owner-mandated framing. Veritas reports indicators from scoped rule sets; it
# never claims certification, independent review or external validation.
SCOPE_NOTE = (
    "Indicators in this report are derived from scoped rule sets based on "
    "ISO 27001 / PCI-DSS controls and describe observations in the submitted "
    "data only. This report is not a certification, an independent review, or "
    "an external validation of compliance."
)

# Confidence says how strongly the *evidence* behind one indicator supports it —
# it is never a probability of compliance.
#   deterministic-rule — a deterministic check (presence/threshold/format/
#                        reference) matched the submitted rows exactly.
#   llm-judgment       — an LLM-assisted rule produced a verdict for a human to
#                        review (needs_review), so it is treated as weak evidence.
#   not-applicable     — the rule could not apply to this dataset (no evidence
#                        either way, so it neither confirms nor clears anything).
_CONFIDENCE = {
    "deterministic-rule": 0.95,
    "llm-judgment": 0.40,
    "not-applicable": 0.90,
}

# Effort to close one indicator, keyed by check type (deterministic mapping so
# the roadmap is reproducible). S = under a day, M = one to three days.
_EFFORT_BY_CHECK = {
    "presence": "M",   # collect/attach the missing field or artifact
    "threshold": "S",  # correct the offending rows
    "format": "S",     # normalise the offending values
    "reference": "M",  # reconcile/merge duplicate or empty keys
    "judgment": "M",   # assemble evidence and complete the human review
}
_EFFORT_LABEL = {"S": "Small", "M": "Medium", "L": "Large"}
_EFFORT_DEFAULT = "M"

_MAX_TOP_RISKS = 5
_CONTROL_RE = re.compile(r"^([A-Z]\.\d+(?:\.\d+)*|\d+(?:\.\d+)*)")


def report_artifact_key(run_id: str) -> str:
    """Storage key for the standardized report artifact (LocalEncryptedStorage
    rejects '/', so it is flat — same convention as pipeline.artifact_key)."""
    return f"run-{run_id}-report.json"


def summarize(results: list[dict]) -> dict:
    """§8 summary {passed, failed, needs_review, info} tallied from findings."""
    counts = {"passed": 0, "failed": 0, "needs_review": 0, "info": 0}
    for r in results:
        status = r.get("status")
        if status in counts:
            counts[status] += 1
    return {"total": len(results), **counts}


def derive_control_reference(rule_id: str) -> str:
    """Control reference carried by a rule id, by the rule-set naming
    convention: ``ISO-27001.A.9.1.2-accessible-information`` → ``A.9.1.2``,
    ``PCI-DSS.3.2.1.store-pan-minimal`` → ``3.2.1``. Rules that belong to a
    scoped rule-set group rather than a numbered clause fall back to the group
    id (``ISO-27001.scope.3-...`` → ``scope.3``) — a clause number is never
    invented for them."""
    rid = str(rule_id or "")
    _head, sep, tail = rid.partition(".")
    if not sep:
        return rid
    match = _CONTROL_RE.match(tail)
    if match:
        return match.group(1)
    return tail.split("-", 1)[0] or rid


def control_reference(rule_id: str, rule=None) -> str:
    """Explicit ``control:`` from the rule set wins; otherwise the id-derived
    reference is used so every finding carries a rule → control mapping."""
    explicit = getattr(rule, "control", None)
    if explicit:
        return str(explicit)
    return derive_control_reference(rule_id)


def finding_confidence(
    *, status: str, check_type: str | None = None,
    evidence: dict | None = None, llm_judgment: dict | None = None,
) -> dict:
    """Per-finding confidence {score, basis} — deterministic given the finding."""
    evidence = evidence or {}
    if llm_judgment or check_type == "judgment":
        basis = "llm-judgment"
    elif evidence.get("applicable") is False:
        basis = "not-applicable"
    else:
        basis = "deterministic-rule"
    return {"score": _CONFIDENCE[basis], "basis": basis}


def counts_by_severity(findings: list[dict]) -> dict:
    """Severity × status tally over the findings (all severities always present,
    zero-filled, so the executive summary has a stable shape)."""
    counts = {
        sev: {"total": 0, "failed": 0, "needs_review": 0, "passed": 0, "info": 0}
        for sev in SEVERITY_ORDER
    }
    for f in findings:
        sev = str(f.get("severity") or "info").lower()
        bucket = counts.setdefault(
            sev, {"total": 0, "failed": 0, "needs_review": 0, "passed": 0, "info": 0}
        )
        bucket["total"] += 1
        status = str(f.get("status") or "")
        if status in bucket:
            bucket[status] += 1
    return counts


def _risk_posture(cbs: dict, summary: dict) -> str:
    if cbs.get("high", {}).get("failed"):
        return "high"
    if cbs.get("high", {}).get("needs_review") or cbs.get("medium", {}).get("failed"):
        return "medium"
    if summary.get("failed") or summary.get("needs_review"):
        return "low"
    return "clear"


def derive_verdict(cbs: dict, summary: dict) -> str:
    """Deterministic verdict: a failed high-severity indicator outranks any other
    outcome; anything raised but not high is 'review_required'."""
    if cbs.get("high", {}).get("failed"):
        return "action_required"
    if summary.get("failed") or summary.get("needs_review"):
        return "review_required"
    return "no_action_indicated"


def _headline(verdict: str, cbs: dict, summary: dict) -> str:
    failed = summary.get("failed", 0)
    review = summary.get("needs_review", 0)
    if verdict == "action_required":
        return (
            f"{cbs['high']['failed']} high-severity indicator(s) require "
            f"remediation; {failed} indicator(s) raised in total and {review} "
            "awaiting human review."
        )
    if verdict == "review_required":
        return (
            f"No high-severity indicator was raised; {failed} indicator(s) "
            f"require remediation and {review} await human review."
        )
    return (
        "No indicator requiring action was raised by the scoped rule sets "
        "applied to this data."
    )


def _priority_key(finding: dict) -> tuple:
    sev = str(finding.get("severity") or "info").lower()
    sev_rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    status_rank = 0 if finding.get("status") == "failed" else 1
    conf = float((finding.get("confidence") or {}).get("score", 0) or 0)
    return (sev_rank, status_rank, -conf, str(finding.get("rule_id") or ""))


def _summary_text(finding: dict, rule=None) -> str:
    rec = (finding.get("recommendation") or "").strip()
    if rec:
        return rec
    desc = str(getattr(rule, "description", "") or "").strip()
    if desc:
        return desc
    return f"{finding.get('status', '')} indicator raised by {finding.get('rule_id', '')}"


def _action_for(finding: dict, rule=None) -> str:
    """Deterministic remediation action text for one raised indicator."""
    rec = (finding.get("recommendation") or "").strip()
    if finding.get("status") == "needs_review":
        base = "Complete a human review of this indicator with the supporting evidence"
        if rec and rec != "Requires human/LLM-assisted review":
            return f"{base}: {rec}"
        return base
    if rec:
        return rec
    desc = str(getattr(rule, "description", "") or "").strip()
    if desc:
        return f"Remediate so the control intent holds — {desc}"
    return "Review and remediate the indicator raised by this rule"


def build_top_risks(findings: list[dict], limit: int = _MAX_TOP_RISKS,
                    rule_map: dict | None = None) -> list[dict]:
    """Highest-priority raised indicators (failed first, then needs_review, by
    severity) — the executive summary's short list."""
    rule_map = rule_map or {}
    raised = [f for f in findings if f.get("status") in ("failed", "needs_review")]
    out: list[dict] = []
    for rank, f in enumerate(sorted(raised, key=_priority_key)[:limit], start=1):
        rule = rule_map.get(f.get("rule_id"))
        out.append({
            "rank": rank,
            "rule_id": f.get("rule_id"),
            "control_reference": f.get("control_reference"),
            "severity": f.get("severity"),
            "status": f.get("status"),
            "confidence": (f.get("confidence") or {}).get("score"),
            "summary": _summary_text(f, rule),
        })
    return out


def build_remediation_roadmap(findings: list[dict], rule_map: dict | None = None) -> list[dict]:
    """Ordered remediation actions, one per raised indicator (failed +
    needs_review), each carrying rule id, control reference and effort."""
    rule_map = rule_map or {}
    raised = [f for f in findings if f.get("status") in ("failed", "needs_review")]
    roadmap: list[dict] = []
    for priority, f in enumerate(sorted(raised, key=_priority_key), start=1):
        rule = rule_map.get(f.get("rule_id"))
        check_type = f.get("check_type") or getattr(rule, "check_type", None)
        effort = _EFFORT_BY_CHECK.get(str(check_type or ""), _EFFORT_DEFAULT)
        roadmap.append({
            "priority": priority,
            "rule_id": f.get("rule_id"),
            "control_reference": f.get("control_reference"),
            "severity": f.get("severity"),
            "status": f.get("status"),
            "confidence": (f.get("confidence") or {}).get("score"),
            "action": _action_for(f, rule),
            "effort": effort,
            "effort_label": _EFFORT_LABEL.get(effort, "Medium"),
        })
    return roadmap


def build_executive_summary(
    *, findings: list[dict], summary: dict, standard: str,
    rule_set_version: int, rule_map: dict | None = None,
) -> dict:
    """Executive summary: verdict, counts by severity, top risks, scope note."""
    cbs = counts_by_severity(findings)
    verdict = derive_verdict(cbs, summary)
    return {
        "verdict": verdict,
        "headline": _headline(verdict, cbs, summary),
        "risk_posture": _risk_posture(cbs, summary),
        "standard": standard,
        "rule_set_version": rule_set_version,
        "counts_by_severity": cbs,
        "open_actions": {
            "failed": summary.get("failed", 0),
            "needs_review": summary.get("needs_review", 0),
            "passed": summary.get("passed", 0),
            "total": summary.get("total", 0),
        },
        "top_risks": build_top_risks(findings, rule_map=rule_map),
        "scope_note": SCOPE_NOTE,
    }


def derive_data_quality_notes(findings: list[dict]) -> list[dict]:
    """Deterministic, minimal data-quality notes surfaced from the findings'
    evidence (architecture §8 'data_quality_notes'). Scanning evidence catches
    missing columns, empty values and row-count checks without re-parsing."""
    notes: list[dict] = []
    missing_cols: set[str] = set()
    empty_total = 0
    row_checks = 0
    for f in findings:
        ev = f.get("evidence") or {}
        for c in ev.get("missing_columns", []):
            missing_cols.add(str(c))
        if ev.get("empty"):
            empty_total += int(ev["empty"])
        if ev.get("row_count") is not None or ev.get("checked") is not None:
            row_checks += 1
    if missing_cols:
        notes.append({"type": "missing_columns", "columns": sorted(missing_cols)})
    if empty_total:
        notes.append({"type": "empty_values", "count": empty_total})
    if row_checks:
        notes.append({"type": "row_checks_run", "findings_with_row_checks": row_checks})
    return notes


def _rule_map(rules) -> dict:
    """Normalize the optional rule-set argument to {rule_id: Rule}."""
    if not rules:
        return {}
    if isinstance(rules, dict):
        return dict(rules)
    return {getattr(r, "id", ""): r for r in rules if getattr(r, "id", "")}


def build_report(
    *,
    run_id: str,
    standard: str,
    rule_set_version: int,
    generated_at: str,
    model_versions: dict,
    results: list[dict],
    data_quality_notes: list[dict] | None = None,
    artifacts: list[dict] | None = None,
    rules=None,
) -> dict:
    """Assemble the §8 standardized Veritas Compliance Report from stored
    findings. Pure + deterministic given its inputs (generated_at aside).

    ``rules`` (optional) is the rule set — or {rule_id: Rule} — that produced the
    findings; it supplies the rule → control mapping, category, check type and
    effort per rule. Without it the mapping is derived from the rule id alone, so
    the report stays renderable from stored findings."""
    rule_map = _rule_map(rules)
    summary = summarize(results)
    findings: list[dict] = []
    for r in results:
        rule = rule_map.get(r["rule_id"])
        evidence = r.get("evidence") or {}
        check_type = getattr(rule, "check_type", None) or r.get("check_type")
        llm_judgment = r.get("llm_judgment")
        finding: dict = {
            "rule_id": r["rule_id"],
            # Block C: rule → control mapping and per-finding confidence.
            "control_reference": control_reference(r["rule_id"], rule),
            "category": getattr(rule, "category", None) or r.get("category")
            or "uncategorized",
            "check_type": check_type,
            "severity": r["severity"],
            "status": r["status"],
            "confidence": finding_confidence(
                status=r["status"], check_type=check_type,
                evidence=evidence, llm_judgment=llm_judgment,
            ),
            "evidence": evidence,
            # §8: llm_judgment is optional — retained as a fixed key (null when
            # no judgment rule ran) so the JSON shape is uniform across findings.
            "llm_judgment": llm_judgment,
            "recommendation": r.get("recommendation"),
        }
        findings.append(finding)

    return {
        "report_version": REPORT_VERSION,
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "standard": standard,
        "rule_set_version": rule_set_version,
        "generated_at": generated_at,
        "model_versions": model_versions,
        "summary": summary,
        # Block C part 1: executive summary + prioritized remediation roadmap.
        "executive_summary": build_executive_summary(
            findings=findings, summary=summary, standard=standard,
            rule_set_version=rule_set_version, rule_map=rule_map,
        ),
        "remediation_roadmap": build_remediation_roadmap(findings, rule_map=rule_map),
        "findings": findings,
        "data_quality_notes": data_quality_notes if data_quality_notes is not None
        else derive_data_quality_notes(results),
        "artifacts": artifacts if artifacts is not None else [],
    }


async def synthesize(
    rule_set,
    results: list[dict],
    llm: LLMClient,
    *,
    run_id: str | None = None,
    generated_at: str | None = None,
    data_quality_notes: list[dict] | None = None,
    artifacts: list[dict] | None = None,
) -> dict:
    """Pipeline entry point: build the standardized report for a rule set +
    findings. ''llm'' is only used to pin model_versions for the audit trail —
    no call is made, the body is fully deterministic and offline."""
    model_versions = {
        AGENT: {"model_id": llm.model_id, "model_version": llm.model_version},
    }
    return build_report(
        run_id=run_id or "",
        standard=rule_set.standard,
        rule_set_version=rule_set.version,
        generated_at=generated_at or datetime.now(timezone.utc).isoformat(),
        model_versions=model_versions,
        results=results,
        data_quality_notes=data_quality_notes,
        artifacts=artifacts,
        rules=rule_set.rules,
    )


def _md(value) -> str:
    """Escape a value for a Markdown table cell."""
    return str("" if value is None else value).replace("|", "\\|").replace("\n", " ")


def _render_executive_summary(es: dict, lines: list[str]) -> None:
    lines.append("## Executive Summary")
    lines.append("")
    verdict = es.get("verdict", "")
    lines.append(f"**Verdict**: `{verdict}` — {_md(es.get('headline', ''))}")
    lines.append("")
    lines.append(f"- **Risk posture**: {es.get('risk_posture', '')}")
    lines.append(f"- **Scope**: indicators from scoped rule sets based on "
                 f"ISO 27001 / PCI-DSS controls "
                 f"({es.get('standard', '')} rule set v{es.get('rule_set_version', '')})")
    lines.append("")
    cbs = es.get("counts_by_severity") or {}
    if cbs:
        lines.append("### Counts by severity")
        lines.append("")
        lines.append("| Severity | Raised | Failed | Needs review | Passed | Info |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for sev in SEVERITY_ORDER:
            bucket = cbs.get(sev) or {}
            lines.append(
                f"| {sev} | {bucket.get('total', 0)} | {bucket.get('failed', 0)} "
                f"| {bucket.get('needs_review', 0)} | {bucket.get('passed', 0)} "
                f"| {bucket.get('info', 0)} |"
            )
        lines.append("")
    risks = es.get("top_risks") or []
    if risks:
        lines.append("### Top risks")
        lines.append("")
        for risk in risks:
            lines.append(
                f"{risk.get('rank', '')}. **{str(risk.get('severity', '')).upper()}** "
                f"`{risk.get('rule_id', '')}` (control {risk.get('control_reference', '')}, "
                f"{risk.get('status', '')}, confidence {risk.get('confidence', '')}) — "
                f"{_md(risk.get('summary', ''))}"
            )
        lines.append("")
    if es.get("scope_note"):
        lines.append(f"> {es['scope_note']}")
        lines.append("")


def _render_roadmap(roadmap: list[dict], lines: list[str]) -> None:
    lines.append("## Prioritized Remediation Roadmap")
    lines.append("")
    if not roadmap:
        lines.append("No remediation actions are indicated for this dataset.")
        lines.append("")
        return
    lines.append("| # | Rule | Control | Severity | Effort | Action |")
    lines.append("| ---: | --- | --- | --- | --- | --- |")
    for item in roadmap:
        lines.append(
            f"| {item.get('priority', '')} | {_md(item.get('rule_id', ''))} "
            f"| {_md(item.get('control_reference', ''))} "
            f"| {_md(item.get('severity', ''))} "
            f"| {_md(item.get('effort', ''))} ({_md(item.get('effort_label', ''))}) "
            f"| {_md(item.get('action', ''))} |"
        )
    lines.append("")


def to_markdown(report: dict) -> str:
    """Human Markdown rendering of the standardized JSON report. Reads ONLY
    from the report dict, so it can never drift from the JSON artifact."""
    summary = report.get("summary", {})
    lines: list[str] = []
    lines.append(f"# Veritas Compliance Report {report.get('report_version', '')}")
    lines.append("")
    lines.append(f"- **Run ID**: `{report.get('run_id', '')}`")
    lines.append(f"- **Standard**: {report.get('standard', '')} "
                 f"(rule set v{report.get('rule_set_version', '')})")
    lines.append(f"- **Generated**: {report.get('generated_at', '')}")
    lines.append("")
    # Block C: client-grade executive summary + prioritized roadmap.
    if report.get("executive_summary"):
        _render_executive_summary(report["executive_summary"], lines)
    lines.append("## Summary")
    lines.append("")
    lines.append("| Status | Count |")
    lines.append("| --- | ---: |")
    for key in _STATUS_KEYS:
        lines.append(f"| {key} | {summary.get(key, 0)} |")
    lines.append(f"| total | {summary.get('total', 0)} |")
    lines.append("")
    if "remediation_roadmap" in report:
        _render_roadmap(report.get("remediation_roadmap") or [], lines)
    lines.append("## Findings")
    lines.append("")
    lines.append("| Rule | Control | Severity | Status | Confidence | Recommendation |")
    lines.append("| --- | --- | --- | --- | ---: | --- |")
    for f in report.get("findings", []):
        conf = f.get("confidence") or {}
        conf_txt = f"{conf.get('score', '')} ({conf.get('basis', '')})" if conf else ""
        lines.append(f"| {_md(f.get('rule_id', ''))} "
                     f"| {_md(f.get('control_reference', ''))} "
                     f"| {_md(f.get('severity', ''))} "
                     f"| {_md(f.get('status', ''))} "
                     f"| {_md(conf_txt)} "
                     f"| {_md(f.get('recommendation') or '')} |")
    lines.append("")
    if report.get("data_quality_notes"):
        lines.append("## Data Quality Notes")
        lines.append("")
        for note in report["data_quality_notes"]:
            detail = ", ".join(f"{k}={v}" for k, v in sorted(note.items()))
            lines.append(f"- `{note.get('type', '')}` — {detail}")
        lines.append("")
    if report.get("model_versions"):
        lines.append("## Model Versions")
        lines.append("")
        for agent, mv in report["model_versions"].items():
            lines.append(f"- **{agent}**: {mv.get('model_id', '')} "
                         f"(v{mv.get('model_version', '')})")
        lines.append("")
    return "\n".join(lines)
