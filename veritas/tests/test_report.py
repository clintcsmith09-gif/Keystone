"""Phase 0.4 — Veritas Compliance Report artifact (architecture §8).
Covers: §8 JSON schema + summary-count correctness, one-source-of-truth
Markdown rendering, idempotent regeneration, encrypted on-completion storage,
free re-download, and tenant-isolated download endpoints (client A cannot fetch
client B's report; owner sees all).
"""
from __future__ import annotations
import asyncio
import hashlib
import json
import os
import secrets
from pathlib import Path
import psycopg
import pytest

DB_URL = os.environ.get("VERITAS_TEST_DATABASE_URL", "")
db_gated = pytest.mark.skipif(not DB_URL, reason="VERITAS_TEST_DATABASE_URL not set")

from app.audit import report as report_mod  # noqa: E402
from app.audit.report import build_report, to_markdown  # noqa: E402

TENANT_A = "7f9d1b3e-0000-4000-8000-0000000000aa"
TENANT_B = "7f9d1b3e-0000-4000-8000-0000000000bb"
CSV = (
    b"user_id,username,role,amount,currency,card_number,expiry,status,timestamp\n"
    b"1,alice,admin,42,USD,4111111111111111,12/26,active,2026-01-01T10:00:00\n"
    b"2,bob,analyst,-5,USD,,,active,2026-01-01T11:00:00\n"
)
STORAGE_ROOT = "/tmp/veritas-report-test-storage"


def _sample_findings() -> list[dict]:
    return [
        {"rule_id": "ISO-1", "severity": "high", "status": "failed",
         "evidence": {"missing_columns": ["tax_id"]}, "llm_judgment": None,
         "recommendation": "Required columns missing"},
        {"rule_id": "ISO-2", "severity": "medium", "status": "passed",
         "evidence": {"present_columns": ["user_id"], "checked": 10},
         "llm_judgment": None, "recommendation": None},
        {"rule_id": "ISO-3", "severity": "low", "status": "needs_review",
         "evidence": {"judgment": True},
         "llm_judgment": {"model_id": "noop-llm", "model_version": "0.1.0",
                          "tokens_in": 5, "tokens_out": 2},
         "recommendation": "Requires review"},
    ]


def _sample_report() -> dict:
    return build_report(
        run_id="00000000-0000-4000-8000-000000000001",
        standard="ISO-27001",
        rule_set_version=1,
        generated_at="2026-08-17T00:00:00+00:00",
        model_versions={"report_synthesizer": {"model_id": "noop-llm",
                                               "model_version": "0.1.0"}},
        results=_sample_findings(),
    )


# --- §8 JSON schema + summary correctness (pure, no DB) -----------------------
def test_report_schema_fields_and_types():
    r = _sample_report()
    assert r["report_version"] == "v0.1"
    assert r["schema_version"] == 1
    # fixed top-level keys from §8
    for key in ("run_id", "standard", "rule_set_version", "generated_at",
                "model_versions", "summary", "findings",
                "data_quality_notes", "artifacts"):
        assert key in r
    assert isinstance(r["findings"], list)
    assert isinstance(r["data_quality_notes"], list)
    assert isinstance(r["artifacts"], list)
    assert isinstance(r["model_versions"], dict)
    # finding shape
    for f in r["findings"]:
        assert set(f) == {"rule_id", "control_reference", "category", "check_type",
                          "severity", "status", "confidence", "evidence",
                          "recommendation", "llm_judgment"}


def test_report_summary_counts_match_findings():
    r = _sample_report()
    from app.audit.report import _STATUS_KEYS
    for key in _STATUS_KEYS:
        expected = sum(1 for f in _sample_findings() if f["status"] == key)
        assert r["summary"][key] == expected, key
    assert r["summary"]["total"] == len(_sample_findings())


def test_report_evidence_is_dictionary():
    for f in _sample_report()["findings"]:
        assert isinstance(f["evidence"], dict)


def test_report_optional_llm_judgment_only_when_present():
    r = _sample_report()
    by_rule = {f["rule_id"]: f for f in r["findings"]}
    # needs_review finding had a judgment; others did not
    assert "llm_judgment" in by_rule["ISO-3"]
    assert by_rule["ISO-1"]["llm_judgment"] is None


# --- Markdown rendering (pure, no DB) ----------------------------------------
def test_markdown_renders_report_faithfully():
    r = _sample_report()
    md = to_markdown(r)
    assert md.startswith("# Veritas Compliance Report v0.1")
    assert r["run_id"] in md
    assert r["standard"] in md
    assert "rule set v1" in md
    for f in r["findings"]:
        assert f["rule_id"] in md
        assert f["severity"] in md
        assert f["status"] in md
    # summary counts appear in the table
    for k, v in r["summary"].items():
        assert f"| {k} | {v} |" in md


# --- Block C part 1: executive summary, roadmap, confidence, control mapping --
def _sample_report_with_rules() -> dict:
    from app.audit.rules import get_ruleset
    rs = get_ruleset("ISO-27001")
    results = [
        {"rule_id": "ISO-27001.A.9.1.2-accessible-information", "severity": "high",
         "status": "failed", "evidence": {"missing_columns": ["user_id"]},
         "llm_judgment": None, "recommendation": "Required columns missing"},
        {"rule_id": "ISO-27001.A.12.4.3-clock-sync", "severity": "medium",
         "status": "failed", "evidence": {"column": "timestamp", "count": 2},
         "llm_judgment": None, "recommendation": "2 row(s) fail format constraints"},
        {"rule_id": "ISO-27001.A.5.1.1-policy", "severity": "info",
         "status": "needs_review", "evidence": {"judgment": True},
         "llm_judgment": {"model_id": "noop-llm", "model_version": "0.1.0"},
         "recommendation": "Requires human/LLM-assisted review"},
        {"rule_id": "ISO-27001.A.9.2.5-review-user-access", "severity": "low",
         "status": "passed", "evidence": {"present_columns": ["role"]},
         "llm_judgment": None, "recommendation": None},
    ]
    return build_report(
        run_id="00000000-0000-4000-8000-000000000002",
        standard="ISO-27001", rule_set_version=1,
        generated_at="2026-08-17T00:00:00+00:00",
        model_versions={"report_synthesizer": {"model_id": "noop-llm",
                                               "model_version": "0.1.0"}},
        results=results, rules=rs.rules,
    )


def test_executive_summary_verdict_counts_and_risks():
    es = _sample_report_with_rules()["executive_summary"]
    assert es["verdict"] == "action_required"   # a high-severity indicator failed
    assert es["risk_posture"] == "high"
    assert es["standard"] == "ISO-27001"
    assert es["headline"]
    cbs = es["counts_by_severity"]
    # every severity bucket is present and zero-filled (stable shape)
    for sev in ("high", "medium", "low", "info"):
        assert set(cbs[sev]) == {"total", "failed", "needs_review", "passed", "info"}
    assert cbs["high"]["failed"] == 1 and cbs["high"]["total"] == 1
    assert cbs["medium"]["failed"] == 1
    assert cbs["info"]["needs_review"] == 1
    assert cbs["low"]["passed"] == 1
    assert es["open_actions"]["failed"] == 2
    assert es["open_actions"]["needs_review"] == 1
    # top risks: raised indicators only, high severity first
    risks = es["top_risks"]
    assert [r["rule_id"] for r in risks][0] == "ISO-27001.A.9.1.2-accessible-information"
    assert all(r["status"] in ("failed", "needs_review") for r in risks)
    assert [r["rank"] for r in risks] == list(range(1, len(risks) + 1))
    assert all(r["control_reference"] for r in risks)


def test_executive_summary_clean_report_is_no_action_indicated():
    r = build_report(
        run_id="r", standard="PCI-DSS", rule_set_version=1,
        generated_at="2026-08-17T00:00:00+00:00", model_versions={},
        results=[{"rule_id": "PCI-DSS.1.3.source-ip", "severity": "medium",
                  "status": "passed", "evidence": {"checked": 3},
                  "llm_judgment": None, "recommendation": None}],
    )
    es = r["executive_summary"]
    assert es["verdict"] == "no_action_indicated"
    assert es["risk_posture"] == "clear"
    assert es["top_risks"] == []
    assert r["remediation_roadmap"] == []


def test_remediation_roadmap_is_prioritized_and_carries_rule_control_effort():
    rep = _sample_report_with_rules()
    roadmap = rep["remediation_roadmap"]
    # one action per raised indicator, passes excluded
    assert len(roadmap) == 3
    assert [i["priority"] for i in roadmap] == [1, 2, 3]
    assert all(i["status"] in ("failed", "needs_review") for i in roadmap)
    for item in roadmap:
        assert item["rule_id"] and item["control_reference"] and item["action"]
        assert item["effort"] in ("S", "M", "L")
        assert item["effort_label"]
    # ordering: high-severity failure, then medium failure, then info review
    assert [i["severity"] for i in roadmap] == ["high", "medium", "info"]
    # control reference + effort come from the rule set (presence → M, format → S)
    first = roadmap[0]
    assert first["control_reference"] == "A.9.1.2"
    assert first["effort"] == "M"
    assert roadmap[1]["control_reference"] == "A.12.4.3"
    assert roadmap[1]["effort"] == "S"
    # the review item is phrased as a human review action
    assert "human review" in roadmap[2]["action"]


def test_findings_carry_confidence_and_rule_control_mapping():
    rep = _sample_report_with_rules()
    by_rule = {f["rule_id"]: f for f in rep["findings"]}
    det = by_rule["ISO-27001.A.9.1.2-accessible-information"]
    assert det["control_reference"] == "A.9.1.2"
    assert det["category"] == "access-control"
    assert det["check_type"] == "presence"
    assert det["confidence"] == {"score": 0.95, "basis": "deterministic-rule"}
    judgment = by_rule["ISO-27001.A.5.1.1-policy"]
    assert judgment["control_reference"] == "A.5.1.1"
    assert judgment["confidence"]["basis"] == "llm-judgment"
    assert judgment["confidence"]["score"] < det["confidence"]["score"]


def test_control_reference_derivation_conventions():
    from app.audit.report import derive_control_reference
    assert derive_control_reference(
        "ISO-27001.A.9.1.2-accessible-information") == "A.9.1.2"
    assert derive_control_reference("PCI-DSS.3.2.1.store-pan-minimal") == "3.2.1"
    assert derive_control_reference("PCI-DSS.10.2.1.log-review") == "10.2.1"
    # a scoped rule-set group keeps its group id rather than inventing a clause
    assert derive_control_reference("ISO-27001.scope.3-role-allowed") == "scope.3"
    assert derive_control_reference("no-dots") == "no-dots"


def test_control_reference_prefers_explicit_rule_field():
    from app.audit.rules import Rule
    from app.audit.report import control_reference
    rule = Rule(id="ISO-27001.scope.1-required-field-empty", category="data-quality",
                severity="medium", check_type="threshold", description="d",
                control="A.12.2.1")
    assert control_reference(rule.id, rule) == "A.12.2.1"


def test_markdown_renders_executive_summary_and_roadmap():
    rep = _sample_report_with_rules()
    md = to_markdown(rep)
    assert "## Executive Summary" in md
    assert "action_required" in md
    assert "Counts by severity" in md
    assert "Top risks" in md
    assert "## Prioritized Remediation Roadmap" in md
    for item in rep["remediation_roadmap"]:
        assert item["rule_id"] in md
        assert item["control_reference"] in md
    # findings table keeps every finding and now shows control + confidence
    assert "| Rule | Control | Severity | Status | Confidence | Recommendation |" in md
    assert "(deterministic-rule)" in md


def test_report_framing_makes_no_certification_or_validation_claim():
    """Owner mandate: wording is 'indicators from scoped rule sets based on
    ISO 27001 / PCI-DSS controls' — never 'ISO 27001 findings', never a
    certification/independent-review/external-validation claim."""
    rep = _sample_report_with_rules()
    text = (to_markdown(rep) + "\n" + json.dumps(rep)).lower()
    assert "iso 27001 findings" not in text
    assert "iso/iec 27001 findings" not in text
    assert "pci-dss findings" not in text
    for banned in ("certified", "we certify", "independently reviewed",
                   "externally validated", "audit opinion"):
        assert banned not in text, banned
    note = rep["executive_summary"]["scope_note"].lower()
    assert "scoped rule sets based on iso 27001 / pci-dss controls" in note
    assert "not a certification" in note
    assert "indicators" in note


# --- DB-gated integration: storage, idempotency, endpoints, isolation --------
@db_gated
@pytest.fixture(scope="module", autouse=True)
def _schema_and_storage():
    from scripts.migrate import run
    assert run(DB_URL) == 0, "migrations failed"
    root = Path(STORAGE_ROOT)
    root.mkdir(parents=True, exist_ok=True)
    for f in root.iterdir():
        if f.is_file():
            f.unlink()
    if not os.environ.get("VERITAS_MASTER_KEY"):
        os.environ["VERITAS_MASTER_KEY"] = secrets.token_hex(32)
    yield


@db_gated
def _clear_tables():
    with psycopg.connect(DB_URL) as conn:
        for t in ("findings", "quotes", "audit_steps", "audit_jobs",
                  "audit_runs", "uploads"):
            conn.execute(f"DELETE FROM {t}")


@db_gated
def _env_settings(**overrides):
    from app.config import Settings
    defaults = dict(
        database_url=DB_URL,
        storage_root=STORAGE_ROOT,
        master_key=os.environ.get("VERITAS_MASTER_KEY", "x" * 64),
        environment="test",
        llm_provider="noop",
    )
    defaults.update(overrides)
    return Settings(**defaults)


@db_gated
async def _seed_upload(settings, tenant):
    from app.storage import get_storage
    from app.uploads.service import insert_upload
    storage = get_storage(settings)
    key = secrets.token_hex(16)
    storage.put(key, CSV, content_type="text/csv")
    uid = await insert_upload(
        settings, tenant_id=tenant, filename="ledger.csv", size_bytes=len(CSV),
        sha256=hashlib.sha256(CSV).hexdigest(), content_type="text/csv",
        storage_key=key, status="stored",
    )
    return uid


@db_gated
async def _run_audit(settings, tenant):
    from app.audit.repo import create_run
    from app.audit.pipeline import process_run
    uid = await _seed_upload(settings, tenant)
    run_id = await create_run(settings, tenant_id=tenant, upload_id=uid,
                              standard="ISO-27001", rule_set_version=1)
    result = await process_run(settings, run_id)
    assert result["status"] == "completed"
    return run_id


@db_gated
def test_full_run_stores_valid_encrypted_report_and_idempotent_get():
    from app.audit.pipeline import process_run
    from app.storage import get_storage
    settings = _env_settings()
    _clear_tables()
    run_id = asyncio.run(_run_audit(settings, TENANT_A))

    storage = get_storage(settings)
    raw = storage.get(report_mod.report_artifact_key(run_id))
    assert raw, "report artifact must be stored encrypted by completion"
    report = json.loads(raw.decode("utf-8"))
    assert report["run_id"] == run_id
    assert report["standard"] == "ISO-27001"
    assert report["findings"]

    # idempotent regeneration: re-running from the same stored findings yields
    # the same deterministic body (summary + findings identical).
    from app.audit import repo
    from app.audit.rules import get_ruleset
    from app.audit.llm import get_llm
    findings = asyncio.run(repo.get_findings(settings, run_id))
    rs = get_ruleset("ISO-27001")
    llm = get_llm()
    regen = asyncio.run(report_mod.synthesize(rs, findings, llm, run_id=run_id))
    assert regen["findings"] == report["findings"]
    assert regen["summary"] == report["summary"]
    # Block C blocks are deterministic too — regeneration cannot drift
    assert regen["executive_summary"] == report["executive_summary"]
    assert regen["remediation_roadmap"] == report["remediation_roadmap"]

    # process_run is re-runnable: succeeded stages are skipped, report intact
    result2 = asyncio.run(process_run(settings, run_id))
    assert result2["status"] == "completed"
    raw2 = storage.get(report_mod.report_artifact_key(run_id))
    assert json.loads(raw2.decode("utf-8")) == report


@db_gated
def test_full_run_report_is_client_grade():
    """Block C: a real pipeline run's stored artifact carries the executive
    summary, a prioritized roadmap with rule → control mapping, and per-finding
    confidence — all rendered into the Markdown view."""
    from app.audit.rules import get_ruleset
    from app.storage import get_storage
    settings = _env_settings()
    _clear_tables()
    run_id = asyncio.run(_run_audit(settings, TENANT_A))
    report = json.loads(
        get_storage(settings).get(report_mod.report_artifact_key(run_id)).decode("utf-8")
    )
    rs = get_ruleset("ISO-27001")

    es = report["executive_summary"]
    assert es["verdict"] in ("action_required", "review_required", "no_action_indicated")
    assert es["headline"]
    assert es["scope_note"] == report_mod.SCOPE_NOTE
    assert set(es["counts_by_severity"]) >= {"high", "medium", "low", "info"}
    # counts by severity add up to the run's findings
    assert sum(b["total"] for b in es["counts_by_severity"].values()) == len(
        report["findings"])

    raised = [f for f in report["findings"] if f["status"] in ("failed", "needs_review")]
    roadmap = report["remediation_roadmap"]
    assert len(roadmap) == len(raised)
    assert [i["priority"] for i in roadmap] == list(range(1, len(roadmap) + 1))
    # every roadmap action maps back to a real rule and its control reference
    for item in roadmap:
        rule = rs.by_id(item["rule_id"])
        assert rule is not None
        assert item["control_reference"] == report_mod.control_reference(
            item["rule_id"], rule)
        assert item["effort"] in ("S", "M", "L")
        assert item["action"]
    # severity ordering: no high-severity action sits after a lower one
    ranks = [report_mod.SEVERITY_ORDER.index(i["severity"]) for i in roadmap]
    assert ranks == sorted(ranks)
    # per-finding confidence + rule/control mapping on every finding
    for f in report["findings"]:
        assert f["control_reference"]
        assert f["confidence"]["basis"] in ("deterministic-rule", "llm-judgment",
                                            "not-applicable")
        assert 0 < f["confidence"]["score"] <= 1

    md = to_markdown(report)
    assert "## Executive Summary" in md
    assert "## Prioritized Remediation Roadmap" in md
    assert es["verdict"] in md


@db_gated
def test_report_endpoint_json_and_md_and_owner():
    os.environ["VERITAS_DATABASE_URL"] = DB_URL
    os.environ["VERITAS_STORAGE_ROOT"] = STORAGE_ROOT
    from app.config import get_settings
    get_settings.cache_clear()
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    _clear_tables()
    run_id = asyncio.run(_run_audit(_env_settings(), TENANT_A))

    # JSON download
    r = client.get(f"/api/v1/audits/{run_id}/report")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["run_id"] == run_id
    assert body["report_version"] == "v0.1"
    assert body["findings"]

    # Markdown download — one source, two renderings (no drift)
    m = client.get(f"/api/v1/audits/{run_id}/report?format=md")
    assert m.status_code == 200
    assert m.headers["content-type"].startswith("text/markdown")
    assert run_id in m.text
    assert "# Veritas Compliance Report" in m.text
    assert str(body["summary"]["total"]) in m.text

    # unknown format rejected
    bad = client.get(f"/api/v1/audits/{run_id}/report?format=xml")
    assert bad.status_code == 422

    # free re-download returns identical artifact
    r2 = client.get(f"/api/v1/audits/{run_id}/report")
    assert r2.json() == body


@db_gated
def test_tenant_isolation_report_and_trail():
    os.environ["VERITAS_DATABASE_URL"] = DB_URL
    os.environ["VERITAS_STORAGE_ROOT"] = STORAGE_ROOT
    from app.config import get_settings
    get_settings.cache_clear()
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    _clear_tables()
    run_a = asyncio.run(_run_audit(_env_settings(), TENANT_A))
    run_b = asyncio.run(_run_audit(_env_settings(), TENANT_B))
    assert run_a != run_b

    # owner (no tenant header) sees both
    assert client.get(f"/api/v1/audits/{run_a}/report").status_code == 200
    assert client.get(f"/api/v1/audits/{run_b}/report").status_code == 200

    # each client sees only its own report
    ok = client.get(f"/api/v1/audits/{run_a}/report",
                    headers={"X-Tenant-Id": TENANT_A})
    assert ok.status_code == 200
    assert ok.json()["run_id"] == run_a

    # client B cannot fetch client A's report (nor its trail)
    denied = client.get(f"/api/v1/audits/{run_a}/report",
                        headers={"X-Tenant-Id": TENANT_B})
    assert denied.status_code == 404
    trail_denied = client.get(f"/api/v1/audits/{run_a}/trail",
                              headers={"X-Tenant-Id": TENANT_B})
    assert trail_denied.status_code == 404

    # own tenant can read trail; trail surface is consistent with run
    trail = client.get(f"/api/v1/audits/{run_b}/trail",
                       headers={"X-Tenant-Id": TENANT_B})
    assert trail.status_code == 200
    tb = trail.json()
    assert tb["run"]["run_id"] == run_b
    assert len(tb["steps"]) == 4
    assert tb["findings"]

    # owner reads all trails
    assert client.get(f"/api/v1/audits/{run_a}/trail").status_code == 200
    assert client.get(f"/api/v1/audits/{run_b}/trail").status_code == 200
