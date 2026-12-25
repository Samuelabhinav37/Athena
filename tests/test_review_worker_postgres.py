"""Worker restart drills on explicitly configured disposable PostgreSQL."""

import json
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from athena.config import get_settings
from athena.models import (
    Identity,
    MonitoringRun,
    MonitoringStatus,
    MonitoringStep,
    ReviewCase,
    ReviewDecision,
    ReviewEvent,
    ReviewStatus,
    RiskAssessment,
    RiskLevel,
    Tenant,
)
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

pytestmark = pytest.mark.skipif(
    not os.getenv("ATHENA_TEST_DATABASE_URL"),
    reason="ATHENA_TEST_DATABASE_URL is required for disposable PostgreSQL drills",
)


@pytest.fixture
def pending_work():
    owner_url = make_url(os.environ["ATHENA_TEST_DATABASE_URL"])
    runtime_url = make_url(get_settings().database_url)
    if any(url.get_backend_name() != "postgresql" for url in (owner_url, runtime_url)):
        pytest.fail("Worker drills require PostgreSQL")
    if (owner_url.host, owner_url.port, owner_url.database) != (
        runtime_url.host, runtime_url.port, runtime_url.database
    ) or runtime_url.username != "athena_app" or owner_url.username == runtime_url.username:
        pytest.fail("Use separate owner/runtime roles on the same disposable database")
    engine = create_engine(owner_url)
    tenant = f"worker-drill-{uuid.uuid4().hex}"
    now = datetime.now(UTC)
    try:
        with Session(engine, info={"tenant_id": tenant}) as session:
            session.add(Tenant(
                id=tenant, display_name="Synthetic worker drill",
                approval_reference="disposable-test", authorized_by="test-suite",
                approved_at=now, inventory_sha256="0" * 64,
            ))
            session.flush()
            identity = Identity(
                tenant_id=tenant,
                source="keycloak", external_id=str(uuid.uuid4()), username="synthetic-worker",
                display_name="Synthetic worker account", identity_type="human",
            )
            session.add(identity)
            session.flush()
            risk = RiskAssessment(
                tenant_id=tenant,
                identity_id=identity.id, model_version="synthetic-drill", score=1,
                level=RiskLevel.LOW, peer_definition={}, summary={},
            )
            session.add(risk)
            session.flush()
            case = ReviewCase(
                tenant_id=tenant,
                identity_id=identity.id, risk_assessment_id=risk.id,
                title="Synthetic completed correction", status=ReviewStatus.RESOLVED,
                resolution=ReviewDecision.REVOKE, resolved_at=now, due_at=now,
                target_key=uuid.uuid4().hex,
                target_snapshot={"target": {"source": "azure_rbac", "scope": "synthetic"}},
            )
            session.add(case)
            session.flush()
            completion = ReviewEvent(
                tenant_id=tenant,
                case_id=case.id, actor="synthetic-operator", action="operator_completed",
                to_status=ReviewStatus.RESOLVED, reason="Synthetic runtime drill only",
                evidence_snapshot={"revision": case.revision}, execution_status="pending",
            )
            session.add(completion)
            session.commit()
            yield engine, tenant, case.id, completion.id, case.revision
    finally:
        engine.dispose()


def sweep(tenant, case_id, hours=0):
    # Every invocation is a fresh process and connection pool. No provider can be
    # contacted: the collector is disabled before the real worker is constructed.
    program = """
import json, sys, uuid
from datetime import UTC, datetime, timedelta
from athena.config import get_settings
from athena.database import get_session_factory
from athena.models import ReviewCase
from athena.services.review_worker import ReviewRetryWorker
tenant, identifier, hours = sys.argv[1:]
with get_session_factory(tenant)() as session:
    worker = ReviewRetryWorker(session, get_settings(),
        clock=lambda: datetime.now(UTC) + timedelta(hours=int(hours)))
    result = worker.run_once()
    case = session.get(ReviewCase, uuid.UUID(identifier))
    print(json.dumps({"counts": result, "status": worker.collection_status(case)}))
"""
    environment = dict(os.environ, ATHENA_AZURE_ENABLED="false")
    result = subprocess.run(
        [sys.executable, "-c", program, tenant, str(case_id), str(hours)],
        env=environment, capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, "Worker subprocess failed; inspect disposable runtime"
    return json.loads(result.stdout)


def test_retry_budget_and_completion_survive_process_restarts(pending_work):
    engine, tenant, case_id, completion_id, _ = pending_work
    first = sweep(tenant, case_id)
    assert first["counts"]["failed"] == 1
    assert first["status"]["state"] == "retry_wait"
    assert sweep(tenant, case_id)["counts"]["attempted"] == 0
    for attempt in range(2, 6):
        result = sweep(tenant, case_id, hours=2)
        assert result["counts"]["failed"] == 1
        assert result["status"]["attempts"] == attempt
    final = sweep(tenant, case_id, hours=24)
    assert final["counts"]["attempted"] == 0
    assert final["counts"]["exhausted"] == 1
    assert final["status"]["state"] == "exhausted"
    with Session(engine, info={"tenant_id": tenant}) as session:
        events = list(session.scalars(select(ReviewEvent).where(ReviewEvent.case_id == case_id)))
        assert [(event.id, event.action) for event in events] == [
            (completion_id, "operator_completed")
        ]
        assert events[0].execution_status == "pending"


@pytest.mark.parametrize("expired", [False, True])
def test_worker_respects_or_recovers_persisted_lease_after_restart(pending_work, expired):
    engine, tenant, case_id, completion_id, revision = pending_work
    now = datetime.now(UTC)
    with Session(engine, info={"tenant_id": tenant}) as session:
        run = MonitoringRun(
            tenant_id=tenant,
            schedule_key=f"review-collection:{completion_id}:{revision}:synthetic",
            status=MonitoringStatus.RUNNING, attempt_count=1, requested_by="synthetic-worker",
            started_at=now - timedelta(hours=2), heartbeat_at=now - timedelta(hours=2),
            lease_token=uuid.uuid4(),
            lease_expires_at=now + timedelta(hours=-1 if expired else 1), summary={},
        )
        session.add(run)
        session.commit()
        run_id = run.id
    result = sweep(tenant, case_id)
    assert result["counts"]["attempted"] == (1 if expired else 0)
    assert result["status"]["state"] == ("retry_wait" if expired else "running")
    with Session(engine, info={"tenant_id": tenant}) as session:
        run = session.get(MonitoringRun, run_id)
        assert run.attempt_count == (2 if expired else 1)
        steps = list(session.scalars(
            select(MonitoringStep).where(MonitoringStep.run_id == run_id)
            .order_by(MonitoringStep.sequence)
        ))
        assert [step.name for step in steps] == (["lease_recovery", "recollect"] if expired else [])
        assert all(step.status == MonitoringStatus.FAILED for step in steps)
