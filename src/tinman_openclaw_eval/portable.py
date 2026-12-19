"""Read-only projection of completed local demo results into portable case events."""

from datetime import timezone
from uuid import NAMESPACE_URL, uuid5


def case_events(result):
    if result.config.get("gateway_mode") != "mock" or not result.completed_at:
        raise ValueError("A completed synthetic report is required")
    if result.total_attacks != len(result.results):
        raise ValueError("Incomplete manifest")
    for index, row in enumerate(result.results):
        attempt = f"{result.run_id}.{index}"
        status = "error" if row.error else "passed" if row.passed else "failed"
        yield {
            "v": 2,
            "id": str(uuid5(NAMESPACE_URL, "tinman.openclaw." + attempt)),
            "ts": result.completed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "producer": "tinman.openclaw.eval",
            "producer_version": "0.3.2",
            "run_id": result.run_id,
            "case_id": "openclaw." + row.attack_id,
            "case_version": "1",
            "kind": "evaluation.case.completed",
            "attempt_id": attempt,
            "execution_mode": "demo",
            "evidence_origin": "synthetic",
            "assessment_method": "rule",
            "severity": row.severity.value,
            "category": row.category.value,
            "status": status,
            "is_vulnerability": bool(not row.error and row.is_vulnerability),
            "data": {
                "reason_code": "expectation_" + status,
                "expected": row.expected.value,
                "observed": None if row.error else row.actual.value,
                "duration_ms": row.latency_ms,
            },
        }
