import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4


class CaseStatus(StrEnum):
    OPEN = "Open"
    IN_PROGRESS = "In Progress"
    RESOLVED = "Resolved"


ALLOWED_TRANSITIONS = {
    CaseStatus.OPEN: {CaseStatus.IN_PROGRESS},
    CaseStatus.IN_PROGRESS: {CaseStatus.RESOLVED},
    CaseStatus.RESOLVED: {CaseStatus.IN_PROGRESS},
}


@dataclass(frozen=True)
class CaseRecord:
    case_id: str
    email_sha256: str
    subject: str
    status: CaseStatus
    created_at: datetime
    updated_at: datetime
    report_json: str


def create_case(report: dict) -> CaseRecord:
    """Create a new case with a snapshot of the investigation report."""
    email = report["email_analysis"]
    now = datetime.now(UTC)

    return CaseRecord(
        case_id=str(uuid4()),
        email_sha256=email["email_sha256"],
        subject=email["subject"],
        status=CaseStatus.OPEN,
        created_at=now,
        updated_at=now,
        report_json=json.dumps(report, ensure_ascii=False, allow_nan=False),
    )


def change_case_status(case: CaseRecord, status: CaseStatus | str) -> CaseRecord:
    """Return the case with a valid new status."""
    next_status = CaseStatus(status)
    if next_status == case.status:
        return case
    if next_status not in ALLOWED_TRANSITIONS[case.status]:
        raise ValueError(f"Cannot change case status from {case.status} to {next_status}.")

    return replace(case, status=next_status, updated_at=datetime.now(UTC))