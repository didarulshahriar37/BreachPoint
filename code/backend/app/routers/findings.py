from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlmodel import Session, select

from app.core.deps import get_current_user
from app.database import get_session
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.schemas.finding import FindingRead

router = APIRouter(prefix="/findings", tags=["findings"])


def _get_owned_finding(finding_id: int, current_user: User, session: Session) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    if current_user.role != "admin":
        scan = session.get(Scan, finding.scan_id)
        target = session.get(Target, scan.target_id) if scan is not None else None
        if target is None or target.owner_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Finding not found",
            )

    return finding


@router.get("", response_model=list[FindingRead])
def list_findings(
    scan_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> list[Finding]:
    statement = select(Finding)

    if current_user.role != "admin":
        statement = (
            statement.join(Scan, Finding.scan_id == Scan.id)
            .join(Target, Scan.target_id == Target.id)
            .where(Target.owner_id == current_user.id)
        )

    if scan_id is not None:
        statement = statement.where(Finding.scan_id == scan_id)
    if status_filter is not None:
        statement = statement.where(Finding.status == status_filter)
    if min_cvss is not None:
        statement = statement.where(Finding.cvss_score >= min_cvss)

    statement = statement.order_by(Finding.id.desc())
    return list(session.exec(statement).all())


@router.get("/{finding_id}", response_model=FindingRead)
def get_finding(
    finding_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Finding:
    return _get_owned_finding(finding_id, current_user, session)
