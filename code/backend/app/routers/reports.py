from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlmodel import Session, select

from app.core.deps import get_current_user
from app.database import get_session
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.services.report_generator import generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/reports", tags=["reports"])


def _get_owned_scan_and_target(
    scan_id: int,
    current_user: User,
    session: Session,
) -> tuple[Scan, Target]:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    target = session.get(Target, scan.target_id)
    if target is None or (current_user.role != "admin" and target.owner_id != current_user.id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    return scan, target


@router.get("/{scan_id}")
def export_report(
    scan_id: int,
    report_format: Literal["pdf", "csv"] = Query(default="pdf", alias="format"),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    scan, target = _get_owned_scan_and_target(scan_id, current_user, session)
    findings = list(
        session.exec(
            select(Finding)
            .where(Finding.scan_id == scan.id)
            .order_by(Finding.id.asc())
        ).all()
    )

    filename = f"breachpoint-scan-{scan_id}.{report_format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}

    if report_format == "csv":
        content = generate_csv_report(scan, target, findings)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers=headers,
        )

    content = generate_pdf_report(scan, target, findings)
    return Response(
        content=content,
        media_type="application/pdf",
        headers=headers,
    )
