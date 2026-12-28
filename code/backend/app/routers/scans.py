import asyncio
import json

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select

from app.core.deps import get_current_user
from app.database import engine, get_session
from app.models.scan import Scan
from app.models.scan_event import ScanEvent
from app.models.target import Target
from app.models.user import User
from app.schemas.scan import ScanCreate, ScanEventRead, ScanRead
from app.services.scan_runner import TERMINAL_SCAN_STATUSES, record_scan_event, run_scan_job

router = APIRouter(prefix="/scans", tags=["scans"])

EVENT_POLL_INTERVAL_SECONDS = 1.0


def _open_stream_session() -> Session:
    return Session(engine)


def _get_owned_scan(scan_id: int, current_user: User, session: Session) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    if current_user.role != "admin":
        target = session.get(Target, scan.target_id)
        if target is None or target.owner_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan not found",
            )

    return scan


def _format_sse(event: str, data: str, event_id: int | None = None) -> str:
    lines = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {data}")
    return "\n".join(lines) + "\n\n"


@router.post("", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
def create_scan(
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Scan:
    target = session.get(Target, payload.target_id)
    if target is None or (current_user.role != "admin" and target.owner_id != current_user.id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found",
        )

    if not target.authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target is not authorized for scanning",
        )

    scan = Scan(
        target_id=target.id,
        cve_id=payload.cve_id,
        status="queued",
        scan_result_json={},
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    record_scan_event(
        session,
        scan.id,
        "queued",
        f"Scan queued for {target.value}",
    )

    background_tasks.add_task(
        run_scan_job,
        scan.id,
        payload.ports,
        payload.skip_host_discovery,
        payload.fingerprint,
    )
    return scan


@router.get("", response_model=list[ScanRead])
def list_scans(
    target_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> list[Scan]:
    statement = select(Scan)
    if current_user.role != "admin":
        statement = statement.join(Target, Scan.target_id == Target.id).where(
            Target.owner_id == current_user.id
        )
    if target_id is not None:
        statement = statement.where(Scan.target_id == target_id)
    if status_filter is not None:
        statement = statement.where(Scan.status == status_filter)
    statement = statement.order_by(Scan.id.desc())
    return list(session.exec(statement).all())


@router.get("/{scan_id}", response_model=ScanRead)
def get_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Scan:
    return _get_owned_scan(scan_id, current_user, session)


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: int,
    request: Request,
    after_id: int = Query(default=0, ge=0),
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> StreamingResponse:
    _get_owned_scan(scan_id, current_user, session)

    cursor = after_id
    if last_event_id and last_event_id.isdigit():
        cursor = max(cursor, int(last_event_id))

    async def event_generator():
        nonlocal cursor
        while True:
            with _open_stream_session() as poll_session:
                events = list(
                    poll_session.exec(
                        select(ScanEvent)
                        .where(ScanEvent.scan_id == scan_id, ScanEvent.id > cursor)
                        .order_by(ScanEvent.id.asc())
                    ).all()
                )
                scan = poll_session.get(Scan, scan_id)
                current_status = scan.status if scan is not None else "failed"

            for ev in events:
                cursor = ev.id
                serialized = ScanEventRead.model_validate(ev).model_dump_json()
                yield _format_sse(ev.event_type, serialized, event_id=ev.id)

            if current_status in TERMINAL_SCAN_STATUSES:
                done_payload = json.dumps({"scan_id": scan_id, "status": current_status})
                yield _format_sse("done", done_payload)
                break

            if await request.is_disconnected():
                break

            await asyncio.sleep(EVENT_POLL_INTERVAL_SECONDS)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
