from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from app.core.deps import get_current_user
from app.database import get_session
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from scanner.discovery.target_validator import validate_target

router = APIRouter(prefix="/targets", tags=["targets"])


def _validate_target_value(raw_value: str) -> tuple[str, str]:
    try:
        validated = validate_target(raw_value)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    stored_value = validated.original if validated.target_type == "url" else validated.target
    return stored_value, validated.target_type


def _get_owned_target(target_id: int, current_user: User, session: Session) -> Target:
    target = session.get(Target, target_id)
    if target is None or (current_user.role != "admin" and target.owner_id != current_user.id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found",
        )
    return target


@router.get("", response_model=list[TargetRead])
def list_targets(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> list[Target]:
    statement = select(Target)
    if current_user.role != "admin":
        statement = statement.where(Target.owner_id == current_user.id)
    statement = statement.order_by(Target.created_at.desc())
    return list(session.exec(statement).all())


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Target:
    label = payload.label.strip()
    if not label:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Label cannot be blank",
        )

    stored_value, target_type = _validate_target_value(payload.value)

    target = Target(
        owner_id=current_user.id,
        label=label,
        type=target_type,
        value=stored_value,
        authorized=payload.authorized,
    )
    session.add(target)
    session.commit()
    session.refresh(target)
    return target


@router.get("/{target_id}", response_model=TargetRead)
def get_target(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Target:
    return _get_owned_target(target_id, current_user, session)


@router.put("/{target_id}", response_model=TargetRead)
def update_target(
    target_id: int,
    payload: TargetUpdate,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Target:
    target = _get_owned_target(target_id, current_user, session)

    if payload.label is not None:
        label = payload.label.strip()
        if not label:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Label cannot be blank",
            )
        target.label = label

    if payload.value is not None:
        stored_value, target_type = _validate_target_value(payload.value)
        target.value = stored_value
        target.type = target_type

    if payload.authorized is not None:
        target.authorized = payload.authorized

    session.add(target)
    session.commit()
    session.refresh(target)
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(
    target_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    target = _get_owned_target(target_id, current_user, session)

    existing_scan = session.exec(select(Scan.id).where(Scan.target_id == target.id)).first()
    if existing_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete target with existing scans",
        )

    session.delete(target)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete target with existing scans",
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
