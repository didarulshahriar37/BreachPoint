from collections.abc import Callable
from datetime import datetime, timezone
import logging

from sqlmodel import Session

from app.core.config import settings as _settings  # noqa: F401 - ensures `code/` is on sys.path
from app.database import engine
from app.models.scan import Scan
from app.models.scan_event import ScanEvent
from app.models.target import Target
from scanner.main import run_nmap_assessment

# Agent import is deferred inside run_scan_job so the backend starts up
# even if agent dependencies (langgraph, langchain-openai, ...) are not
# installed — the scanner still works without them.
_agent_available: bool | None = None  # None = not yet checked


def _try_import_agent():
    global _agent_available
    if _agent_available is None:
        try:
            from agent.runner import run_agent_assessment  # noqa: F401
            _agent_available = True
        except ImportError:
            _agent_available = False
            logger.warning(
                "agent package not importable (langgraph / langchain not installed). "
                "CVE assessment will be skipped."
            )

logger = logging.getLogger(__name__)

TERMINAL_SCAN_STATUSES = {"completed", "partial", "failed"}


def _default_session_factory() -> Session:
    return Session(engine)


def record_scan_event(
    session: Session,
    scan_id: int,
    event_type: str,
    message: str,
) -> ScanEvent:
    event = ScanEvent(
        scan_id=scan_id,
        event_type=event_type,
        message=message,
    )
    session.add(event)
    session.commit()
    session.refresh(event)
    return event


def run_scan_job(
    scan_id: int,
    ports: str | None = None,
    skip_host_discovery: bool = False,
    fingerprint: bool = True,
    session_factory: Callable[[], Session] | None = None,
) -> None:
    """Execute a queued scan synchronously in a background worker thread."""
    factory = session_factory or _default_session_factory
    with factory() as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            logger.warning("Scan %s not found; aborting background job", scan_id)
            return

        target = session.get(Target, scan.target_id)
        if target is None:
            scan.status = "failed"
            scan.finished_at = datetime.now(timezone.utc)
            scan.scan_result_json = {"errors": ["Target no longer exists"]}
            session.add(scan)
            session.commit()
            record_scan_event(session, scan_id, "scan_failed", "Target no longer exists")
            return

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        session.add(scan)
        session.commit()
        record_scan_event(
            session,
            scan_id,
            "scan_started",
            f"Starting assessment for {target.value}",
        )

        try:
            record_scan_event(
                session,
                scan_id,
                "discovery_running",
                "Running target discovery and technology fingerprinting",
            )
            result = run_nmap_assessment(
                target=target.value,
                ports=ports,
                skip_host_discovery=skip_host_discovery,
                fingerprint=fingerprint,
            )

            final_status = result.get("status", "failed")
            if final_status not in TERMINAL_SCAN_STATUSES:
                final_status = "failed"

            scan.scan_result_json = result
            session.add(scan)
            session.commit()

            if final_status == "failed":
                errors = result.get("errors") or []
                summary = "; ".join(errors) if errors else "Assessment failed"
                scan.status = "failed"
                scan.finished_at = datetime.now(timezone.utc)
                session.add(scan)
                session.add(
                    ScanEvent(scan_id=scan_id, event_type="scan_failed", message=summary)
                )
                session.commit()
                return

            hosts = result.get("hosts") or []
            service_count = sum(len(host.get("services") or []) for host in hosts)
            record_scan_event(
                session,
                scan_id,
                "discovery_completed",
                f"Discovery {final_status}: {len(hosts)} host(s), {service_count} service(s) found",
            )

            # ----------------------------------------------------------
            # Phase 2: AI agent (only when a CVE ID was provided).
            # Keep scan.status = "running" until Phase 2 finishes so live
            # SSE streams stay open for agent_* events.
            # ----------------------------------------------------------
            _try_import_agent()
            if scan.cve_id and _agent_available:
                from agent.runner import run_agent_assessment

                record_scan_event(
                    session,
                    scan_id,
                    "agent_queued",
                    f"Starting AI assessment for {scan.cve_id}",
                )
                try:
                    agent_state = run_agent_assessment(
                        scan_id=scan_id,
                        cve_id=scan.cve_id,
                        scan_result=result,
                    )
                    finding_status = agent_state.get("finding_status", "inconclusive")
                    record_scan_event(
                        session,
                        scan_id,
                        "agent_completed",
                        f"AI assessment finished — finding: {finding_status}",
                    )
                except Exception as agent_exc:
                    logger.exception("Agent assessment failed for scan %s", scan_id)
                    record_scan_event(
                        session,
                        scan_id,
                        "agent_failed",
                        f"AI assessment error: {type(agent_exc).__name__}: {agent_exc}",
                    )

            # Atomically record the final event and terminal scan status so SSE
            # clients never observe a terminal status before the final event exists.
            event_type = "scan_completed" if final_status == "completed" else "scan_partial"
            scan.status = final_status
            scan.finished_at = datetime.now(timezone.utc)
            session.add(scan)
            session.add(
                ScanEvent(
                    scan_id=scan_id,
                    event_type=event_type,
                    message=(
                        f"Assessment {final_status}: "
                        f"{len(hosts)} host(s), {service_count} service(s) found"
                    ),
                )
            )
            session.commit()
        except Exception as exc:
            logger.exception("Unhandled error during scan %s", scan_id)
            session.rollback()
            scan = session.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.finished_at = datetime.now(timezone.utc)
                scan.scan_result_json = {"errors": [f"{type(exc).__name__}: {exc}"]}
                session.add(scan)
                session.commit()
                record_scan_event(
                    session,
                    scan_id,
                    "scan_failed",
                    f"Internal scanner error: {type(exc).__name__}: {exc}",
                )
