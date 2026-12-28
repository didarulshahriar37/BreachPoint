from typing import Any

from pydantic import BaseModel, ConfigDict


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    status: str
    cvss_score: float | None
    evidence_json: dict[str, Any]
    remediation: str | None
