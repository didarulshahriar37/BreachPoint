from datetime import datetime
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_PORTS_PATTERN = re.compile(r"^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")


class ScanCreate(BaseModel):
    target_id: int
    cve_id: str | None = Field(default=None, max_length=64)
    ports: str | None = Field(default=None, max_length=256)
    skip_host_discovery: bool = False
    fingerprint: bool = True

    @field_validator("cve_id")
    @classmethod
    def validate_cve_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not cleaned:
            return None
        if not _CVE_PATTERN.fullmatch(cleaned):
            raise ValueError("cve_id must match format CVE-YYYY-NNNN")
        return cleaned

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = "".join(value.split())
        if not cleaned:
            return None
        if not _PORTS_PATTERN.fullmatch(cleaned):
            raise ValueError("ports must be a comma-separated list of ports or ranges (e.g. 80,443,3000)")
        return cleaned


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_id: int
    cve_id: str | None
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    scan_result_json: dict[str, Any]


class ScanEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    timestamp: datetime
    event_type: str
    message: str
