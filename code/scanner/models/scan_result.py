from pydantic import BaseModel, Field
from typing import Optional

class ServiceResult(BaseModel):
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    method: Optional[str] = None
    confidence: Optional[str] = None


class HostResult(BaseModel):
    ip: str
    hostname: Optional[str] = None
    state: str
    services: list[ServiceResult] = Field(
        default_factory=list
    )


class ScanResult(BaseModel):
    scan_id: str
    target: str
    target_type: str
    status: str
    hosts: list[HostResult] = Field(
        default_factory=list
    )
    errors: list[str] = Field(
        default_factory=list
    )