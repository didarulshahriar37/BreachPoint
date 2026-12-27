from pydantic import BaseModel, Field
from typing import Optional


class TechnologyResult(BaseModel):
    name: str
    category: Optional[str] = None
    version: Optional[str] = None
    confidence: int = 0  # 0-100, sum of evidence weights
    # evidence types: header | cookie | meta | title | html | script | probe | implied
    evidence: list[dict] = Field(default_factory=list)


class HttpFingerprint(BaseModel):
    url: str
    final_url: Optional[str] = None  # actual URL after redirect chain (None = no redirect)
    status_code: Optional[int] = None
    title: Optional[str] = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[str] = Field(default_factory=list)
    technologies: list[TechnologyResult] = Field(default_factory=list)
    error: Optional[str] = None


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
    # Where product/version came from: "nmap" or "http_fingerprint"
    product_source: Optional[str] = None
    # nmap's original service name when HTTP fingerprinting proved it wrong
    # (e.g. "ppp" for port 3000, which is only a port-number guess)
    nmap_guess: Optional[str] = None
    # CPE strings reported by nmap (e.g. "cpe:/a:apache:http_server:2.4.51").
    # Used by the AI agent to match against CVE affected-product lists.
    cpe: list[str] = Field(default_factory=list)
    http: Optional[HttpFingerprint] = None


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
    status: str  # "completed" | "partial" | "failed"
    hosts: list[HostResult] = Field(
        default_factory=list
    )
    errors: list[str] = Field(
        default_factory=list
    )
