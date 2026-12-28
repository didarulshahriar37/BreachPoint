from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.routers.auth import router as auth_router
from app.routers.findings import router as findings_router
from app.routers.reports import router as reports_router
from app.routers.scans import router as scans_router
from app.routers.targets import router as targets_router

app = FastAPI(
    title="BreachPoint API",
    description="Security Assessment Platform API",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(targets_router)
app.include_router(scans_router)
app.include_router(findings_router)
app.include_router(reports_router)


@app.get("/")
def root():
    return {
        "message": "BreachPoint API is running",
        "status": "online",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}
