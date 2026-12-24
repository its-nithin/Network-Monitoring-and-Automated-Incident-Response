"""HTTP API: receives alerts from Alertmanager and serves incidents."""

import os
import secrets
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .models import AlertBatch
from .store import IncidentStore


def create_app(store: IncidentStore, token: str) -> FastAPI:
    if not token:
        raise ValueError("The API token must not be empty")

    bearer = HTTPBearer(auto_error=False)

    def require_token(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> None:
        supplied = credentials.credentials if credentials else ""
        if not secrets.compare_digest(supplied.encode(), token.encode()):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "Missing or invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    app = FastAPI(title="Netmon incident engine")
    api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_token)])

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @api.post("/alerts", status_code=status.HTTP_204_NO_CONTENT)
    def receive_alerts(batch: AlertBatch) -> None:
        for alert in batch.alerts:
            store.record(alert)

    @api.get("/incidents")
    def list_incidents(
        status: Literal["open", "resolved"] | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[dict]:
        return store.list(status, limit)

    @api.get("/incidents/{incident_id}")
    def get_incident(incident_id: int) -> dict:
        incident = store.get(incident_id)
        if incident is None:
            raise HTTPException(404, "Incident not found")
        return incident

    app.include_router(api)
    return app


def create_app_from_env() -> FastAPI:
    """Entry point for uvicorn --factory."""
    token = Path(os.environ["NETMON_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    return create_app(IncidentStore(os.environ["NETMON_DB_PATH"]), token)
