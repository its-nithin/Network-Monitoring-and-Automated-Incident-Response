"""HTTP API: receives alerts from Alertmanager and serves incidents.

The syslog server and the background workers start and stop with it.
"""

import json
import os
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .capture import Recorder
from .checks import Checks, Diagnoser
from .metrics import render
from .models import AlertBatch
from .notify import Notifier
from .recovery import RecoveryChecker
from .response import Responder, SshRunner
from .store import IncidentStore
from .syslog import SyslogReceiver, SyslogServer


def create_app(
    store: IncidentStore,
    token: str,
    syslog: SyslogServer | None = None,
    diagnoser: Diagnoser | None = None,
    recorder: Recorder | None = None,
    recovery: RecoveryChecker | None = None,
    responder: Responder | None = None,
    notifier: Notifier | None = None,
) -> FastAPI:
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

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        parts = (syslog, recorder, responder, diagnoser, recovery, notifier)
        services = [part for part in parts if part]
        for service in services:
            service.start()
        yield
        for service in reversed(services):
            service.stop()

    app = FastAPI(title="Netmon incident engine", lifespan=lifespan)
    api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_token)])

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "responses": responder.mode if responder else "off",
            "notifications": "on" if notifier else "off",
        }

    @app.get("/metrics", dependencies=[Depends(require_token)])
    def metrics() -> PlainTextResponse:
        return PlainTextResponse(render(store), media_type="text/plain; version=0.0.4")

    @api.post("/alerts", status_code=status.HTTP_204_NO_CONTENT)
    def receive_alerts(batch: AlertBatch) -> None:
        for alert in batch.alerts:
            opened = store.record(alert)
            if opened and diagnoser:
                diagnoser.submit(opened)
        if recovery and any(alert.status == "resolved" for alert in batch.alerts):
            recovery.wake()

    @api.get("/incidents")
    def list_incidents(
        status: Literal["open", "resolved"] | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> list[dict]:
        return store.incidents(status, limit)

    @api.get("/incidents/{incident_id}")
    def get_incident(incident_id: int) -> dict:
        incident = store.get(incident_id)
        if incident is None:
            raise HTTPException(404, "Incident not found")
        return incident

    @api.get("/incidents/{incident_id}/capture")
    def download_capture(incident_id: int) -> FileResponse:
        path = recorder.file(incident_id) if recorder else None
        if path is None:
            raise HTTPException(404, "No capture is stored for this incident")
        return FileResponse(path, filename=f"incident-{incident_id}.pcapng")

    app.include_router(api)
    return app


def create_app_from_env() -> FastAPI:
    """Entry point for uvicorn --factory."""
    token = Path(os.environ["NETMON_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    store = IncidentStore(os.environ["NETMON_DB_PATH"])
    inventory = json.loads(Path(os.environ["NETMON_INVENTORY"]).read_text(encoding="utf-8"))
    devices = [device for group in inventory for device in group["targets"]]
    # All interfaces of the container. compose.yaml does not publish this port.
    address = ("0.0.0.0", int(os.environ["NETMON_SYSLOG_PORT"]))  # noqa: S104
    syslog = SyslogServer(address, SyslogReceiver(store, devices))
    checks = Checks(
        blackbox_url=os.environ["NETMON_BLACKBOX_URL"],
        snmp_url=os.environ["NETMON_SNMP_URL"],
        prometheus_url=os.environ["NETMON_PROMETHEUS_URL"],
    )
    recorder = Recorder(store, Path(os.environ["NETMON_CAPTURE_DIR"]), checks.blackbox_url, devices)
    responder = Responder(
        store,
        checks,
        SshRunner(Path(os.environ["NETMON_SSH_DIR"])),
        devices,
        os.environ["NETMON_RESPONSE_MODE"],
    )

    def diagnosed(incident_id: int) -> None:
        recorder.submit(incident_id)
        responder.submit(incident_id)

    diagnoser = Diagnoser(store, checks, devices, done=diagnosed)
    recovery = RecoveryChecker(store, checks, devices)
    webhook = os.environ.get("NETMON_WEBHOOK_URL", "").strip()
    notifier = Notifier(store, webhook) if webhook else None
    return create_app(store, token, syslog, diagnoser, recorder, recovery, responder, notifier)
