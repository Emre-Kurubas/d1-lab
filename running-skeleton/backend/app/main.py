"""API Layer (SDD 4.2 / 5.2): two REST endpoints, and the built web UI on the same port."""
import hashlib
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import pipeline, store
from .validation import Rejected, validate

UI_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist"
LOCAL_HOSTS = {"127.0.0.1", "localhost"}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    store.init()
    yield


app = FastAPI(title="IoT Firmware Security Analysis - running skeleton", lifespan=lifespan)


@app.middleware("http")
async def local_only(request: Request, call_next):
    """SDD 5.2: the Host header must be this machine, and a request that changes something must not
    come from a page of another site (Origin), so a web page in another tab cannot call the API.
    Anything else is answered with 403."""
    host = (request.headers.get("host") or "").rsplit(":", 1)[0]
    origin = request.headers.get("origin")
    foreign_origin = origin is not None and urlsplit(origin).hostname not in LOCAL_HOSTS
    if host not in LOCAL_HOSTS or (request.method not in ("GET", "HEAD", "OPTIONS") and foreign_origin):
        return JSONResponse({"detail": "Forbidden: only requests from this machine are answered."}, status_code=403)
    return await call_next(request)


@app.get("/api/runs")
def list_runs() -> list[dict]:
    """The stored runs, newest first, each with its step statuses."""
    return store.list_runs()


@app.post("/api/runs", status_code=201)
def create_run(firmware: UploadFile = File(...), sbom: UploadFile = File(...)) -> dict:
    """Validate the two files, create a run, run its steps and return the finished run.

    A plain (sync) function: FastAPI runs it in a worker thread, so the blocking tool calls
    do not stop the server from answering other requests.
    """
    fw, sb = firmware.file.read(), sbom.file.read()
    try:
        validate(fw, sb)
    except Rejected as exc:
        raise HTTPException(status_code=422, detail=f"Rejected: {exc} No run was created.")

    firmware_name = Path(firmware.filename or "firmware.bin").name
    run_id = store.create_run(
        name=Path(firmware_name).stem[:80],
        firmware_name=firmware_name[:255],
        firmware_sha256=hashlib.sha256(fw).hexdigest(),
        sbom_sha256=hashlib.sha256(sb).hexdigest(),
        steps=pipeline.STEPS,
    )
    work = store.work_area(run_id)
    (work / "firmware.bin").write_bytes(fw)
    (work / "sbom.json").write_bytes(sb)
    pipeline.run_analysis(run_id, work)
    return store.get_run(run_id)


if UI_DIR.is_dir():
    app.mount("/", StaticFiles(directory=UI_DIR, html=True), name="ui")
