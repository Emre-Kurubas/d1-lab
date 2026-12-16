"""API Layer (SDD 4.2 / 5.2): the REST endpoints of docs/api-contract.md, and the built web UI on the same port."""
import json
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import runner, store, text_view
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
    """The stored runs, newest first: step statuses and counts, no findings."""
    return store.list_runs()


@app.get("/api/runs/{run_id}")
def get_run(run_id: int) -> dict:
    """Everything about one run (docs/api-contract.md). While it runs, the same shape with
    state "in_progress"; the UI polls this every 2 seconds."""
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="No such run.")
    return run


@app.get("/api/runs/{run_id}/export")
def export_run(run_id: int) -> Response:
    """Download the public result of a finished run as a versioned JSON file."""
    run = get_run(run_id)
    if run["state"] != "finished":
        raise HTTPException(status_code=409, detail="The analysis is still running.")
    export = {"schema_version": 1, "exported_at": store.now(), "run": run}
    return Response(
        json.dumps(export, indent=2, ensure_ascii=False) + "\n",
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="run-{run_id:04d}.json"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/runs/{run_id}/text")
def get_run_text(run_id: int) -> dict:
    """The extracted text of a finished run, every found secret masked (app/text_view.py).
    409 with the reason when it cannot be sent safely."""
    run = get_run(run_id)
    try:
        return text_view.build(run, store.read_extracted_text(run_id))
    except text_view.NotShown as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None


@app.delete("/api/runs/{run_id}", status_code=204)
def remove_run(run_id: int) -> Response:
    """Delete a finished analysis and its retained files."""
    try:
        store.delete_run(run_id)
    except store.RunNotFound:
        raise HTTPException(status_code=404, detail="No such run.") from None
    except store.RunInProgress:
        raise HTTPException(status_code=409, detail="The analysis is still running.") from None
    except store.RunFolderRedirected:
        raise HTTPException(
            status_code=500, detail="The run's folder points to another location. Nothing was deleted."
        ) from None
    except OSError:
        raise HTTPException(
            status_code=500, detail="Stored files could not be removed. The run was kept. Try again."
        ) from None
    except sqlite3.Error:
        raise HTTPException(
            status_code=500, detail="The run could not be removed from history. Try again."
        ) from None
    return Response(status_code=204)


@app.post("/api/runs", status_code=202)
def create_run(firmware: UploadFile = File(...), sbom: UploadFile = File(...)) -> dict:
    """Validate the two files, create a run and start it in the background: answers at once.

    422: a file was rejected. 409: another analysis is running. Neither creates a run.
    """
    fw, sb = firmware.file.read(), sbom.file.read()
    try:
        validate(fw, sb)
    except Rejected as exc:
        raise HTTPException(status_code=422, detail=f"Rejected: {exc} No run was created.")
    try:
        runner.reserve()
    except runner.Busy:
        raise HTTPException(status_code=409, detail="An analysis is already running. No run was created.")

    try:
        run_id, work = runner.prepare(firmware.filename, fw, sb)
        runner.start(run_id, work)
    except BaseException:
        runner.release()
        raise
    return {"run_id": run_id}


if UI_DIR.is_dir():
    app.mount("/", StaticFiles(directory=UI_DIR, html=True), name="ui")
