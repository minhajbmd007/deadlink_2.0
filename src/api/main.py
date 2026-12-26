"""DEADLINK 2.0 local research API. Run: python -m src.api.main.

No URL fetching, automatic blocking, message verdicts or public deployment.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import ipaddress
import json
import os
import re
import secrets
import threading
from typing import Annotated, Callable

from fastapi import FastAPI, HTTPException, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, FileResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from src.fusion.risk_fusion import RiskFusionEngine, MAX_URLS
from src.detectors.text_detector import MAX_TEXT_LENGTH
from src.detectors.url_detector import MAX_URL_LENGTH

PORT = 8000
DASHBOARD_DIR = Path(__file__).resolve().parents[2] / "frontend" / "deadlink_dashboard"
DASHBOARD_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                 "img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
MAX_BODY_BYTES = 1024 * 1024
BODY_READ_TIMEOUT = 10
TOKEN_HEADER = "X-DeadLink-Token"
ALLOWED_HOSTS = {"127.0.0.1", "127.0.0.1:8000", "localhost", "localhost:8000"}
ALLOWED_ORIGINS = {"http://127.0.0.1:8000", "http://localhost:8000"}
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{32,128}")
EXTENSION_ID_PATTERN = re.compile(r"[a-p]{32}")
api_key = APIKeyHeader(name=TOKEN_HEADER, auto_error=False)

UrlString = Annotated[str, StringConstraints(strict=True, max_length=MAX_URL_LENGTH)]
TextString = Annotated[str, StringConstraints(strict=True, max_length=MAX_TEXT_LENGTH)]


class AnalyzeRequest(BaseModel):
    """Explicit URLs, and optional decoded subject/body. No implicit extraction."""
    model_config = ConfigDict(extra="forbid", strict=True)
    urls: list[UrlString] = Field(default_factory=list, max_length=MAX_URLS)
    subject: TextString = ""
    body: TextString = ""

    @model_validator(mode="after")
    def check_total_text(self):
        if len(self.subject) + len(self.body) > MAX_TEXT_LENGTH:
            raise ValueError("Combined subject and body exceed limit.")
        return self


class LocalRequestGuard:
    """Reject nonlocal peers, unrecognized hosts/origins, and oversized bodies.

    No wildcard CORS. No request content is logged. Buffer only a bounded JSON
    body, including requests with no Content-Length; then replay to FastAPI.
    """

    def __init__(self, app, extension_origin=None):
        self.app = app
        self.extension_origin = extension_origin

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        origins = [v.decode("latin1") for k, v in scope["headers"] if k.lower() == b"origin"]
        extension_request = (self.extension_origin is not None and origins == [self.extension_origin])
        cors_path = scope["path"] in {"/health", "/api/v1/analyze"}

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend([(b"cache-control", b"no-store"),
                                (b"x-content-type-options", b"nosniff"),
                                (b"referrer-policy", b"no-referrer")])
                if extension_request and cors_path:
                    headers.extend([(b"access-control-allow-origin", self.extension_origin.encode("ascii")),
                                    (b"vary", b"Origin")])
                message = {**message, "headers": headers}
            await send(message)

        async def reject(status, detail):
            await JSONResponse({"detail": detail}, status_code=status)(scope, receive, secure_send)

        def values(name):
            return [v.decode("latin1") for k, v in scope["headers"] if k.lower() == name]

        try:
            peer = scope.get("client")
            local = bool(peer) and ipaddress.ip_address(peer[0]).is_loopback
        except (ValueError, TypeError):
            local = False
        if not local:
            return await reject(403, "Local requests only.")
        hosts = values(b"host")
        if len(hosts) != 1 or hosts[0].lower() not in ALLOWED_HOSTS:
            return await reject(403, "Host not permitted.")
        if origins and not extension_request and (len(origins) != 1 or origins[0] not in ALLOWED_ORIGINS):
            return await reject(403, "Origin not permitted.")
        if scope.get("query_string"):
            return await reject(400, "Query parameters are not supported.")
        if len(values(b"x-deadlink-token")) > 1:
            return await reject(401, "Missing or invalid API token.")

        # Narrow preflight support for the single configured extension, without
        # wildcard origins, credentials, or access to other API routes.
        if scope["method"] == "OPTIONS":
            method = "POST" if scope["path"] == "/api/v1/analyze" else "GET"
            requested = values(b"access-control-request-headers")
            names = {name.strip().lower() for value in requested for name in value.split(",") if name.strip()}
            if (not extension_request or not cors_path
                    or values(b"access-control-request-method") != [method]
                    or not names <= {"content-type", "x-deadlink-token"}):
                return await reject(403, "Preflight not permitted.")
            return await Response(status_code=204, headers={
                "Access-Control-Allow-Methods": method,
                "Access-Control-Allow-Headers": "Content-Type, X-DeadLink-Token",
                "Access-Control-Max-Age": "0",
            })(scope, receive, secure_send)

        if scope["method"] == "POST" and scope["path"] == "/api/v1/analyze":
            types = values(b"content-type")
            if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
                return await reject(415, "Use application/json.")
            encoding = values(b"content-encoding")
            if encoding and (len(encoding) != 1 or encoding[0].lower() != "identity"):
                return await reject(415, "Compressed request bodies are not supported.")
            lengths = values(b"content-length")
            if lengths:
                if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                    return await reject(400, "Invalid content length.")
                if len(lengths[0]) > 10 or int(lengths[0]) > MAX_BODY_BYTES:
                    return await reject(413, "Request body too large.")
            chunks = bytearray()
            deadline = asyncio.get_running_loop().time() + BODY_READ_TIMEOUT
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    return await reject(408, "Request body timed out.")
                try:
                    message = await asyncio.wait_for(receive(), timeout=remaining)
                except TimeoutError:
                    return await reject(408, "Request body timed out.")
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    return await reject(400, "Invalid request body.")
                chunk = message.get("body", b"")
                if len(chunks) + len(chunk) > MAX_BODY_BYTES:
                    return await reject(413, "Request body too large.")
                chunks.extend(chunk)
                if not message.get("more_body", False):
                    break
            full_body = bytes(chunks)
            del chunks
            if lengths and len(full_body) != int(lengths[0]):
                return await reject(400, "Invalid content length.")
            consumed = False

            async def replay():
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {"type": "http.request", "body": full_body, "more_body": False}
                return await receive()

            await self.app(scope, replay, secure_send)
            return
        await self.app(scope, receive, secure_send)


def create_app(*, token: str | None = None, engine_loader: Callable | None = None,
               extension_id: str | None = None) -> FastAPI:
    """Create local app. Parameters enable offline dependency-injected tests."""
    configured_id = extension_id if extension_id is not None else os.environ.get("DEADLINK_EXTENSION_ID", "")
    if configured_id and not EXTENSION_ID_PATTERN.fullmatch(configured_id):
        raise ValueError("DEADLINK_EXTENSION_ID must be a 32-character Chrome extension ID (a-p).")
    extension_origin = f"chrome-extension://{configured_id}" if configured_id else None

    @asynccontextmanager
    async def lifespan(app):
        configured = token if token is not None else os.environ.get("DEADLINK_API_TOKEN", "")
        if not isinstance(configured, str) or not TOKEN_PATTERN.fullmatch(configured):
            raise RuntimeError("Set DEADLINK_API_TOKEN to a random URL-safe token of 32–128 characters.")
        try:
            loader = engine_loader or (lambda: RiskFusionEngine.from_project(
                include_text=True, include_reputation=os.environ.get("DEADLINK_ENABLE_REPUTATION") == "1"))
            engine = loader()
        except Exception:
            raise RuntimeError("Could not load frozen URL/fusion artifacts; verify Notebook 17 and project environment.") from None
        app.state.engine = engine
        app.state.token = configured
        app.state.inference_lock = threading.Lock()
        try:
            yield
        finally:
            del app.state.engine
            del app.state.token

    app = FastAPI(
        title="DEADLINK 2.0 — Local Research API",
        version="1.2.0",
        description="URL risk tiers and separately reported advisory evidence; not a deployment verdict.",
        lifespan=lifespan, docs_url=None, redoc_url=None,
    )
    app.add_middleware(LocalRequestGuard, extension_origin=extension_origin)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, _exc):
        # FastAPI's ordinary validation detail can include submitted content.
        return JSONResponse(status_code=422, content={"detail": "Invalid analysis request. Check field types and limits."})

    def authenticate(request: Request, supplied: str | None = Security(api_key)):
        expected = getattr(request.app.state, "token", None)
        if expected is None:
            raise HTTPException(503, "Engine unavailable.")
        if (not isinstance(supplied, str) or not TOKEN_PATTERN.fullmatch(supplied)
                or not secrets.compare_digest(supplied, expected)):
            raise HTTPException(401, "Missing or invalid API token.")

    # Serve only these fixed dashboard files. No arbitrary file paths,
    # external scripts, or relaxed origins are needed for the same-origin UI.
    def dashboard_file(name: str, media_type: str):
        path = DASHBOARD_DIR / name
        if not path.is_file():
            raise HTTPException(503, "Dashboard files missing; extract the dashboard module.")
        return FileResponse(path, media_type=media_type, headers={
            "Content-Security-Policy": DASHBOARD_CSP,
            "X-Frame-Options": "DENY",
        })

    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return dashboard_file("index.html", "text/html")

    @app.get("/dashboard/assets/dashboard.css", include_in_schema=False)
    def dashboard_style():
        return dashboard_file("dashboard.css", "text/css")

    @app.get("/dashboard/assets/dashboard.mjs", include_in_schema=False)
    def dashboard_script():
        return dashboard_file("dashboard.mjs", "text/javascript")

    @app.get("/dashboard/assets/client.mjs", include_in_schema=False)
    def dashboard_client():
        return dashboard_file("client.mjs", "text/javascript")

    @app.get("/dashboard/assets/icon.png", include_in_schema=False)
    def dashboard_icon():
        return dashboard_file("icon.png", "image/png")

    @app.get("/health")
    def health(request: Request):
        engine = getattr(request.app.state, "engine", None)
        if engine is None:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return {"status": "ready", "url_model": "READY",
                "text_module": engine.text_load_state,
                "reputation_module": engine.reputation_load_state,
                "research_only": True, "automatic_blocking": False}

    @app.post("/api/v1/analyze", dependencies=[Security(authenticate)])
    def analyze(payload: AnalyzeRequest, request: Request):
        try:
            # Serialize inference access in the local single-worker demo.
            with request.app.state.inference_lock:
                result = request.app.state.engine.assess(
                    urls=payload.urls, subject=payload.subject, body=payload.body)
            # Fail closed on accidental invalid JSON output. Never echo the request.
            return JSONResponse(content=result)
        except Exception:
            raise HTTPException(500, "Analysis failed; check the local engine.") from None

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=PORT, workers=1,
                access_log=False, proxy_headers=False, server_header=False,
                limit_concurrency=16, timeout_keep_alive=5)
