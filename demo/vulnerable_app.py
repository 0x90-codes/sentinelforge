"""SentinelForge deliberately vulnerable lab application.

This FastAPI app exists only to validate the assessment engine against known,
intentional weaknesses on loopback. It is not part of the product and must never be
deployed to a network. `/lab/toggle?fixed=1` switches the lab into a remediated state
so regression tracking can be tested end-to-end.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.exceptions import HTTPException as StarletteHTTPException

app = FastAPI(title="VulnerableLab", docs_url="/lab-docs", openapi_url="/lab-openapi.json")
STATE = {"fixed": False}


@app.middleware("http")
async def lab_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    response = await call_next(request)
    response.headers["Server"] = "VulnerableLab/1.0.1"
    if STATE["fixed"]:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    else:
        response.headers["X-Powered-By"] = "VulnerableLab/1.0.1"
    return response


INDEX = """<!doctype html>
<html>
<head><title>VulnerableLab</title>
<meta name="generator" content="VulnerableLab 1.0.1">
</head>
<body>
<h1>VulnerableLab</h1>
<!-- TODO: remove internal staging URL and test API key before deploy -->
<p>Deliberately vulnerable application for SentinelForge testing.</p>
<nav>
  <a href="/about">About</a>
  <a href="/login">Login</a>
  <a href="/api/data">API data</a>
  <a href="/admin/">Admin</a>
  <a href="/files/">Files</a>
</nav>
<script src="/static/app.js"></script>
</body>
</html>"""

ABOUT = """<!doctype html>
<html><head><title>About VulnerableLab</title></head>
<body><h1>About</h1><p>This page intentionally ships a weak CSP.</p></body></html>"""

ADMIN = """<!doctype html>
<html><head><title>Index of /admin/</title></head>
<body><h1>Index of /admin/</h1>
<a href="..">Parent Directory</a>
<a href="backup.zip">backup.zip</a>
<a href="config.bak">config.bak</a>
<a href="notes.txt">notes.txt</a>
</body></html>"""

FILES = """<!doctype html>
<html><head><title>Index of /files/</title></head>
<body><h1>Index of /files/</h1>
<a href="..">Parent Directory</a>
<a href="screenshot.png">screenshot.png</a>
</body></html>"""

ENV_FILE = """FLASK_ENV=production
SECRET_KEY=sk-live-FAKEFAKEFAKE123456
DATABASE_URL=postgresql://labuser:labpass@db:5432/lab
API_KEY=AKIAABCDEFGHIJKLMNOP
"""


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return INDEX


@app.get("/about", response_class=HTMLResponse)
async def about() -> HTMLResponse:
    response = HTMLResponse(ABOUT)
    if not STATE["fixed"]:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; "
            "upgrade-insecure-requests"
        )
    return response


@app.get("/login")
async def login() -> Response:
    response = JSONResponse({"authenticated": False, "hint": "use any credentials in the lab"})
    if STATE["fixed"]:
        response.set_cookie("session", "lab-session-value", httponly=True, samesite="lax", path="/")
        response.set_cookie("csrf", "lab-csrf-value", httponly=True, samesite="strict", path="/")
    else:
        response.set_cookie("session", "lab-session-value", httponly=False, samesite=None, path="/")
        response.set_cookie("csrf", "lab-csrf-value", httponly=False, samesite=None, path="/")
    return response


@app.get("/api/data")
async def api_data() -> Response:
    response = JSONResponse({"items": [{"id": 1, "name": "widget"}], "total": 1})
    if STATE["fixed"]:
        response.headers["Access-Control-Allow-Origin"] = "https://app.example.test"
    else:
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, PATCH"
    return response


@app.get("/admin/", response_class=HTMLResponse)
async def admin_listing() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Forbidden", status_code=403)
    return HTMLResponse(ADMIN)


@app.get("/files/", response_class=HTMLResponse)
async def file_listing() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Forbidden", status_code=403)
    return HTMLResponse(FILES)


@app.get("/.env", response_class=PlainTextResponse)
async def exposed_env() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return PlainTextResponse(ENV_FILE)


@app.get("/.git/HEAD", response_class=PlainTextResponse)
async def exposed_git() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return PlainTextResponse("ref: refs/heads/main\n")


@app.get("/server-status", response_class=HTMLResponse)
async def server_status() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return HTMLResponse(
        "<html><title>Apache Server Status</title><h1>Apache Server Status for localhost</h1></html>"
    )


@app.get("/actuator/env")
async def actuator_env() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return JSONResponse(
        {
            "activeProfiles": ["prod"],
            "propertySources": [
                {"name": "systemEnvironment", "properties": {"SECRET": {"value": "REDACTED"}}}
            ],
        }
    )


@app.get("/package.json")
async def package_json() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return JSONResponse(
        {
            "name": "vulnerable-lab",
            "version": "1.0.0",
            "dependencies": {"lodash": "4.17.20", "express": "4.17.1", "minimist": "1.2.5"},
        }
    )


@app.get("/requirements.txt", response_class=PlainTextResponse)
async def requirements() -> Response:
    if STATE["fixed"]:
        return PlainTextResponse("Not Found", status_code=404)
    return PlainTextResponse("flask==2.2.4\nrequests==2.30.0\njinja2==3.1.2\npyyaml==5.3.1\n")


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots() -> str:
    return "User-agent: *\nDisallow: /admin/\nSitemap: http://127.0.0.1:{port}/sitemap.xml\n"


@app.get("/sitemap.xml", response_class=PlainTextResponse)
async def sitemap() -> str:
    return "<urlset><url><loc>/about</loc></url><url><loc>/login</loc></url></urlset>"


@app.get("/static/app.js")
async def app_js() -> Response:
    return Response(
        "console.log('lab');\n//# sourceMappingURL=app.js.map", media_type="application/javascript"
    )


@app.get("/app.js.map")
async def app_map() -> Response:
    return JSONResponse({"version": 3, "sources": ["app.ts"]})


@app.get("/redirect")
async def redirect() -> RedirectResponse:
    return RedirectResponse("/about", status_code=302)


@app.get("/lab/state")
async def lab_state() -> dict[str, bool]:
    return {"fixed": STATE["fixed"]}


@app.get("/lab/toggle")
async def lab_toggle(fixed: int = 0) -> dict[str, bool]:
    STATE["fixed"] = bool(fixed)
    return {"fixed": STATE["fixed"]}


@app.exception_handler(StarletteHTTPException)
async def verbose_not_found(request: Request, exc: StarletteHTTPException) -> Response:
    if exc.status_code == 404 and not STATE["fixed"]:
        return HTMLResponse(
            "<html><body><h1>Internal Server Error</h1>"
            "<pre>Traceback (most recent call last):\n"
            '  File "/srv/app/views.py", line 42, in handler\n'
            "    return render(request, 'missing.html')\n"
            "TemplateDoesNotExist: missing.html\n"
            "SQLSTATE[42S02]: Base table or view not found</pre></body></html>",
            status_code=404,
        )
    if exc.status_code == 404:
        return PlainTextResponse("Not Found", status_code=404)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
