"""The HomeSOC page. It only reads: alerts, log sources and rules."""
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from elasticsearch import ApiError, TransportError
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from apps.page.store import (
    BEHIND,
    LINES,
    MINUTE,
    Alert,
    DemoStore,
    ElasticStore,
    Store,
    is_address,
    mentions,
    parse_time,
)
from libs.config import Settings
from libs.elastic import connect
from libs.rules import SEVERITIES, Row, Rule, count, duration, load_rules

DAY = timedelta(days=1)
HERE = Path(__file__).parent
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

logger = logging.getLogger(__name__)


class PageSettings(Settings):
    kibana_url: str = "http://localhost:5601"
    homesoc_demo: bool = False


config = PageSettings()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.state.store = DemoStore() if config.homesoc_demo else ElasticStore(connect(config))
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(HERE / "templates", context_processors=[
    lambda request: {"demo": request.app.state.store.demo, "kibana_url": config.kibana_url}])


# --- Words ---

def ago(age: timedelta) -> str:
    """12 seconds, 3 hours"""
    seconds = max(int(age.total_seconds()), 0)
    return count(seconds, "second") if seconds < 60 else duration(seconds // 60)


def utc(time: datetime) -> str:
    """What a browser without JavaScript shows. page.js turns it into local time."""
    return f"{time.astimezone(UTC):%d %b %Y, %H:%M:%S} UTC"


def severity(rule: Rule) -> str:
    """High, or for example "Low to high" when the query decides"""
    found = [rule.severity] if rule.severity else [s for s in SEVERITIES if f'"{s}"' in rule.query]
    return " to ".join(dict.fromkeys((found[0], found[-1]))).capitalize() if found else "The query decides"


templates.env.filters.update(utc=utc, severity=severity, duration=duration, time=parse_time)


def headline(high: int, watching: bool) -> str:
    if high:
        return "One alert needs you" if high == 1 else f"{high} alerts need you"
    return "Nothing needs you right now" if watching else "HomeSOC is not watching right now"


def lead(alerts: list[Alert]) -> str:
    """One sentence about the alerts of the last 24 hours, the high ones first."""
    real = [a for a in alerts if not a.practice]
    for alert in real:
        if alert.severity == "high":
            return f"{alert.evidence}."
    for alert in alerts:
        if alert.severity == "high":
            return f"Your practice attack was found: {alert.evidence}."
    return f"{count(len(real), 'smaller alert') if real else 'No alerts'} in the last 24 hours."


def warnings(status: Row, now: datetime) -> list[str]:
    why = "To see why, run: docker compose logs homesoc-api"
    checked = parse_time(status.get("checked_until") or status.get("@timestamp"))
    if not checked:
        return [f"The rules have not checked any logs yet, so there can't be any alerts. {why}"]
    found = []
    if now - checked > 3 * MINUTE:
        found.append(f"The rules last checked the logs {ago(now - checked)} ago. "
                     f"Newer attacks don't show up here. {why}")
    if broken := status.get("broken_rules"):
        found.append(f"These rules don't work: {', '.join(broken)}. {why}")
    return found


def kibana(query: str, start: str, end: str) -> str:
    """Link to Discover. Kibana reads its settings from the address, in a format called rison."""
    def rison(text: str) -> str:
        return "'" + text.replace("!", "!!").replace("'", "!'") + "'"
    time = f"(time:(from:{rison(start)},to:{rison(end)}))"
    view = f"(dataSource:(type:esql),query:(esql:{rison(query.strip())}))"
    return f"{config.kibana_url.rstrip('/')}/app/discover#/?_g={quote(time)}&_a={quote(view)}"


# --- Every answer ---

@app.exception_handler(StarletteHTTPException)
async def show_error(request: Request, error: StarletteHTTPException) -> Response:
    title = "This page does not exist" if error.status_code == 404 else "That didn't work"
    text = "The address may be old or misspelled." if error.detail == "Not Found" else error.detail
    return templates.TemplateResponse(request, "error.html", {"title": title, "text": text},
                                      status_code=error.status_code, headers=error.headers)


@app.exception_handler(ApiError)
@app.exception_handler(TransportError)
async def show_no_connection(request: Request, error: Exception) -> Response:
    logger.warning("Elasticsearch: %s", error)
    return templates.TemplateResponse(request, "error.html", {
        "title": "Can't reach Elasticsearch", "refresh": True,
        "text": "Without it there are no logs and no alerts to show. After a restart it needs about a minute. "
                "To see how it is doing, run: docker compose ps elasticsearch",
    }, status_code=503)


app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])  # stops DNS rebinding


@app.middleware("http")
async def add_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Could not answer %s", request.url.path)
        response = PlainTextResponse("That didn't work. The log of homesoc-page says why.", 500)
    response.headers.update(HEADERS)
    static = request.url.path.startswith("/static/")
    response.headers["Cache-Control"] = "no-cache" if static else "no-store"
    return response


# --- Pages ---

def read_rules() -> list[Rule]:
    try:
        return load_rules()
    except ValueError as error:
        raise HTTPException(500, f"A rule file has a mistake. {error}") from error


def list_sources(rows: list[Row], silent: list[str], now: datetime) -> list[Row]:
    """The machines that send logs. A few stray logs don't make a source, unless there is nothing else."""
    rows = [row for row in rows if row["logs"] >= 100] or rows
    found = []
    for row in sorted(rows, key=lambda row: str(row["host"]).lower()):
        age = now - (parse_time(row["last_seen"]) or now)
        found.append({"name": row["host"], "age": ago(age), "silent": row["host"] in silent or age > DAY})
    return found


def draw_minutes(rows: list[Row], start: datetime) -> dict[str, Any]:
    """60 bars in a box of 960 x 100. The blue part stands on the gray one."""
    by_minute = {parse_time(row["minute"]): row for row in rows}
    top = max((row["logs"] for row in rows), default=0) or 1
    bars = []
    for number in range(60):
        row = by_minute.get(start + number * MINUTE, {"logs": 0, "hits": 0})
        hits = max(round(row["hits"] / top * 100, 1), 2) if row["hits"] else 0
        rest = max(round((row["logs"] - row["hits"]) / top * 100, 1), 2) if row["logs"] > row["hits"] else 0
        rest = min(rest, 100 - hits)
        bars.append({"x": number * 16, "ago": 59 - number, "logs": row["logs"], "hits": row["hits"],
                     "rest": rest, "blue": max(hits - 2, 1) if hits and rest else hits, "top": 100 - rest - hits})
    return {"bars": bars, "most": max(bar["logs"] for bar in bars),
            "logs": sum(bar["logs"] for bar in bars), "hits": sum(bar["hits"] for bar in bars)}


@app.get("/")
def today(request: Request) -> Response:
    store: Store = request.app.state.store
    now = datetime.now(UTC)
    status = store.status()
    high = store.alerts(now - DAY, "high")  # asked for on its own, so many small alerts can't hide one
    alerts = store.alerts(now - 7 * DAY)
    hour = now.replace(second=0, microsecond=0) - 59 * MINUTE
    addresses = dict.fromkeys(a.address for a in high + alerts if a.last >= hour and is_address(a.address))
    problems = warnings(status, now)
    return templates.TemplateResponse(request, "today.html", {
        "headline": headline(sum(not a.practice for a in high), not problems),
        "lead": lead(high + [a for a in alerts if a.checked >= now - DAY and a.severity != "high"]),
        "problems": problems,
        "sources": list_sources(store.sources(now), status.get("silent_sources") or [], now),
        "chart": draw_minutes(store.minutes(list(addresses)[:10], hour, now), hour),
        "alerts": alerts[:50],
    })


@app.get("/alerts/{id}")
def alert_page(request: Request, id: str) -> Response:
    store: Store = request.app.state.store
    alert = store.alert(id)
    if not alert:
        raise HTTPException(404, "There is no alert with this id.")
    try:
        rule = next((rule for rule in load_rules() if rule.id == alert.rule_id), None)
    except ValueError:  # a broken rule file must not hide an alert
        rule = None
    has_logs = is_address(alert.address)
    return templates.TemplateResponse(request, "alert.html", {
        "alert": alert, "rule": rule, "has_logs": has_logs, "most": LINES,
        "lines": store.lines(alert) if has_logs else [],
        "link": kibana(BEHIND.format(condition=mentions([alert.address])), alert.start.isoformat(),
                       (alert.last + timedelta(seconds=1)).isoformat()) if has_logs else "",
    })


@app.get("/rules")
def rules_page(request: Request) -> Response:
    return templates.TemplateResponse(request, "rules.html", {"rules": read_rules()})


@app.get("/rules/{id}")
def rule_page(request: Request, id: str) -> Response:
    for rule in read_rules():
        if rule.id == id:
            link = kibana(rule.query, f"now-{rule.window_minutes}m", "now")
            return templates.TemplateResponse(request, "rule.html", {"rule": rule, "link": link})
    raise HTTPException(404, "There is no rule with this id.")


@app.get("/health")
def health() -> dict[str, bool]:
    return {"ok": True}
