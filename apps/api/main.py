"""Runs the worker and answers one question: is HomeSOC still watching?"""
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from threading import Event, Thread
from typing import Any

from fastapi import FastAPI, Response

from apps.worker.main import Worker
from libs.config import get_settings

worker = Worker(get_settings())


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    stop = Event()
    thread = Thread(target=worker.run, args=(stop,), daemon=True)
    thread.start()
    yield
    stop.set()
    thread.join(timeout=7)


app = FastAPI(title="HomeSOC", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health(response: Response) -> dict[str, Any]:
    status = worker.health()
    if not status["ok"]:
        response.status_code = 503
    return status
