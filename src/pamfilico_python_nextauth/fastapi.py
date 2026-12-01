"""FastAPI: ``include_nextauth_adapter(app, store, prefix=..., secret=...)`` — same routes and answers as Flask."""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .adapter import Call, build_routes, default_create_user, dispatch
from .guard import DEFAULT_HEADER, UNAUTHORIZED, allowed, check_secret


def _fastapi_path(path: str) -> str:
    return path.replace("<", "{").replace(">", "}")


def nextauth_adapter_router(store, *, prefix: str, secret: str, header: str = DEFAULT_HEADER,
                            create_user=default_create_user) -> APIRouter:
    secret = check_secret(secret)
    router = APIRouter(prefix=prefix, include_in_schema=False)

    def make_view(handler):
        # `async` to read the raw body; the store is synchronous (SQLAlchemy), so it runs in the threadpool.
        # A closure, not a default argument: FastAPI would read `_handler=` as a query parameter.
        async def view(request: Request):
            if not allowed(request.headers.get(header), secret):
                return JSONResponse(UNAUTHORIZED[1], status_code=UNAUTHORIZED[0])
            raw = await request.body()
            try:
                body = json.loads(raw) if raw else None
            except ValueError:
                body = None
            call = Call(params=dict(request.path_params), query=dict(request.query_params), body=body)
            status, out = await run_in_threadpool(dispatch, handler, call)
            return JSONResponse(out, status_code=status)

        return view

    for method, path, handler in build_routes(store, create_user=create_user):
        router.add_api_route(_fastapi_path(path), make_view(handler), methods=[method])
    return router


def include_nextauth_adapter(app, store, **kwargs) -> APIRouter:
    router = nextauth_adapter_router(store, **kwargs)
    app.include_router(router)
    return router


__all__ = ["include_nextauth_adapter", "nextauth_adapter_router"]
