"""Flask (2.2 and 3.x): ``init_nextauth_adapter(app, store, url_prefix=..., secret=...)``."""

from __future__ import annotations

from flask import Blueprint, Flask, jsonify, request

from .adapter import Call, build_routes, default_create_user, dispatch
from .guard import DEFAULT_HEADER, UNAUTHORIZED, allowed, check_secret


def _flask_rule(path: str) -> str:
    # <email> may contain dots and '+' but never '/': a plain converter is right; NextAuth puts the raw
    # address in the path, so `path:` would only invite traversal-looking URLs.
    return path


def init_nextauth_adapter(app: Flask, store, *, url_prefix: str, secret: str, name: str = "nextauth_adapter",
                          header: str = DEFAULT_HEADER, create_user=default_create_user) -> Blueprint:
    """Mount the adapter routes at ``url_prefix`` behind ``header: secret``. Call twice (different ``name``)
    to serve a second prefix (e.g. a domain twin)."""
    secret = check_secret(secret)
    bp = Blueprint(name, __name__, url_prefix=url_prefix)

    @bp.before_request
    def _guard():
        if not allowed(request.headers.get(header), secret):
            body, status = UNAUTHORIZED[1], UNAUTHORIZED[0]
            return jsonify(body), status
        return None

    for method, path, handler in build_routes(store, create_user=create_user):
        def view(_handler=handler, **params):
            status, body = dispatch(_handler, Call(params=params, query=request.args.to_dict(),
                                                   body=request.get_json(silent=True)))
            response = jsonify(body)
            response.status_code = status
            return response

        endpoint = f"{method.lower()}_{path.strip('/').replace('/', '_').replace('<', '').replace('>', '')}"
        bp.add_url_rule(_flask_rule(path), endpoint, view, methods=[method])

    app.register_blueprint(bp)
    return bp


__all__ = ["init_nextauth_adapter"]
