"""
Servicio REST de PAdES-LTA Renewer.

``create_service_app()`` devuelve una aplicación Flask que solo expone la API ``/api/v1``;
es el punto de entrada para servidores WSGI de producción::

    gunicorn "pades_renewer.api:create_service_app()"

La interfaz web (``pades_renewer.web.create_app``) registra el mismo blueprint, de modo que
``run_web.py`` sirve la interfaz y la API a la vez.
"""

from __future__ import annotations

from typing import Optional

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException

from .settings import ServiceSettings
from .v1 import API_PREFIX, TSAClientFactory, create_api_blueprint


def create_service_app(
    settings: Optional[ServiceSettings] = None,
    tsa_client_factory: Optional[TSAClientFactory] = None,
) -> Flask:
    """Aplicación Flask con únicamente la API REST v1."""
    settings = settings or ServiceSettings.from_env()
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = settings.max_upload_bytes
    app.json.ensure_ascii = False
    app.register_blueprint(create_api_blueprint(settings, tsa_client_factory=tsa_client_factory))

    @app.errorhandler(HTTPException)
    def _json_http_error(err: HTTPException):
        # Rutas fuera del blueprint (404, 405...): el mismo formato de error que la API.
        code = (err.name or "http_error").lower().replace(" ", "_")
        return jsonify({"error": {"code": code, "message": err.description or err.name}}), err.code or 500

    @app.get("/")
    def root():
        return jsonify(
            {
                "service": "pades-lta-renewer",
                "api": API_PREFIX,
                "openapi": f"{API_PREFIX}/openapi.json",
                "health": f"{API_PREFIX}/health",
            }
        )

    return app


__all__ = ["ServiceSettings", "create_api_blueprint", "create_service_app"]
