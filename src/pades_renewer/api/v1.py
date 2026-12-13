"""
API REST v1 de PAdES-LTA Renewer.

Rutas (todas bajo ``/api/v1``):

- ``GET  /health``                 estado del servicio (sin autenticación).
- ``GET  /openapi.json``           especificación OpenAPI 3 (sin autenticación).
- ``POST /inspect``                informe de firmas, cadenas PKI, revocación y perfil PAdES.
- ``POST /renew``                  renovación a PAdES-B-LTA; JSON o el PDF directo.
- ``GET  /documents/<id>``         descarga un PDF renovado mientras no caduque.
- ``DELETE /documents/<id>``       lo borra de memoria antes de su caducidad.

El PDF se envía como campo ``file`` de un formulario multipart o como cuerpo crudo con
``Content-Type: application/pdf``. Los errores siempre responden
``{"error": {"code": ..., "message": ...}}``.
"""

from __future__ import annotations

import hmac
import io
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from flask import Blueprint, Response, jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from .. import __version__
from ..pdf_injector import RenewalResult, renew_pdf_to_lta
from ..pki_inspector import inspect_pdf_public
from ..tsa_client import TSASinpeClient
from ..utils import lta_download_name
from .openapi import build_openapi_spec
from .settings import ServiceSettings
from .store import DocumentStore, StoredDocument

API_PREFIX = "/api/v1"
ALGORITHMS = ("sha256", "sha384", "sha512")
PUBLIC_ENDPOINTS = {"health", "openapi"}
_TRUE = {"1", "true", "yes", "si", "sí"}
_FALSE = {"0", "false", "no"}

TSAClientFactory = Callable[[], Any]


class ApiError(Exception):
    """Error de la API con código estable y estado HTTP."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _error(status: int, code: str, message: str) -> Tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def _bool_param(name: str, default: bool) -> bool:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ApiError(400, "invalid_parameter", f"El parámetro '{name}' debe ser true o false.")


def _read_pdf_from_request() -> Tuple[bytes, str]:
    """Obtiene el PDF del formulario multipart (campo ``file``) o del cuerpo crudo."""
    mimetype = request.mimetype or ""
    if mimetype == "multipart/form-data":
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            raise ApiError(400, "missing_file", "No se recibió ningún archivo PDF en el campo 'file'.")
        data = uploaded.read()
        filename = uploaded.filename
    elif mimetype in ("application/pdf", "application/octet-stream"):
        data = request.get_data(cache=False)
        filename = request.args.get("filename") or "documento.pdf"
    else:
        raise ApiError(
            415,
            "unsupported_media_type",
            "Envíe el PDF como multipart/form-data (campo 'file') o con Content-Type: application/pdf.",
        )

    if not data:
        raise ApiError(400, "empty_file", "El archivo recibido está vacío.")
    if not data.lstrip().startswith(b"%PDF-"):
        raise ApiError(400, "invalid_pdf", "El archivo recibido no tiene cabecera PDF válida (%PDF-).")
    return data, filename


def _wants_pdf_response() -> bool:
    fmt = (request.args.get("response") or "").strip().lower()
    if fmt:
        if fmt not in ("json", "pdf"):
            raise ApiError(400, "invalid_parameter", "El parámetro 'response' debe ser json o pdf.")
        return fmt == "pdf"
    # Sin preferencia explícita (o con */*) se responde JSON, que es el primero de la lista.
    return request.accept_mimetypes.best_match(["application/json", "application/pdf"]) == "application/pdf"


def _renewal_summary(result: RenewalResult) -> Dict[str, Any]:
    return {
        "success": result.success,
        "original_profile": result.original_profile,
        "new_profile": result.new_profile,
        "field_name": result.field_name,
        "hash_algorithm": result.hash_algorithm,
        "tsa_timestamp_utc": result.tsa_timestamp_utc,
        "tsa_policy_oid": result.tsa_policy_oid,
        "tsa_serial_number": result.tsa_serial_number,
        "dss_updated": result.dss_updated,
        "dss_counts": result.dss_counts,
        "effective_protection_until": result.effective_protection_until,
    }


def _document_links(doc: StoredDocument) -> Dict[str, Any]:
    return {
        "document_id": doc.document_id,
        "download_name": doc.download_name,
        "download_url": f"{API_PREFIX}/documents/{doc.document_id}",
        "expires_at": _iso(doc.expires_at),
        "size_bytes": len(doc.payload),
    }


def create_api_blueprint(
    settings: Optional[ServiceSettings] = None,
    tsa_client_factory: Optional[TSAClientFactory] = None,
    url_cache: Optional[Dict[str, Tuple[float, bytes]]] = None,
) -> Blueprint:
    """
    Construye el blueprint ``/api/v1``.

    ``tsa_client_factory`` crea el cliente RFC 3161 de cada renovación (por defecto
    ``TSASinpeClient`` con la URL y el timeout de ``settings``); las pruebas lo sustituyen por
    una TSA local. ``url_cache`` comparte las descargas de AIA/CRL/OCSP entre peticiones.
    """
    settings = settings or ServiceSettings.from_env()
    store = DocumentStore(settings.document_ttl_seconds, settings.max_stored_documents)
    cache: Dict[str, Tuple[float, bytes]] = url_cache if url_cache is not None else {}
    make_tsa_client: TSAClientFactory = tsa_client_factory or (
        lambda: TSASinpeClient(tsa_url=settings.tsa_url, timeout=settings.tsa_timeout)
    )
    api_keys = [key.encode("utf-8") for key in settings.api_keys]

    bp = Blueprint("api_v1", __name__, url_prefix=API_PREFIX)

    @bp.before_request
    def _check_request():
        endpoint = (request.endpoint or "").rsplit(".", 1)[-1]
        if api_keys and endpoint not in PUBLIC_ENDPOINTS:
            denied = _authenticate()
            if denied is not None:
                return denied
        if request.content_length is not None and request.content_length > settings.max_upload_bytes:
            return _too_large()
        return None

    def _authenticate():
        provided = request.headers.get("X-API-Key", "")
        if not provided:
            auth = request.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        candidate = provided.encode("utf-8")
        # Se comparan todas las claves para no revelar por tiempo cuál coincidió.
        matched = False
        for key in api_keys:
            matched |= hmac.compare_digest(candidate, key)
        if not matched:
            response, status = _error(401, "unauthorized", "Falta una API key válida (header X-API-Key).")
            response.headers["WWW-Authenticate"] = 'Bearer realm="pades-renewer"'
            return response, status
        return None

    def _too_large():
        limit_mb = settings.max_upload_bytes // (1024 * 1024)
        return _error(413, "payload_too_large", f"El archivo supera el límite de {limit_mb} MB.")

    @bp.errorhandler(ApiError)
    def _handle_api_error(err: ApiError):
        return _error(err.status, err.code, err.message)

    @bp.errorhandler(413)
    def _handle_too_large(_err):
        return _too_large()

    @bp.errorhandler(HTTPException)
    def _handle_http(err: HTTPException):
        code = (err.name or "http_error").lower().replace(" ", "_")
        return _error(err.code or 500, code, err.description or err.name)

    @bp.errorhandler(Exception)
    def _handle_unexpected(err: Exception):
        return _error(500, "internal_error", f"Error inesperado: {type(err).__name__}: {err}")

    @bp.get("/health", endpoint="health")
    def health():
        return jsonify({"status": "ok", "version": __version__, "auth_required": bool(api_keys)})

    @bp.get("/openapi.json", endpoint="openapi")
    def openapi():
        return jsonify(build_openapi_spec(__version__, auth_required=bool(api_keys)))

    @bp.post("/inspect")
    def inspect():
        remote = _bool_param("remote", True)
        pdf_bytes, filename = _read_pdf_from_request()
        try:
            report = inspect_pdf_public(pdf_bytes, fetch_remote=remote, url_cache=cache)
        except Exception as exc:
            raise ApiError(422, "unreadable_pdf", f"No se pudo analizar el documento: {exc}") from None
        return jsonify({"filename": filename, "report": report})

    @bp.post("/renew")
    def renew():
        remote = _bool_param("remote", True)
        algorithm = (request.args.get("algorithm") or "sha256").strip().lower()
        if algorithm not in ALGORITHMS:
            raise ApiError(400, "invalid_parameter", f"'algorithm' debe ser uno de: {', '.join(ALGORITHMS)}.")
        wants_pdf = _wants_pdf_response()
        pdf_bytes, filename = _read_pdf_from_request()

        result = renew_pdf_to_lta(
            pdf_bytes,
            tsa_client=make_tsa_client(),
            algorithm=algorithm,
            url_cache=cache,
            fetch_remote=remote,
        )
        if not result.success or not result.output_pdf_bytes:
            response, status = _error(
                422,
                "renewal_failed",
                result.error_message or "No se pudo completar la renovación PAdES-B-LTA.",
            )
            body = response.get_json()
            body["renewal"] = _renewal_summary(result)
            return jsonify(body), status

        download_name = lta_download_name(filename)
        if wants_pdf:
            response = send_file(
                io.BytesIO(result.output_pdf_bytes),
                mimetype="application/pdf",
                as_attachment=True,
                download_name=download_name,
            )
            response.headers["X-PAdES-Profile"] = str(result.new_profile)
            response.headers["X-PAdES-Original-Profile"] = str(result.original_profile)
            if result.tsa_timestamp_utc:
                response.headers["X-TSA-Timestamp"] = str(result.tsa_timestamp_utc)
            if result.tsa_serial_number is not None:
                response.headers["X-TSA-Serial"] = str(result.tsa_serial_number)
            return response

        doc = store.put(download_name, result.output_pdf_bytes)
        payload = _renewal_summary(result)
        payload.update(
            {
                "filename": filename,
                "original_size_bytes": len(pdf_bytes),
                "document": _document_links(doc),
                "pre_inspection": result.pre_inspection,
                "post_inspection": result.post_inspection,
            }
        )
        response = jsonify(payload)
        response.headers["Location"] = payload["document"]["download_url"]
        return response, 201

    @bp.get("/documents/<document_id>")
    def download(document_id: str):
        doc = store.get(document_id)
        if doc is None:
            raise ApiError(404, "not_found", "El documento no existe o ya caducó.")
        return send_file(
            io.BytesIO(doc.payload),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=doc.download_name,
        )

    @bp.delete("/documents/<document_id>")
    def delete(document_id: str):
        if not store.delete(document_id):
            raise ApiError(404, "not_found", "El documento no existe o ya caducó.")
        return Response(status=204)

    return bp
