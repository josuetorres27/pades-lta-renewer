"""Especificación OpenAPI 3.0 de la API REST v1 (servida en ``/api/v1/openapi.json``)."""

from __future__ import annotations

from typing import Any, Dict


def _pdf_body() -> Dict[str, Any]:
    return {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}},
                }
            },
            "application/pdf": {"schema": {"type": "string", "format": "binary"}},
        },
    }


def _error_response(description: str) -> Dict[str, Any]:
    return {
        "description": description,
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}},
    }


_REMOTE = {
    "name": "remote",
    "in": "query",
    "required": False,
    "schema": {"type": "boolean", "default": True},
    "description": "false: no descarga certificados, CRL ni OCSP; usa solo la evidencia embebida en el PDF.",
}
_FILENAME = {
    "name": "filename",
    "in": "query",
    "required": False,
    "schema": {"type": "string"},
    "description": "Nombre original del archivo cuando el PDF se envía como cuerpo application/pdf.",
}
_DOCUMENT_ID = {"name": "document_id", "in": "path", "required": True, "schema": {"type": "string"}}


def build_openapi_spec(version: str, auth_required: bool) -> Dict[str, Any]:
    """Devuelve la especificación; ``auth_required`` indica si la instancia exige API key."""
    common_errors = {
        "400": _error_response("Parámetros o archivo inválidos."),
        "401": _error_response("Falta una API key válida."),
        "413": _error_response("El archivo supera el tamaño máximo."),
        "415": _error_response("Tipo de contenido no soportado."),
    }
    spec: Dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {
            "title": "PAdES-LTA Renewer API",
            "version": version,
            "description": (
                "Inspección de firmas PAdES y renovación a PAdES-B-LTA con la TSA-SINPE "
                "(RFC 3161, ETSI EN 319 142). "
                + (
                    "Esta instancia exige el header X-API-Key."
                    if auth_required
                    else "Esta instancia no exige autenticación."
                )
            ),
            "license": {"name": "MIT"},
        },
        "servers": [{"url": "/api/v1"}],
        "components": {
            "securitySchemes": {"ApiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}},
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["error"],
                    "properties": {
                        "error": {
                            "type": "object",
                            "required": ["code", "message"],
                            "properties": {
                                "code": {"type": "string", "example": "invalid_pdf"},
                                "message": {"type": "string"},
                            },
                        }
                    },
                },
                "Document": {
                    "type": "object",
                    "properties": {
                        "document_id": {"type": "string"},
                        "download_name": {"type": "string"},
                        "download_url": {"type": "string"},
                        "expires_at": {"type": "string", "format": "date-time"},
                        "size_bytes": {"type": "integer"},
                    },
                },
                "InspectionReport": {
                    "type": "object",
                    "description": "Informe de inspect_pdf_public: perfil PAdES, /DSS, firmas y cadenas PKI.",
                    "additionalProperties": True,
                },
                "Renewal": {
                    "type": "object",
                    "properties": {
                        "success": {"type": "boolean"},
                        "original_profile": {"type": "string"},
                        "new_profile": {"type": "string"},
                        "field_name": {"type": "string", "nullable": True},
                        "hash_algorithm": {"type": "string"},
                        "tsa_timestamp_utc": {"type": "string", "nullable": True},
                        "tsa_policy_oid": {"type": "string", "nullable": True},
                        "tsa_serial_number": {"type": "integer", "nullable": True},
                        "dss_updated": {"type": "boolean"},
                        "dss_counts": {"type": "object", "additionalProperties": {"type": "integer"}},
                        "effective_protection_until": {"type": "string", "nullable": True},
                        "filename": {"type": "string"},
                        "original_size_bytes": {"type": "integer"},
                        "document": {"$ref": "#/components/schemas/Document"},
                        "pre_inspection": {"$ref": "#/components/schemas/InspectionReport"},
                        "post_inspection": {"$ref": "#/components/schemas/InspectionReport"},
                    },
                },
            },
        },
        "paths": {
            "/health": {
                "get": {
                    "summary": "Estado del servicio",
                    "security": [],
                    "responses": {"200": {"description": "Servicio disponible."}},
                }
            },
            "/openapi.json": {
                "get": {
                    "summary": "Esta especificación",
                    "security": [],
                    "responses": {"200": {"description": "Especificación OpenAPI."}},
                }
            },
            "/inspect": {
                "post": {
                    "summary": "Analiza firmas, cadenas PKI, revocación y perfil PAdES",
                    "parameters": [_REMOTE, _FILENAME],
                    "requestBody": _pdf_body(),
                    "responses": {
                        "200": {
                            "description": "Informe de inspección.",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "filename": {"type": "string"},
                                            "report": {"$ref": "#/components/schemas/InspectionReport"},
                                        },
                                    }
                                }
                            },
                        },
                        **common_errors,
                        "422": _error_response("El PDF no se pudo analizar."),
                    },
                }
            },
            "/renew": {
                "post": {
                    "summary": "Renueva el documento a PAdES-B-LTA (/DSS + /DocTimeStamp)",
                    "parameters": [
                        _REMOTE,
                        _FILENAME,
                        {
                            "name": "algorithm",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "enum": ["sha256", "sha384", "sha512"], "default": "sha256"},
                        },
                        {
                            "name": "response",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "enum": ["json", "pdf"]},
                            "description": "pdf devuelve el documento renovado directamente (equivale a Accept: application/pdf).",
                        },
                    ],
                    "requestBody": _pdf_body(),
                    "responses": {
                        "200": {
                            "description": "PDF renovado (con response=pdf o Accept: application/pdf).",
                            "content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}},
                        },
                        "201": {
                            "description": "Renovación completada; el PDF queda disponible en document.download_url.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Renewal"}}},
                        },
                        **common_errors,
                        "422": _error_response("La renovación no se pudo completar (TSA, documento cifrado, etc.)."),
                    },
                }
            },
            "/documents/{document_id}": {
                "get": {
                    "summary": "Descarga un PDF renovado",
                    "parameters": [_DOCUMENT_ID],
                    "responses": {
                        "200": {
                            "description": "PDF renovado.",
                            "content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}},
                        },
                        "401": common_errors["401"],
                        "404": _error_response("El documento no existe o ya caducó."),
                    },
                },
                "delete": {
                    "summary": "Borra un PDF renovado de memoria",
                    "parameters": [_DOCUMENT_ID],
                    "responses": {
                        "204": {"description": "Documento borrado."},
                        "401": common_errors["401"],
                        "404": _error_response("El documento no existe o ya caducó."),
                    },
                },
            },
        },
    }
    if auth_required:
        spec["security"] = [{"ApiKey": []}]
    return spec
