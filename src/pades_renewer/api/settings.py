"""
Configuración del servicio REST, leída de variables de entorno.

Variables reconocidas:

- ``PADES_API_KEYS``: claves aceptadas en ``X-API-Key`` (separadas por comas). Si no se
  define, la API queda abierta (útil en desarrollo local o detrás de un proxy autenticado).
- ``PADES_TSA_URL`` / ``PADES_TSA_TIMEOUT``: servicio RFC 3161 y su tiempo de espera.
- ``PADES_MAX_UPLOAD_MB``: tamaño máximo del PDF recibido (por defecto 50).
- ``PADES_DOCUMENT_TTL``: segundos que un PDF renovado queda disponible para descarga.
- ``PADES_MAX_STORED_DOCUMENTS``: cuántos PDF renovados se conservan en memoria a la vez.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping, Optional, Tuple

from ..tsa_client import TSASinpeClient


def _env_int(env: Mapping[str, str], name: str, default: int, minimum: int = 1) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"La variable {name} debe ser un entero (se recibió {raw!r}).") from None
    if value < minimum:
        raise ValueError(f"La variable {name} debe ser mayor o igual a {minimum}.")
    return value


@dataclass(frozen=True)
class ServiceSettings:
    """Parámetros del servicio; ``from_env`` los construye a partir del entorno."""

    api_keys: Tuple[str, ...] = field(default_factory=tuple)
    tsa_url: str = TSASinpeClient.DEFAULT_HTTP_URL
    tsa_timeout: int = TSASinpeClient.DEFAULT_TIMEOUT_SECONDS
    max_upload_bytes: int = 50 * 1024 * 1024
    document_ttl_seconds: int = 15 * 60
    max_stored_documents: int = 32

    @property
    def auth_required(self) -> bool:
        return bool(self.api_keys)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "ServiceSettings":
        env = os.environ if env is None else env
        keys = tuple(k.strip() for k in (env.get("PADES_API_KEYS") or "").split(",") if k.strip())
        return cls(
            api_keys=keys,
            tsa_url=(env.get("PADES_TSA_URL") or "").strip() or TSASinpeClient.DEFAULT_HTTP_URL,
            tsa_timeout=_env_int(env, "PADES_TSA_TIMEOUT", TSASinpeClient.DEFAULT_TIMEOUT_SECONDS),
            max_upload_bytes=_env_int(env, "PADES_MAX_UPLOAD_MB", 50) * 1024 * 1024,
            document_ttl_seconds=_env_int(env, "PADES_DOCUMENT_TTL", 15 * 60),
            max_stored_documents=_env_int(env, "PADES_MAX_STORED_DOCUMENTS", 32),
        )
