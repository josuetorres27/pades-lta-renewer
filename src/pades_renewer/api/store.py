"""Almacén en memoria, con caducidad, de los PDF renovados pendientes de descarga."""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class StoredDocument:
    document_id: str
    download_name: str
    payload: bytes
    created_at: float
    expires_at: float


class DocumentStore:
    """
    Guarda los PDF renovados durante ``ttl_seconds``; al superar ``max_items`` descarta
    los más antiguos. Nada se escribe a disco: reiniciar el servicio vacía el almacén.
    """

    def __init__(self, ttl_seconds: int, max_items: int, clock: Callable[[], float] = time.time):
        self._ttl = ttl_seconds
        self._max_items = max_items
        self._clock = clock
        self._items: "OrderedDict[str, StoredDocument]" = OrderedDict()
        self._lock = threading.Lock()

    def _purge_expired(self, now: float) -> None:
        expired = [key for key, doc in self._items.items() if doc.expires_at <= now]
        for key in expired:
            del self._items[key]

    def put(self, download_name: str, payload: bytes) -> StoredDocument:
        now = self._clock()
        doc = StoredDocument(
            document_id=uuid.uuid4().hex,
            download_name=download_name,
            payload=payload,
            created_at=now,
            expires_at=now + self._ttl,
        )
        with self._lock:
            self._purge_expired(now)
            self._items[doc.document_id] = doc
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)
        return doc

    def get(self, document_id: str) -> Optional[StoredDocument]:
        with self._lock:
            self._purge_expired(self._clock())
            return self._items.get(document_id)

    def delete(self, document_id: str) -> bool:
        with self._lock:
            return self._items.pop(document_id, None) is not None
