"""
API REST v1 (``/api/v1``): autenticación, validación de entradas, inspección, renovación
en JSON y en PDF directo, ciclo de vida de los documentos y configuración por entorno.

Todas las pruebas usan la PKI sintética y una TSA local: no necesitan red.
"""

import io

import pytest

import support_pki as sup
from pades_renewer.api import ServiceSettings, create_service_app
from pades_renewer.api.store import DocumentStore
from pades_renewer.web import create_app

API = "/api/v1"


@pytest.fixture(scope="module")
def pki():
    return sup.build_pki()


@pytest.fixture(scope="module")
def signed(pki):
    return sup.signed_pdf(pki)


def _client(pki, tsa=None, **settings):
    tsa = tsa or sup.MockTSAClient(pki)
    app = create_service_app(ServiceSettings(**settings), tsa_client_factory=lambda: tsa)
    return app.test_client(), tsa


def _upload(pdf_bytes, name="Contrato Prueba.pdf"):
    return {"data": {"file": (io.BytesIO(pdf_bytes), name)}, "content_type": "multipart/form-data"}


# --- Servicio y documentación -------------------------------------------------------------


def test_health_reports_version_and_auth_mode(pki):
    client, _ = _client(pki)
    body = client.get(f"{API}/health").get_json()
    assert body["status"] == "ok"
    assert body["auth_required"] is False
    assert body["version"]


def test_openapi_spec_describes_every_route(pki):
    client, _ = _client(pki, api_keys=("k1",))
    spec = client.get(f"{API}/openapi.json").get_json()
    assert spec["openapi"].startswith("3.")
    assert set(spec["paths"]) == {"/health", "/openapi.json", "/inspect", "/renew", "/documents/{document_id}"}
    assert spec["security"] == [{"ApiKey": []}]
    assert spec["paths"]["/health"]["get"]["security"] == []


def test_unknown_route_answers_with_the_json_error_format(pki):
    client, _ = _client(pki)
    resp = client.get("/no-existe")
    assert resp.status_code == 404
    assert resp.get_json()["error"]["code"] == "not_found"


# --- Autenticación ----------------------------------------------------------------------


def test_api_key_is_required_when_configured(pki, signed):
    client, _ = _client(pki, api_keys=("clave-a", "clave-b"))
    url = f"{API}/inspect?remote=false"

    missing = client.post(url, **_upload(signed))
    assert missing.status_code == 401
    assert missing.get_json()["error"]["code"] == "unauthorized"
    assert "WWW-Authenticate" in missing.headers

    wrong = client.post(url, headers={"X-API-Key": "otra"}, **_upload(signed))
    assert wrong.status_code == 401

    by_header = client.post(url, headers={"X-API-Key": "clave-b"}, **_upload(signed))
    assert by_header.status_code == 200

    by_bearer = client.post(url, headers={"Authorization": "Bearer clave-a"}, **_upload(signed))
    assert by_bearer.status_code == 200


def test_health_and_openapi_stay_public_with_api_keys(pki):
    client, _ = _client(pki, api_keys=("clave",))
    assert client.get(f"{API}/health").status_code == 200
    assert client.get(f"{API}/openapi.json").status_code == 200
    assert client.get(f"{API}/documents/abc").status_code == 401


def test_authentication_is_checked_before_the_upload_size(pki):
    client, _ = _client(pki, api_keys=("clave",), max_upload_bytes=16)
    resp = client.post(f"{API}/inspect", data=b"%PDF-" + b"0" * 64, content_type="application/pdf")
    assert resp.status_code == 401


# --- Validación de entradas -------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs, status, code",
    [
        ({"data": {}, "content_type": "multipart/form-data"}, 400, "missing_file"),
        ({"data": b"", "content_type": "application/pdf"}, 400, "empty_file"),
        ({"data": b"no es un pdf", "content_type": "application/pdf"}, 400, "invalid_pdf"),
        ({"data": b"%PDF-1.7", "content_type": "text/plain"}, 415, "unsupported_media_type"),
    ],
)
def test_invalid_uploads_are_rejected(pki, kwargs, status, code):
    client, _ = _client(pki)
    for route in ("inspect", "renew"):
        resp = client.post(f"{API}/{route}?remote=false", **kwargs)
        assert resp.status_code == status, route
        assert resp.get_json()["error"]["code"] == code


@pytest.mark.parametrize(
    "query",
    ["remote=quizas", "algorithm=md5", "response=xml"],
)
def test_invalid_parameters_are_rejected(pki, signed, query):
    client, tsa = _client(pki)
    resp = client.post(f"{API}/renew?{query}", **_upload(signed))
    assert resp.status_code == 400
    assert resp.get_json()["error"]["code"] == "invalid_parameter"
    assert tsa.requests == [], "no se debe pedir un sello si los parámetros son inválidos"


def test_oversized_upload_returns_413(pki, signed):
    client, _ = _client(pki, max_upload_bytes=1024)
    assert len(signed) > 1024
    resp = client.post(f"{API}/inspect", data=signed, content_type="application/pdf")
    assert resp.status_code == 413
    assert resp.get_json()["error"]["code"] == "payload_too_large"


# --- Inspección -------------------------------------------------------------------------


def test_inspect_multipart_returns_the_report(pki, signed):
    client, _ = _client(pki)
    resp = client.post(f"{API}/inspect?remote=false", **_upload(signed))
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["filename"] == "Contrato Prueba.pdf"
    report = body["report"]
    assert report["pades_profile"] == "PAdES-B-B"
    assert report["signatures_count"] == 1
    assert "_pool" not in report


def test_inspect_accepts_a_raw_pdf_body(pki, signed):
    client, _ = _client(pki)
    resp = client.post(f"{API}/inspect?remote=false&filename=crudo.pdf", data=signed, content_type="application/pdf")
    assert resp.status_code == 200
    assert resp.get_json()["filename"] == "crudo.pdf"


# --- Renovación -------------------------------------------------------------------------


def test_renew_json_creates_a_downloadable_document(pki, signed):
    client, tsa = _client(pki)
    resp = client.post(f"{API}/renew?remote=false", **_upload(signed))
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["success"] is True
    assert body["original_profile"] == "PAdES-B-B"
    assert body["new_profile"] == "PAdES-B-LTA"
    assert body["post_inspection"]["pades_profile"] == "PAdES-B-LTA"
    # El sondeo de certificados de la TSA se cachea por URL, así que solo el sello real es seguro.
    assert tsa.requests, "la renovación debe pedir el /DocTimeStamp a la TSA configurada"

    doc = body["document"]
    assert doc["download_name"] == "Contrato Prueba_LTA.pdf"
    assert resp.headers["Location"] == doc["download_url"]

    download = client.get(doc["download_url"])
    assert download.status_code == 200
    assert download.mimetype == "application/pdf"
    assert download.data.startswith(b"%PDF-")
    assert len(download.data) == doc["size_bytes"]
    assert "Contrato" in download.headers["Content-Disposition"]

    assert client.delete(doc["download_url"]).status_code == 204
    assert client.get(doc["download_url"]).status_code == 404
    assert client.delete(doc["download_url"]).status_code == 404


@pytest.mark.parametrize(
    "query, headers",
    [("response=pdf", {}), ("", {"Accept": "application/pdf"})],
)
def test_renew_can_return_the_pdf_directly(pki, signed, query, headers):
    client, _ = _client(pki)
    resp = client.post(f"{API}/renew?remote=false&{query}", headers=headers, **_upload(signed))
    assert resp.status_code == 200
    assert resp.mimetype == "application/pdf"
    assert resp.data.startswith(b"%PDF-")
    assert resp.headers["X-PAdES-Profile"] == "PAdES-B-LTA"
    assert resp.headers["X-PAdES-Original-Profile"] == "PAdES-B-B"
    assert resp.headers["X-TSA-Serial"] == "99887766"
    assert "Contrato Prueba_LTA.pdf" in resp.headers["Content-Disposition"]

    report = sup_inspect(resp.data)
    assert report["pades_profile"] == "PAdES-B-LTA"


def test_renew_passes_the_hash_algorithm_to_the_tsa(pki, signed):
    client, tsa = _client(pki)
    resp = client.post(f"{API}/renew?remote=false&algorithm=sha512", **_upload(signed))
    assert resp.status_code == 201
    assert resp.get_json()["hash_algorithm"] == "sha512"
    assert tsa.requests[-1]["algorithm"] == "sha512"


def test_renew_reports_a_tsa_rejection_as_422(pki, signed):
    client, _ = _client(pki, tsa=sup.MockTSAClient(pki, granted=False))
    resp = client.post(f"{API}/renew?remote=false", **_upload(signed))
    assert resp.status_code == 422
    body = resp.get_json()
    assert body["error"]["code"] == "renewal_failed"
    assert "rechazada" in body["error"]["message"]
    assert body["renewal"]["success"] is False
    assert body["renewal"]["original_profile"] == "PAdES-B-B"


def sup_inspect(pdf_bytes):
    from pades_renewer.pki_inspector import inspect_pdf_public

    return inspect_pdf_public(pdf_bytes, fetch_remote=False)


# --- Almacén de documentos y configuración ----------------------------------------------


def test_document_store_expires_and_evicts():
    now = [1000.0]
    store = DocumentStore(ttl_seconds=60, max_items=2, clock=lambda: now[0])

    first = store.put("a_LTA.pdf", b"%PDF-a")
    second = store.put("b_LTA.pdf", b"%PDF-b")
    assert store.get(first.document_id) is not None

    third = store.put("c_LTA.pdf", b"%PDF-c")
    assert store.get(first.document_id) is None, "al superar max_items se descarta el más antiguo"
    assert store.get(second.document_id) is not None

    now[0] += 61
    assert store.get(second.document_id) is None
    assert store.get(third.document_id) is None


def test_settings_are_read_from_the_environment():
    settings = ServiceSettings.from_env(
        {
            "PADES_API_KEYS": " uno , dos ,,",
            "PADES_TSA_URL": "http://tsa.local/",
            "PADES_TSA_TIMEOUT": "30",
            "PADES_MAX_UPLOAD_MB": "5",
            "PADES_DOCUMENT_TTL": "120",
            "PADES_MAX_STORED_DOCUMENTS": "4",
        }
    )
    assert settings.api_keys == ("uno", "dos")
    assert settings.auth_required is True
    assert settings.tsa_url == "http://tsa.local/"
    assert settings.tsa_timeout == 30
    assert settings.max_upload_bytes == 5 * 1024 * 1024
    assert settings.document_ttl_seconds == 120
    assert settings.max_stored_documents == 4

    defaults = ServiceSettings.from_env({})
    assert defaults.api_keys == ()
    assert defaults.auth_required is False


@pytest.mark.parametrize("value", ["abc", "0", "-3"])
def test_invalid_numeric_settings_fail_fast(value):
    with pytest.raises(ValueError, match="PADES_TSA_TIMEOUT"):
        ServiceSettings.from_env({"PADES_TSA_TIMEOUT": value})


def test_web_interface_also_serves_the_api(monkeypatch):
    monkeypatch.delenv("PADES_API_KEYS", raising=False)
    client = create_app().test_client()
    assert client.get("/").status_code == 200
    assert client.get(f"{API}/health").get_json()["status"] == "ok"
