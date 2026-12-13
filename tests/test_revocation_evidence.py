"""
Evidencia de revocación de un documento PAdES-LT.

Un documento PAdES-B-LT transporta su propio material de validación (certificados, CRL y
respuestas OCSP) precisamente para poder verificarse sin red. Estas pruebas fijan que la
evidencia embebida en ``/DSS`` se use siempre, que se marque cuando está vencida y que una
respuesta de revocación prevalidezca sobre un "no revocado" más reciente.
"""

from datetime import datetime, timedelta, timezone

import support_pki as sup
from pades_renewer.pki_inspector import CertificatePool, build_chain_to_root, inspect_pdf_public

NOW = datetime.now(timezone.utc)


def _pool(embedded_crls=(), embedded_ocsps=(), fetch_remote=True) -> CertificatePool:
    pool = CertificatePool(fetch_remote=fetch_remote)
    for blob in embedded_crls:
        pool.add_crl(blob)
    for blob in embedded_ocsps:
        pool.add_ocsp(blob)
    return pool


def test_embedded_crl_is_used_when_the_remote_fetch_fails():
    pki = sup.build_pki()
    pool = _pool(embedded_crls=[sup.build_crl(pki)])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None, "la CRL del /DSS debe seguir siendo válida si la descarga falla"
    assert result["status"] == "good"
    assert result["source_url"] == "Embebido (/DSS)"
    assert result["stale"] is False


def test_embedded_crl_is_used_when_remote_fetching_is_disabled():
    pki = sup.build_pki()
    pool = _pool(embedded_crls=[sup.build_crl(pki)], fetch_remote=False)

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None
    assert result["status"] == "good"
    assert result["stale"] is False


def test_embedded_ocsp_is_used_when_the_remote_responder_is_unreachable():
    pki = sup.build_pki()
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 3003)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None, "la respuesta OCSP del /DSS debe usarse si el respondedor no responde"
    assert result["status"] == "good"
    assert result["method"] == "OCSP"
    assert result["source_url"] == "Embebido (/DSS)"
    assert result["stale"] is False


def test_ocsp_cert_id_hashes_follow_rfc6960():
    """
    El fixture calcula los hashes de CertID con ``cryptography`` (DER del Name del emisor y
    valor de la clave pública); que el inspector los encuentre demuestra que su fórmula coincide
    con RFC 6960 y no solo consigo misma.
    """
    pki = sup.build_pki()
    hashes = sup.ocsp_cert_id_hashes(pki["root"])
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 3003)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None
    assert len(hashes["issuer_name_hash"]) == 20
    assert len(hashes["issuer_key_hash"]) == 20
    assert hashes["issuer_name_hash"] != hashes["issuer_key_hash"]


def test_ocsp_response_for_another_serial_is_not_reused():
    pki = sup.build_pki()
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 999999)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is None


def test_stale_embedded_evidence_is_labelled_instead_of_looking_current():
    pki = sup.build_pki()
    stale_crl = sup.build_crl(
        pki,
        last_update=NOW - timedelta(days=400),
        next_update=NOW - timedelta(days=30),
    )
    pool = _pool(embedded_crls=[stale_crl])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None
    assert result["status"] == "good"
    assert result["stale"] is True
    assert result["next_update"] < NOW.isoformat()


def test_fresh_evidence_is_preferred_over_stale_evidence():
    pki = sup.build_pki()
    stale = sup.build_crl(pki, last_update=NOW - timedelta(days=90), next_update=NOW - timedelta(days=60))
    fresh = sup.build_crl(pki, last_update=NOW - timedelta(days=1), next_update=NOW + timedelta(days=7))
    pool = _pool(embedded_crls=[stale, fresh])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None
    assert result["stale"] is False
    assert result["next_update"] > NOW.isoformat()


def test_a_revocation_from_older_evidence_is_not_overridden_by_a_newer_good_one():
    pki = sup.build_pki()
    revoked = sup.build_crl(
        pki,
        last_update=NOW - timedelta(days=90),
        next_update=NOW - timedelta(days=60),
        revoked_serials=[3003],
    )
    good = sup.build_crl(pki, last_update=NOW - timedelta(days=1), next_update=NOW + timedelta(days=7))
    pool = _pool(embedded_crls=[good, revoked])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None
    assert result["status"] == "revoked", "una revocación documentada no caduca como un 'no revocado'"
    assert result["revocation_time"] is not None


def test_stale_ocsp_response_is_labelled():
    pki = sup.build_pki()
    stale = sup.build_ocsp(pki, 3003, this_update=NOW - timedelta(days=40), next_update=NOW - timedelta(days=30))
    pool = _pool(embedded_ocsps=[stale])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None
    assert result["status"] == "good"
    assert result["stale"] is True


def test_fresh_ocsp_response_is_preferred_over_a_stale_one():
    """Antes se tomaba la primera respuesta que coincidiera, aunque estuviera vencida."""
    pki = sup.build_pki()
    stale = sup.build_ocsp(pki, 3003, this_update=NOW - timedelta(days=40), next_update=NOW - timedelta(days=30))
    fresh = sup.build_ocsp(pki, 3003, this_update=NOW - timedelta(hours=1), next_update=NOW + timedelta(days=1))
    pool = _pool(embedded_ocsps=[stale, fresh])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None
    assert result["stale"] is False
    assert result["next_update"] > NOW.isoformat()


def test_an_ocsp_revocation_is_not_overridden_by_a_newer_good_response():
    pki = sup.build_pki()
    good = sup.build_ocsp(pki, 3003, this_update=NOW - timedelta(hours=1), next_update=NOW + timedelta(days=1))
    revoked = sup.build_ocsp(
        pki,
        3003,
        status="revoked",
        this_update=NOW - timedelta(days=40),
        next_update=NOW - timedelta(days=30),
    )
    pool = _pool(embedded_ocsps=[good, revoked])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None
    assert result["status"] == "revoked", "una revocación documentada no caduca como un 'no revocado'"
    assert result["revocation_time"] is not None


def test_chain_node_reports_revocation_from_embedded_evidence():
    pki = sup.build_pki()
    pool = _pool(
        embedded_ocsps=[sup.build_ocsp(pki, 3003, status="revoked")],
        embedded_crls=[sup.build_crl(pki)],
    )
    pool.add_cert(pki["root_der"])

    branch = build_chain_to_root(pki["signer_der"], pool, role_hint="firmante", reference_time=NOW)

    node = branch["nodes"][0]
    assert branch["reaches_root"] is True
    assert node["revocation"]["status"] == "revoked"
    assert node["revocation"]["method"] == "OCSP"
    assert node["revocation"]["source_url"] == "Embebido (/DSS)"
    assert node["revocation"]["stale"] is False


def test_renewal_reuses_dss_evidence_instead_of_losing_it():
    """
    Documento PAdES-B-LT sin red: la renovación debe conservar la evidencia del /DSS y el
    informe posterior debe seguir verificando revocación con ella.
    """
    from pades_renewer import renew_pdf_to_lta

    pki = sup.build_pki()
    signed = sup.signed_pdf(pki)
    lt_document = sup.pdf_with_dss(
        signed,
        certs=[pki["signer_der"], pki["root_der"]],
        crls=[sup.build_crl(pki)],
        ocsps=[sup.build_ocsp(pki, 3003)],
    )

    pre = inspect_pdf_public(lt_document, fetch_remote=True)
    assert pre["pades_profile"] == "PAdES-B-LT"
    assert pre["signatures"][0]["branches"][0]["nodes"][0]["revocation"]["status"] == "good"

    result = renew_pdf_to_lta(lt_document, tsa_client=sup.MockTSAClient(pki), fetch_remote=True)

    assert result.success is True
    assert result.new_profile == "PAdES-B-LTA"
    post = result.post_inspection
    signer_node = post["signatures"][0]["branches"][0]["nodes"][0]
    assert signer_node["revocation"]["status"] == "good"
    assert signer_node["revocation"]["source_url"] == "Embebido (/DSS)"
    assert post["dss"]["crls_count"] >= 1
    assert post["dss"]["ocsps_count"] >= 1


# --- Firma de la evidencia de revocación ---------------------------------------------------


def test_verified_evidence_reports_signature_valid():
    pki = sup.build_pki()
    pool = _pool(embedded_crls=[sup.build_crl(pki)], embedded_ocsps=[sup.build_ocsp(pki, 3003)])

    crl_res = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])
    ocsp_res = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert crl_res["signature_valid"] is True
    assert ocsp_res["signature_valid"] is True


def test_crl_issuer_is_found_in_the_pool_when_not_given():
    pki = sup.build_pki()
    pool = _pool(embedded_crls=[sup.build_crl(pki)])
    pool.add_cert(pki["root_der"])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL])

    assert result["status"] == "good"
    assert result["signature_valid"] is True


def test_forged_crl_does_not_hide_a_revocation():
    """
    Una CRL con el DN correcto pero firmada por otra llave no puede declarar "no revocado":
    sin la CRL auténtica el estado queda como no verificado.
    """
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    forged = sup.build_crl(pki, signing_key=rogue["key"])
    pool = _pool(embedded_crls=[forged])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result is not None
    assert result["signature_valid"] is False
    assert result["status"] == "unknown"
    assert result["detail"]


def test_forged_crl_is_ignored_when_a_genuine_one_exists():
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    forged_good = sup.build_crl(pki, last_update=NOW - timedelta(hours=1), signing_key=rogue["key"])
    genuine_revoked = sup.build_crl(pki, last_update=NOW - timedelta(days=2), revoked_serials=[3003])
    pool = _pool(embedded_crls=[forged_good, genuine_revoked])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result["status"] == "revoked"
    assert result["signature_valid"] is True


def test_forged_crl_revocation_does_not_decide_the_status():
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    forged_revoked = sup.build_crl(pki, revoked_serials=[3003], signing_key=rogue["key"])
    pool = _pool(embedded_crls=[forged_revoked, sup.build_crl(pki)])

    result = pool.query_crl(pki["signer_der"], [sup.DEAD_HTTP_URL], issuer_der=pki["root_der"])

    assert result["status"] == "good"
    assert result["signature_valid"] is True


def test_forged_ocsp_response_is_not_trusted():
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    forged = sup.build_ocsp(pki, 3003, signing_key=rogue["key"])
    pool = _pool(embedded_ocsps=[forged])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result is not None
    assert result["signature_valid"] is False
    assert result["status"] == "unknown"


def test_forged_ocsp_good_does_not_override_a_genuine_revocation():
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    forged_good = sup.build_ocsp(pki, 3003, signing_key=rogue["key"])
    genuine_revoked = sup.build_ocsp(pki, 3003, status="revoked", this_update=NOW - timedelta(hours=2))
    pool = _pool(embedded_ocsps=[forged_good, genuine_revoked])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result["status"] == "revoked"
    assert result["signature_valid"] is True


def test_valid_delegated_ocsp_responder_is_accepted():
    pki = sup.build_pki()
    responder = sup.build_ocsp_responder(pki)
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 3003, responder=responder)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result["status"] == "good"
    assert result["signature_valid"] is True


def test_delegated_responder_without_ocsp_signing_eku_is_rejected():
    pki = sup.build_pki()
    responder = sup.build_ocsp_responder(pki, ocsp_signing=False)
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 3003, responder=responder)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result["signature_valid"] is False
    assert result["status"] == "unknown"


def test_delegated_responder_issued_by_another_ca_is_rejected():
    """Un respondedor con la EKU correcta, pero emitido por una CA que solo imita el DN raíz."""
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    responder = sup.build_ocsp_responder(pki, issuer_cert=rogue["cert"], issuer_key=rogue["key"])
    pool = _pool(embedded_ocsps=[sup.build_ocsp(pki, 3003, responder=responder)])

    result = pool.query_ocsp(pki["signer_der"], pki["root_der"], sup.DEAD_HTTP_URL)

    assert result["signature_valid"] is False
    assert result["status"] == "unknown"


def test_chain_node_falls_back_to_crl_when_ocsp_is_forged():
    pki = sup.build_pki()
    rogue = sup.build_rogue_ca()
    pool = _pool(
        embedded_ocsps=[sup.build_ocsp(pki, 3003, signing_key=rogue["key"])],
        embedded_crls=[sup.build_crl(pki, revoked_serials=[3003])],
    )
    pool.add_cert(pki["root_der"])

    branch = build_chain_to_root(pki["signer_der"], pool, role_hint="firmante", reference_time=NOW)

    revocation = branch["nodes"][0]["revocation"]
    assert revocation["status"] == "revoked"
    assert revocation["method"] == "CRL"
    assert revocation["signature_valid"] is True
    assert revocation["ocsp_also_checked"] is True
    assert revocation["ocsp_status"] == "unknown"
