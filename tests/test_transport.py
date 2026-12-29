"""Transport-layer tests: in-memory mTLS, JWS sign/verify, response decoding.

Network is fully mocked via httpx.MockTransport. No requests reach the
internet — these tests run offline and run fast.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import warnings
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import furs_fiscal
from furs_fiscal import (
    FURS_PRODUCTION_ENDPOINT,
    FURS_TEST_ENDPOINT,
    FURSBusinessPremiseError,
    FURSCertificateError,
    FURSConnectionError,
    FURSResponseChainNotVerifiedWarning,
    FURSResponseError,
    FURSSchemaError,
    FURSServerError,
    FURSSignatureError,
    FURSSystemError,
    FURSTLSVerificationDisabledWarning,
    Invoice,
    InvoiceIdentifier,
    TaxesPerSeller,
    wrap_invoice,
)
from furs_fiscal.exceptions import from_furs_error
from furs_fiscal.transport import (
    Connector,
    _load_ssl_context_with_client_cert,
)
from tests.conftest import P12_PASSWORD

PACKAGED_TLS_BUNDLE = (
    Path(furs_fiscal.__file__).parent / "certs" / "sigov-ca-bundle.pem"
)


def _build_response_signing_cert(key: rsa.RSAPrivateKey) -> x509.Certificate:
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SI"),
            x509.NameAttribute(NameOID.COMMON_NAME, "FURS-RESPONSE-TEST"),
        ]
    )
    now = datetime.now(tz=timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )


def _make_response_token(
    payload: dict,
    signer_key: rsa.RSAPrivateKey,
    signer_cert: x509.Certificate | None,
) -> str:
    headers: dict = {"alg": "RS256"}
    if signer_cert is not None:
        x5c = base64.b64encode(
            signer_cert.public_bytes(serialization.Encoding.DER)
        ).decode("ascii")
        headers["x5c"] = [x5c]
    return jwt.encode(payload, key=signer_key, headers=headers, algorithm="RS256")


# ---------------------------------------------------------------------------
# SSL context loader
# ---------------------------------------------------------------------------


def test_in_memory_cert_loader_does_not_leave_temp_files(p12_data_and_key, tmp_path):
    """The loader writes PEM to mkstemp briefly; after load_cert_chain returns,
    no PEM file should remain on disk."""
    p12_data, _ = p12_data_and_key
    before = set(os.listdir("/tmp"))
    ctx, key, cert = _load_ssl_context_with_client_cert(
        p12_data=p12_data, p12_password=P12_PASSWORD, verify_tls=True
    )
    after = set(os.listdir("/tmp"))
    leaked = {f for f in after - before if f.endswith(".pem")}
    assert not leaked, f"loader leaked {leaked}"
    assert ctx is not None
    assert isinstance(key, rsa.RSAPrivateKey)
    assert cert.subject.rfc4514_string()


def test_ssl_context_pins_tls12_minimum_and_aead_ciphers(p12_data_and_key):
    """Spec sec. 2 requires TLS 1.2+; sec. 6.2 (v3.3) lists the accepted
    cipher suites, of which we offer only the AES-GCM ECDHE/DHE-RSA ones.
    Both must be applied regardless of whether verify_tls is True, False, or
    a CA bundle path.
    """
    p12_data, _ = p12_data_and_key

    for verify_tls in (True, False, str(PACKAGED_TLS_BUNDLE)):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSTLSVerificationDisabledWarning)
            ctx, _, _ = _load_ssl_context_with_client_cert(
                p12_data=p12_data, p12_password=P12_PASSWORD, verify_tls=verify_tls
            )
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        # Every active TLS 1.2 cipher must be ECDHE-RSA / DHE-RSA + AESGCM.
        # Names follow OpenSSL conventions ("ECDHE-RSA-AES128-GCM-SHA256"
        # etc.). TLS 1.3 ciphers (TLS_AES_*_GCM_SHA*) are configured
        # separately and not filtered by set_ciphers(). The cipher string in
        # transport.py uses ``+aRSA`` to drop ECDSA / DSS-keyed AEAD suites
        # that are unreachable against the FURS RSA cert anyway; assert that
        # explicitly so a future widening of FURS_TLS_CIPHERS cannot silently
        # let them through.
        tls12_names: list[str] = []
        for cipher in ctx.get_ciphers():
            name = cipher["name"]
            if name.startswith("TLS_"):
                continue  # TLS 1.3 — separate negotiation
            tls12_names.append(name)
            assert "GCM" in name, f"non-AEAD TLS 1.2 cipher leaked through: {name}"
            assert name.startswith(("ECDHE-RSA-", "DHE-RSA-")), (
                f"non-RSA-PFS TLS 1.2 cipher leaked through: {name}"
            )
            assert "-DSS-" not in name and "-ECDSA-" not in name, (
                f"non-RSA-keyed TLS 1.2 cipher leaked through: {name}"
            )
        # And as a positive check: exactly these four suites, all of them on
        # the v3.3 list. If OpenSSL silently drops one (eg. a build with
        # 128-bit AES disabled), the handshake against FURS will fail in
        # production; surface it here instead.
        assert set(tls12_names) == {
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "DHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES256-GCM-SHA384",
        }, f"unexpected TLS 1.2 cipher set: {sorted(tls12_names)}"


def _trusted_cns(p12_data: bytes, verify_tls) -> set[str]:
    ctx, _, _ = _load_ssl_context_with_client_cert(
        p12_data=p12_data, p12_password=P12_PASSWORD, verify_tls=verify_tls
    )
    return {
        value
        for ca in ctx.get_ca_certs()
        for rdn in ca["subject"]
        for name, value in rdn
        if name == "commonName"
    }


def test_default_tls_trusts_only_the_sigov_chain(p12_data_and_key):
    """FURS certs chain to SI-TRUST Root, which public CA stores do not
    carry, so verify_tls=True must use the bundled chain and nothing else."""
    p12_data, _ = p12_data_and_key
    assert _trusted_cns(p12_data, True) == {"SIGOV-CA", "SI-TRUST Root"}


@pytest.mark.parametrize("path_type", [str, Path])
def test_verify_tls_path_replaces_the_default_trust(
    p12_data_and_key, tmp_path, path_type
):
    """A bundle given as pathlib.Path must be honoured just like a str."""
    p12_data, _ = p12_data_and_key
    _, root = x509.load_pem_x509_certificates(PACKAGED_TLS_BUNDLE.read_bytes())
    bundle = tmp_path / "root-only.pem"
    bundle.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    assert _trusted_cns(p12_data, path_type(bundle)) == {"SI-TRUST Root"}


def test_disabled_tls_warns(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _load_ssl_context_with_client_cert(
            p12_data=p12_data, p12_password=P12_PASSWORD, verify_tls=False
        )
    assert any(
        issubclass(w.category, FURSTLSVerificationDisabledWarning) for w in caught
    )


# ---------------------------------------------------------------------------
# Connector construction guards
# ---------------------------------------------------------------------------


def test_connector_rejects_verify_true_without_pinned_key(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with pytest.raises(ValueError, match="requires furs_response_public_key"):
        Connector(
            p12_data=p12_data,
            p12_password=P12_PASSWORD,
            production=False,
            verify_furs_response=True,
        )


def test_connector_rejects_invalid_verify_mode(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with pytest.raises(ValueError, match="verify_furs_response must be"):
        Connector(
            p12_data=p12_data,
            p12_password=P12_PASSWORD,
            production=False,
            verify_furs_response="garbage",  # type: ignore[arg-type]
        )


def test_connector_endpoint_selection(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    test = Connector(p12_data=p12_data, p12_password=P12_PASSWORD, production=False)
    prod = Connector(p12_data=p12_data, p12_password=P12_PASSWORD, production=True)
    try:
        assert test._endpoint == FURS_TEST_ENDPOINT
        assert prod._endpoint == FURS_PRODUCTION_ENDPOINT
    finally:
        test.close()
        prod.close()


def test_connector_jws_header_includes_cert_metadata(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    conn = Connector(p12_data=p12_data, p12_password=P12_PASSWORD, production=False)
    try:
        header = conn._jws_header()
        assert header["alg"] == "RS256"
        assert "subject_name" in header and "C=SI" in header["subject_name"]
        assert "issuer_name" in header
        assert isinstance(header["serial"], int)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Mocked HTTP exchanges
# ---------------------------------------------------------------------------


def _connector_with_mock_transport(
    p12_data: bytes,
    handler,
    *,
    verify_furs_response="x5c-untrusted",
    furs_response_public_key=None,
) -> Connector:
    return Connector(
        p12_data=p12_data,
        p12_password=P12_PASSWORD,
        production=False,
        verify_furs_response=verify_furs_response,
        furs_response_public_key=furs_response_public_key,
        transport=httpx.MockTransport(handler),
    )


_EOR = "8ebaff4a-8e9a-4714-94a0-198aeee37404"


def _request_header(request: httpx.Request) -> dict:
    token = json.loads(request.content)["token"]
    return jwt.decode(token, options={"verify_signature": False})["InvoiceRequest"]["Header"]


def test_default_rejects_untrusted_signer(p12_data_and_key):
    p12_data, key = p12_data_and_key
    token = _make_response_token(
        {"InvoiceResponse": {"Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                             "UniqueInvoiceID": _EOR}},
        key, _build_response_signing_cert(key),
    )
    with Connector(
        p12_data=p12_data, p12_password=P12_PASSWORD, production=False,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"token": token})),
    ) as conn:
        with pytest.raises(FURSConnectionError, match="trusted DavPotRacTEST") as exc:
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    assert exc.value.code == "INVALID_SIGNATURE"


def test_default_binds_signing_identity_to_environment(p12_data_and_key, monkeypatch, rsa_key):
    p12_data, client_key = p12_data_and_key
    issuer = _build_response_signing_cert(rsa_key)
    monkeypatch.setattr("furs_fiscal.transport._signing_ca", lambda: issuer)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DavPotRacTEST")]))
        .issuer_name(issuer.subject)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(issuer.not_valid_before_utc)
        .not_valid_after(issuer.not_valid_after_utc)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                       critical=True)
        .sign(rsa_key, hashes.SHA256())
    )
    payload = {"InvoiceResponse": {"Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                                   "UniqueInvoiceID": _EOR}}
    token = _make_response_token(payload, client_key, cert)

    def handler(request):
        return httpx.Response(200, json={"token": token})

    for production in (False, True):
        with Connector(p12_data=p12_data, p12_password=P12_PASSWORD, production=production,
                       transport=httpx.MockTransport(handler)) as conn:
            if production:
                with pytest.raises(FURSConnectionError, match="expected signer DavPotRac"):
                    conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
            else:
                assert conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD) == payload


@pytest.mark.parametrize("amount", [Decimal("99999999999999.99"), Decimal("-99999999999999.99")])
def test_signed_invoice_preserves_every_cent(p12_data_and_key, amount):
    p12_data, key = p12_data_and_key
    payload = wrap_invoice(Invoice(
        tax_number=10039856,
        issue_date_time=datetime(2026, 4, 25, tzinfo=timezone.utc),
        numbering_structure="B",
        invoice_identifier=InvoiceIdentifier(
            business_premise_id="BP1", electronic_device_id="B1", invoice_number="1"
        ),
        invoice_amount=amount, payment_amount=amount, operator_tax_number=12345678,
        taxes_per_seller=[TaxesPerSeller(nontaxable_amount=amount)],
        protected_id="b" * 32,
    ))

    def handler(request):
        token = json.loads(request.content)["token"]
        data = jwt.api_jws.decode(token, key.public_key(), algorithms=["RS256"])
        invoice = json.loads(data, parse_float=Decimal)["InvoiceRequest"]["Invoice"]
        assert invoice["InvoiceAmount"] == invoice["PaymentAmount"] == amount
        assert invoice["TaxesPerSeller"] == [{"NontaxableAmount": amount}]
        response = {"InvoiceResponse": {"Header": _request_header(request), "UniqueInvoiceID": _EOR}}
        return httpx.Response(200, json={"token": jwt.encode(response, key, algorithm="RS256")})

    with _connector_with_mock_transport(
        p12_data, handler, verify_furs_response=True,
        furs_response_public_key=key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    ) as conn:
        assert conn.post(path="v1/cash_registers/invoices", payload=payload)["InvoiceResponse"]["UniqueInvoiceID"] == _EOR


def test_post_decodes_x5c_signed_response(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_cert = _build_response_signing_cert(response_key)
    expected_payload = {"InvoiceResponse": {
        "Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"], "UniqueInvoiceID": _EOR,
    }}
    response_token = _make_response_token(expected_payload, response_key, response_cert)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            decoded = conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
        assert decoded == expected_payload
        assert any(
            issubclass(w.category, FURSResponseChainNotVerifiedWarning) for w in caught
        )
    finally:
        conn.close()


def test_post_raises_schema_error_on_s002_envelope(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_cert = _build_response_signing_cert(response_key)
    response_token = _make_response_token(
        {
            "InvoiceResponse": {
                "Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                "Error": {
                    "ErrorCode": "S002",
                    "ErrorMessage": "JSON schema mismatch",
                },
            }
        },
        response_key,
        response_cert,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSSchemaError) as exc:
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
        assert exc.value.code == "S002"
    finally:
        conn.close()


def test_post_raises_signature_error_on_s003(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_cert = _build_response_signing_cert(response_key)
    response_token = _make_response_token(
        {
            "InvoiceResponse": {
                "Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                "Error": {"ErrorCode": "S003", "ErrorMessage": "bad sig"},
            }
        },
        response_key,
        response_cert,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSSignatureError):
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_post_raises_certificate_error_on_s004(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_cert = _build_response_signing_cert(response_key)
    response_token = _make_response_token(
        {
            "InvoiceResponse": {
                "Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                "Error": {"ErrorCode": "S004", "ErrorMessage": "unknown cert"},
            }
        },
        response_key,
        response_cert,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSCertificateError):
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


@pytest.mark.parametrize(
    "code,expected_cls,is_retryable",
    [
        ("S001", FURSSchemaError, False),
        ("S002", FURSSchemaError, False),
        # Case-insensitive (production has sent lower-case).
        ("s002", FURSSchemaError, False),
        ("S003", FURSSignatureError, False),
        ("S004", FURSCertificateError, False),
        ("S005", FURSCertificateError, False),  # tax-number / cert mismatch
        ("S006", FURSBusinessPremiseError, False),  # premise not registered
        ("S007", FURSCertificateError, False),  # cert revoked
        ("S008", FURSCertificateError, False),  # cert expired
        ("S100", FURSSystemError, True),  # transient server-side
        ("S999", FURSServerError, False),  # unknown → catch-all
    ],
)
def test_from_furs_error_maps_spec_section_4_codes(code, expected_cls, is_retryable):
    """Spec sec. 4 enumerates S001..S008 and S100. Each must resolve to the
    most specific exception class in the hierarchy so callers can branch
    without parsing strings, and ``is_retryable`` must be True only for the
    codes documented as transient server-side conditions.
    """
    err = from_furs_error(code, "msg")
    assert isinstance(err, expected_cls)
    assert err.code == code
    assert err.message == "msg"
    assert err.is_retryable is is_retryable


def test_post_handles_non_200_status(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Server unavailable")

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="HTTP 503"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_post_handles_missing_token_in_body(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": "shape"})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="valid JSON envelope"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


@pytest.mark.parametrize("x5c", [{"leaf": "bad"}, "bad", [None], ["%%%%"]])
def test_malformed_signing_certificate_is_a_connection_error(p12_data_and_key, x5c):
    p12_data, key = p12_data_and_key
    token = jwt.encode({"InvoiceResponse": {}}, key, headers={"x5c": x5c}, algorithm="RS256")
    with Connector(
        p12_data=p12_data, p12_password=P12_PASSWORD, production=False,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"token": token})),
    ) as conn:
        with pytest.raises(FURSConnectionError, match="x5c") as exc:
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    assert exc.value.code == "INVALID_RESPONSE"


def test_x5c_untrusted_rejects_token_without_x5c_header(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_token = _make_response_token(
        {"InvoiceResponse": {"UniqueInvoiceID": "X"}}, response_key, signer_cert=None
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="x5c"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_x5c_untrusted_rejects_expired_certificate(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    response_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    expired_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired")]))
        .public_key(response_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2000, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2001, 1, 1, tzinfo=timezone.utc))
        .sign(response_key, hashes.SHA256())
    )
    response_token = _make_response_token(
        {"InvoiceResponse": {}}, response_key, expired_cert
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="validity window"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_x5c_untrusted_rejects_signature_from_different_key(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    cert_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _build_response_signing_cert(cert_key)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Sign with other_key but advertise cert_key in x5c → signature must fail.
    response_token = _make_response_token({"InvoiceResponse": {}}, other_key, cert)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="signature"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_pinned_key_mode_rejects_response_signed_by_other_key(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    pinned_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pinned_pub = pinned_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    response_token = _make_response_token(
        {"InvoiceResponse": {}}, other_key, signer_cert=None
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": response_token})

    conn = _connector_with_mock_transport(
        p12_data,
        handler,
        verify_furs_response=True,
        furs_response_public_key=pinned_pub,
    )
    try:
        with pytest.raises(FURSConnectionError, match="JWS verification failed"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Echo (spec sec. 3.3 / 9.7 / 9.8) — plain JSON, not JWS
# ---------------------------------------------------------------------------


def test_echo_round_trip_does_not_sign_request(p12_data_and_key):
    """Echo must POST plain ``{"EchoRequest": ...}`` (no JWS) and parse
    plain ``{"EchoResponse": ...}`` back."""
    p12_data, _ = p12_data_and_key
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = request.read()
        return httpx.Response(200, json={"EchoResponse": "furs"})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        result = conn.echo(path="v1/cash_registers/echo", message="furs")
    finally:
        conn.close()

    assert result == "furs"
    assert seen["path"].endswith("/v1/cash_registers/echo")
    body = seen["body"].decode("utf-8")
    assert '"EchoRequest"' in body
    # The JWS path produces ``{"token":"<dot>.<dot>.<dot>"}``; the echo
    # path must not.
    assert '"token"' not in body


def test_echo_raises_on_non_200(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="busy")

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="503"):
            conn.echo(path="v1/cash_registers/echo", message="furs")
    finally:
        conn.close()


def test_echo_raises_on_missing_field(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": "shape"})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="EchoResponse"):
            conn.echo(path="v1/cash_registers/echo", message="furs")
    finally:
        conn.close()


def test_echo_raises_on_non_string_field(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"EchoResponse": 123})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with pytest.raises(FURSConnectionError, match="not a string"):
            conn.echo(path="v1/cash_registers/echo", message="furs")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Retry policy — only retries on transient failures (S100, 5xx, 408, 429,
# httpx.RequestError). Schema / signature / cert errors are deterministic
# and never retried.
# ---------------------------------------------------------------------------


def _connector_with_retry(
    p12_data: bytes, handler, *, retries: int
) -> Connector:
    return Connector(
        p12_data=p12_data,
        p12_password=P12_PASSWORD,
        production=False,
        retries=retries,
        verify_furs_response="x5c-untrusted",
        retry_backoff=0.0,  # no real sleep in tests
        transport=httpx.MockTransport(handler),
    )


def _reply(request: httpx.Request, key: rsa.RSAPrivateKey, error: str | None = None):
    body = {"Header": _request_header(request)}
    if error:
        body["Error"] = {"ErrorCode": error}
    else:
        body["UniqueInvoiceID"] = _EOR
    token = _make_response_token({"InvoiceResponse": body}, key, _build_response_signing_cert(key))
    return httpx.Response(200, json={"token": token})


_RETRY_PAYLOAD = {
    "InvoiceRequest": {
        "Header": {
            "MessageID": "4e64a93a-40fa-4c02-afb1-488534b85e4c",
            "DateTime": "2015-08-07T13:05:24",
        },
        "Invoice": {"TaxNumber": 10039856},
    }
}


def test_each_retry_is_a_new_message(p12_data_and_key):
    """Spec R_1.0 / P_1.0: a message resent because of an error needs its own
    MessageID. The record itself must stay the same."""
    p12_data, _ = p12_data_and_key
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        token = json.loads(request.content)["token"]
        sent.append(
            jwt.decode(token, options={"verify_signature": False})["InvoiceRequest"]
        )
        return httpx.Response(503, text="busy")

    conn = _connector_with_retry(p12_data, handler, retries=2)
    try:
        with pytest.raises(FURSConnectionError, match="503"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()

    original = _RETRY_PAYLOAD["InvoiceRequest"]
    assert sent[0] == original
    assert len({message["Header"]["MessageID"] for message in sent}) == 3
    # The 2015 DateTime of the first attempt must not be resent.
    assert all(m["Header"]["DateTime"] != "2015-08-07T13:05:24" for m in sent[1:])
    assert all(m["Invoice"] == original["Invoice"] for m in sent)


def test_error_without_message_keeps_its_class(p12_data_and_key):
    """The schema requires neither ErrorCode nor ErrorMessage."""
    p12_data, _ = p12_data_and_key
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = _make_response_token(
        {"InvoiceResponse": {"Header": _RETRY_PAYLOAD["InvoiceRequest"]["Header"],
                             "Error": {"ErrorCode": "S100"}}},
        key,
        _build_response_signing_cert(key),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": token})

    conn = _connector_with_mock_transport(p12_data, handler)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSSystemError):
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()


def test_malformed_token_without_verification_is_a_connection_error(p12_data_and_key):
    p12_data, _ = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": "garbage"})

    conn = Connector(
        p12_data=p12_data,
        p12_password=P12_PASSWORD,
        production=False,
        verify_furs_response=False,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(FURSConnectionError) as exc:
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()
    assert exc.value.code == "INVALID_RESPONSE"


def test_retry_rejects_signed_response_to_previous_attempt(p12_data_and_key):
    p12_data, key = p12_data_and_key
    replies = []

    def handler(request):
        if not replies:
            replies.append(_reply(request, key))
            return httpx.Response(503)
        return replies[0]

    with _connector_with_retry(p12_data, handler, retries=2) as conn:
        with pytest.warns(FURSResponseChainNotVerifiedWarning):
            with pytest.raises(FURSConnectionError, match="MessageID") as exc:
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    assert exc.value.code == "INVALID_RESPONSE"


def test_retry_recovers_after_s100(p12_data_and_key):
    """S100 is the canonical retryable FURS error (sec. 4)."""
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return _reply(request, p12_data_and_key[1], "S100" if calls["n"] == 1 else None)

    conn = _connector_with_retry(p12_data, handler, retries=2)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            decoded = conn.post(
                path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD
            )
    finally:
        conn.close()
    assert calls["n"] == 2
    assert decoded["InvoiceResponse"]["UniqueInvoiceID"] == _EOR


def test_retry_does_not_retry_s001(p12_data_and_key):
    """Schema errors are deterministic: a retry would just repeat the failure."""
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return _reply(request, p12_data_and_key[1], "S001")

    conn = _connector_with_retry(p12_data, handler, retries=5)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSSchemaError):
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()
    assert calls["n"] == 1


def test_retry_recovers_after_5xx(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="busy")
        return _reply(request, p12_data_and_key[1])

    conn = _connector_with_retry(p12_data, handler, retries=2)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            decoded = conn.post(
                path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD
            )
    finally:
        conn.close()
    assert calls["n"] == 2
    assert decoded["InvoiceResponse"]["UniqueInvoiceID"] == _EOR


def test_retry_does_not_retry_4xx(p12_data_and_key):
    """Generic 4xx is not retried — the request is malformed and re-sending
    won't help. (408 / 429 are retried elsewhere.)"""
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(400, text="bad request")

    conn = _connector_with_retry(p12_data, handler, retries=5)
    try:
        with pytest.raises(FURSConnectionError, match="400"):
            conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()
    assert calls["n"] == 1


def test_retry_recovers_after_request_error(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("connection refused", request=request)
        return _reply(request, p12_data_and_key[1])

    conn = _connector_with_retry(p12_data, handler, retries=2)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            decoded = conn.post(
                path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD
            )
    finally:
        conn.close()
    assert calls["n"] == 2
    assert decoded["InvoiceResponse"]["UniqueInvoiceID"] == _EOR


def test_retry_429_and_408_are_retryable(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    for transient_status in (408, 429):
        calls = {"n": 0}

        def handler(request: httpx.Request, status=transient_status) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(status, text="slow down")
            return _reply(request, p12_data_and_key[1])

        conn = _connector_with_retry(p12_data, handler, retries=1)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
        finally:
            conn.close()
        assert calls["n"] == 2, f"status {transient_status} should retry"


def test_retry_exhaustion_raises_last_error(p12_data_and_key):
    """After all retries are spent, the most recent transient error surfaces."""
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return _reply(request, p12_data_and_key[1], "S100")

    conn = _connector_with_retry(p12_data, handler, retries=2)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FURSResponseChainNotVerifiedWarning)
            with pytest.raises(FURSSystemError):
                conn.post(path="v1/cash_registers/invoices", payload=_RETRY_PAYLOAD)
    finally:
        conn.close()
    # 1 initial attempt + 2 retries = 3 total
    assert calls["n"] == 3


def test_retries_default_is_zero(p12_data_and_key):
    """Library default keeps the legacy single-attempt behaviour."""
    p12_data, _ = p12_data_and_key
    conn = Connector(
        p12_data=p12_data, p12_password=P12_PASSWORD, production=False
    )
    try:
        assert conn._retries == 0
    finally:
        conn.close()


def test_connector_rejects_negative_retries(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with pytest.raises(ValueError, match="retries must be >= 0"):
        Connector(
            p12_data=p12_data,
            p12_password=P12_PASSWORD,
            production=False,
            retries=-1,
        )


def test_connector_rejects_negative_backoff(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with pytest.raises(ValueError, match="retry_backoff must be >= 0"):
        Connector(
            p12_data=p12_data,
            p12_password=P12_PASSWORD,
            production=False,
            retry_backoff=-0.1,
        )


def test_echo_does_not_retry(p12_data_and_key):
    """Echo is a connectivity probe — auto-retry would mask the failure
    that the caller is trying to detect."""
    p12_data, _ = p12_data_and_key
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, text="busy")

    conn = Connector(
        p12_data=p12_data,
        p12_password=P12_PASSWORD,
        production=False,
        retries=5,  # would retry post() — but echo() bypasses the loop
        retry_backoff=0.0,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(FURSConnectionError, match="503"):
            conn.echo(path="v1/cash_registers/echo", message="furs")
    finally:
        conn.close()
    assert calls["n"] == 1
