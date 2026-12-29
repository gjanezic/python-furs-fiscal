"""HTTP transport for FURS using httpx + minimised on-disk key exposure.

Differences from the 1.x ``Connector``:

* **Minimised on-disk key exposure.** The PKCS#12 private key is touched on
  disk only briefly: PEMs are written to ``mkstemp`` (mode ``0600``) for the
  duration of ``ssl.SSLContext.load_cert_chain`` — which requires file paths
  — then immediately unlinked. After load, the key material lives only in
  the SSLContext for the connector's lifetime. The 1.x pattern of
  ``NamedTemporaryFile(delete=False)`` leaving PEMs on disk for the entire
  connector lifetime is gone.
* **Secure-by-default TLS.** ``verify_tls`` defaults to ``True``, which pins
  the server to the bundled SIGOV-CA / SI-TRUST Root chain. FURS certificates
  are not issued by a publicly trusted CA, so the system store cannot verify
  them. Passing ``False`` is supported only with an explicit warning so the
  legacy escape hatch stays available for offline tests.
* **Response verification.** The default ``'x5c'`` mode requires the
  environment's FURS signing identity issued by the bundled SIGOV-CA.
  ``True`` instead pins an explicit response public key.
"""

from __future__ import annotations

import base64
import os
import re
import ssl
import tempfile
import time
import warnings
from datetime import datetime, timezone
from functools import lru_cache
from importlib import resources
from typing import Any, Literal

import httpx
import jwt
import simplejson
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.serialization.pkcs12 import load_pkcs12

from .exceptions import (
    FURSConnectionError,
    FURSResponseError,
    FURSValidationError,
    from_error_block,
)
from .models import Header
from .responses import is_uuid

FURS_TEST_ENDPOINT = "https://blagajne-test.fu.gov.si:9002"
FURS_PRODUCTION_ENDPOINT = "https://blagajne.fu.gov.si:9003"

# Spec sec. 6.2 (v3.3) publishes one cipher list, identical for test (6.2.1)
# and production (6.2.2). This OpenSSL cipher string selects its AES-GCM suites
# with forward secrecy (ECDHE/DHE-RSA) and leaves out the weaker CBC and static
# RSA suites FURS still accepts. The ``+aRSA`` qualifier requires RSA
# authentication, dropping unreachable ECDSA / DSS-keyed AEAD suites that
# OpenSSL would otherwise advertise (FURS issues an RSA cert; ECDSA / DSS
# variants cannot negotiate against it). TLS 1.3 cipher suites are configured
# separately by OpenSSL and are not affected by set_ciphers().
FURS_TLS_CIPHERS = "ECDHE+AESGCM+aRSA:DHE+AESGCM+aRSA"

# Recognised values for verify_furs_response.
VerifyMode = Literal[True, False, "x5c", "x5c-untrusted"]

_RESPONSE_FIELDS = {
    "InvoiceResponse": {"Header", "Error", "UniqueInvoiceID"},
    "InvoiceListResponse": {"Header", "Error", "InvoiceListReply"},
    "BusinessPremiseResponse": {"Header", "Error"},
    "BusinessPremiseListResponse": {"Header", "Error"},
}
_RESPONSE_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?"
)

# Transport-side codes that the retry policy treats as transient. HTTP 5xx
# is always retried; 408 (Request Timeout) and 429 (Too Many Requests) are
# the well-known retryable 4xx codes. ``REQUEST_FAILED`` covers httpx
# transport errors (connect / read / write / timeout). Decode failures
# (``INVALID_RESPONSE``, ``INVALID_SIGNATURE``, ...) are deterministic and
# therefore NOT retried.
_RETRYABLE_CONNECTION_CODES: frozenset[str] = frozenset({
    "REQUEST_FAILED",
    "408",
    "429",
})


def _is_retryable_connection_error(exc: FURSConnectionError) -> bool:
    code = exc.code or ""
    if code in _RETRYABLE_CONNECTION_CODES:
        return True
    # HTTP 5xx — server-side, almost always transient. Stringified status
    # code per FURSConnectionError docstring.
    if code.isdigit() and 500 <= int(code) < 600:
        return True
    return False


class FURSTLSVerificationDisabledWarning(UserWarning):
    """Emitted when the connector is constructed with TLS verification disabled."""


class FURSResponseChainNotVerifiedWarning(UserWarning):
    """Emitted when a response is verified via the x5c header without a trust anchor."""


@lru_cache(maxsize=1)
def _signing_ca() -> x509.Certificate:
    # Pin the intermediate itself (spec §2), never an issuer supplied in x5c.
    bundle = resources.files("furs_fiscal").joinpath("certs/sigov-ca-bundle.pem")
    intermediate, _ = x509.load_pem_x509_certificates(bundle.read_bytes())
    return intermediate


def _check_signer(cert: x509.Certificate, *, production: bool) -> None:
    expected = "DavPotRac" if production else "DavPotRacTEST"
    issuer = _signing_ca()
    now = datetime.now(timezone.utc)
    try:
        if not issuer.not_valid_before_utc <= now <= issuer.not_valid_after_utc:
            raise ValueError("SIGOV-CA issuer is outside its validity window")
        cert.verify_directly_issued_by(issuer)
        names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if len(names) != 1 or names[0].value != expected:
            raise ValueError(f"expected signer {expected}")
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if usage.key_cert_sign or not (usage.digital_signature or usage.content_commitment):
            raise ValueError("certificate is not a document signing key")
    except (
        ValueError, InvalidSignature, UnsupportedAlgorithm,
        x509.ExtensionNotFound, x509.DuplicateExtension,
    ) as exc:
        raise FURSConnectionError(
            f"FURS response signer is not a trusted {expected} certificate: {exc}",
            code="INVALID_SIGNATURE",
        ) from exc


def _validate_response(decoded: dict[str, Any], payload: dict[str, Any]) -> None:
    """Bind the signed response to this attempt, including error responses."""
    ((request, sent),) = payload.items()
    expected = request.removesuffix("Request") + "Response"
    envelope = decoded.get(expected)
    if (
        len(decoded) != 1
        or not isinstance(envelope, dict)
        or not envelope.keys() <= _RESPONSE_FIELDS[expected]
    ):
        raise FURSConnectionError(
            f"Invalid FURS {expected} envelope", code="INVALID_RESPONSE"
        )
    header = envelope.get("Header")
    if not isinstance(header, dict) or header.keys() != {"MessageID", "DateTime"}:
        raise FURSConnectionError(
            f"Invalid {expected} Header: expected MessageID and DateTime",
            code="INVALID_RESPONSE",
        )
    message_id = header["MessageID"]
    if not is_uuid(message_id) or message_id.lower() != sent["Header"]["MessageID"].lower():
        raise FURSConnectionError(
            f"{expected} Header MessageID does not match request", code="INVALID_RESPONSE"
        )
    timestamp = header["DateTime"]
    try:
        if not isinstance(timestamp, str) or not _RESPONSE_TIME.fullmatch(timestamp):
            raise ValueError("expected ISO date and time")
        # Python 3.10 does not understand the UTC 'Z' suffix.
        datetime.fromisoformat(timestamp.removesuffix("Z"))
    except ValueError as exc:
        raise FURSConnectionError(
            f"Invalid {expected} Header DateTime", code="INVALID_RESPONSE"
        ) from exc
    if "Error" in envelope:
        raise from_error_block(envelope["Error"])


def _with_fresh_header(payload: dict[str, Any]) -> dict[str, Any]:
    """Return ``payload`` with a new ``MessageID`` and ``DateTime``.

    Spec R_1.0 / P_1.0: every message needs a unique MessageID, explicitly
    including messages that are resent because of an error.
    """
    ((name, envelope),) = payload.items()
    return {name: {**envelope, "Header": Header().to_wire()}}


def _load_ssl_context_with_client_cert(
    *,
    p12_data: bytes,
    p12_password: str,
    verify_tls: bool | str | os.PathLike[str],
) -> tuple[ssl.SSLContext, RSAPrivateKey, x509.Certificate]:
    """Return ``(ssl_ctx, private_key, certificate)`` with mTLS configured.

    The client-cert PEMs are written to ``mkstemp`` files (mode ``0600``)
    **only** for the duration of :meth:`ssl.SSLContext.load_cert_chain` —
    which requires file paths — then unlinked. The key material lives only
    in the SSLContext after that. There is a brief on-disk window during
    load; fully memory-only mTLS is not possible with stdlib ``ssl``.
    """
    p12 = load_pkcs12(p12_data, password=p12_password.encode("utf-8"))
    cert = p12.cert.certificate
    key = p12.key

    if verify_tls is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        warnings.warn(
            "FURS connector created with TLS verification disabled. The FURS "
            "spec requires verifying the server certificate against the "
            "SIGOV-CA chain. Pass verify_tls=True (bundled SIGOV-CA chain) or "
            "a CA bundle path.",
            FURSTLSVerificationDisabledWarning,
            stacklevel=3,
        )
    elif isinstance(verify_tls, (str, os.PathLike)):
        ctx = ssl.create_default_context(cafile=verify_tls)
    else:
        bundle = resources.files("furs_fiscal").joinpath("certs/sigov-ca-bundle.pem")
        ctx = ssl.create_default_context(cadata=bundle.read_text(encoding="ascii"))

    # Spec sec. 2 disables TLS 1.0 (since 30.6.2018) and TLS 1.1 (since
    # 23.4.2019) and explicitly allows only TLS 1.2 and 1.3. Pin the floor so
    # an unusual OpenSSL build can't downgrade. Spec sec. 6.2 (v3.3) lists the
    # accepted cipher suites; see FURS_TLS_CIPHERS for the subset we offer.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(FURS_TLS_CIPHERS)

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_fd, cert_path = tempfile.mkstemp(suffix=".pem")
    key_fd, key_path = tempfile.mkstemp(suffix=".pem")
    try:
        os.write(cert_fd, cert_pem)
        os.write(key_fd, key_pem)
        os.close(cert_fd)
        cert_fd = -1
        os.close(key_fd)
        key_fd = -1
        ctx.load_cert_chain(cert_path, key_path)
    finally:
        for fd in (cert_fd, key_fd):
            if fd >= 0:
                os.close(fd)
        for path in (cert_path, key_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    return ctx, key, cert


class Connector:
    """Low-level HTTP client. Application code should use :class:`FURSClient`."""

    def __init__(
        self,
        *,
        p12_data: bytes,
        p12_password: str,
        production: bool,
        request_timeout: float = 10.0,
        verify_tls: bool | str | os.PathLike[str] = True,
        verify_furs_response: VerifyMode = "x5c",
        furs_response_public_key: bytes | str | None = None,
        proxy: str | None = None,
        transport: httpx.BaseTransport | None = None,
        retries: int = 0,
        retry_backoff: float = 0.5,
    ) -> None:
        if verify_furs_response is True and furs_response_public_key is None:
            raise FURSValidationError(
                "verify_furs_response=True requires furs_response_public_key"
            )
        if type(verify_furs_response) is not bool and verify_furs_response not in (
            "x5c", "x5c-untrusted"
        ):
            raise FURSValidationError(
                "verify_furs_response must be True, False, 'x5c', or 'x5c-untrusted'"
            )
        if retries < 0:
            raise FURSValidationError("retries must be >= 0")
        if retry_backoff < 0:
            raise FURSValidationError("retry_backoff must be >= 0")

        self._endpoint = (
            FURS_PRODUCTION_ENDPOINT if production else FURS_TEST_ENDPOINT
        )
        self._production = production
        self._verify_furs_response = verify_furs_response
        self._furs_response_public_key = furs_response_public_key
        self._retries = retries
        self._retry_backoff = retry_backoff

        ssl_ctx, key, cert = _load_ssl_context_with_client_cert(
            p12_data=p12_data, p12_password=p12_password, verify_tls=verify_tls
        )
        self.private_key: RSAPrivateKey = key
        self.certificate: x509.Certificate = cert
        if transport is not None:
            # Test injection: when a transport is supplied, the SSLContext is
            # not consulted by httpx, but we still load the p12 above so
            # private_key / certificate are available for JWS signing.
            self._client = httpx.Client(
                base_url=self._endpoint,
                transport=transport,
                timeout=request_timeout,
                headers={"Content-Type": "application/json; charset=UTF-8"},
            )
        else:
            self._client = httpx.Client(
                base_url=self._endpoint,
                verify=ssl_ctx,
                timeout=request_timeout,
                proxy=proxy,
                headers={"Content-Type": "application/json; charset=UTF-8"},
            )

    # -- Lifecycle ------------------------------------------------------------

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Connector:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    # -- JWS sign / send / verify --------------------------------------------

    def _jws_header(self) -> dict[str, Any]:
        cert = self.certificate
        return {
            "alg": "RS256",
            "subject_name": cert.subject.rfc4514_string(),
            "issuer_name": cert.issuer.rfc4514_string(),
            "serial": cert.serial_number,
        }

    def post(self, *, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Sign ``payload`` as a JWS, POST to ``path``, return the decoded reply.

        Raises :class:`FURSConnectionError` on transport / decode failure and
        :class:`FURSResponseError` on a FURS error envelope.

        When the connector is constructed with ``retries > 0``, transient
        failures are retried with exponential backoff before being surfaced
        to the caller. Transient means: any ``httpx.RequestError`` (DNS,
        TCP, TLS, timeout), HTTP 5xx, HTTP 408 / 429, or a FURS ``Error``
        envelope whose subclass has ``is_retryable=True`` (currently only
        ``FURSSystemError`` / S100). Schema / signature / certificate
        errors are deterministic and never retried — a fresh attempt
        would just generate the same Error envelope.

        Each retry is sent and signed as a new message, with its own
        ``MessageID`` and ``DateTime`` (spec R_1.0 / P_1.0). The record
        itself is resent unchanged.
        """
        last_exc: Exception | None = None
        for attempt in range(self._retries + 1):
            if attempt:
                payload = _with_fresh_header(payload)
            # PyJWT's high-level encoder cannot preserve Decimal as a JSON
            # number. Sign the actual UTF-8 bytes, including every cent.
            token = jwt.api_jws.encode(
                simplejson.dumps(
                    payload, use_decimal=True, separators=(",", ":")
                ).encode("utf-8"),
                key=self.private_key,
                headers=self._jws_header(),
                algorithm="RS256",
            )
            try:
                decoded = self._post_once(path=path, token=token)
                _validate_response(decoded, payload)
                return decoded
            except FURSConnectionError as exc:
                if not _is_retryable_connection_error(exc):
                    raise
                last_exc = exc
            except FURSResponseError as exc:
                if not exc.is_retryable:
                    raise
                last_exc = exc
            if attempt < self._retries:
                self._sleep_for_backoff(attempt)
        # Loop only exits via raise above unless retries were exhausted.
        assert last_exc is not None
        raise last_exc

    def _post_once(self, *, path: str, token: str) -> dict[str, Any]:
        try:
            response = self._client.post(path, json={"token": token})
        except httpx.RequestError as exc:
            raise FURSConnectionError(str(exc), code="REQUEST_FAILED") from exc

        if response.status_code != 200:
            raise FURSConnectionError(
                f"HTTP {response.status_code}: {response.text[:500]}",
                code=str(response.status_code),
            )

        try:
            body = response.json()
            response_token = body["token"]
            if not isinstance(response_token, str):
                raise ValueError("expected a JWS string")
        except (ValueError, KeyError, TypeError) as exc:
            raise FURSConnectionError(
                "FURS response did not contain a valid JSON envelope with a token",
                code="INVALID_RESPONSE",
            ) from exc

        return self._decode_response_token(response_token)

    def _sleep_for_backoff(self, attempt: int) -> None:
        # Exponential: backoff * 2**attempt. Deterministic (no jitter) so
        # tests can patch ``time.sleep`` once and assert on the cumulative
        # delay. Callers needing jitter should override the connector or
        # wrap submit calls themselves.
        time.sleep(self._retry_backoff * (2 ** attempt))

    def echo(self, *, path: str, message: str) -> str:
        """POST a FURS echo message and return the echoed string.

        Spec sec. 3.3 / 9.7 / 9.8: the echo endpoint takes plain JSON
        ``{"EchoRequest": "<msg>"}`` and replies with ``{"EchoResponse":
        "<msg>"}``. Unlike every other FURS endpoint, the body is NOT a
        JWS — neither the request nor the reply is signed. The mTLS
        client cert is still presented at the TLS layer, so the call is
        also a smoke-test of the loaded p12.
        """
        try:
            response = self._client.post(path, json={"EchoRequest": message})
        except httpx.RequestError as exc:
            raise FURSConnectionError(str(exc), code="REQUEST_FAILED") from exc

        if response.status_code != 200:
            raise FURSConnectionError(
                f"HTTP {response.status_code}: {response.text[:500]}",
                code=str(response.status_code),
            )

        try:
            body = response.json()
            echoed = body["EchoResponse"]
        except (ValueError, KeyError, TypeError) as exc:
            raise FURSConnectionError(
                "FURS echo reply did not contain an EchoResponse field",
                code="INVALID_RESPONSE",
            ) from exc
        if not isinstance(echoed, str):
            raise FURSConnectionError(
                f"FURS echo reply EchoResponse was not a string: {echoed!r}",
                code="INVALID_RESPONSE",
            )
        return echoed

    # -- Response signature verification --------------------------------------

    def _decode_response_token(self, token: str) -> dict[str, Any]:
        if self._verify_furs_response is False:
            try:
                return jwt.decode(token, options={"verify_signature": False})
            except jwt.PyJWTError as exc:
                raise FURSConnectionError(
                    f"FURS response JWT could not be parsed: {exc}",
                    code="INVALID_RESPONSE",
                ) from exc

        if self._verify_furs_response is True:
            try:
                return jwt.decode(
                    token,
                    key=self._furs_response_public_key,
                    algorithms=["RS256"],
                )
            except jwt.PyJWTError as exc:
                raise FURSConnectionError(
                    f"FURS response JWS verification failed: {exc}",
                    code="INVALID_SIGNATURE",
                ) from exc

        # Both x5c modes require a current certificate and a valid signature.
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise FURSConnectionError(
                f"FURS response JWT could not be parsed: {exc}",
                code="INVALID_RESPONSE",
            ) from exc

        x5c = header.get("x5c")
        if not x5c:
            raise FURSConnectionError(
                "FURS response JWT lacks an 'x5c' signing certificate",
                code="MISSING_RESPONSE_PUBLIC_KEY",
            )
        try:
            if not isinstance(x5c, list) or not isinstance(x5c[0], str):
                raise ValueError("expected a list of base64 certificates")
            cert_der = base64.b64decode(x5c[0], validate=True)
            cert = x509.load_der_x509_certificate(cert_der)
            public_key = cert.public_key()
            if not isinstance(public_key, RSAPublicKey):
                raise ValueError("expected an RSA public key")
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise FURSConnectionError(
                "FURS response x5c header could not be decoded",
                code="INVALID_RESPONSE",
            ) from exc

        now = datetime.now(tz=timezone.utc)
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            raise FURSConnectionError(
                "FURS response x5c certificate is outside its validity window",
                code="INVALID_RESPONSE",
            )

        if self._verify_furs_response == "x5c":
            _check_signer(cert, production=self._production)
        else:
            warnings.warn(
                "FURS response x5c certificate chain and signer identity are NOT "
                "verified. Use 'x5c' or True with a pinned public key.",
                FURSResponseChainNotVerifiedWarning,
                stacklevel=4,
            )
        try:
            return jwt.decode(token, key=public_key, algorithms=["RS256"])
        except jwt.PyJWTError as exc:
            raise FURSConnectionError(
                f"FURS response JWS signature did not match x5c key: {exc}",
                code="INVALID_SIGNATURE",
            ) from exc
