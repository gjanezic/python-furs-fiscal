"""High-level FURS client.

Single entry point for application code. Wraps :class:`Connector`, exposes
typed submit methods that take pydantic models, and converts FURS-side errors
into the granular exception hierarchy.

Typical usage::

    from datetime import datetime, timezone
    from decimal import Decimal
    from pathlib import Path

    from furs_fiscal import (
        FURSClient,
        Invoice,
        InvoiceIdentifier,
        TaxesPerSeller,
        VATAmount,
    )

    client = FURSClient(
        p12_data=Path("client.p12").read_bytes(),
        p12_password="secret",
        production=False,
    )

    issued = datetime.now(tz=timezone.utc)
    zoi = client.calculate_zoi(
        tax_number=10039856,
        issued_date=issued,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
        invoice_amount=Decimal("19.15"),
    )

    invoice = Invoice(
        tax_number=10039856,
        issue_date_time=issued,
        numbering_structure="B",
        invoice_identifier=InvoiceIdentifier(
            business_premise_id="BP1", electronic_device_id="B1", invoice_number="11"
        ),
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        operator_tax_number=12345678,
        taxes_per_seller=[
            TaxesPerSeller(vat=[
                VATAmount(tax_rate=Decimal("22"), taxable_amount=Decimal("15.70"), tax_amount=Decimal("3.45")),
            ])
        ],
        protected_id=zoi,
    )
    eor = client.submit_invoice(invoice)
"""

from __future__ import annotations

import os
from datetime import datetime
from decimal import Decimal
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from .exceptions import FURSConnectionError
from .models import (
    BusinessPremise,
    Identifier,
    Invoice,
    InvoiceNumberStr,
    SalesBookInvoice,
    TaxNumber,
    ZOIHex,
    wrap_business_premise,
    wrap_business_premise_batch,
    wrap_invoice,
    wrap_invoice_batch,
    wrap_sales_book_invoice,
)
from .responses import collect_record_replies, is_uuid
from .transport import Connector, VerifyMode
from .zoi import calculate_zoi as _calculate_zoi
from .zoi import prepare_printable as _prepare_printable

# FURS endpoint paths (spec sec. 6.1).
PATH_INVOICE = "v1/cash_registers/invoices"
PATH_INVOICE_BATCH = "v1/cash_registers_batch/invoices"
PATH_BUSINESS_PREMISE = "v1/cash_registers/invoices/register"
PATH_BUSINESS_PREMISE_BATCH = "v1/cash_registers_batch/invoices/register"
PATH_ECHO = "v1/cash_registers/echo"


class FURSClient:
    """Application-facing client for the FURS fiscal-verification web service."""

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
        self._connector = Connector(
            p12_data=p12_data,
            p12_password=p12_password,
            production=production,
            request_timeout=request_timeout,
            verify_tls=verify_tls,
            verify_furs_response=verify_furs_response,
            furs_response_public_key=furs_response_public_key,
            proxy=proxy,
            transport=transport,
            retries=retries,
            retry_backoff=retry_backoff,
        )

    # -- Trust material -------------------------------------------------------

    @property
    def certificate(self) -> x509.Certificate:
        """The client X.509 certificate parsed from the supplied PKCS#12.

        Useful for inspecting the subject DN, issuer, serial, or public
        key without reaching into the connector.
        """
        return self._connector.certificate

    @property
    def private_key(self) -> RSAPrivateKey:
        """The RSA private key parsed from the supplied PKCS#12."""
        return self._connector.private_key

    # -- Lifecycle ------------------------------------------------------------

    def close(self) -> None:
        self._connector.close()

    def __enter__(self) -> FURSClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    # -- ZOI helpers ----------------------------------------------------------

    def calculate_zoi(
        self,
        *,
        tax_number: TaxNumber,
        issued_date: datetime,
        invoice_number: InvoiceNumberStr,
        business_premise_id: Identifier,
        electronic_device_id: Identifier,
        invoice_amount: Decimal,
    ) -> str:
        return _calculate_zoi(
            private_key=self._connector.private_key,
            tax_number=tax_number,
            issued_date=issued_date,
            invoice_number=invoice_number,
            business_premise_id=business_premise_id,
            electronic_device_id=electronic_device_id,
            invoice_amount=invoice_amount,
        )

    @staticmethod
    def prepare_printable(
        *,
        tax_number: TaxNumber,
        zoi: ZOIHex,
        issued_date: datetime,
    ) -> str:
        return _prepare_printable(
            tax_number=tax_number, zoi=zoi, issued_date=issued_date
        )

    # -- Echo (ISFU availability check) --------------------------------------

    def echo(self, message: str = "furs") -> str:
        """Send an echo message to ISFU and return the server's reply.

        Spec sec. 3.3 / 6.1: a connectivity probe against
        ``/v1/cash_registers/echo``. Unlike every other FURS endpoint the
        body is plain JSON, not a JWS. The mTLS client cert is still
        presented at the TLS layer, so a successful echo also confirms
        the loaded p12 can negotiate against FURS.
        """
        return self._connector.echo(path=PATH_ECHO, message=message)

    # -- Single-record submissions -------------------------------------------

    @staticmethod
    def _extract_eor(decoded: dict[str, Any]) -> str:
        eor = decoded["InvoiceResponse"].get("UniqueInvoiceID")
        if not is_uuid(eor):
            raise FURSConnectionError(
                "FURS invoice reply lacks a valid UniqueInvoiceID (UUID)",
                code="INVALID_RESPONSE",
            )
        return eor

    def submit_invoice(self, invoice: Invoice) -> str:
        """POST a single invoice and return the FURS-issued EOR (UniqueInvoiceID)."""
        decoded = self._connector.post(
            path=PATH_INVOICE, payload=wrap_invoice(invoice)
        )
        return self._extract_eor(decoded)

    def submit_invoice_subsequent(self, invoice: Invoice) -> str:
        """POST an invoice that was issued offline (R_3.13 ``SubsequentSubmit=true``).

        Convenience for the offline-then-catch-up flow described in spec
        sec. 3.1 / R_3.13: the invoice was printed without an EOR (e.g.
        the cash register lost connectivity), and is now being submitted
        retroactively. Sets ``subsequent_submit=True`` on the payload if
        the caller has not already.

        ``invoice.protected_id`` (ZOI) MUST match the value already
        printed on the customer receipt — otherwise the printed QR /
        Code-128 / PDF-417 payload won't verify against the FURS-side
        record. Re-run :meth:`calculate_zoi` with the original
        ``issued_date`` and ``invoice_amount`` if you need to reconstruct
        it from receipt data.
        """
        if not invoice.subsequent_submit:
            invoice = invoice.model_copy(update={"subsequent_submit": True})
        return self.submit_invoice(invoice)

    def submit_sales_book_invoice(self, invoice: SalesBookInvoice) -> str:
        """POST a pre-numbered-invoice-book invoice and return the EOR."""
        decoded = self._connector.post(
            path=PATH_INVOICE, payload=wrap_sales_book_invoice(invoice)
        )
        return self._extract_eor(decoded)

    def submit_business_premise(self, premise: BusinessPremise) -> dict[str, Any]:
        """POST business-premise registration. Returns the (header-only) reply."""
        return self._connector.post(
            path=PATH_BUSINESS_PREMISE, payload=wrap_business_premise(premise)
        )

    def close_business_premise(self, premise: BusinessPremise) -> dict[str, Any]:
        """Permanently close a business premise (P_7.0 ``ClosingTag='Z'``).

        Convenience over :meth:`submit_business_premise`: sets
        ``ClosingTag='Z'`` on the payload if the caller has not already.
        After FURS accepts the closure, the spec forbids issuing further
        invoices against this BusinessPremiseID — re-using the ID will
        produce ``FURSBusinessPremiseError`` (S006).

        The full ``BusinessPremise`` record (TaxNumber, BPIdentifier,
        ValidityDate, SoftwareSupplier) must still be supplied; FURS
        does not accept a closure-only payload.
        """
        if premise.closing_tag != "Z":
            premise = premise.model_copy(update={"closing_tag": "Z"})
        return self.submit_business_premise(premise)

    # -- Batch submissions ----------------------------------------------------

    def submit_invoice_batch(self, invoices: list[Invoice]) -> dict[int, dict[str, Any]]:
        """POST a 2..500-record invoice batch.

        Returns a dict mapping ``RecordNumber`` to its reply
        (``{ProtectedID, UniqueInvoiceID}``).

        Each submitted record must have exactly one reply with its ZOI
        and a valid EOR. Missing, invalid, duplicate or unexpected replies
        raise :class:`FURSBatchError`, preserving unambiguous successes.
        The schema specifies only a batch-wide ``Error`` (raised as a
        :class:`FURSResponseError`); a per-record ``Error`` is defensively
        treated as a failed record. A malformed response envelope or
        missing reply array raises :class:`FURSConnectionError`.
        """
        payload = wrap_invoice_batch(invoices)
        decoded = self._connector.post(path=PATH_INVOICE_BATCH, payload=payload)
        return collect_record_replies(
            decoded["InvoiceListResponse"].get("InvoiceListReply"),
            payload["InvoiceListRequest"]["InvoiceList"]["RecordInfo"],
        )

    def submit_business_premise_batch(
        self, premises: list[BusinessPremise]
    ) -> dict[str, Any]:
        """POST a 2..500-record business-premise batch and return the Header.

        Returns the response ``Header`` (``{MessageID, DateTime}``).
        Unlike invoice batches, premise batches have no per-record reply
        in the schema (``BusinessPremiseListResponse`` carries only a
        Header, plus an Error envelope on failure) — a batch either
        succeeds wholesale or raises :class:`FURSResponseError`.

        Raises :class:`FURSConnectionError` if the response shape is
        unexpected (missing the ``BusinessPremiseListResponse`` envelope
        or its ``Header``).
        """
        decoded = self._connector.post(
            path=PATH_BUSINESS_PREMISE_BATCH,
            payload=wrap_business_premise_batch(premises),
        )
        return decoded["BusinessPremiseListResponse"]["Header"]
