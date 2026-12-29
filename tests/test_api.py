"""High-level FURSClient tests against a mock httpx transport."""

from __future__ import annotations

import json
from datetime import date, datetime, timezone
from decimal import Decimal
from uuid import UUID

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from furs_fiscal import (
    BPIdentifier,
    BusinessPremise,
    FURSBatchError,
    FURSClient,
    FURSConnectionError,
    FURSSchemaError,
    FURSServerError,
    FURSValidationError,
    Invoice,
    InvoiceIdentifier,
    SalesBookIdentifier,
    SalesBookInvoice,
    SoftwareSupplier,
    TaxesPerSeller,
    VATAmount,
)
from tests.conftest import P12_PASSWORD

EOR_1 = "8ebaff4a-8e9a-4714-94a0-198aeee37404"
EOR_2 = "B5F1C310-3DEA-4331-82F8-D2DC72D9D018"
ZOI_1 = "34905bcff14b381039af2e9d7eee54bb"
ZOI_2 = "34905bcff14b381039af2e9d7eee54bc"
RESULT_1 = {"ProtectedID": ZOI_1, "UniqueInvoiceID": EOR_1}
RESULT_2 = {"ProtectedID": ZOI_2, "UniqueInvoiceID": EOR_2}
RECORD_1 = {"RecordNumber": 1, **RESULT_1}
RECORD_2 = {"RecordNumber": 2, **RESULT_2}


def _client_with_handler(p12_data_and_key, handler) -> FURSClient:
    p12_data, key = p12_data_and_key
    return FURSClient(
        p12_data=p12_data,
        p12_password=P12_PASSWORD,
        production=False,
        transport=httpx.MockTransport(handler),
        verify_furs_response=True,
        furs_response_public_key=key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    )


def _signed_client(p12_data_and_key, respond, *, sent=None) -> FURSClient:
    """Sign a mock reply bound to the actual request, using the session key."""
    _, key = p12_data_and_key

    def handler(request: httpx.Request) -> httpx.Response:
        payload = jwt.decode(
            json.loads(request.content)["token"], key.public_key(), algorithms=["RS256"]
        )
        if sent is not None:
            sent["path"] = request.url.path
            sent.update(payload)
        (envelope,) = payload.values()
        header = {
            "MessageID": envelope["Header"]["MessageID"],
            "DateTime": "2026-04-25T10:00:00",
        }
        token = jwt.encode(respond(header), key, algorithm="RS256")
        return httpx.Response(200, json={"token": token})

    return _client_with_handler(p12_data_and_key, handler)


def _make_invoice(invoice_number: str = "11", *, protected_id: str = ZOI_1) -> Invoice:
    return Invoice(
        tax_number=10039856,
        issue_date_time=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc),
        numbering_structure="B",
        invoice_identifier=InvoiceIdentifier(
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_number=invoice_number,
        ),
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        operator_tax_number=12345678,
        taxes_per_seller=[
            TaxesPerSeller(
                vat=[
                    VATAmount(
                        tax_rate=Decimal("22"),
                        taxable_amount=Decimal("15.70"),
                        tax_amount=Decimal("3.45"),
                    )
                ]
            )
        ],
        protected_id=protected_id,
    )


def _make_premise(business_premise_id: str = "BP1") -> BusinessPremise:
    return BusinessPremise(
        tax_number=10039856,
        business_premise_id=business_premise_id,
        bp_identifier=BPIdentifier(premise_type="A"),
        validity_date=date(2026, 4, 25),
        software_supplier=[SoftwareSupplier(tax_number=24564444)],
    )


# Single-record submissions


@pytest.mark.parametrize("suffix", ["", "Z", "+02:00"])
def test_submit_invoice_returns_eor(p12_data_and_key, suffix):
    sent = {}

    def respond(header):
        header["DateTime"] += suffix
        return {"InvoiceResponse": {"Header": header, "UniqueInvoiceID": EOR_1}}

    with _signed_client(p12_data_and_key, respond, sent=sent) as client:
        assert client.submit_invoice(_make_invoice()) == EOR_1
    assert sent["path"].endswith("/v1/cash_registers/invoices")


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"UniqueInvoiceID": None},
        {"UniqueInvoiceID": 123},
        {"UniqueInvoiceID": ""},
        {"UniqueInvoiceID": "not-an-eor"},
        {"UniqueInvoiceID": EOR_1.replace("-", "")},
        {"UniqueInvoiceID": "{" + EOR_1 + "}"},
        {"UniqueInvoiceID": EOR_1 + "\n"},
        {"UniqueInvoiceID": "g" + EOR_1[1:]},
    ],
)
def test_submit_invoice_requires_uuid_eor(p12_data_and_key, fields):
    def respond(header):
        return {"InvoiceResponse": {"Header": header, **fields}}

    with _signed_client(p12_data_and_key, respond) as client:
        with pytest.raises(FURSConnectionError, match="UniqueInvoiceID") as exc:
            client.submit_invoice(_make_invoice())
    assert exc.value.code == "INVALID_RESPONSE"


def test_sales_book_invoice_requires_uuid_eor(p12_data_and_key):
    invoice = SalesBookInvoice(
        tax_number=10039856,
        issue_date=date(2026, 4, 25),
        sales_book_identifier=SalesBookIdentifier(
            invoice_number="0612", set_number="03", serial_number="5001-0001018"
        ),
        business_premise_id="BP1",
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        taxes_per_seller=_make_invoice().taxes_per_seller,
    )
    with _signed_client(
        p12_data_and_key,
        lambda h: {"InvoiceResponse": {"Header": h, "UniqueInvoiceID": ""}},
    ) as client:
        with pytest.raises(FURSConnectionError, match="UniqueInvoiceID") as exc:
            client.submit_sales_book_invoice(invoice)
    assert exc.value.code == "INVALID_RESPONSE"


def test_submit_invoice_propagates_furs_schema_error(p12_data_and_key):
    def respond(header):
        return {
            "InvoiceResponse": {
                "Header": header,
                "Error": {"ErrorCode": "S002", "ErrorMessage": "JSON schema mismatch"},
            }
        }

    with _signed_client(p12_data_and_key, respond) as client:
        with pytest.raises(FURSSchemaError, match="JSON schema mismatch"):
            client.submit_invoice(_make_invoice())


def test_submit_business_premise_returns_decoded_envelope(p12_data_and_key):
    sent = {}
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseResponse": {"Header": h}}, sent=sent
    ) as client:
        decoded = client.submit_business_premise(_make_premise())
    assert decoded["BusinessPremiseResponse"]["Header"]["MessageID"] == (
        sent["BusinessPremiseRequest"]["Header"]["MessageID"]
    )


@pytest.mark.parametrize(
    "respond",
    [
        lambda h: {"WrongResponse": {"Header": h}},
        lambda h: {"BusinessPremiseResponse": {"Header": h}, "Other": {}},
        lambda h: {"BusinessPremiseResponse": {"Header": h, "UniqueInvoiceID": EOR_1}},
        lambda h: {"BusinessPremiseResponse": {}},
        lambda h: {"BusinessPremiseResponse": {"Header": None}},
        lambda h: {"BusinessPremiseResponse": {"Header": {**h, "Other": 1}}},
        lambda h: {"BusinessPremiseResponse": {"Header": {"DateTime": h["DateTime"]}}},
        lambda h: {"BusinessPremiseResponse": {"Header": {**h, "MessageID": None}}},
        lambda h: {"BusinessPremiseResponse": {"Header": {**h, "DateTime": "2026-02-30T00:00:00"}}},
    ],
)
def test_submit_business_premise_rejects_bad_envelopes(p12_data_and_key, respond):
    with _signed_client(p12_data_and_key, respond) as client:
        with pytest.raises(FURSConnectionError) as exc:
            client.submit_business_premise(_make_premise())
    assert exc.value.code == "INVALID_RESPONSE"


def test_close_business_premise_rejects_unrelated_signed_reply(p12_data_and_key):
    def respond(header):
        header["MessageID"] = str(UUID(int=UUID(header["MessageID"]).int ^ 1))
        return {"BusinessPremiseResponse": {"Header": header}}

    with _signed_client(p12_data_and_key, respond) as client:
        with pytest.raises(FURSConnectionError, match="MessageID") as exc:
            client.close_business_premise(_make_premise())
    assert exc.value.code == "INVALID_RESPONSE"


def test_empty_error_is_not_a_premise_registration(p12_data_and_key):
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseResponse": {"Header": h, "Error": {}}}
    ) as client:
        with pytest.raises(FURSServerError) as exc:
            client.submit_business_premise(_make_premise())
    assert exc.value.code == "UNKNOWN"


@pytest.mark.parametrize(
    "error", [None, [], "S002", {"ErrorCode": 2}, {"ErrorMessage": None}, {"Other": "S100"}]
)
def test_malformed_error_is_not_a_success(p12_data_and_key, error):
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseResponse": {"Header": h, "Error": error}}
    ) as client:
        with pytest.raises(FURSConnectionError) as exc:
            client.submit_business_premise(_make_premise())
    assert exc.value.code == "INVALID_RESPONSE"


# Batch submissions


def _submit_batch(p12_data_and_key, **fields):
    def respond(header):
        return {"InvoiceListResponse": {"Header": header, **fields}}

    with _signed_client(p12_data_and_key, respond) as client:
        return client.submit_invoice_batch([_make_invoice(), _make_invoice("12", protected_id=ZOI_2)])


def _submit_records(p12_data_and_key, *records):
    return _submit_batch(p12_data_and_key, InvoiceListReply={"RecordReply": records})


def test_submit_invoice_batch_matches_out_of_order_records(p12_data_and_key):
    assert _submit_records(p12_data_and_key, RECORD_2, RECORD_1) == {1: RESULT_1, 2: RESULT_2}


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"InvoiceListReply": None},
        {"InvoiceListReply": []},
        {"InvoiceListReply": {}},
        {"InvoiceListReply": {"RecordReply": None}},
        {"InvoiceListReply": {"RecordReply": RECORD_1}},
    ],
)
def test_submit_invoice_batch_requires_reply_array(p12_data_and_key, fields):
    with pytest.raises(FURSConnectionError, match="InvoiceListReply") as exc:
        _submit_batch(p12_data_and_key, **fields)
    assert exc.value.code == "INVALID_RESPONSE"


def test_batch_wide_error_takes_precedence_over_record_processing(p12_data_and_key):
    with pytest.raises(FURSSchemaError):
        _submit_batch(p12_data_and_key, Error={"ErrorCode": "S002"})


def test_empty_batch_reply_reports_all_sent_records_missing(p12_data_and_key):
    with pytest.raises(FURSBatchError) as exc:
        _submit_records(p12_data_and_key)
    assert set(exc.value.record_errors) == {1, 2}
    assert exc.value.successes == {}


@pytest.mark.parametrize(
    "other_records",
    [
        (),  # Record 2 never received a reply.
        ({"RecordNumber": 2, "ProtectedID": ZOI_2},),
        ({**RECORD_2, "UniqueInvoiceID": None},),
        ({**RECORD_2, "UniqueInvoiceID": "bad-eor"},),
        ({"RecordNumber": 2, "UniqueInvoiceID": EOR_2},),
        ({**RECORD_2, "ProtectedID": ZOI_1},),
        ({**RECORD_2, "Other": True},),
        (RECORD_2, RECORD_2),
        (RECORD_2, {"RecordNumber": 2, "Error": {"ErrorCode": "S002"}}),
        ({"RecordNumber": 2, "Error": {}}, RECORD_2),
        ({**RECORD_2, "Error": {}},),
        ({**RECORD_2, "Error": None},),
    ],
)
def test_bad_record_preserves_only_unambiguous_successes(p12_data_and_key, other_records):
    with pytest.raises(FURSBatchError) as exc:
        _submit_records(p12_data_and_key, RECORD_1, *other_records)
    assert set(exc.value.record_errors) == {2}
    assert exc.value.successes == {1: RESULT_1}
    assert exc.value.unmatched_replies == 0


@pytest.mark.parametrize(
    ("error", "error_class", "code"),
    [
        ({"ErrorCode": "S002", "ErrorMessage": "bad record"}, FURSSchemaError, "S002"),
        ({}, FURSServerError, "UNKNOWN"),
    ],
)
def test_per_record_error_extension(p12_data_and_key, error, error_class, code):
    """Defensive compatibility: only batch-wide Error is in the official schema."""
    with pytest.raises(FURSBatchError) as exc:
        _submit_records(p12_data_and_key, RECORD_1, {"RecordNumber": 2, "Error": error})
    assert exc.value.successes == {1: RESULT_1}
    assert isinstance(exc.value.record_errors[2], error_class)
    assert exc.value.record_errors[2].code == code


def test_extra_unmatched_records_never_report_success(p12_data_and_key):
    extras = [None, [], {}, *({**RECORD_1, "RecordNumber": n} for n in (0, 3, True, 1.0, "1", []))]
    with pytest.raises(FURSBatchError) as exc:
        _submit_records(p12_data_and_key, RECORD_1, *extras, RECORD_2)
    assert exc.value.unmatched_replies == len(extras)
    assert exc.value.record_errors == {}
    assert exc.value.successes == {1: RESULT_1, 2: RESULT_2}


def test_out_of_range_number_does_not_replace_missing_reply(p12_data_and_key):
    with pytest.raises(FURSBatchError) as exc:
        _submit_records(p12_data_and_key, RECORD_1, {**RECORD_2, "RecordNumber": 3})
    assert exc.value.unmatched_replies == 1
    assert set(exc.value.record_errors) == {2}
    assert exc.value.successes == {1: RESULT_1}


def test_submit_invoice_batch_rejects_single_invoice(p12_data_and_key):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("should not have been called")

    with _client_with_handler(p12_data_and_key, handler) as client:
        with pytest.raises(FURSValidationError):
            client.submit_invoice_batch([_make_invoice()])


def test_submit_business_premise_batch_returns_header(p12_data_and_key):
    sent = {}
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseListResponse": {"Header": h}}, sent=sent
    ) as client:
        header = client.submit_business_premise_batch([_make_premise(), _make_premise("BP2")])
    assert header == {
        "MessageID": sent["BusinessPremiseListRequest"]["Header"]["MessageID"],
        "DateTime": "2026-04-25T10:00:00",
    }


def test_submit_business_premise_batch_raises_on_unexpected_shape(p12_data_and_key):
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseResponse": {"Header": h}}
    ) as client:
        with pytest.raises(FURSConnectionError, match="BusinessPremiseListResponse") as exc:
            client.submit_business_premise_batch([_make_premise(), _make_premise("BP2")])
    assert exc.value.code == "INVALID_RESPONSE"


# Convenience helpers, lifecycle and unsigned echo


@pytest.mark.parametrize("already_set", [False, True])
def test_submit_invoice_subsequent_sets_flag_without_mutation(p12_data_and_key, already_set):
    sent = {}
    invoice = _make_invoice()
    if already_set:
        invoice = invoice.model_copy(update={"subsequent_submit": True})
    original = invoice.subsequent_submit
    with _signed_client(
        p12_data_and_key,
        lambda h: {"InvoiceResponse": {"Header": h, "UniqueInvoiceID": EOR_1}},
        sent=sent,
    ) as client:
        assert client.submit_invoice_subsequent(invoice) == EOR_1
    assert invoice.subsequent_submit is original
    assert sent["InvoiceRequest"]["Invoice"]["SubsequentSubmit"] is True


@pytest.mark.parametrize("already_closed", [False, True])
def test_close_business_premise_sets_closing_tag_without_mutation(p12_data_and_key, already_closed):
    sent = {}
    bp = _make_premise()
    if already_closed:
        bp = bp.model_copy(update={"closing_tag": "Z"})
    original = bp.closing_tag
    with _signed_client(
        p12_data_and_key, lambda h: {"BusinessPremiseResponse": {"Header": h}}, sent=sent
    ) as client:
        client.close_business_premise(bp)
    assert bp.closing_tag == original
    assert sent["BusinessPremiseRequest"]["BusinessPremise"]["ClosingTag"] == "Z"


def test_calculate_zoi_uses_client_private_key(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with FURSClient(p12_data=p12_data, p12_password=P12_PASSWORD, production=False) as client:
        zoi = client.calculate_zoi(
            tax_number=10039856,
            issued_date=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc),
            invoice_number="11",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=Decimal("19.15"),
        )
        assert len(zoi) == 32


def test_client_context_manager_closes(p12_data_and_key):
    p12_data, _ = p12_data_and_key
    with FURSClient(p12_data=p12_data, p12_password=P12_PASSWORD, production=False) as client:
        assert not client._connector._client.is_closed
    assert client._connector._client.is_closed


def test_echo_round_trip(p12_data_and_key):
    """Echo must be plain JSON (not JWS)."""
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/v1/cash_registers/echo")
        assert json.loads(request.content) == {"EchoRequest": "ping"}
        return httpx.Response(200, json={"EchoResponse": "ping"})

    with _client_with_handler(p12_data_and_key, handler) as client:
        assert client.echo("ping") == "ping"


def test_echo_default_message(p12_data_and_key):
    def handler(request: httpx.Request) -> httpx.Response:
        assert json.loads(request.content) == {"EchoRequest": "furs"}
        return httpx.Response(200, json={"EchoResponse": "furs"})

    with _client_with_handler(p12_data_and_key, handler) as client:
        assert client.echo() == "furs"
