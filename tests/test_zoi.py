"""ZOI calculation + printable QR payload tests.

Covers:
  * Determinism (PKCS#1 v1.5 deterministic signing → same input → same ZOI)
  * Input validation (tax number, identifier patterns, amount precision)
  * Naive datetime rejection
  * Printable timestamp uses Europe/Ljubljana wall time
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from decimal import Decimal

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from furs_fiscal import FURSValidationError, calculate_zoi, prepare_printable
from furs_fiscal.models import LJUBLJANA


def test_zoi_is_deterministic(rsa_key):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    args = dict(
        private_key=rsa_key,
        tax_number=10039856,
        issued_date=issued,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
        invoice_amount=Decimal("19.15"),
    )
    a = calculate_zoi(**args)
    b = calculate_zoi(**args)
    assert a == b
    assert len(a) == 32
    assert all(c in "0123456789abcdef" for c in a)


def test_zoi_changes_when_amount_changes(rsa_key):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    base = dict(
        private_key=rsa_key,
        tax_number=10039856,
        issued_date=issued,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
    )
    a = calculate_zoi(**base, invoice_amount=Decimal("19.15"))
    b = calculate_zoi(**base, invoice_amount=Decimal("19.16"))
    assert a != b


def test_zoi_changes_when_tz_offset_changes(rsa_key):
    """Same wall-clock instant in Ljubljana, different source timezone — ZOI must
    be the same because the canonical form is Europe/Ljubljana wall time."""
    utc = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    lj = datetime(2026, 4, 25, 10, 0, 0, tzinfo=LJUBLJANA)  # same instant
    args = dict(
        private_key=rsa_key,
        tax_number=10039856,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
        invoice_amount=Decimal("19.15"),
    )
    a = calculate_zoi(**args, issued_date=utc)
    b = calculate_zoi(**args, issued_date=lj)
    assert a == b


@pytest.mark.parametrize(
    "field", ["invoice_number", "business_premise_id", "electronic_device_id"]
)
def test_zoi_rejects_trailing_newline(rsa_key, field):
    """The newline would be signed into a ZOI the Invoice model can't match."""
    args = dict(
        private_key=rsa_key,
        tax_number=10039856,
        issued_date=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc),
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
        invoice_amount=Decimal("19.15"),
    )
    args[field] += "\n"
    with pytest.raises(FURSValidationError, match=field):
        calculate_zoi(**args)


def test_zoi_rejects_naive_datetime(rsa_key):
    naive = datetime(2026, 4, 25, 8, 0, 0)
    with pytest.raises(FURSValidationError, match="timezone-aware"):
        calculate_zoi(
            private_key=rsa_key,
            tax_number=10039856,
            issued_date=naive,
            invoice_number="11",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=Decimal("19.15"),
        )


def test_zoi_rejects_invoice_amount_with_3_decimals(rsa_key):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(FURSValidationError, match="at most 2 decimal places"):
        calculate_zoi(
            private_key=rsa_key,
            tax_number=10039856,
            issued_date=issued,
            invoice_number="11",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=Decimal("19.155"),
        )


def test_zoi_rejects_invalid_invoice_number_with_leading_zero(rsa_key):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(FURSValidationError, match="invoice_number"):
        calculate_zoi(
            private_key=rsa_key,
            tax_number=10039856,
            issued_date=issued,
            invoice_number="011",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=Decimal("19.15"),
        )


def test_zoi_rejects_out_of_range_tax_number(rsa_key):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(FURSValidationError, match="8-digit"):
        calculate_zoi(
            private_key=rsa_key,
            tax_number=999,
            issued_date=issued,
            invoice_number="11",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=Decimal("19.15"),
        )


def test_zoi_uses_two_decimal_amount_in_signed_string(rsa_key):
    """Decimal('66.7') must produce the same ZOI as Decimal('66.70'), because
    both are quantized to 66.70 before signing per the spec."""
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    base = dict(
        private_key=rsa_key,
        tax_number=10039856,
        issued_date=issued,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
    )
    a = calculate_zoi(**base, invoice_amount=Decimal("66.7"))
    b = calculate_zoi(**base, invoice_amount=Decimal("66.70"))
    assert a == b


@pytest.mark.parametrize("amount", ["99999999999999.99", "-99999999999999.99", "66.70"])
def test_zoi_signs_exact_amount_and_ljubljana_time(rsa_key, amount):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    zoi = calculate_zoi(
        private_key=rsa_key,
        tax_number=10039856,
        issued_date=issued,
        invoice_number="11",
        business_premise_id="BP1",
        electronic_device_id="B1",
        invoice_amount=Decimal(amount),
    )
    content = f"1003985625.04.2026 10:00:0011BP1B1{amount}".encode()
    signature = rsa_key.sign(content, padding.PKCS1v15(), hashes.SHA256())
    assert zoi == hashlib.md5(signature).hexdigest()


@pytest.mark.parametrize("amount", [1.01, Decimal("NaN"), "100000000000000", "not-a-number"])
def test_invalid_zoi_amount_raises_local_validation_error(rsa_key, amount):
    with pytest.raises(FURSValidationError):
        calculate_zoi(
            private_key=rsa_key,
            tax_number=10039856,
            issued_date=datetime(2026, 4, 25, 8, 0, tzinfo=timezone.utc),
            invoice_number="11",
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_amount=amount,
        )


# ---------------------------------------------------------------------------
# prepare_printable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("zoi", "record"),
    [
        (
            "a7e5f55e1dbb48b799268e1a6d8618a3",
            "223175087923687075112234402528973166755123456781508151013321",
        ),
        (
            "3024e56bf1ddd2e7eeb5715c6859a913",
            "063994519708649896901260100447252359443123456781508151013320",
        ),
    ],
)
def test_prepare_printable_section_11_examples(zoi, record):
    issued = datetime(2015, 8, 15, 10, 13, 32, tzinfo=LJUBLJANA)
    assert prepare_printable(tax_number=12345678, zoi=zoi, issued_date=issued) == record


def test_prepare_printable_naive_datetime_rejected():
    zoi = "34905bcff14b381039af2e9d7eee54bb"
    naive = datetime(2026, 4, 25, 8, 0, 0)
    with pytest.raises(FURSValidationError, match="timezone-aware"):
        prepare_printable(tax_number=10039856, zoi=zoi, issued_date=naive)


def test_prepare_printable_uses_ljubljana_wall_time():
    zoi = "34905bcff14b381039af2e9d7eee54bb"
    # 08:00 UTC on 25 April → 10:00 CEST.
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    out = prepare_printable(tax_number=10039856, zoi=zoi, issued_date=issued)
    # The 12 digits before the control digit are YYMMDDHHMMSS in Ljubljana.
    assert out[-13:-1] == "260425100000"


@pytest.mark.parametrize("zoi", ["not-hex", "0" * 32 + "\n", None])
def test_prepare_printable_rejects_non_hex_zoi(zoi):
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(FURSValidationError, match="hexadecimal"):
        prepare_printable(tax_number=10039856, zoi=zoi, issued_date=issued)


def test_prepare_printable_rejects_non_integer_tax_number():
    issued = datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(FURSValidationError, match="8-digit"):
        prepare_printable(tax_number="12345678", zoi="0" * 32, issued_date=issued)
