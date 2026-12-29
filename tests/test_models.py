"""Pydantic model validation tests."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, localcontext

import pytest
import simplejson
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from furs_fiscal import (
    Address,
    BPIdentifier,
    BusinessPremise,
    FlatRateCompensation,
    FURSValidationError,
    Geolocation,
    Header,
    Invoice,
    InvoiceIdentifier,
    PropertyID,
    RealEstateBP,
    ReferenceInvoice,
    ReferenceSalesBook,
    SalesBookIdentifier,
    SalesBookInvoice,
    SoftwareSupplier,
    TaxesPerSeller,
    VATAmount,
    VendingMachine,
    wrap_business_premise,
    wrap_business_premise_batch,
    wrap_invoice,
    wrap_invoice_batch,
    wrap_sales_book_invoice,
)
from furs_fiscal.models import LJUBLJANA


# ---------------------------------------------------------------------------
# Amount / TaxRate validation
# ---------------------------------------------------------------------------


def _make_minimal_invoice(**overrides) -> Invoice:
    base = dict(
        tax_number=10039856,
        issue_date_time=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc),
        numbering_structure="B",
        invoice_identifier=InvoiceIdentifier(
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_number="11",
        ),
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        taxes_per_seller=[TaxesPerSeller(nontaxable_amount=Decimal("0.00"))],
        protected_id="34905bcff14b381039af2e9d7eee54bb",
    )
    if "foreign_operator" not in overrides:
        base["operator_tax_number"] = 12345678
    base.update(overrides)
    return Invoice(**base)


def _make_book_invoice(**overrides) -> SalesBookInvoice:
    base = dict(
        tax_number=10039856,
        issue_date=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc),
        sales_book_identifier=SalesBookIdentifier(
            invoice_number="DB-12", set_number="03", serial_number="5001-0001018"
        ),
        business_premise_id="BP1",
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        taxes_per_seller=[TaxesPerSeller(nontaxable_amount=Decimal("19.15"))],
    )
    base.update(overrides)
    return SalesBookInvoice(**base)


def _make_premise() -> BusinessPremise:
    return BusinessPremise(
        tax_number=10039856,
        business_premise_id="BP1",
        bp_identifier=BPIdentifier(premise_type="A"),
        validity_date=date(2026, 4, 25),
        software_supplier=[SoftwareSupplier(tax_number=24564444)],
    )


@pytest.mark.parametrize("huge", ["1E30", "-1E30"])
def test_numbers_beyond_decimal_precision_are_validation_errors(huge):
    """quantize() raises decimal.InvalidOperation for these, which pydantic
    would let through as a raw exception."""
    with pytest.raises(FURSValidationError, match="outside FURS schema range"):
        _make_minimal_invoice(invoice_amount=huge)
    with pytest.raises(FURSValidationError, match="outside FURS schema range"):
        VATAmount(tax_rate=huge, taxable_amount=1, tax_amount=1)
    with pytest.raises(FURSValidationError, match="geolocation outside"):
        Geolocation(latitude=huge, longitude=1)


class TestAmountValidation:
    def test_decimal_amount_accepted(self):
        inv = _make_minimal_invoice(invoice_amount=Decimal("66.71"))
        assert inv.invoice_amount == Decimal("66.71")

    def test_int_amount_accepted(self):
        inv = _make_minimal_invoice(invoice_amount=20)
        assert inv.invoice_amount == Decimal("20.00")

    def test_str_amount_accepted(self):
        inv = _make_minimal_invoice(invoice_amount="66.71")
        assert inv.invoice_amount == Decimal("66.71")

    def test_float_amount_rejected(self):
        # Float is the headline footgun: silent IEEE-754 conversion. Reject hard.
        with pytest.raises(FURSValidationError, match="float is rejected"):
            _make_minimal_invoice(invoice_amount=66.71)

    def test_three_decimal_places_rejected(self):
        with pytest.raises(FURSValidationError, match="at most 2 decimal places"):
            _make_minimal_invoice(invoice_amount=Decimal("66.715"))

    @pytest.mark.parametrize("sign", ["", "-"])
    @pytest.mark.parametrize(
        ("value", "wire_type"),
        [
            ("70368744177663.99", float),
            ("70368744177664.00", Decimal),  # binary64 spacing exceeds one cent
            ("70368744177664.01", Decimal),
            ("99999999999999.99", Decimal),
        ],
    )
    @pytest.mark.parametrize(
        ("make", "wrap", "key"),
        [
            (_make_minimal_invoice, wrap_invoice, "Invoice"),
            (_make_book_invoice, wrap_sales_book_invoice, "SalesBookInvoice"),
        ],
    )
    def test_cent_precision_on_wire(self, make, wrap, key, value, sign, wire_type):
        amount = Decimal(sign + value)
        with localcontext() as context:
            context.prec = 10
            inv = make(
                invoice_amount=amount,
                payment_amount=amount,
                taxes_per_seller=[TaxesPerSeller(nontaxable_amount=amount)],
            )
            wire = wrap(inv)["InvoiceRequest"][key]
        assert isinstance(wire["InvoiceAmount"], wire_type)
        decoded = json.loads(simplejson.dumps(wire, use_decimal=True), parse_float=Decimal)
        assert decoded["InvoiceAmount"] == decoded["PaymentAmount"] == amount
        assert decoded["TaxesPerSeller"][0]["NontaxableAmount"] == amount

    def test_realistic_high_value_accepted(self):
        inv = _make_minimal_invoice(invoice_amount=Decimal("1234567890123.45"))
        assert inv.invoice_amount == Decimal("1234567890123.45")

    @pytest.mark.parametrize("value", ["-100000000000000.00", "100000000000000.00"])
    def test_amount_at_schema_limit_rejected(self, value):
        with pytest.raises(FURSValidationError, match="outside FURS schema range"):
            _make_minimal_invoice(invoice_amount=Decimal(value))

    def test_zero_amount_accepted_and_serialized_as_float(self):
        inv = _make_minimal_invoice(payment_amount=Decimal("0.00"))
        wire = wrap_invoice(inv)
        assert wire["InvoiceRequest"]["Invoice"]["PaymentAmount"] == 0.0

    def test_serialized_value_is_float_for_two_decimal_amounts(self):
        inv = _make_minimal_invoice(invoice_amount=Decimal("66.71"))
        wire = wrap_invoice(inv)
        assert wire["InvoiceRequest"]["Invoice"]["InvoiceAmount"] == 66.71

    @given(st.decimals(min_value=Decimal("-999999999.99"), max_value=Decimal("999999999.99"), places=2, allow_nan=False))
    @settings(max_examples=50)
    def test_property_amounts_round_trip_within_safe_range(self, amount: Decimal):
        # Skip values pydantic's Decimal coercion would mangle (e.g. signed zero).
        if not amount.is_finite():
            return
        inv = _make_minimal_invoice(invoice_amount=amount, payment_amount=amount)
        wire = wrap_invoice(inv)
        assert wire["InvoiceRequest"]["Invoice"]["InvoiceAmount"] == float(amount)


class TestTaxRate:
    def test_tax_rate_at_inclusive_boundary_accepted(self):
        TaxesPerSeller(
            vat=[
                VATAmount(
                    tax_rate=Decimal("99999"),
                    taxable_amount=Decimal("1.00"),
                    tax_amount=Decimal("0.10"),
                )
            ]
        )

    def test_tax_rate_just_above_boundary_rejected(self):
        with pytest.raises(FURSValidationError):
            VATAmount(
                tax_rate=Decimal("99999.01"),
                taxable_amount=Decimal("1.00"),
                tax_amount=Decimal("0.10"),
            )


# ---------------------------------------------------------------------------
# Datetime / date validation
# ---------------------------------------------------------------------------


class TestDateTimes:
    def test_naive_datetime_rejected_for_invoice(self):
        with pytest.raises(FURSValidationError, match="timezone-aware"):
            _make_minimal_invoice(issue_date_time=datetime(2026, 4, 25, 10, 0, 0))

    def test_aware_datetime_converted_to_ljubljana_in_payload(self):
        # 08:00 UTC on 25 April is 10:00 CEST.
        inv = _make_minimal_invoice(
            issue_date_time=datetime(2026, 4, 25, 8, 0, 0, tzinfo=timezone.utc)
        )
        wire = wrap_invoice(inv)
        assert wire["InvoiceRequest"]["Invoice"]["IssueDateTime"] == "2026-04-25T10:00:00"

    def test_already_ljubljana_aware_datetime_round_trips(self):
        dt = datetime(2026, 4, 25, 10, 0, 0, tzinfo=LJUBLJANA)
        inv = _make_minimal_invoice(issue_date_time=dt)
        wire = wrap_invoice(inv)
        assert wire["InvoiceRequest"]["Invoice"]["IssueDateTime"] == "2026-04-25T10:00:00"

    def test_validity_date_serialised_as_date_only(self):
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="BP1",
            bp_identifier=BPIdentifier(premise_type="A"),
            validity_date=date(2026, 4, 25),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        wire = wrap_business_premise(bp)
        assert wire["BusinessPremiseRequest"]["BusinessPremise"]["ValidityDate"] == "2026-04-25"

    def test_validity_date_from_aware_datetime_drops_time_in_ljubljana(self):
        # 23:30 UTC on 24 April is 01:30 CEST on 25 April. Date should be 25.
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="BP1",
            bp_identifier=BPIdentifier(premise_type="A"),
            validity_date=datetime(2026, 4, 24, 23, 30, 0, tzinfo=timezone.utc),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        wire = wrap_business_premise(bp)
        assert wire["BusinessPremiseRequest"]["BusinessPremise"]["ValidityDate"] == "2026-04-25"


# ---------------------------------------------------------------------------
# Identifiers, tax number, ZOI
# ---------------------------------------------------------------------------


class TestIdentifierConstraints:
    def test_invoice_number_with_leading_zero_rejected(self):
        with pytest.raises(FURSValidationError):
            InvoiceIdentifier(
                business_premise_id="BP1",
                electronic_device_id="B1",
                invoice_number="011",
            )

    def test_business_premise_id_non_alphanumeric_rejected(self):
        with pytest.raises(FURSValidationError):
            InvoiceIdentifier(
                business_premise_id="BP-1",
                electronic_device_id="B1",
                invoice_number="11",
            )

    @pytest.mark.parametrize("tn", [9999999, 100000000, -1, "abc"])
    def test_tax_number_out_of_range(self, tn):
        with pytest.raises(FURSValidationError):
            _make_minimal_invoice(tax_number=tn)

    def test_protected_id_must_be_32_hex_chars(self):
        with pytest.raises(FURSValidationError):
            _make_minimal_invoice(protected_id="not-hex")

    def test_only_sales_book_numbers_may_have_leading_zeros(self):
        """R_3.4.3 forbids them for electronic devices, R_4.3 does not."""
        book = SalesBookIdentifier(
            invoice_number="0612", set_number="03", serial_number="5001-0001018"
        )
        assert book.to_wire()["InvoiceNumber"] == "0612"
        with pytest.raises(FURSValidationError):
            InvoiceIdentifier(
                business_premise_id="BP1", electronic_device_id="B1", invoice_number="0612"
            )

    @pytest.mark.parametrize("number", ["DB-12", "06-12", "0612\n", "č", "x" * 20])
    def test_sales_book_number_is_text(self, number):
        book = SalesBookIdentifier(
            invoice_number=number, set_number="03", serial_number="5001-0001018"
        )
        assert book.to_wire()["InvoiceNumber"] == number
        with pytest.raises(FURSValidationError):
            InvoiceIdentifier(
                business_premise_id="BP1", electronic_device_id="B1", invoice_number=number
            )

    @pytest.mark.parametrize("number", ["", "0" * 21])
    def test_sales_book_number_length(self, number):
        with pytest.raises(FURSValidationError):
            SalesBookIdentifier(
                invoice_number=number, set_number="03", serial_number="5001-0001018"
            )

    def test_set_number_must_be_exactly_2_chars(self):
        with pytest.raises(FURSValidationError):
            SalesBookIdentifier(invoice_number="11", set_number="3", serial_number="0001-0001012")

    def test_serial_number_must_be_exactly_12_chars(self):
        with pytest.raises(FURSValidationError):
            SalesBookIdentifier(invoice_number="11", set_number="03", serial_number="too-short")


# ---------------------------------------------------------------------------
# TaxesPerSeller composition rules
# ---------------------------------------------------------------------------


class TestTaxesPerSeller:
    def test_empty_taxes_per_seller_rejected(self):
        with pytest.raises(FURSValidationError, match="at least one tax field"):
            TaxesPerSeller()

    def test_only_seller_tax_number_is_not_enough(self):
        with pytest.raises(FURSValidationError, match="at least one tax field"):
            TaxesPerSeller(seller_tax_number=10039856)

    def test_flat_rate_compensation_supported(self):
        tps = TaxesPerSeller(
            flat_rate_compensation=[
                FlatRateCompensation(
                    flat_rate_rate=Decimal("8"),
                    flat_rate_taxable_amount=Decimal("100.00"),
                    flat_rate_amount=Decimal("8.00"),
                )
            ]
        )
        assert tps.flat_rate_compensation[0].flat_rate_rate == Decimal("8")

    def test_zero_amount_in_tax_breakdown_preserved(self):
        tps = TaxesPerSeller(nontaxable_amount=Decimal("0.00"))
        wire = tps.to_wire()
        assert wire == {"NontaxableAmount": 0.0}


# ---------------------------------------------------------------------------
# Operator mutual exclusion
# ---------------------------------------------------------------------------


class TestOperatorRules:
    def test_operator_tax_number_and_foreign_operator_mutually_exclusive(self):
        with pytest.raises(FURSValidationError, match="mutually exclusive"):
            _make_minimal_invoice(operator_tax_number=12345678, foreign_operator=True)

    def test_only_operator_tax_number_ok(self):
        inv = _make_minimal_invoice(operator_tax_number=12345678)
        assert inv.operator_tax_number == 12345678

    def test_only_foreign_operator_ok(self):
        inv = _make_minimal_invoice(foreign_operator=True)
        assert inv.foreign_operator is True

    @pytest.mark.parametrize("foreign_operator", [None, False])
    def test_missing_operator_is_rejected(self, foreign_operator):
        with pytest.raises(FURSValidationError, match="R_3.10 / R_3.11"):
            _make_minimal_invoice(foreign_operator=foreign_operator)

    def test_local_operator_can_explicitly_set_foreign_false(self):
        invoice = _make_minimal_invoice(operator_tax_number=12345678, foreign_operator=False)
        assert wrap_invoice(invoice)["InvoiceRequest"]["Invoice"]["ForeignOperator"] is False


# ---------------------------------------------------------------------------
# Sales-book invoice (no operator field, date-only IssueDate)
# ---------------------------------------------------------------------------


class TestSalesBookInvoice:
    def test_basic_payload_has_date_only_issue_date(self):
        inv = _make_book_invoice()
        sbi = wrap_sales_book_invoice(inv)["InvoiceRequest"]["SalesBookInvoice"]
        assert sbi["IssueDate"] == "2026-04-25"
        assert sbi["SalesBookIdentifier"]["InvoiceNumber"] == "DB-12"
        assert "OperatorTaxNumber" not in sbi

    def test_operator_tax_number_field_does_not_exist(self):
        with pytest.raises(FURSValidationError, match="operator_tax_number"):
            _make_book_invoice(operator_tax_number=12345678)


class TestReferences:
    def test_same_electronic_identifier_and_wire_second_rejected(self):
        inv = _make_minimal_invoice()
        ref = ReferenceInvoice(
            reference_invoice_identifier=inv.invoice_identifier,
            reference_invoice_issue_date_time=datetime(
                2026, 4, 25, 8, 0, 0, 999999, tzinfo=timezone.utc
            ),
        )
        with pytest.raises(FURSValidationError, match="cannot reference itself"):
            _make_minimal_invoice(reference_invoice=[ref])
        different_time = inv.issue_date_time - timedelta(seconds=1)
        prior = ref.model_copy(update={"reference_invoice_issue_date_time": different_time})
        corrected = _make_minimal_invoice(reference_invoice=[prior])
        wire = wrap_invoice(corrected)["InvoiceRequest"]["Invoice"]
        assert wire["ReferenceInvoice"][0]["ReferenceInvoiceIssueDateTime"] == (
            "2026-04-25T09:59:59"
        )
        corrected.reference_invoice.append(ref)
        with pytest.raises(FURSValidationError, match="cannot reference itself"):
            wrap_invoice(corrected)

    def test_book_references_on_both_invoice_types(self):
        ref = ReferenceSalesBook(
            reference_sales_book_identifier=_make_book_invoice().sales_book_identifier,
            reference_sales_book_issue_date=datetime(2026, 4, 24, 23, 0, tzinfo=timezone.utc),
        )
        with pytest.raises(FURSValidationError, match="cannot reference itself"):
            _make_book_invoice(reference_sales_book=[ref])
        inv = _make_minimal_invoice(reference_sales_book=[ref])
        book = _make_book_invoice(issue_date=date(2026, 4, 26), reference_sales_book=[ref])
        for payload in [
            wrap_invoice(inv)["InvoiceRequest"]["Invoice"],
            wrap_sales_book_invoice(book)["InvoiceRequest"]["SalesBookInvoice"],
        ]:
            original = payload["ReferenceSalesBook"][0]
            assert original["ReferenceSalesBookIdentifier"]["InvoiceNumber"] == "DB-12"
            assert original["ReferenceSalesBookIssueDate"] == "2026-04-25"

    def test_different_identifiers_on_the_same_date_are_not_self_references(self):
        inv = _make_minimal_invoice()
        inv.reference_invoice = [
            ReferenceInvoice(
                reference_invoice_identifier=inv.invoice_identifier.model_copy(
                    update={"electronic_device_id": "B2"}
                ),
                reference_invoice_issue_date_time=inv.issue_date_time,
            )
        ]
        book = _make_book_invoice()
        book.reference_sales_book = [
            ReferenceSalesBook(
                reference_sales_book_identifier=book.sales_book_identifier.model_copy(
                    update={"set_number": "04"}
                ),
                reference_sales_book_issue_date=book.issue_date,
            )
        ]
        assert inv.to_wire()["ReferenceInvoice"][0]["ReferenceInvoiceIdentifier"][
            "ElectronicDeviceID"
        ] == "B2"
        assert book.to_wire()["ReferenceSalesBook"][0]["ReferenceSalesBookIdentifier"][
            "SetNumber"
        ] == "04"


# ---------------------------------------------------------------------------
# Business premise variants
# ---------------------------------------------------------------------------


class TestBusinessPremise:
    @pytest.mark.parametrize("kind", [RealEstateBP, VendingMachine])
    def test_city_limited_to_40_characters(self, kind):
        address = dict(
            street="Tržaška cesta", house_number="24", community="Ljubljana",
            city="Š" * 40, postal_code="1000",
        )
        if kind is VendingMachine:
            fields = {"vending_premise_type": "E"}
        else:
            fields = {"property_id": PropertyID(
                cadastral_number=365, building_number=12, building_section_number=3,
            )}
        assert kind(address=address, **fields).to_wire()["Address"]["City"] == "Š" * 40
        address["city"] += "a"
        with pytest.raises(FURSValidationError, match="city"):
            kind(address=address, **fields)

    @pytest.mark.parametrize("field", ["street", "house_number", "community", "city", "postal_code"])
    def test_vending_address_requires_all_schema_fields(self, field):
        address = dict(
            street="Tržaška cesta", house_number="24", community="Ljubljana",
            city="Ljubljana", postal_code="1000",
        )
        del address[field]
        with pytest.raises(FURSValidationError):
            VendingMachine(vending_premise_type="E", address=address)

    def test_immovable_with_address_and_property(self):
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="BP1",
            bp_identifier=BPIdentifier(
                real_estate_bp=RealEstateBP(
                    property_id=PropertyID(
                        cadastral_number=365,
                        building_number=12,
                        building_section_number=3,
                    ),
                    address=Address(
                        street="Tržaška cesta",
                        house_number="24",
                        community="Ljubljana",
                        city="Ljubljana",
                        postal_code="1000",
                    ),
                )
            ),
            validity_date=date(2026, 4, 25),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        wire = wrap_business_premise(bp)
        prop = wire["BusinessPremiseRequest"]["BusinessPremise"]["BPIdentifier"][
            "RealEstateBP"
        ]["PropertyID"]
        assert prop == {
            "CadastralNumber": 365,
            "BuildingNumber": 12,
            "BuildingSectionNumber": 3,
        }

    def test_movable_premise_type(self):
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="BP2",
            bp_identifier=BPIdentifier(premise_type="A"),
            validity_date=date(2026, 4, 25),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        assert bp.bp_identifier.premise_type == "A"

    def test_vending_with_geolocation(self):
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="VM1",
            bp_identifier=BPIdentifier(
                vending_machine=VendingMachine(
                    vending_premise_type="E",
                    geolocation=Geolocation(
                        latitude=Decimal("46.056946"),
                        longitude=Decimal("14.505751"),
                    ),
                )
            ),
            validity_date=date(2026, 4, 25),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        wire = wrap_business_premise(bp)
        vm = wire["BusinessPremiseRequest"]["BusinessPremise"]["BPIdentifier"][
            "VendingMachine"
        ]
        assert vm["VPremiseType"] == "E"
        assert vm["Geolocation"] == {"Latitude": 46.056946, "Longitude": 14.505751}

    def test_vending_with_both_address_and_geolocation_rejected(self):
        with pytest.raises(FURSValidationError, match="exactly one"):
            VendingMachine(
                vending_premise_type="D",
                address=Address(
                    street="x",
                    house_number="1",
                    community="x",
                    city="x",
                    postal_code="1000",
                ),
                geolocation=Geolocation(
                    latitude=Decimal("46.0"), longitude=Decimal("14.5")
                ),
            )

    def test_bp_identifier_must_pick_exactly_one(self):
        with pytest.raises(FURSValidationError, match="exactly one"):
            BPIdentifier()  # nothing
        with pytest.raises(FURSValidationError, match="exactly one"):
            BPIdentifier(
                premise_type="A",
                vending_machine=VendingMachine(
                    vending_premise_type="D",
                    geolocation=Geolocation(
                        latitude=Decimal("46.0"), longitude=Decimal("14.5")
                    ),
                ),
            )

    def test_software_supplier_requires_tax_or_foreign(self):
        with pytest.raises(FURSValidationError, match="exactly one"):
            SoftwareSupplier()
        with pytest.raises(FURSValidationError, match="exactly one"):
            SoftwareSupplier(tax_number=24564444, name_foreign="dual")


class TestRevalidation:
    def test_details_preserved_on_public_constructors(self):
        data = {"vat": [{"tax_rate": "22", "taxable_amount": "bad", "tax_amount": 2}]}
        for construct in (
            lambda: TaxesPerSeller(**data),
            lambda: TaxesPerSeller.model_validate(data),
            lambda: TaxesPerSeller.model_validate_json(json.dumps(data)),
        ):
            with pytest.raises(FURSValidationError) as caught:
                construct()
            assert isinstance(caught.value.__cause__, ValidationError)
            assert caught.value.__cause__.errors()[0]["loc"] == ("vat", 0, "taxable_amount")

    def test_frozen_zoi_inputs_cannot_be_changed_in_place(self):
        inv = _make_minimal_invoice()
        with pytest.raises(FURSValidationError):
            inv.invoice_identifier.invoice_number = "12"
        with pytest.raises(FURSValidationError):
            inv.invoice_amount = Decimal("18.15")
        with pytest.raises(FURSValidationError):
            inv.protected_id = "0" * 32
        assert inv.to_wire()["InvoiceIdentifier"]["InvoiceNumber"] == "11"

    def test_invalid_assignments_leave_the_original_usable(self):
        inv = _make_minimal_invoice()
        with pytest.raises(FURSValidationError):
            inv.payment_amount = Decimal("1.234")
        with pytest.raises(FURSValidationError, match="mutually exclusive"):
            inv.foreign_operator = True
        assert "foreign_operator" not in inv.model_fields_set
        assert inv.foreign_operator is None
        assert inv.payment_amount == Decimal("19.15")
        inv.subsequent_submit = True
        assert inv.to_wire()["SubsequentSubmit"] is True

    @pytest.mark.parametrize(
        ("make", "wrap"),
        [(_make_minimal_invoice, wrap_invoice), (_make_book_invoice, wrap_sales_book_invoice)],
    )
    def test_mutated_lists_and_model_copy(self, make, wrap):
        invoice = make()
        invalid = invoice.model_copy(update={"invoice_amount": 1.00})
        with pytest.raises(FURSValidationError, match="float is rejected"):
            wrap(invalid)
        invoice.taxes_per_seller.clear()
        with pytest.raises(FURSValidationError, match="taxes_per_seller"):
            invoice.to_wire()
        with pytest.raises(FURSValidationError, match="taxes_per_seller"):
            wrap(invoice)

    def test_batch_revalidates_bypassed_nested_assignment(self):
        inv = _make_minimal_invoice()
        object.__setattr__(inv.invoice_identifier, "invoice_number", "0001")
        with pytest.raises(FURSValidationError, match="invoice_number"):
            wrap_invoice(inv)
        with pytest.raises(FURSValidationError) as caught:
            wrap_invoice_batch([_make_minimal_invoice(), inv])
        assert caught.value.__cause__.errors()[0]["loc"] == (
            "invoice_list", "record_info", 1, "invoice", "invoice_identifier", "invoice_number"
        )

    def test_tampered_vat_item_cannot_be_serialized(self):
        vat = VATAmount(tax_rate=22, taxable_amount=100, tax_amount=22)
        book = _make_book_invoice(taxes_per_seller=[TaxesPerSeller(vat=[vat])])
        book.taxes_per_seller[0].vat.append(vat.model_copy(update={"tax_amount": "0.001"}))
        with pytest.raises(FURSValidationError, match="tax_amount"):
            wrap_sales_book_invoice(book)

    def test_tampered_premise_cannot_be_serialized(self):
        bp = _make_premise()
        bp.software_supplier.append(SoftwareSupplier.model_construct(tax_number=1))
        with pytest.raises(FURSValidationError, match="tax_number"):
            wrap_business_premise(bp)
        with pytest.raises(FURSValidationError, match="tax_number"):
            wrap_business_premise_batch([_make_premise(), bp])


# ---------------------------------------------------------------------------
# Batch envelope wrappers
# ---------------------------------------------------------------------------


class TestBatch:
    @pytest.mark.parametrize("size", [0, 1, 501])
    def test_invalid_batch_sizes(self, size):
        with pytest.raises(FURSValidationError, match="2..500"):
            wrap_invoice_batch([_make_minimal_invoice()] * size)
        with pytest.raises(FURSValidationError, match="2..500"):
            wrap_business_premise_batch([_make_premise()] * size)

    def test_invoice_batch_record_numbering(self):
        envelope = wrap_invoice_batch([_make_minimal_invoice() for _ in range(3)])
        records = envelope["InvoiceListRequest"]["InvoiceList"]["RecordInfo"]
        assert [r["RecordNumber"] for r in records] == [1, 2, 3]

    def test_business_premise_batch_record_numbering(self):
        bp = BusinessPremise(
            tax_number=10039856,
            business_premise_id="BP1",
            bp_identifier=BPIdentifier(premise_type="A"),
            validity_date=date(2026, 4, 25),
            software_supplier=[SoftwareSupplier(tax_number=24564444)],
        )
        envelope = wrap_business_premise_batch([bp, bp])
        records = envelope["BusinessPremiseListRequest"]["BusinessPremiseList"][
            "RecordInfo"
        ]
        assert [r["RecordNumber"] for r in records] == [1, 2]


# ---------------------------------------------------------------------------
# Header default behaviour
# ---------------------------------------------------------------------------


class TestHeader:
    def test_default_message_id_is_uuid_format(self):
        h = Header()
        wire = h.to_wire()
        assert len(wire["MessageID"]) == 36

    def test_default_datetime_in_ljubljana_tz(self):
        h = Header()
        # Should not be naive after model conversion
        assert h.date_time.tzinfo is not None
