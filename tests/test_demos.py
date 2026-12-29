"""Offline demo checks: never run the live demo's submission path."""

import os
from decimal import Decimal

import pytest

from demos import invoice_eor_demo, real_test_cert_demo as live, sales_book_invoice_eor_demo
from furs_fiscal import FURSClient, Invoice
from tests.conftest import P12_PASSWORD


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for key in list(os.environ):
        if key.startswith("FURS_"):
            monkeypatch.delenv(key)


@pytest.mark.parametrize("value", [None, "0", "false", "False"])
def test_disabled_flags_keep_secure_test_mode(monkeypatch, value):
    if value is not None:
        monkeypatch.setenv("FURS_PRODUCTION", value)
        monkeypatch.setenv("FURS_INSECURE", value)
    env = live._resolve_environment()
    assert not env["production"] and not env["insecure"]
    assert env["identifier"].invoice_number == "1"


@pytest.mark.parametrize("name", ["FURS_PRODUCTION", "FURS_CONFIRM_PRODUCTION", "FURS_INSECURE"])
@pytest.mark.parametrize("value", ["", "yes", "2", "true"])
def test_unknown_flag_fails_closed(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match=name):
        live._resolve_environment()


def test_insecure_is_test_only(monkeypatch):
    monkeypatch.setenv("FURS_INSECURE", "1")
    assert live._resolve_environment()["insecure"]
    monkeypatch.setenv("FURS_PRODUCTION", "1")
    monkeypatch.setenv("FURS_CONFIRM_PRODUCTION", "1")
    with pytest.raises(SystemExit, match="FURS_INSECURE"):
        live._resolve_environment()


@pytest.fixture
def production_config(monkeypatch, tmp_path, p12_data_and_key):
    path = tmp_path / "client.p12"
    path.write_bytes(p12_data_and_key[0])
    monkeypatch.setenv("FURS_PRODUCTION", "1")
    monkeypatch.setenv("FURS_CONFIRM_PRODUCTION", "1")
    monkeypatch.setenv("FURS_CLIENT_P12", str(path))
    monkeypatch.setenv("FURS_CLIENT_P12_PASSWORD", P12_PASSWORD)
    monkeypatch.setenv("FURS_TAX_NUMBER", "12345678")
    monkeypatch.setenv("FURS_INVOICE_NUMBER", "123")


@pytest.mark.parametrize("name", [
    "FURS_CONFIRM_PRODUCTION", "FURS_CLIENT_P12", "FURS_CLIENT_P12_PASSWORD",
    "FURS_TAX_NUMBER", "FURS_INVOICE_NUMBER",
])
def test_production_requires_explicit_settings(production_config, monkeypatch, name):
    monkeypatch.setenv("FURS_TEST_P12", os.environ["FURS_CLIENT_P12"])
    monkeypatch.setenv("FURS_TEST_P12_PASSWORD", P12_PASSWORD)
    monkeypatch.delenv(name)
    with pytest.raises(SystemExit, match=name):
        live._resolve_environment()


@pytest.mark.parametrize(("name", "value"), [
    ("FURS_CONFIRM_PRODUCTION", "false"), ("FURS_CLIENT_P12_PASSWORD", " "),
    ("FURS_TAX_NUMBER", "0"), ("FURS_INVOICE_NUMBER", "0123"),
])
def test_invalid_production_settings_fail_before_registration(
    production_config, monkeypatch, name, value
):
    monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match=name):
        live._resolve_environment()


def test_production_uses_supplied_sequence_and_warns(production_config, capsys):
    env = live._resolve_environment()
    assert env["production"] and not env["insecure"]
    assert env["identifier"].invoice_number == "123"
    assert "synthetic data" in capsys.readouterr().err


@pytest.mark.parametrize(("demo", "method"), [
    (invoice_eor_demo, "submit_invoice"),
    (sales_book_invoice_eor_demo, "submit_sales_book_invoice"),
])
def test_invoice_totals_and_signature(monkeypatch, demo, method):
    class Captured(Exception):
        pass

    def inspect_invoice(client, invoice):
        gross = sum(
            row.taxable_amount + row.tax_amount
            for seller in invoice.taxes_per_seller for row in seller.vat
        )
        assert invoice.invoice_amount == invoice.payment_amount == gross == Decimal("77.21")
        if isinstance(invoice, Invoice):
            identifier = invoice.invoice_identifier
            assert invoice.protected_id == client.calculate_zoi(
                tax_number=invoice.tax_number,
                issued_date=invoice.issue_date_time,
                invoice_number=identifier.invoice_number,
                business_premise_id=identifier.business_premise_id,
                electronic_device_id=identifier.electronic_device_id,
                invoice_amount=gross,
            )
            first, second = invoice.reference_invoice
            assert (first.reference_invoice_issue_date_time
                    < second.reference_invoice_issue_date_time < invoice.issue_date_time)
        raise Captured

    monkeypatch.setattr(FURSClient, method, inspect_invoice)
    with pytest.raises(Captured):
        demo.main()
