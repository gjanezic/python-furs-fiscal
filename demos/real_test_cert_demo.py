"""End-to-end demo against the FURS test endpoint by default.

This is the 2.0-API replacement for the legacy 1.x demos in this directory.
It uses three pieces of FURS-published material in ``specs/test_certs/``:

  * ``10492682-2.p12`` — *TESTNO PODJETJE 1211* client cert (mTLS + JWS)
  * ``sigov-ca-bundle.pem`` — SIGOV-CA + SI-TRUST Root, used to pin the
    server-side TLS chain (``verify_tls``)
  * ``DavPotRacTEST.cer`` — FURS response signing public key, pinned via
    ``verify_furs_response=True``

…to:

  1. register a movable business premise (type ``A``) on the FURS test
     server, then
  2. submit a single invoice for that premise and print the EOR, then
  3. print the 60-digit QR/PDF417 data. Code 128 requires splitting this
     into 2–6 separately prefixed barcodes (spec sec. 11).

The demo defaults to the strongest mode the library supports: TLS
verification pinned against the SIGOV-CA chain, and FURS response
signature pinned against ``DavPotRacTEST.cer``. No system trust store, no
``x5c-untrusted`` warning, no insecure escape hatch unless asked.

It hits the live FURS test endpoint at
``https://blagajne-test.fu.gov.si:9002`` so it requires network egress.

Run::

    python -m demos.real_test_cert_demo
    # or
    python demos/real_test_cert_demo.py

Environment switches::

    # Test mode defaults to TESTNO PODJETJE 1211.
    FURS_TAX_NUMBER=10492682
    # Override the client cert / password.
    FURS_CLIENT_P12=/path/to/cert.p12
    FURS_CLIENT_P12_PASSWORD=...
    # Override the TLS bundle (default: specs/{test,prod}_certs/sigov-ca-bundle.pem).
    FURS_CA_BUNDLE=/path/to/sigov.pem
    # Override the response-signing pubkey (default: DavPotRacTEST.cer / DavPotRac_2025.cer).
    FURS_RESPONSE_PUBKEY=/path/to/DavPotRac.cer
    # Test only: drop server TLS verification AND fall back to x5c-untrusted
    # response verification. Demo prints a warning when this is on.
    FURS_INSECURE=1

Only ``1`` enables a switch; ``0``, ``false`` and unset disable it.
Legacy ``FURS_TEST_*`` overrides apply only in test mode.

WARNING: ``FURS_PRODUCTION=1`` and ``FURS_CONFIRM_PRODUCTION=1`` together
register REALBP1 and submit a real fiscal invoice for EUR 19.15 using
synthetic data. Never use production for testing. Review and adapt the
premise, operator, supplier and sale before enabling it. Set FURS_CLIENT_P12,
FURS_CLIENT_P12_PASSWORD, FURS_TAX_NUMBER and FURS_INVOICE_NUMBER (the
actual next number for REALBP1-B1) explicitly. Do not blindly rerun.

See ``specs/test_certs/README.md`` for cert provenance and license.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from secrets import token_hex

# Allow ``python demos/real_test_cert_demo.py`` from the project root without
# an editable install. ``python -m demos.real_test_cert_demo`` works too.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from furs_fiscal import (
    BPIdentifier,
    BusinessPremise,
    FURSClient,
    Invoice,
    InvoiceIdentifier,
    SoftwareSupplier,
    TaxesPerSeller,
    VATAmount,
    load_response_public_key,
)
from furs_fiscal.models import LJUBLJANA

# ---------------------------------------------------------------------------
# Defaults (test environment is the demo's primary target)
# ---------------------------------------------------------------------------

TEST_DEFAULTS = {
    "endpoint": "https://blagajne-test.fu.gov.si:9002",
    "client_p12": _REPO_ROOT / "specs" / "test_certs" / "10492682-2.p12",
    "client_password": "DQHTBI591V00",  # FURS-published — not a secret.
    "tax_number": 10492682,
    "ca_bundle": _REPO_ROOT / "specs" / "test_certs" / "sigov-ca-bundle.pem",
    "response_pubkey_cer": _REPO_ROOT / "specs" / "test_certs" / "DavPotRacTEST.cer",
}

PROD_DEFAULTS = {
    "endpoint": "https://blagajne.fu.gov.si:9003",
    "ca_bundle": _REPO_ROOT / "specs" / "prod_certs" / "sigov-ca-bundle.pem",
    "response_pubkey_cer": _REPO_ROOT / "specs" / "prod_certs" / "DavPotRac_2025.cer",
}

BP_ID = "REALBP1"
DEVICE_ID = "B1"


def _env(*names: str) -> str | None:
    """Return the first non-empty value for any of the given env-var names.

    Used to accept the new (``FURS_CLIENT_P12``...) names while still
    honouring the legacy (``FURS_TEST_P12``...) ones for one release.
    """
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _flag(name: str) -> bool:
    value = os.environ.get(name, "0")
    if value == "1":
        return True
    if value.lower() in ("0", "false"):
        return False
    raise SystemExit(f"{name} must be 1, 0 or false.")


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value or not value.strip():
        raise SystemExit(f"FURS_PRODUCTION=1 requires {name}.")
    return value


def _resolve_environment() -> dict:
    production = _flag("FURS_PRODUCTION")
    insecure = _flag("FURS_INSECURE")
    confirmed = _flag("FURS_CONFIRM_PRODUCTION")
    if production:
        if insecure:
            raise SystemExit("FURS_INSECURE=1 is forbidden in production.")
        print(
            "WARNING: PRODUCTION will register REALBP1 and submit a real EUR 19.15 "
            "fiscal invoice on device B1 with synthetic data. Never use this for "
            "testing. Review and adapt all values first.",
            file=sys.stderr,
        )
        if not confirmed:
            raise SystemExit("Production requires FURS_CONFIRM_PRODUCTION=1.")
        base = PROD_DEFAULTS
        p12_path = Path(_required("FURS_CLIENT_P12"))
        p12_password = _required("FURS_CLIENT_P12_PASSWORD")
        tax_number_text = _required("FURS_TAX_NUMBER")
        invoice_number = _required("FURS_INVOICE_NUMBER")
        device_id = DEVICE_ID
        ca_bundle_env = _env("FURS_CA_BUNDLE")
    else:
        base = TEST_DEFAULTS
        p12_path = Path(_env("FURS_CLIENT_P12", "FURS_TEST_P12") or base["client_p12"])
        p12_password = (
            _env("FURS_CLIENT_P12_PASSWORD", "FURS_TEST_P12_PASSWORD")
            or base["client_password"]
        )
        tax_number_text = _env("FURS_TAX_NUMBER") or str(base["tax_number"])
        # Numbering B starts a new sequence for each simulated test device.
        device_id = "T" + token_hex(8)
        invoice_number = "1"
        ca_bundle_env = _env("FURS_CA_BUNDLE", "FURS_TEST_CA_BUNDLE")

    if not (len(tax_number_text) == 8 and tax_number_text.isascii()
            and tax_number_text.isdigit() and not tax_number_text.startswith("0")):
        raise SystemExit("FURS_TAX_NUMBER must be an eight-digit tax number.")
    tax_number = int(tax_number_text)
    # Validate before registering anything, not after the first network call.
    try:
        identifier = InvoiceIdentifier(
            business_premise_id=BP_ID,
            electronic_device_id=device_id,
            invoice_number=invoice_number,
        )
    except ValueError as exc:
        raise SystemExit(f"Invalid FURS_INVOICE_NUMBER: {exc}") from exc

    ca_bundle = Path(ca_bundle_env or base["ca_bundle"])
    response_pubkey_path = Path(_env("FURS_RESPONSE_PUBKEY") or base["response_pubkey_cer"])
    if not p12_path.is_file():
        raise SystemExit(f"PKCS#12 file not found at {p12_path}. Set FURS_CLIENT_P12.")
    if not insecure:
        missing = [
            str(p)
            for p in (ca_bundle, response_pubkey_path)
            if not p.is_file()
        ]
        if missing:
            raise SystemExit(
                "FURS-published trust material missing: "
                f"{', '.join(missing)}. Re-fetch from edavki.durs.si."
            )

    return {
        "production": production,
        "endpoint": base["endpoint"],
        "p12_path": p12_path,
        "identifier": identifier,
        "p12_password": p12_password,
        "tax_number": tax_number,
        "ca_bundle": ca_bundle,
        "response_pubkey_path": response_pubkey_path,
        "insecure": insecure,
    }


def _make_client(env: dict) -> FURSClient:
    if env["insecure"]:
        return FURSClient(
            p12_data=env["p12_path"].read_bytes(),
            p12_password=env["p12_password"],
            production=env["production"],
            request_timeout=30.0,
            verify_tls=False,
            verify_furs_response="x5c-untrusted",
        )
    return FURSClient(
        p12_data=env["p12_path"].read_bytes(),
        p12_password=env["p12_password"],
        production=env["production"],
        request_timeout=30.0,
        verify_tls=str(env["ca_bundle"]),
        verify_furs_response=True,
        furs_response_public_key=load_response_public_key(
            env["response_pubkey_path"]
        ),
    )


def register_business_premise(client: FURSClient, *, tax_number: int) -> None:
    """Register a movable type-A premise. Idempotent on the FURS test
    server — re-registering the same ID with the same data is fine."""
    bp = BusinessPremise(
        tax_number=tax_number,
        business_premise_id=BP_ID,
        bp_identifier=BPIdentifier(premise_type="A"),
        validity_date=datetime.now(LJUBLJANA).date(),
        software_supplier=[SoftwareSupplier(tax_number=tax_number)],
        special_notes="python-furs-fiscal real-cert demo",
    )
    decoded = client.submit_business_premise(bp)
    header = decoded["BusinessPremiseResponse"]["Header"]
    print(
        f"  registered BP {BP_ID!r} "
        f"(MessageID={header['MessageID']}, DateTime={header['DateTime']})"
    )


def submit_one_invoice(
    client: FURSClient, *, tax_number: int, identifier: InvoiceIdentifier
) -> None:
    issued = datetime.now(LJUBLJANA)
    amount = Decimal("19.15")

    zoi = client.calculate_zoi(
        tax_number=tax_number,
        issued_date=issued,
        invoice_number=identifier.invoice_number,
        business_premise_id=identifier.business_premise_id,
        electronic_device_id=identifier.electronic_device_id,
        invoice_amount=amount,
    )
    print(f"  ZOI: {zoi}")

    invoice = Invoice(
        tax_number=tax_number,
        issue_date_time=issued,
        numbering_structure="B",
        invoice_identifier=identifier,
        invoice_amount=amount,
        payment_amount=amount,
        operator_tax_number=tax_number,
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
        protected_id=zoi,
    )
    eor = client.submit_invoice(invoice)
    printable = client.prepare_printable(
        tax_number=tax_number, zoi=zoi, issued_date=issued
    )
    print(f"  EOR: {eor}")
    print(f"  QR/PDF417 payload (60 digits): {printable}")


def main() -> int:
    env = _resolve_environment()

    print(f"Endpoint:   {env['endpoint']}")
    print(f"Client p12: {env['p12_path']}")
    identifier = env["identifier"]
    print(f"Invoice:    {BP_ID}-{identifier.electronic_device_id}-{identifier.invoice_number}")
    if env["insecure"]:
        print("verify_tls: DISABLED (FURS_INSECURE=1)")
        print("verify_furs_response: x5c-untrusted (FURS_INSECURE=1)")
    else:
        print(f"verify_tls: pinned to {env['ca_bundle']}")
        print(f"verify_furs_response: pinned to {env['response_pubkey_path']}")
    print()

    with _make_client(env) as client:
        print("[1/2] Registering business premise...")
        register_business_premise(client, tax_number=env["tax_number"])
        print()
        print("[2/2] Submitting invoice...")
        submit_one_invoice(client, tax_number=env["tax_number"], identifier=identifier)

    print()
    print("OK — round-trip complete against FURS.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
