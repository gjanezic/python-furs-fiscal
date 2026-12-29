# python-furs-fiscal

Typed, modern Python client for the **Slovenian FURS** (Finančna uprava Republike Slovenije) v3.3 fiscal-verification web service. Targets the official [`TehnicnaDokumentacijaVer3.3.pdf`](https://www.datoteke.fu.gov.si/dpr/files/TehnicnaDokumentacijaVer3.3.pdf) and the JSON schemas published alongside it.

> **2.0 is a complete rewrite.** It has different installation, different API shape, different defaults, and different behaviour from 1.x. See **[Migrating from 1.x](#migrating-from-1x)** at the bottom if you are upgrading.

## Features

* **Validated requests and replies** — models enforce the published JSON structure and the field rules below. Signed replies must contain the expected envelope and a dated header matching the current request's `MessageID`. An invoice succeeds only with a UUID-shaped EOR.
* **Exact monetary amounts** — use `Decimal`, `int` or decimal strings, never `float`. The full open interval (−10¹⁴, 10¹⁴) is supported at cent precision, including `99999999999999.99`. Amounts are JSON numbers, not quoted strings.
* **Timezone-aware datetimes everywhere** — naive datetimes are rejected. All datetimes are auto-converted to `Europe/Ljubljana` before formatting per FURS spec.
* **Minimised on-disk key exposure** — PEMs are written to `mkstemp` (mode `0600`) only for the duration of `ssl.SSLContext.load_cert_chain`, then immediately unlinked. After that brief window the key material lives only in the SSLContext for the connector's lifetime. (Fully memory-only mTLS is not possible with stdlib `ssl`, which requires file paths.)
* **Authenticated by default** — `verify_tls=True` trusts the bundled SIGOV-CA chain. `verify_furs_response='x5c'` authenticates the response signing certificate against the pinned intermediate and the expected FURS identity for the selected environment.
* **Granular exception hierarchy** — `FURSSchemaError` (S001/S002), `FURSSignatureError` (S003), `FURSCertificateError` (S004/S005/S007/S008 — unknown / tax-number mismatch / revoked / expired), `FURSBusinessPremiseError` (S006), `FURSSystemError` (S100, carries `is_retryable=True`), `FURSServerError` (catch-all for unmodelled codes), `FURSBatchError` (with per-record `record_errors` and `successes`), `FURSConnectionError`, `FURSValidationError`. Catch what you can act on.
* **Built-in retry on transient failures** — pass `retries=N` (and optional `retry_backoff=0.5`) to `FURSClient` to auto-retry only the failures that justify it: `httpx.RequestError`, HTTP 5xx / 408 / 429, and `FURSSystemError` (S100). Schema, signature, certificate, and 4xx errors are never retried — they're deterministic. Default is `retries=0`.
* **Replay-tested** — the six signed FURS request examples are decoded and compared structurally, with explicit checks for per-message values and known differences in the published batch samples. These are not byte-for-byte signature comparisons.

## Installation

    pip install furs_fiscal

Requires Python 3.10+, `cryptography>=42`, `PyJWT>=2.8`, `httpx>=0.26`, `pydantic>=2.6` and `simplejson>=3.19`. (`jsonschema`, `hypothesis` and `pytest` are dev-only.)

## Quick Start

```python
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

with FURSClient(
    p12_data=Path("client.p12").read_bytes(),
    p12_password="cert-password",
    production=False,                  # use the FURS test endpoint
    verify_tls=True,                    # bundled SIGOV-CA / SI-TRUST Root chain
    verify_furs_response="x5c",
) as client:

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
            business_premise_id="BP1",
            electronic_device_id="B1",
            invoice_number="11",
        ),
        invoice_amount=Decimal("19.15"),
        payment_amount=Decimal("19.15"),
        operator_tax_number=12345678,   # or foreign_operator=True
        taxes_per_seller=[
            TaxesPerSeller(vat=[
                VATAmount(
                    tax_rate=Decimal("22"),
                    taxable_amount=Decimal("15.70"),
                    tax_amount=Decimal("3.45"),
                ),
            ]),
        ],
        protected_id=zoi,
    )

    eor = client.submit_invoice(invoice)

    qr_data = client.prepare_printable(
        tax_number=10039856, zoi=zoi, issued_date=issued
    )
```

Every `Invoice` must identify its operator (R_3.10 / R_3.11): `operator_tax_number`, or `foreign_operator=True` if the person has no Slovene tax number. For self-service devices use the taxpayer's own number. Supplying neither or both is a validation error.

### Field rules and differences between FURS sources

The [v3.3 tables](https://www.datoteke.fu.gov.si/dpr/files/TehnicnaDokumentacijaVer3.3.pdf) and the [single](https://www.datoteke.fu.gov.si/dpr/files/wsdl_v1/FiscalVerificationSchema.json) and [batch](https://www.datoteke.fu.gov.si/dpr/files/wsdl_v1/FiscalVerificationSchemaBatch.json) JSON schemas differ in several places:

* Request timestamps are Ljubljana wall time `YYYY-MM-DDTHH:MM:SS`. `ValidityDate`, `IssueDate` and `ReferenceSalesBookIssueDate` use `YYYY-MM-DD` (P_6.0, R_4.2, R_3.19, R_4.15). The schemas label these `date-time`; a generic strict RFC 3339 validator is not appropriate. The published `BBP_2` example includes a time on `ValidityDate`; the client deliberately follows P_6.0.
* `City` (post office) has a 40-character limit for both real estate and vending machines (P_5.125 / P_5.325), not the schema's 100. Provide at least one software supplier. `name_foreign` must include its name **and address**.
* A sales-book `invoice_number` is text of length 1–20, including leading zeroes or `DB-12`, also in references. Electronic numbers must be 1–20 digits without leading zeroes. A correction must reference the original document, including its issue date or timestamp as required by JSON. A document cannot reference itself.
* The caller must supply facts that cannot be inferred from the payload: tax breakdown by seller, refunds, customer VAT number when printed, the original references for corrections, and whether the receipt was issued offline. Use `seller_tax_number` only for sales on another person's behalf. Validate the premises, numbering sequence and totals against your own records.

## Registering Business Premises

### Immovable premise (with property ID + address)

```python
from datetime import datetime
from zoneinfo import ZoneInfo
from furs_fiscal import (
    Address, BPIdentifier, BusinessPremise, PropertyID, RealEstateBP,
    SoftwareSupplier,
)

today = datetime.now(ZoneInfo("Europe/Ljubljana")).date()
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
                house_number_additional="B",
                community="Ljubljana",
                city="Ljubljana",
                postal_code="1000",
            ),
        )
    ),
    validity_date=today,
    software_supplier=[SoftwareSupplier(tax_number=24564444)],
    special_notes="Glavna trgovina",
)
client.submit_business_premise(bp)
```

### Movable premise (type A/B/C)

```python
bp = BusinessPremise(
    tax_number=10039856,
    business_premise_id="MOB1",
    bp_identifier=BPIdentifier(premise_type="A"),
    validity_date=today,
    software_supplier=[SoftwareSupplier(tax_number=24564444)],
)
client.submit_business_premise(bp)
```

### Vending machine (type D/E/F, address OR geolocation)

Use the actual address or the nearest available address first (P_5.32). The JSON address branch requires street, house number, community, post office and postal code even though the PDF says “if available”. If address data are unavailable, supply geolocation instead, never both.

```python
from furs_fiscal import Geolocation, VendingMachine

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
    validity_date=today,
    software_supplier=[SoftwareSupplier(tax_number=24564444)],
)
client.submit_business_premise(bp)
```

## Sales-Book Invoices (vezana knjiga)

```python
from furs_fiscal import SalesBookIdentifier, SalesBookInvoice

sbi = SalesBookInvoice(
    tax_number=10039856,
    issue_date=today,
    sales_book_identifier=SalesBookIdentifier(
        invoice_number="612", set_number="03", serial_number="5001-0001018",
    ),
    business_premise_id="BP1",
    invoice_amount=Decimal("19.15"),
    payment_amount=Decimal("19.15"),
    taxes_per_seller=[TaxesPerSeller(nontaxable_amount=Decimal("19.15"))],
)
eor = client.submit_sales_book_invoice(sbi)
```

`SalesBookInvoice` does **not** support `OperatorTaxNumber` (the official schema does not allow it for sales-book payloads).

## Batch Submission

```python
from furs_fiscal import FURSBatchError

try:
    successes = client.submit_invoice_batch([invoice_1, invoice_2])
    # successes: dict[int, {"ProtectedID": str, "UniqueInvoiceID": str}]
except FURSBatchError as exc:
    if exc.unmatched_replies:
        log.error("%d replies cannot be assigned to any invoice", exc.unmatched_replies)
    for record_no, err in exc.record_errors.items():
        log.error("record %d failed: %s", record_no, err)
    for record_no, ok in exc.successes.items():
        mark_done(record_no, ok["UniqueInvoiceID"])  # don't resubmit these
```

A batch must contain 2..500 records. Replies may arrive in any order. Each submitted record number must appear exactly once with the sent ZOI and a UUID-shaped EOR. Missing, duplicate or invalid results raise `FURSBatchError`; persist only `exc.successes` and reconcile uncertain records before resubmitting. `unmatched_replies` counts replies that cannot be assigned to a submitted number. A malformed envelope or missing reply array raises `FURSConnectionError`.

The official schema defines `Error` on the **envelope**, not on `RecordReply`. The client also handles per-record errors defensively; do not assume the server guarantees partial success. An empty `Error: {}` is still an error (`UNKNOWN`). The published `RACUN2BatchJson` sample repeats a record number; the client always numbers requests sequentially from 1.

`submit_business_premise_batch(premises)` returns the response `Header` (`{MessageID, DateTime}`) — premise batches have no per-record reply in the schema, they either succeed wholesale or raise `FURSResponseError`.

## Subsequent Submit (Offline-Then-Catch-Up)

When a register prints a receipt without a live FURS connection, the EOR can't appear on the printed receipt — but the ZOI (calculated locally) can, and is what FURS later cross-verifies. Submit the same payload retroactively with `SubsequentSubmit=true`:

```python
# Same Invoice you built when the receipt was printed — same ZOI in
# protected_id, same issue_date_time, same invoice_number. The helper
# only flips SubsequentSubmit; do not change anything else.
eor = client.submit_invoice_subsequent(invoice)
```

The flag corresponds to spec R_3.13. The helper does not mutate the input — it `model_copy`s with `subsequent_submit=True` and submits.

## Closing a Business Premise

`ClosingTag='Z'` (P_7.0) permanently retires a `BusinessPremiseID`. After FURS accepts the closure, further invoices against that ID will return `FURSBusinessPremiseError` (S006).

```python
# Supply the full record, not just the ID. Set validity_date to the
# effective date of the submitted change (P_6.0).
client.close_business_premise(bp)
```

## Echo (Connectivity Check)

A plain JSON ping that exercises mTLS but not JWS. Useful as a fast health check.

```python
assert client.echo("furs") == "furs"
```

`echo()` deliberately bypasses the retry loop — its purpose IS to surface a failed connection, not paper over one.

## Retries on Transient Failures

```python
client = FURSClient(
    p12_data=...,
    p12_password=...,
    production=False,
    retries=3,            # 1 initial + up to 3 retries
    retry_backoff=0.5,    # exponential: 0.5s, 1.0s, 2.0s
)
```

Each retry is signed as a new message with its own `MessageID` and `DateTime`, as spec R_1.0 / P_1.0 require. The invoice or premise data is resent unchanged.

The reply must identify that attempt (sections 3.1.5 and 3.2.4). A missing or mismatched `Header.MessageID`, malformed timestamp, wrong envelope or invalid single EOR raises `FURSConnectionError(code="INVALID_RESPONSE")`. This does **not** prove that FURS failed to receive the original submission. Reconcile the result rather than blindly issuing a replacement invoice.

Retried: `httpx.RequestError` (DNS/TCP/TLS/timeout), HTTP 5xx, HTTP 408, HTTP 429, and `FURSSystemError` (S100). Not retried: schema (S001/S002), signature (S003), certificate (S004/S005/S007/S008), business-premise (S006), `FURSBatchError`, and generic 4xx — those are deterministic and a fresh attempt would just repeat the same failure.

## Security: TLS and FURS Response Verification

### `verify_tls`

| Value          | Behaviour                                                                                  |
|----------------|--------------------------------------------------------------------------------------------|
| `True`         | (default) Pin to the SIGOV-CA / SI-TRUST Root chain bundled with the package.               |
| `str` / `Path` | Trust the given CA bundle file instead.                                                     |
| `False`        | Disable verification. Emits `FURSTLSVerificationDisabledWarning`. Use only for offline tests. |

FURS server certificates are issued by SIGOV-CA, which public CA stores do not include, so the system store cannot verify them. The bundled root is valid until December 2037 and the intermediate until December 2035. If FURS changes its CA chain earlier, upgrade the package or pass your own bundle path.

### `verify_furs_response`

| Value              | Behaviour                                                                                                                                                                                                       |
|--------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `'x5c'`            | Default. Verifies RS256 with the current `x5c` certificate directly issued by the bundled SIGOV-CA intermediate. Checks signing usage and the exact CN: `DavPotRacTEST` for test, `DavPotRac` for production. |
| `True`             | Instead pin a specific `furs_response_public_key` (required, PEM). Update it on key rotation. |
| `'x5c-untrusted'`  | Explicit testing option. Checks the signature and certificate dates but not the issuer or identity. Emits `FURSResponseChainNotVerifiedWarning`. |
| `False`            | Skips signature verification entirely. Discouraged.                                                                                                                                                              |

Keep TLS verification enabled. A custom TLS bundle does not replace the signing CA. The default signing policy pins the intermediate as recommended by §2; it does not fetch revocation lists. To pin an individual production key instead, use `verify_furs_response=True` with `furs_response_public_key=load_response_public_key("specs/prod_certs/DavPotRac_2025.cer")` from a trusted copy of the published certificate.

## Exception Hierarchy

```
FURSError
├── FURSValidationError            — local validation failed (also a ValueError)
├── FURSConnectionError            — transport / decode failure
├── FURSResponseError              — FURS returned an Error envelope
│   ├── FURSSchemaError            — S001 / S002
│   ├── FURSSignatureError         — S003
│   ├── FURSCertificateError       — S004 / S005 / S007 / S008
│   │                                (unknown / tax-number mismatch /
│   │                                 revoked / expired digital cert)
│   ├── FURSBusinessPremiseError   — S006 (premise not registered)
│   ├── FURSSystemError            — S100 (transient, is_retryable=True)
│   └── FURSServerError            — every other code
└── FURSBatchError                 — one or more records in a batch failed
                                     (record_errors: dict[int, FURSResponseError],
                                      successes:     dict[int, {ProtectedID, UniqueInvoiceID}])
```

`FURSResponseError.is_retryable` is `False` by default and `True` on
`FURSSystemError`. Retry middleware can branch on that attribute without
having to maintain its own list of error codes.

### Upgrading from 2.1

* The default signature mode is now `'x5c'`. Self-signed test replies are rejected. For offline fixtures supply their public key explicitly or opt into `'x5c-untrusted'`. Test replies must echo the actual request ID and use valid EORs.
* Missing operators now fail validation instead of emitting `FURSOperatorMissingWarning`. Catch `FURSValidationError` (also a `ValueError`) when building or submitting models. The underlying Pydantic error is available through `__cause__` for model validation failures.
* Do not edit the data used to calculate a ZOI in place. Construct the final invoice from the exact inputs used for signing and printing. Recalculate the ZOI if those inputs change **before issuance**. The client does not reconstruct or overwrite an already issued ZOI.
* Wire dictionaries may contain `Decimal` for large amounts. Use `simplejson.dumps(payload, use_decimal=True)` if serializing these dictionaries yourself. The client handles this automatically.

> **Behaviour change in 2.1**: in 2.0, only S004 raised
> `FURSCertificateError` and S005/S007/S008 fell through to
> `FURSServerError`. They now all raise `FURSCertificateError`, and S006
> raises the new `FURSBusinessPremiseError` (also previously
> `FURSServerError`), and S100 raises the new `FURSSystemError`. Code
> that catches `FURSServerError` to handle these specifically must move
> to the new classes; code that catches the broader `FURSResponseError`
> is unaffected.
>
> `verify_tls=True` now trusts only the bundled SIGOV-CA chain instead of
> the system CA store. If you relied on a CA installed in the system store,
> pass its bundle path as `verify_tls`.
>
> `SalesBookIdentifier.invoice_number` accepts leading zeros (`"0612"`).
> Electronic-device invoice numbers still reject them (spec R_3.4.3).

## ZOI and Printable QR/Code-128 Data

```python
issued = datetime.now(tz=timezone.utc)
zoi = client.calculate_zoi(
    tax_number=10039856,
    issued_date=issued,
    invoice_number="11",
    business_premise_id="BP1",
    electronic_device_id="B1",
    invoice_amount=Decimal("19.15"),
)
printable = client.prepare_printable(
    tax_number=10039856, zoi=zoi, issued_date=issued
)
```

Use **one** timezone-aware issue instant for ZOI, invoice and print data. Print the invoice number as `BP1-B1-11` (R_3.4). `prepare_printable` returns the 60 digits, including the sum of the preceding digits modulo 10. The receipt renderer must print the hexadecimal ZOI and implement §11, including dimensions, margins and error correction. For Code 128 split the data into 2, 3, 4, 5 or 6 equal chunks, prefix each by `4` (`44` for four chunks) and its one-based sequence number.

## Running Tests

```bash
pip install -e ".[dev]"
pytest
```

Tests run offline unless `FURS_LIVE_TEST` is exactly `1`. The two live tests contact the test service and one registers a premise. The suite covers:

* **Models** — validation at construction and before submission, exact signed amounts, datetime conversion, mutual-exclusion rules, batch envelope construction. Property-based tests via `hypothesis`.
* **ZOI** — determinism, validation, Europe/Ljubljana wall-time semantics.
* **Transport** — in-memory mTLS, TLS 1.2 floor + AEAD-RSA cipher pinning (spec sec. 2 / 6.2), x5c response verification (good cert / expired cert / wrong key / missing header), pinned-key mode, error-code → exception routing for S001..S008/S100 (case-insensitive), echo round-trip, retry policy (S100 + 5xx + 408/429 + `httpx.RequestError`; deterministic errors and 4xx are NOT retried).
* **API** — full submit flows over `httpx.MockTransport`, batch handling with per-record errors, `submit_invoice_subsequent` / `close_business_premise` helpers, business-premise batch envelope validation.
* **Replay** — every official signed example in `specs/examples/` is decoded, rebuilt by the library, and compared structurally + validated against `specs/schemas/FiscalVerificationSchema*.json`.
* **Real-cert surveillance** — yellow-warns ahead of FURS-published cert expiries and fails red after the date so CI nags the maintainer to refresh.
* **Live FURS test endpoint** (opt-in: `FURS_LIVE_TEST=1`) — round-trips an `EchoRequest` and a business-premise registration through `blagajne-test.fu.gov.si:9002` in the strongest mode the library supports.

`python -m demos.invoice_demo` is offline. `python -m demos.real_test_cert_demo` registers a premise and sends a sample invoice to the test service. Never set production flags for a dry run: `FURS_PRODUCTION=1` plus `FURS_CONFIRM_PRODUCTION=1`, credentials, tax number and `FURS_INVOICE_NUMBER` authorize a real submission. `FURS_INSECURE=1` is test-only. Values `0` and `false` do not enable these switches.

## Migrating from 1.x

| 1.x                                              | 2.0                                                                                            |
|--------------------------------------------------|------------------------------------------------------------------------------------------------|
| `FURSInvoiceAPI(p12_path=..., p12_password=...)` | `FURSClient(p12_data=Path(...).read_bytes(), p12_password=...)`                                |
| `FURSBusinessPremiseAPI`                         | Same `FURSClient` — call `submit_business_premise(bp)`                                          |
| `api.get_invoice_eor(...)` (positional kwargs)   | Build `Invoice(...)` from typed fields, then `client.submit_invoice(invoice)`                   |
| `api.get_sales_book_invoice_eor(...)`            | Build `SalesBookInvoice(...)`, then `client.submit_sales_book_invoice(sbi)`                     |
| `register_immovable_business_premise(...)` etc.  | Build `BusinessPremise(... bp_identifier=BPIdentifier(real_estate_bp=...))`                     |
| `TaxesPerSeller.add_vat_amount(...)`             | `TaxesPerSeller(vat=[VATAmount(...)])` — pure pydantic construction                              |
| `verify_tls=False` default                       | `verify_tls=True` default; pass `False` only with a warning                                     |
| `verify_furs_response=False` default             | `verify_furs_response='x5c-untrusted'` default                                                  |
| `requests` + persistent on-disk client cert tempfiles | `httpx` + `ssl.SSLContext` loaded via `mkstemp` (0600) and unlinked immediately after `load_cert_chain` |
| `from furs_fiscal.exceptions import FURSException` | `from furs_fiscal import FURSResponseError, FURSSchemaError, ...` (granular subclasses)         |
| `pyOpenSSL`, `pytz` dependencies                 | Dropped — `cryptography`-only, stdlib `zoneinfo`                                                |
| Python 2/3 support                               | Python 3.10+                                                                                    |
| Float / int amounts accepted                     | `Decimal`, `int`, or `str` only. Float raises `FURSValidationError`.                           |
| Naive datetimes accepted                         | All datetimes must be timezone-aware. Auto-converted to `Europe/Ljubljana`.                     |
| Per-record batch errors silently ignored         | `FURSBatchError` raised; `record_errors` and `successes` dicts on the exception                 |

## License

MIT — see [LICENSE](LICENSE).
