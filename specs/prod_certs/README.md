# FURS production-environment certificates

Public material published by FURS / SI-TRUST for the *production*
fiscal-verification endpoint at `https://blagajne.fu.gov.si:9003`.

There is **no** client p12 in this directory — production client certs
are issued by FURS to the integrator's own VAT number and are obtained
out of band. The library accepts them via `FURSClient(p12_data=...,
p12_password=...)`.

| File                            | Purpose                                                                       | Source |
|---------------------------------|-------------------------------------------------------------------------------|--------|
| `blagajne.fu.gov.si.cer`        | Server-side TLS cert for the production endpoint. Reference only.             | `https://www.datoteke.fu.gov.si/dpr/files/blagajne.fu.gov.si.cer` |
| `DavPotRac_2025.cer`            | FURS response-signing public key. Used as `verify_furs_response=True` pin.   | `https://www.datoteke.fu.gov.si/dpr/files/DavPotRac_2025.cer` |
| `sigov-ca2.xcert.crt`           | Intermediate CA — `SIGOV-CA` (DER, identical to test).                        | `https://www.si-trust.gov.si/assets/si-trust-root/povezovalni-podrejeni/sigovca-2/sigov-ca2.xcert.crt` |
| `si-trust-root.crt`             | Root CA — `SI-TRUST Root` (DER, identical to test).                           | `https://www.si-trust.gov.si/assets/si-trust-root/korensko-potrdilo/si-trust-root.crt` |
| `sigov-ca-bundle.pem`           | `sigov-ca2 + si-trust-root` PEM concatenation. Shipped as `furs_fiscal/certs/sigov-ca-bundle.pem`, the `verify_tls=True` default. | Built locally via `openssl x509 -inform DER -outform PEM`. |

FURS rotates the TLS server cert about yearly, under a stable filename
since spec v3.3. The signing cert carries its issue year (`_2025`) and is
valid until July 2030. Re-fetch both with `make refresh-prod-certs`; see
the top of the `Makefile` for the steps when the signing cert year
changes.

## Recommended production wiring

```python
from pathlib import Path
from furs_fiscal import FURSClient, load_response_public_key

PROD_CERTS = Path("specs/prod_certs")

client = FURSClient(
    p12_data=Path("/secure/myco.p12").read_bytes(),
    p12_password="...",
    production=True,
    verify_furs_response=True,
    furs_response_public_key=load_response_public_key(
        PROD_CERTS / "DavPotRac_2025.cer"
    ),
)
```

This is the strongest configuration the library supports: every byte on
the wire is verified against material FURS published, both for the TLS
chain (the default `verify_tls=True`) and for the JWS response signature.
