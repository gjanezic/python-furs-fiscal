# Maintenance Makefile for python-furs-fiscal.
#
# The certs in specs/test_certs/ and specs/prod_certs/ are FURS-published
# *public* material (server TLS certs, response-signing public keys, the
# SIGOV-CA / SI-TRUST chain). FURS rotates the TLS server certs yearly and
# the response-signing certs every five years. This Makefile keeps the
# rotation procedure to one command so the test suite + demo don't silently
# rot when FURS issues new certs.
#
# The CA chain (SIGOV-CA + SI-TRUST Root) is the only part that ships in the
# package: refresh-prod-certs also writes it to furs_fiscal/certs/, where it
# is the default trust anchor (verify_tls=True). If that file changes, a new
# release is needed. Server and response-signing cert rotations do not affect
# library users who rely on the default or pin to the CA chain.
#
# Quick usage
# -----------
#   make help                            # list targets
#   make refresh-test-certs              # re-fetch FURS test-env public certs
#   make refresh-prod-certs              # re-fetch FURS production public certs
#   make refresh-prod-certs PROD_SIGNING_YEAR=2030
#   make refresh-certs                   # both of the above
#   make check-cert-expiry               # run only the expiry-surveillance tests
#
# Year suffix on the prod signing cert
# ------------------------------------
# The TLS server cert has a stable name since spec v3.3
# (blagajne.fu.gov.si.cer), so refreshing it is just the command above.
# The response-signing cert still carries its issue year
# (DavPotRac_<YEAR>.cer). When FURS replaces it:
#   1. make refresh-prod-certs PROD_SIGNING_YEAR=<new>
#   2. git rm specs/prod_certs/DavPotRac_<old>.cer
#   3. Update the DavPotRac_<old>.cer references: PROD_DAVPOTRAC_CER in
#      tests/test_real_cert.py, demos/real_test_cert_demo.py,
#      furs_fiscal/trust.py, specs/prod_certs/README.md, and
#      PROD_SIGNING_YEAR below.
#   4. Update the CN expectation in
#      test_furs_published_cert_loads_and_has_expected_cn if FURS
#      changed the published CN (e.g. DavPotRac_2025 → DavPotRac_2026
#      may or may not include the year in the CN itself).

PROD_SIGNING_YEAR ?= 2025

DPR_BASE      := https://www.datoteke.fu.gov.si/dpr/files
SI_TRUST_BASE := https://www.si-trust.gov.si/assets/si-trust-root

TEST_CERTS_DIR := specs/test_certs
PROD_CERTS_DIR := specs/prod_certs
PACKAGE_CERTS_DIR := furs_fiscal/certs

.PHONY: help refresh-certs refresh-test-certs refresh-prod-certs check-cert-expiry test

help:  ## Show this help.
	@awk 'BEGIN {FS = ":.*##"; printf "Available targets:\n"} \
	     /^[a-zA-Z_-]+:.*##/ { printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2 }' \
	     $(MAKEFILE_LIST)

refresh-certs: refresh-test-certs refresh-prod-certs  ## Refresh both test and prod cert directories.

refresh-test-certs:  ## Re-fetch FURS test-env public certs and rebuild PEM bundle.
	@echo ">>> Refreshing $(TEST_CERTS_DIR)"
	cd $(TEST_CERTS_DIR) && \
	    curl -fsSLO $(DPR_BASE)/blagajne-test.fu.gov.si.cer && \
	    curl -fsSLO $(DPR_BASE)/DavPotRacTEST.cer && \
	    curl -fsSLO $(SI_TRUST_BASE)/povezovalni-podrejeni/sigovca-2/sigov-ca2.xcert.crt && \
	    curl -fsSLO $(SI_TRUST_BASE)/korensko-potrdilo/si-trust-root.crt && \
	    openssl x509 -in sigov-ca2.xcert.crt -inform DER -outform PEM  > sigov-ca-bundle.pem && \
	    openssl x509 -in si-trust-root.crt   -inform DER -outform PEM >> sigov-ca-bundle.pem
	@echo ">>> Done. Review changes with:  git -C $(TEST_CERTS_DIR) status"
	@echo ">>> NB: 10492682-2.p12 is FURS-issued for TESTNO PODJETJE 1211"
	@echo "    and is NOT auto-fetched (no public URL). If FURS reissues it,"
	@echo "    update the file by hand and bump REAL_P12_PASSWORD / the serial"
	@echo "    assertion in tests/test_real_cert.py."

refresh-prod-certs:  ## Re-fetch FURS production public certs and the packaged CA bundle.
	@echo ">>> Refreshing $(PROD_CERTS_DIR) (PROD_SIGNING_YEAR=$(PROD_SIGNING_YEAR))"
	cd $(PROD_CERTS_DIR) && \
	    curl -fsSLO $(DPR_BASE)/blagajne.fu.gov.si.cer && \
	    curl -fsSLO $(DPR_BASE)/DavPotRac_$(PROD_SIGNING_YEAR).cer && \
	    curl -fsSLO $(SI_TRUST_BASE)/povezovalni-podrejeni/sigovca-2/sigov-ca2.xcert.crt && \
	    curl -fsSLO $(SI_TRUST_BASE)/korensko-potrdilo/si-trust-root.crt && \
	    openssl x509 -in sigov-ca2.xcert.crt -inform DER -outform PEM  > sigov-ca-bundle.pem && \
	    openssl x509 -in si-trust-root.crt   -inform DER -outform PEM >> sigov-ca-bundle.pem
	cp $(PROD_CERTS_DIR)/sigov-ca-bundle.pem $(PACKAGE_CERTS_DIR)/sigov-ca-bundle.pem
	@echo ">>> Done. Review changes with:  git status $(PROD_CERTS_DIR) $(PACKAGE_CERTS_DIR)"
	@echo "    A changed $(PACKAGE_CERTS_DIR)/sigov-ca-bundle.pem needs a new release."
	@echo "    A changed PROD_SIGNING_YEAR needs the steps at the top of this file."

check-cert-expiry:  ## Run only the cert-expiry surveillance tests.
	pytest tests/test_real_cert.py -k cert_expiry -v -W default

test:  ## Run the full pytest suite.
	pytest
