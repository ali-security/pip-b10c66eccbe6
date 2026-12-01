"""Tests for the CA bundle shipped with pip's vendored certifi."""

import base64
import hashlib
import io
import os
import ssl

from pip._vendor import certifi

# SHA-256 fingerprint of "emSign ECC Root CA - G3", distrusted (CVE-2026-133949).
EMSIGN_ECC_ROOT_CA_G3_SHA256 = (
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
)
EMSIGN_ECC_ROOT_CA_G3_LABEL = "emSign ECC Root CA - G3"

# Number of certificates in the pip 20.3.4 bundle, minus the removed root.
EXPECTED_CERT_COUNT = 138 - 1

PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
PEM_END = "-----END CERTIFICATE-----"


def _read_bundle():
    # Read through where(): the vendored certifi's contents() looks the
    # bundle up under the unvendored "certifi" package name.
    with io.open(certifi.where(), encoding="ascii") as f:
        return f.read()


def _bundle_pem_der_certs():
    certs = []
    body = None
    for line in _read_bundle().splitlines():
        line = line.strip()
        if line == PEM_BEGIN:
            body = []
        elif line == PEM_END:
            certs.append(base64.b64decode("".join(body).encode("ascii")))
            body = None
        elif body is not None:
            body.append(line)
    return certs


def _bundle_loaded_der_certs():
    ctx = ssl.create_default_context(cafile=certifi.where())
    return ctx.get_ca_certs(binary_form=True)


def _sha256_fingerprints(certs):
    return set(hashlib.sha256(der).hexdigest() for der in certs)


def test_emsign_ecc_root_ca_g3_removed():
    fingerprints = _sha256_fingerprints(_bundle_loaded_der_certs())
    assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints


def test_emsign_ecc_root_ca_g3_not_in_pem():
    fingerprints = _sha256_fingerprints(_bundle_pem_der_certs())
    assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints


def test_bundle_loads_with_expected_cert_count():
    assert len(_bundle_loaded_der_certs()) == EXPECTED_CERT_COUNT


def test_pem_cert_count_matches_loaded_count():
    content = _read_bundle()
    assert EMSIGN_ECC_ROOT_CA_G3_LABEL not in content
    assert content.count(PEM_BEGIN) == EXPECTED_CERT_COUNT
    assert len(_bundle_pem_der_certs()) == EXPECTED_CERT_COUNT


# Ported from upstream certifi/tests/test_certify.py (pip does not vendor
# certifi's tests).
def test_cabundle_exists():
    assert os.path.exists(certifi.where())


def test_read_contents():
    content = _read_bundle()
    assert PEM_BEGIN in content
