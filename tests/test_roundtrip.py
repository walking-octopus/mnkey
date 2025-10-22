import pytest
import pgpy
from src.up import mnemonize
from src.down import reconstruct_key
from mnemonic import Mnemonic


@pytest.fixture(
    params=[
        (pgpy.constants.PubKeyAlgorithm.EdDSA, pgpy.constants.EllipticCurveOID.Ed25519),
        (
            pgpy.constants.PubKeyAlgorithm.ECDSA,
            pgpy.constants.EllipticCurveOID.SECP256K1,
        ),
    ]
)
def pgp_key(request):
    """Generate a test PGP key with various algorithms."""
    algorithm, curve = request.param
    return pgpy.PGPKey.new(algorithm, curve)


def test_roundtrip(pgp_key):
    """Test that a key can be backed up to mnemonic and restored."""
    original_fingerprint = pgp_key.fingerprint

    phrase = mnemonize(pgp_key)
    assert len(phrase) == 24, "Mnemonic should be 24 words"

    m = Mnemonic()
    s_bytes = m.to_entropy(" ".join(phrase))
    s = int.from_bytes(s_bytes, byteorder="big")

    pubkey = pgp_key.pubkey
    restored_key = reconstruct_key(pubkey, s)

    assert (
        restored_key.fingerprint == original_fingerprint
    ), f"Fingerprint mismatch: expected {original_fingerprint}, got {restored_key.fingerprint}"
