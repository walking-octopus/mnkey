import pgpy
import sys
from mnemonic import Mnemonic
from pgpy.packet import PrivKeyV4
from pgpy.packet.fields import EdDSAPriv, ECDSAPriv
from pgpy.packet.types import MPI
from pgpy.constants import PubKeyAlgorithm, SymmetricKeyAlgorithm
from pgpy import PGPKey


def prompt_mnemonic():
    print("Enter your 24-word mnemonic phrase:")
    words = []
    for i in range(24):
        word = input(f"Word {i+1}: ").strip().lower()
        words.append(word)
    return words


def restore_key(pubkey_source):
    pubkey_data = pubkey_source.read()
    pubkey, _ = pgpy.PGPKey.from_blob(pubkey_data)

    if pubkey.is_protected or not pubkey.is_public:
        print("ERROR: Please provide a public key, not private key.", file=sys.stderr)
        sys.exit(1)

    phrase = prompt_mnemonic()

    m = Mnemonic()
    s_bytes = m.to_entropy(" ".join(phrase))
    s = int.from_bytes(s_bytes, byteorder="big")

    privkey = reconstruct_key(pubkey, s)

    if privkey:
        print("Key restored successfully!\n")
        print(privkey)
        print("\nRemember to generate new subkeys and publish updated public key.")

        fingerprint = privkey.fingerprint
        if fingerprint == pubkey.fingerprint:
            print(f"\nFingerprint verified: {fingerprint}")
        else:
            print(f"\nWARNING: Fingerprint mismatch!", file=sys.stderr)
            print(f"  Expected: {pubkey.fingerprint}", file=sys.stderr)
            print(f"  Got: {fingerprint}", file=sys.stderr)
    else:
        print("ERROR: Failed to reconstruct private key.", file=sys.stderr)
        sys.exit(1)


def reconstruct_key(pubkey, s):
    pub_packet = pubkey._key
    priv_packet = PrivKeyV4()

    priv_packet.pkalg = pub_packet.pkalg
    priv_packet.created = pub_packet.created

    keymaterial_class = {
        PubKeyAlgorithm.EdDSA: EdDSAPriv,
        PubKeyAlgorithm.ECDSA: ECDSAPriv,
    }.get(pub_packet.pkalg)
    if not keymaterial_class:
        raise ValueError(f"Unsupported algorithm: {pub_packet.pkalg}")

    priv_packet.keymaterial = keymaterial_class()
    priv_packet.keymaterial.oid = pub_packet.keymaterial.oid
    priv_packet.keymaterial.p = pub_packet.keymaterial.p
    priv_packet.keymaterial.s = MPI(s)

    # Set encryption parameters (unencrypted)
    priv_packet.s2k_usage = 0
    priv_packet.encalg = SymmetricKeyAlgorithm.Plaintext

    privkey = PGPKey()
    privkey._key = priv_packet

    return privkey
