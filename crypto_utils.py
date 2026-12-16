"""
crypto_utils.py - Encryption module (Person 3)

Everything secret happens here, on the user's own device:
  1. Each user has an X25519 key pair. The private key never leaves the device.
  2. Two users combine their own private key with the other's public key
     (Elliptic-Curve Diffie-Hellman) and both get the SAME shared secret,
     without ever sending it over the network.
  3. HKDF-SHA256 turns that shared secret into a 256-bit AES key.
  4. Messages are encrypted with AES-256-GCM, which gives confidentiality
     AND integrity: if anyone changes even one bit, decryption fails.

Group chats use "client-side fan-out": the sender encrypts the message
separately for every member with the pairwise key it shares with them.
The server still learns nothing, and there is no group key to leak.
"""

import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")


# ---------------------------------------------------------------- helpers
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ---------------------------------------------------------------- key pair
def load_or_create_private_key(username: str) -> X25519PrivateKey:
    """Load this user's private key from keys/<username>.key, or create it.

    Keeping the key on disk means the user's fingerprint stays the same
    between runs, so friends can verify it once.
    """
    os.makedirs(KEY_DIR, exist_ok=True)
    path = os.path.join(KEY_DIR, f"{username}.key")
    if os.path.exists(path):
        with open(path, "rb") as f:
            return X25519PrivateKey.from_private_bytes(f.read())
    key = X25519PrivateKey.generate()
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(raw)
    return key


def public_key_to_b64(private_key: X25519PrivateKey) -> str:
    """The public half, as text, safe to send to the server."""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64e(raw)


def fingerprint(public_key_b64: str) -> str:
    """Short SHA-256 fingerprint of a public key, for checking identities
    face to face (defends against a server that swaps keys = MITM)."""
    digest = hashlib.sha256(b64d(public_key_b64)).hexdigest().upper()[:24]
    return " ".join(digest[i:i + 4] for i in range(0, len(digest), 4))


# ---------------------------------------------------------------- key exchange
def derive_shared_key(my_private: X25519PrivateKey, their_public_b64: str,
                      me: str, them: str) -> bytes:
    """X25519 Diffie-Hellman + HKDF -> 32-byte AES key.

    Both sides compute exactly the same key. The usernames are mixed in
    (sorted, so the order is the same on both sides) to bind the key to
    this pair of users.
    """
    their_public = X25519PublicKey.from_public_bytes(b64d(their_public_b64))
    shared_secret = my_private.exchange(their_public)
    pair = "|".join(sorted([me, them])).encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"e2e-messenger-v1|" + pair,
    ).derive(shared_secret)


# ---------------------------------------------------------------- encryption
def _aad(sender: str, recipient: str, group: bool) -> bytes:
    """Associated data: authenticated but not secret. Binds the message to
    who sent it, who it is for, and whether it is a group or private message,
    so the server cannot re-route it or turn a group message into a private one."""
    aad = f"{sender}->{recipient}"
    if group:
        aad += "|group"
    return aad.encode("utf-8")


def encrypt_message(key: bytes, plaintext: str, sender: str, recipient: str,
                    group: bool = False) -> dict:
    """AES-256-GCM encrypt. A fresh random 12-byte nonce for every message."""
    nonce = os.urandom(12)
    aad = _aad(sender, recipient, group)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}


def decrypt_message(key: bytes, nonce_b64: str, ciphertext_b64: str,
                    sender: str, recipient: str, group: bool = False) -> str:
    """AES-256-GCM decrypt. Raises ValueError if the message was tampered with."""
    aad = _aad(sender, recipient, group)
    try:
        plaintext = AESGCM(key).decrypt(b64d(nonce_b64), b64d(ciphertext_b64), aad)
    except InvalidTag:
        raise ValueError("Integrity check FAILED: message was modified in transit")
    return plaintext.decode("utf-8")


if __name__ == "__main__":
    # Quick self-test: python crypto_utils.py
    a = X25519PrivateKey.generate()
    b = X25519PrivateKey.generate()
    ka = derive_shared_key(a, public_key_to_b64(b), "ali", "sara")
    kb = derive_shared_key(b, public_key_to_b64(a), "sara", "ali")
    assert ka == kb, "shared keys differ!"
    box = encrypt_message(ka, "Hello Sara!", "ali", "sara")
    print("Ciphertext :", box["ciphertext"])
    print("Decrypted  :", decrypt_message(kb, box["nonce"], box["ciphertext"], "ali", "sara"))
    bad = b64d(box["ciphertext"])
    bad = bytes([bad[0] ^ 1]) + bad[1:]
    try:
        decrypt_message(kb, box["nonce"], b64e(bad), "ali", "sara")
    except ValueError as e:
        print("Tamper test:", e)
    print("Self-test passed.")
