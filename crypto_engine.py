"""Cryptographic engine for Secret Image Messenger.

Provides PBKDF2-HMAC-SHA256 key derivation and authenticated encryption/decryption
using AES-256-GCM.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC_HEADER = b"SIM1"
ALGO_ID_AES_GCM = b"\x01"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
DEFAULT_ITERATIONS = 600_000

ALGO_AES_GCM = "AES-GCM"


def derive_key(
    password: str,
    salt: bytes,
    iterations: int = DEFAULT_ITERATIONS,
) -> bytes:
    """Derive a 256-bit symmetric key from a password and salt using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password tidak boleh kosong.")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt harus berukuran {SALT_SIZE} byte.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_message(plaintext: str, password: str) -> bytes:
    """Encrypt a UTF-8 message using AES-256-GCM and pack it into a binary payload.

    Payload layout:
        [4B magic 'SIM1'][1B algo_id][16B salt][12B nonce][NB ciphertext+tag]
    """
    if not plaintext:
        raise ValueError("Pesan tidak boleh kosong.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aad = MAGIC_HEADER + ALGO_ID_AES_GCM
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    return MAGIC_HEADER + ALGO_ID_AES_GCM + salt + nonce + ciphertext


def decrypt_message(payload: bytes, password: str) -> str:
    """Decrypt a binary payload produced by encrypt_message.

    Raises:
        ValueError: If payload format is invalid, password is empty, or authentication fails.
    """
    min_length = len(MAGIC_HEADER) + 1 + SALT_SIZE + NONCE_SIZE + 16
    if len(payload) < min_length or not payload.startswith(MAGIC_HEADER):
        raise ValueError("Format payload tidak valid atau tidak berisi pesan terenkripsi.")

    if payload[4:5] != ALGO_ID_AES_GCM:
        raise ValueError("Algoritma enkripsi pada payload tidak didukung (hanya AES-GCM).")

    offset = 5
    salt = payload[offset : offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = payload[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = payload[offset:]

    key = derive_key(password, salt)
    aad = payload[:5]

    try:
        plaintext_bytes = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Dekripsi gagal: password salah atau data telah rusak.") from exc

    return plaintext_bytes.decode("utf-8")
