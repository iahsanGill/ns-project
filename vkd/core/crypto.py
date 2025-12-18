"""
Cryptographic Utilities for VKD
"""

import hashlib
import os
import secrets
from typing import Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def sha256(data: bytes) -> bytes:
    """Compute SHA256 hash."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Compute SHA256 hash and return as hex string."""
    return hashlib.sha256(data).hexdigest()


def generate_symmetric_key() -> bytes:
    """Generate a 256-bit symmetric key."""
    return secrets.token_bytes(32)


def encrypt_file(plaintext: bytes, key: bytes) -> Tuple[bytes, bytes]:
    """
    Encrypt file with AES-256-GCM.
    
    Returns:
        Tuple of (ciphertext, nonce)
    """
    nonce = os.urandom(12)  # 96-bit nonce for GCM
    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    # Append the authentication tag
    ciphertext_with_tag = ciphertext + encryptor.tag
    return ciphertext_with_tag, nonce


def decrypt_file(ciphertext_with_tag: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Decrypt file with AES-256-GCM.
    
    Returns:
        Decrypted plaintext
    """
    # Extract tag (last 16 bytes)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    
    cipher = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce, tag),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()
