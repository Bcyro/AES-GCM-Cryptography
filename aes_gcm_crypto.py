"""
AES-GCM encryption/decryption module for secure text encryption.

AES-GCM (Galois/Counter Mode) provides both confidentiality and authenticity.
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class AESGCMCrypto:
    """Encrypt and decrypt text using AES-GCM."""

    # AES supports 128, 192, or 256-bit keys; I use 256-bit (32 bytes)
    KEY_SIZE = 32  # 256 bits
    NONCE_SIZE = 12  # 96 bits (recommended for GCM)
    TAG_SIZE = 16  # 128 bits (default and recommended)

    @staticmethod
    def derive_key(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
        """
        Derive a 256-bit key from a password using PBKDF2.

        Args:
            password: Password string to derive key from
            salt: Optional salt bytes (generated if not provided)

        Returns:
            Tuple of (key, salt)
        """
        if salt is None:
            salt = os.urandom(16)

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=AESGCMCrypto.KEY_SIZE,
            salt=salt,
            iterations=100000,
        )
        key = kdf.derive(password.encode())
        return key, salt

    @staticmethod
    def encrypt(plaintext: str, key: bytes, associated_data: bytes = None) -> bytes:
        """
        Encrypt plaintext using AES-GCM.

        Args:
            plaintext: Text to encrypt
            key: 256-bit encryption key
            associated_data: Optional additional authenticated data (not encrypted)

        Returns:
            nonce + ciphertext + tag (all concatenated as bytes)
        """
        if len(key) != AESGCMCrypto.KEY_SIZE:
            raise ValueError(f"Key must be {AESGCMCrypto.KEY_SIZE} bytes")

        nonce = os.urandom(AESGCMCrypto.NONCE_SIZE)
        cipher = AESGCM(key)

        ciphertext = cipher.encrypt(nonce, plaintext.encode(), associated_data)
        # Return nonce + ciphertext (ciphertext includes the authentication tag)
        return nonce + ciphertext

    @staticmethod
    def decrypt(encrypted_data: bytes, key: bytes, associated_data: bytes = None) -> str:
        """
        Decrypt AES-GCM encrypted data.

        Args:
            encrypted_data: Encrypted bytes (nonce + ciphertext + tag)
            key: 256-bit decryption key
            associated_data: Optional additional authenticated data (must match encryption)

        Returns:
            Decrypted plaintext string
        """
        if len(key) != AESGCMCrypto.KEY_SIZE:
            raise ValueError(f"Key must be {AESGCMCrypto.KEY_SIZE} bytes")

        # Extract nonce and ciphertext
        nonce = encrypted_data[:AESGCMCrypto.NONCE_SIZE]
        ciphertext = encrypted_data[AESGCMCrypto.NONCE_SIZE:]

        cipher = AESGCM(key)
        plaintext = cipher.decrypt(nonce, ciphertext, associated_data)
        return plaintext.decode()

    @staticmethod
    def encrypt_with_password(plaintext: str, password: str) -> str:
        """
        Encrypt text using a password (convenience method).

        Args:
            plaintext: Text to encrypt
            password: Password to derive key from

        Returns:
            Base64-encoded string of salt + nonce + ciphertext + tag
        """
        key, salt = AESGCMCrypto.derive_key(password)
        encrypted = AESGCMCrypto.encrypt(plaintext, key)
        return base64.b64encode(salt + encrypted).decode()

    @staticmethod
    def decrypt_with_password(encrypted_b64: str, password: str) -> str:
        """
        Decrypt text using a password (convenience method).

        Args:
            encrypted_b64: Base64-encoded encrypted data
            password: Password to derive key from

        Returns:
            Decrypted plaintext
        """
        encrypted_data = base64.b64decode(encrypted_b64)
        salt = encrypted_data[:16]
        encrypted = encrypted_data[16:]

        key, _ = AESGCMCrypto.derive_key(password, salt)
        return AESGCMCrypto.decrypt(encrypted, key)
