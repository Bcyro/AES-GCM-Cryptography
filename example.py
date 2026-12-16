#!/usr/bin/env python3
"""
Example usage of AES-GCM encryption/decryption.
"""

from aes_gcm_crypto import AESGCMCrypto
import os


def example_with_password():
    """Example: Encrypt and decrypt using a password."""
    print("=" * 60)
    print("AES-GCM Encryption Example (using password)")
    print("=" * 60)

    plaintext = "This is a secret message!"
    password = "MySecurePassword123"

    print(f"\nOriginal message: {plaintext}")
    print(f"Password: {password}")

    # Encrypt
    encrypted = AESGCMCrypto.encrypt_with_password(plaintext, password)
    print(f"\nEncrypted (Base64): {encrypted}")

    # Decrypt with correct password
    decrypted = AESGCMCrypto.decrypt_with_password(encrypted, password)
    print(f"Decrypted message: {decrypted}")

    # Try to decrypt with wrong password
    print("\nTrying to decrypt with wrong password...")
    try:
        wrong = AESGCMCrypto.decrypt_with_password(encrypted, "WrongPassword")
        print(f"Decrypted: {wrong}")
    except Exception as e:
        print(f"[FAILED] Decryption failed (as expected): {type(e).__name__}")


def example_with_key():
    """Example: Encrypt and decrypt using a raw key."""
    print("\n" + "=" * 60)
    print("AES-GCM Encryption Example (using raw key)")
    print("=" * 60)

    plaintext = "Another secret message"
    key = os.urandom(32)  # Generate a random 256-bit key

    print(f"\nOriginal message: {plaintext}")
    print(f"Key (hex): {key.hex()}")

    # Encrypt
    encrypted = AESGCMCrypto.encrypt(plaintext, key)
    print(f"\nEncrypted (hex): {encrypted.hex()}")

    # Decrypt
    decrypted = AESGCMCrypto.decrypt(encrypted, key)
    print(f"Decrypted message: {decrypted}")


def example_with_associated_data():
    """Example: Encrypt with additional authenticated data (AAD)."""
    print("\n" + "=" * 60)
    print("AES-GCM with Associated Authenticated Data (AAD)")
    print("=" * 60)

    plaintext = "Confidential data"
    key = os.urandom(32)
    aad = b"user@example.com"  # e.g., email or timestamp

    print(f"\nOriginal message: {plaintext}")
    print(f"Associated Data (AAD): {aad.decode()}")

    # Encrypt with AAD
    encrypted = AESGCMCrypto.encrypt(plaintext, key, aad)
    print(f"Encrypted (hex): {encrypted.hex()}")

    # Decrypt with correct AAD
    decrypted = AESGCMCrypto.decrypt(encrypted, key, aad)
    print(f"Decrypted message: {decrypted}")

    # Try to decrypt with wrong AAD
    print("\nTrying to decrypt with wrong AAD...")
    try:
        wrong_aad = b"hacker@evil.com"
        decrypted = AESGCMCrypto.decrypt(encrypted, key, wrong_aad)
        print(f"Decrypted: {decrypted}")
    except Exception as e:
        print(f"[FAILED] Decryption failed (as expected): {type(e).__name__}")


if __name__ == "__main__":
    example_with_password()
    example_with_key()
    example_with_associated_data()

    print("\n" + "=" * 60)
    print("All examples completed successfully!")
    print("=" * 60)
