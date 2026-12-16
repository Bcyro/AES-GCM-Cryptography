#!/usr/bin/env python3
"""
Interactive CLI tool for AES-GCM encryption and decryption.
"""

import sys
import argparse
from getpass import getpass
from aes_gcm_crypto import AESGCMCrypto


def encrypt_command(args):
    """Handle encryption command."""
    if args.message:
        plaintext = args.message
    else:
        plaintext = input("Enter message to encrypt: ")

    if args.password:
        password = args.password
    else:
        password = getpass("Enter password: ")

    encrypted = AESGCMCrypto.encrypt_with_password(plaintext, password)
    print(f"\nEncrypted message:\n{encrypted}")
    return encrypted


def decrypt_command(args):
    """Handle decryption command."""
    if args.encrypted:
        encrypted = args.encrypted
    else:
        encrypted = input("Paste encrypted message: ")

    if args.password:
        password = args.password
    else:
        password = getpass("Enter password: ")

    try:
        decrypted = AESGCMCrypto.decrypt_with_password(encrypted, password)
        print(f"\nDecrypted message:\n{decrypted}")
        return decrypted
    except Exception as e:
        print(f"\n[FAILED] Decryption failed: {e}")
        print("   (Wrong password or corrupted data)")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="AES-GCM Encryption/Decryption Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py encrypt -m "Hello World" -p "password"
  python cli.py encrypt  # Interactive mode
  python cli.py decrypt -e "BASE64DATA" -p "password"
  python cli.py decrypt  # Interactive mode
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # Encrypt subcommand
    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt a message")
    encrypt_parser.add_argument(
        "-m", "--message", help="Message to encrypt (prompted if not provided)"
    )
    encrypt_parser.add_argument(
        "-p", "--password", help="Password (prompted if not provided)"
    )

    # Decrypt subcommand
    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt a message")
    decrypt_parser.add_argument(
        "-e", "--encrypted", help="Encrypted message (pasted if not provided)"
    )
    decrypt_parser.add_argument(
        "-p", "--password", help="Password (prompted if not provided)"
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "encrypt":
        encrypt_command(args)
    elif args.command == "decrypt":
        decrypt_command(args)


if __name__ == "__main__":
    main()
