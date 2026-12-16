# AES-GCM Encryption/Decryption Application

A Python application for encrypting and decrypting text using AES-256 in Galois/Counter Mode (GCM).

## Features

- **AES-256-GCM**: Strong encryption with 256-bit keys
- **Password-Based Encryption**: Derives encryption keys from passwords using PBKDF2
- **Authenticated Encryption**: GCM mode provides both confidentiality and authenticity
- **Associated Authenticated Data (AAD)**: Optional additional data that's authenticated but not encrypted
- **CLI Tool**: Interactive command-line interface for encryption/decryption

## Installation

### Prerequisites
- Python 3.7+

### Setup

```bash
pip install -r requirements.txt
```

## Usage

### As a Library

```python
from aes_gcm_crypto import AESGCMCrypto

# Encrypt with password
plaintext = "Secret message"
password = "MyPassword123"
encrypted = AESGCMCrypto.encrypt_with_password(plaintext, password)
print(f"Encrypted: {encrypted}")

# Decrypt with password
decrypted = AESGCMCrypto.decrypt_with_password(encrypted, password)
print(f"Decrypted: {decrypted}")
```

### Advanced Usage

```python
import os
from aes_gcm_crypto import AESGCMCrypto

# Using raw 256-bit keys
key = os.urandom(32)
plaintext = "Secret message"

# Encrypt
encrypted = AESGCMCrypto.encrypt(plaintext, key)

# Decrypt
decrypted = AESGCMCrypto.decrypt(encrypted, key)

# With Associated Authenticated Data
aad = b"user@example.com"
encrypted_aad = AESGCMCrypto.encrypt(plaintext, key, aad)
decrypted_aad = AESGCMCrypto.decrypt(encrypted_aad, key, aad)
```

### Command Line Interface

```bash
# Interactive encryption
python cli.py encrypt
# > Enter message to encrypt: Hello World
# > Enter password: MyPassword

# Non-interactive encryption
python cli.py encrypt -m "Hello World" -p "MyPassword"

# Interactive decryption
python cli.py decrypt
# > Paste encrypted message: (paste base64 data)
# > Enter password: MyPassword

# Non-interactive decryption
python cli.py decrypt -e "BASE64DATA" -p "MyPassword"
```

### Running Examples

```bash
python example.py
```

This runs three examples:
1. **Password-based encryption**: Encrypt with a password, decrypt with correct/wrong password
2. **Raw key encryption**: Use a randomly generated 256-bit key
3. **Associated Authenticated Data**: Encrypt with AAD, demonstrate that tampering with AAD fails

## How It Works

### Key Derivation
- **Algorithm**: PBKDF2-HMAC-SHA256
- **Iterations**: 100,000
- **Salt**: 16 random bytes
- **Output**: 256-bit key (32 bytes)

### Encryption
- **Algorithm**: AES-256-GCM
- **Nonce**: 96 bits (12 bytes), randomly generated
- **Tag**: 128 bits (16 bytes, authentication tag)
- **Output**: nonce + ciphertext + tag

### Format (password-based)
```
Base64(salt (16 bytes) + nonce (12 bytes) + ciphertext + tag (16 bytes))
```

## Security Properties

✓ **Confidentiality**: AES-256 encryption protects data from unauthorized reading
✓ **Authenticity**: GCM authentication tag detects tampering
✓ **Key Derivation**: PBKDF2 with 100,000 iterations resists brute-force attacks
✓ **Randomness**: Each encryption generates a unique nonce and salt

## Important Notes

- Each encryption generates a **new random nonce and salt**, so the same message encrypted twice will produce different ciphertexts
- If the password or ciphertext is modified, decryption will fail with an `InvalidTag` exception
- The application uses `cryptography` library's hardware-backed implementations where available

## Files

- `aes_gcm_crypto.py`: Core encryption/decryption module
- `cli.py`: Interactive command-line tool
- `example.py`: Example usage demonstrations
- `requirements.txt`: Python package dependencies

## Dependencies

- `cryptography>=41.0.0`: Cryptographic algorithms

## License

This example is provided for educational purposes.
