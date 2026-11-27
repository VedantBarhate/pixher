# Pixher 🖼️🔐

**Hide any file inside a PNG image — encrypted with a password.**

Pixher is a small command-line tool that encrypts a file with AES-GCM and encodes the encrypted bytes as the pixels of a PNG image. The result looks like a colourful block of random noise. Give the image and the password to `pixher decrypt` and you get your original file back.

---

## How it works

```
 file ──► + filename ──► zlib compress ──► AES-128-GCM encrypt ──► bytes → RGB pixels ──► <uuid>.png
```

1. **Bundle** – the original filename is stored together with the file contents, so it can be restored later.
2. **Compress** – the data is compressed with `zlib`.
3. **Encrypt** – the data is encrypted with **AES-128 in GCM mode** (authenticated encryption).
4. **Key derivation** – the password is hashed with SHA-512, then a key is derived with **PBKDF2** using a random 32-byte salt.
5. **Encode** – every 3 encrypted bytes become one RGB pixel, laid out in a square PNG named with a random UUID.

Decryption reverses the process: read the pixels → recover the bytes → verify and decrypt → decompress → write the file back.

## Features

- Encrypt any file type (documents, archives, images, etc.) into a single PNG
- Password-protected with authenticated encryption (tampering or a wrong password is detected)
- Original filename is preserved inside the encrypted payload
- Password prompts are hidden (no echo) and confirmed on encryption
- Simple CLI built with [Click](https://click.palletsprojects.com/)

## Requirements

- Python 3.8+
- [Pillow](https://pypi.org/project/pillow/)
- [PyCryptodome](https://pypi.org/project/pycryptodome/)
- [Click](https://pypi.org/project/click/)

## Installation

```bash
git clone https://github.com/VedantBarhate/pixher.git
cd pixher
pip install pillow pycryptodome click
```

## Usage

### Encrypt a file into a PNG

```bash
python pixher.py encrypt example.pdf
```

```
Enter a strong password:
Confirm password:
File successfully encrypted and saved as PNG: 9294ae78-791f-4cd7-8f26-fadb51ed0a3a.png
```

### Decrypt a PNG back into the original file

```bash
python pixher.py decrypt 9294ae78-791f-4cd7-8f26-fadb51ed0a3a.png
```

```
Enter the password for decryption:
Decrypted successfully to file: _example.pdf
```

The restored file is saved in the current directory with the original name prefixed by an underscore (`_`), so it never overwrites the original.

### Other commands

```bash
python pixher.py about     # short description and usage examples
python pixher.py --help    # list all commands
```

## Project structure

| File | Description |
|------|-------------|
| `pixher.py` | CLI entry point (`encrypt`, `decrypt`, `about` commands) |
| `pixher_code.py` | Core logic: key derivation, AES-GCM encryption/decryption, file ⇄ PNG conversion |
| `example.pdf` | Sample file to try the tool with |
| `_example.pdf` | Example of a decrypted output |
| `*.png` | Example encrypted image |
| `pixher` | Pre-built Linux (x86-64) executable of the tool |

## Using the pre-built Linux binary

On a 64-bit Linux machine you can skip the Python setup:

```bash
chmod +x pixher
./pixher encrypt example.pdf
./pixher decrypt <image>.png
```

## Important notes

- **Remember your password.** There is no recovery mechanism — without it, the file cannot be restored.
- **Keep the PNG lossless.** Don't resize, compress, convert, or upload it somewhere that re-encodes images (many social apps and messengers do), or the hidden data will be corrupted. Sharing it as a file/document attachment is safest.
- **Image size grows with the file.** The PNG is roughly as large as the encrypted file, so large files produce large images.
- A wrong password or damaged image will fail to decrypt rather than produce the original file.

## Disclaimer

Pixher is a hobby/learning project. It uses well-established primitives (AES-GCM, PBKDF2), but it has not been independently audited — don't rely on it to protect highly sensitive data.


## Author

Made by [Vedant Barhate](https://github.com/VedantBarhate).
