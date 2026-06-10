# PDF Mnemonic Encryption Tool

Encrypt and decrypt PDF files with AES-256-GCM and a human-readable 24-word BIP39 mnemonic.

## Overview

This tool provides strong, authenticated encryption for PDF files while replacing traditional cryptographic keys with a standard 24-word mnemonic phrase. The mnemonic is easy to write down and store offline, making it a recoverable and user-friendly alternative to raw key material.

The encrypted output is a single `.cryp` file encoded in Base85, suitable for backup, transfer, or archival. Decryption is only possible with the correct mnemonic and an unmodified encrypted file — any tampering or wrong mnemonic is immediately detected.

## Features

- **AES-256-GCM encryption** – provides both confidentiality and integrity through authenticated encryption.
- **BIP39 mnemonic key derivation** – 24-word phrase derived from a 256-bit entropy seed via HKDF-SHA256.
- **Base85-encoded output** – encrypted file uses a compact, printable encoding (`.cryp` extension).
- **Interactive command-line interface** – simple terminal prompts for encryption and decryption.
- **Tamper detection** – decryption fails (with an error message) if the ciphertext has been modified or the mnemonic is incorrect.

## Tech Stack

- **Language**: Python 3 (3.6+)
- **Libraries**: `cryptography`, `mnemonic`
- **Algorithms**: AES-256-GCM, HKDF (SHA‑256), BIP39

## Project Structure

```
.
├── pdfencoder.py       # Main script: encryption, decryption, and CLI
├── mnemonic.txt        # Example mnemonic (for illustration only – do not use)
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.6 or later
- `pip` (Python package manager)

### Installation

1. Clone this repository or download the source files.
2. Install the required Python packages:

   ```bash
   pip install cryptography mnemonic
   ```

   Using a virtual environment is recommended but optional.

### Configuration

No environment variables, API keys, or external services are required. The tool works entirely offline.

### Running the Tool

From the project directory, execute:

```bash
python pdfencoder.py
```

The interactive CLI will guide you through encryption or decryption.

## Usage

### Encrypt a PDF

1. Run `python pdfencoder.py`.
2. At the prompt `encode/decode?(e/d)`, type **e** and press Enter.
3. Choose whether you already have a 24-word mnemonic:
   - If **yes** (y): paste your existing mnemonic.
   - If **no** (n): a new mnemonic will be generated for you. **Write it down and store it safely** – it is the only way to decrypt later.
4. Enter the path to the PDF file (e.g., `report.pdf`).
5. The tool produces a `.cryp` file in the same directory (e.g., `report_encrypted.cryp`).

### Decrypt a PDF

1. Run `python pdfencoder.py`.
2. Type **d** at the `encode/decode?` prompt.
3. Provide your 24-word mnemonic.
4. Enter the path to the `.cryp` file.
5. If the mnemonic is correct and the file is intact, the original PDF is restored as `*_decrypted.pdf` in the same folder.

### Example Session

```
encode/decode?(e/d) e
Do you have a mnemonic words? (y/n) n
Your mnemonic words: acoustic unfair hunt member gossip palace zone strike stereo patient remain stem escape satisfy crawl double cluster seed alpha reopen canal smoke scatter finish
Enter the path of the PDF file to encrypt: report.pdf
the encrypted file has been saved as: report_encrypted.cryp
```

## Security Notes

- **The mnemonic is the sole recovery key.** Write it down on paper and keep it physically safe. Do not store it digitally or online.
- **Anyone with the mnemonic can decrypt the file.** Protect it accordingly.
- **Corrupted or tampered `.cryp` files cannot be decrypted.** This is by design – there is no recovery method without the correct mnemonic and an unaltered file.
- The file `mnemonic.txt` included in this repository contains an example mnemonic. **Never use it for real data.**

## Testing

This repository does not currently include an automated test suite. To manually verify the tool, you can:

1. Encrypt a test PDF.
2. Decrypt it with the same mnemonic and compare it to the original.
3. Attempt decryption with an incorrect mnemonic or a modified `.cryp` file to confirm error handling.

If you discover unexpected behaviour, please open an issue.

## Roadmap

Based on the existing codebase, potential future enhancements include:

- Non-interactive mode via command-line arguments (e.g., `python pdfencoder.py encrypt input.pdf`)
- Support for additional file types beyond PDF
- Optional password-based key derivation as an alternative to mnemonics
- Automated unit tests for core cryptographic functions

## Contributing

Contributions are welcome. To get started:

1. Fork the repository and clone it locally.
2. Install the required dependencies (`pip install cryptography mnemonic`).
3. Make your changes and test them manually.
4. Submit a pull request with a clear description of what you have changed.

For larger changes, please open an issue first to discuss your ideas.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.