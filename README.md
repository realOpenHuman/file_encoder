# PDF Mnemonic Encryption Tool

Encrypt and decrypt PDF files with AES-256-GCM and 24-word BIP39 mnemonics.

## Overview

This tool provides a secure, human-friendly way to protect PDF files. Instead of managing long encryption keys, it derives a 256-bit AES key from a standard BIP39 mnemonic phrase (24 English words). The encrypted data is stored in a `.cryp` file using Base85 encoding, making it easy to back up or transfer.

**Who is this for?**  
Anyone who needs strong file encryption and prefers a recoverable, offline key format (mnemonic words) rather than raw cryptographic keys stored on disk or in the cloud.

## Features

- **AES-256-GCM encryption** – authenticated encryption that ensures both confidentiality and integrity.
- **BIP39 mnemonic key derivation** – 24-word phrase generated or entered by the user, easy to write down and store offline.
- **Base85 encoded output** – encrypted data saved as a `.cryp` file.
- **Interactive CLI** – simple terminal prompts for encryption and decryption.
- **Tamper detection** – any modification of the ciphertext or wrong mnemonic causes decryption to fail (cryptographic integrity check).

## Tech Stack

- **Language**: Python 3
- **Libraries**: `cryptography`, `mnemonic`
- **Algorithms**: AES-256-GCM, HKDF (SHA-256), BIP39

## Project Structure

```
.
├── pdfencoder.py       # Main script with encrypt/decrypt logic
├── mnemonic.txt        # Example mnemonic (for reference only; do not use)
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.6 or higher
- `pip` package manager

### Installation

1. Clone or download this repository.
2. Install the required Python packages:

```bash
pip install cryptography mnemonic
```

> If you prefer to use a virtual environment, create and activate one before running the above command.

No external services or API keys are needed.

### Running the Tool

From the project directory, run:

```bash
python pdfencoder.py
```

Follow the interactive prompts to encrypt or decrypt a PDF file.

## Usage

### Encryption

1. Run the script.
2. When asked `encode/decode?(e/d)`, type `e` and press Enter.
3. If you already have a 24-word mnemonic, type `y` and paste it. Otherwise, type `n` to generate a new one.  
   **Important**: The tool will display the generated mnemonic. Write it down and keep it safe.
4. Enter the path to the PDF file you want to encrypt (e.g., `document.pdf`).
5. The encrypted data will be saved as a `.cryp` file in the same folder, with the suffix `_encrypted`.
6. Store your mnemonic securely – it is the only way to decrypt the file later.

### Decryption

1. Run the script.
2. Type `d` at the `encode/decode?` prompt.
3. Enter your 24-word mnemonic.
4. Enter the path to the `.cryp` file.
5. If the mnemonic is correct and the file is intact, the original PDF will be restored as `*_decrypted.pdf` in the same folder.

### Example interaction

```
encode/decode?(e/d) e
Do you have a mnemonic words? (y/n) n
Your mnemonic words: acoustic unfair hunt member gossip palace zone strike stereo patient remain stem escape satisfy crawl double cluster seed alpha reopen canal smoke scatter finish
Enter the path of the PDF file to encrypt: report.pdf
the encrypted file has been saved as: report_encrypted.cryp
```

## Security Notes

- **Mnemonic is the only recovery key** – write it down on paper and store it physically. Do not store it online.
- **Anyone with the mnemonic can decrypt the file** – keep it confidential.
- **Tampered or corrupted `.cryp` files will fail to decrypt** – this is a security feature; there is no recovery method without the correct mnemonic and an untampered file.
- The file `mnemonic.txt` in this repository is an example only; never use it for real data.

## Testing

No automated test suite is included in this repository. To manually verify the encryption, you can:

1. Encrypt a sample PDF.
2. Decrypt it with the same mnemonic and confirm the file is identical.
3. Attempt decryption with a wrong mnemonic to see the error message.

If you encounter unexpected behavior, please open an issue.

## Roadmap

Based on the current code, future improvements could include:

- CLI arguments for non-interactive use (e.g., `python pdfencoder.py encrypt input.pdf`).
- Support for additional file types beyond PDF.
- Password-based key derivation as an alternative to mnemonics.
- Unit tests for the core encryption/decryption logic.

## Contributing

Contributions are welcome. To get started:

1. Fork the repository and clone it locally.
2. Install the dependencies as described above.
3. Make your changes and test them manually.
4. Open a pull request with a clear description of your changes.

For significant changes, please open an issue first to discuss what you would like to add or modify.

## License

License information was not found in this repository.