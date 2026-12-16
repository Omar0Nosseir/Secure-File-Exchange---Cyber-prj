# SFX: Secure File Exchange

Encrypts and signs a file for one recipient; verifies it before releasing it. Needs Python 3.10+.

## Setup
    pip install -r requirements.txt
    pip install pytest
    python -m pytest            # run all tests

## Use (Alice sends report.pdf to Bob)
Each person creates keys (password of 10+ characters):

    python sfx.py keygen alice        # on Alice's computer
    python sfx.py keygen bob          # on Bob's computer

They swap the `.pub` files (in `~/.sfx/`), then confirm each fingerprint **by phone or in person**.
The owner reads it from `python sfx.py fingerprint <their .pub>`; the other types it into:

    python sfx.py trust bob bob.pub       # Alice
    python sfx.py trust alice alice.pub   # Bob

Send and receive:

    python sfx.py encrypt report.pdf --from alice --to bob
    python sfx.py decrypt report.pdf.sfx --as bob --from alice

The result goes to `received/`. Existing files are never overwritten.
To try both people on one computer, put `--home demo_alice` or `--home demo_bob` before the command.

## Package format (version SFX1)
Header (160 bytes): magic `SFX1` (4), ephemeral X25519 key (32), wrap nonce (12),
wrapped file key (48), recipient fingerprint (32), signer fingerprint (32).
Body: AES-256-GCM chunks of 64 KiB plaintext plus 16-byte tag. Nonce = 11-byte counter + last-chunk flag;
the header is associated data. Plaintext = 2-byte name length, filename, file bytes.
Trailer: Ed25519 signature over `"SFX1 signature" || SHA-256(header || body)`.

Key wrap: HKDF-SHA256(X25519 shared secret, salt = ephemeral key || recipient key,
info = `"SFX1 wrap"` || signer fp || recipient fp), then AES-256-GCM.
Private keys: scrypt (n=2^17, r=8, p=1), then AES-256-GCM.

## Limitations
- No protection against malware on either device, weak passwords, replay of an old package, or deletion.
- File size and sender/recipient fingerprints are visible. No forward secrecy for the recipient key.
- A crash during decryption can leave a `.sfx-*` temporary file in the output folder; delete it.
- Owner-only file permissions apply on Linux/macOS; on Windows, folder permissions decide access.
- Coursework: not independently audited.
