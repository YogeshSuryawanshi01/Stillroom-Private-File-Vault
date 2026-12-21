[README.md](https://github.com/user-attachments/files/36667400/README.md)
# Stillroom local vault

Stillroom keeps the existing one-page interface and runs its vault and file cryptography in Python on your computer. The server binds to `127.0.0.1` only.

## Run it

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:8765>. Create a local vault with an account name and a master password of at least 12 characters. The server saves the account, a random salt, an Argon2id-derived verifier, and activity counts in `stillroom-vault.json`. The password and encryption key are not written there.

Files up to 50 MiB are encrypted and decrypted in the local Python process. Protected files use AES-256-GCM with a fresh random salt and nonce. Their format is versioned; files produced by the earlier browser-only Stillroom prototype are not compatible with this version.

## Security notes

- Argon2id derives the vault root key. HKDF derives a separate key for each file, and AES-GCM authenticates encrypted data and metadata.
- The derived root key is held in process memory only while the vault session is active. Lock the vault or stop the Python process to clear it.
- Flask uses an HTTP-only, same-site session cookie, request CSRF tokens, security response headers, and login throttling. The app accepts requests only from loopback.
- The local vault JSON file is ignored by Git. Keep it and any encrypted files in locations you control.
- This is a local application. Do not expose its port to your network or deploy this development server as a public service.
