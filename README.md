# UH Secure Staff Chat

A secure internal messaging web app for University of Hertfordshire staff, built as my **final year project** for the BSc (Hons) Computer Science (Cyber Security and Networks).

Staff in the School of Engineering & Computer Science sometimes need to discuss confidential matters (student cases, exam boards, HR issues). General-purpose chat tools store that data on third-party servers. This project explores how a small, self-hosted chat system on the university LAN can protect those conversations using standard security controls.

**Tech stack:** Python, Flask, SQLite, `cryptography` (Fernet / AES-128-CBC + HMAC-SHA256), Werkzeug, Jinja2, HTML/CSS

---

## Security features

| Threat | Control in this app |
|---|---|
| Stolen or leaked password database | Passwords hashed with Werkzeug (salted PBKDF2/scrypt); plaintext passwords are never stored |
| Someone copies the database file | Messages encrypted at rest with Fernet (AES + HMAC). The key lives in an environment variable, not in the code or the database |
| Brute-force / password guessing | Account locks for 1 minute after 3 failed logins; every failure is logged |
| Unattended logged-in computer | Session expires after 5 minutes of inactivity |
| Cross-site request forgery (CSRF) | Every form carries a per-session random token checked on each POST |
| Session hijacking / fixation | Session is reset on login; cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when served over HTTPS |
| Weak passwords | Minimum password length enforced at registration |
| SQL injection | All queries use parameterised statements |
| Unauthorised access to pages | `login_required` decorator protects every private route |
| Lack of accountability | Audit log records registrations, logins, failed logins, logouts and messages sent; each user sees their own activity |
| Leaked secrets in source control | Secret key and encryption key loaded from environment variables; database and `.env` are git-ignored |

## How it works

```
Browser ──HTTPS (recommended)──▶ Flask app ──▶ SQLite
                                   │            ├─ users (username, password hash, lockout state)
                                   │            ├─ messages (Fernet-encrypted text)
                                   │            └─ audit_logs
                                   └─ keys from environment variables
```

1. A staff member registers; the password is hashed before it is stored.
2. On login, failed attempts are counted and the account is locked after three.
3. A message is encrypted with the server key before it is written to the database, and decrypted only when shown to its sender or recipient.
4. Security-relevant actions are written to the audit log.

## Run it locally

```bash
git clone https://github.com/ar24abw/UH-secure-staff-chat.git
cd UH-secure-staff-chat/web_app
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Create fresh secrets and export them (or put them in a .env file you load yourself)
python generate_keys.py
export FLASK_SECRET_KEY=...       # Windows PowerShell: $env:FLASK_SECRET_KEY="..."
export MESSAGE_ENCRYPTION_KEY=...

python app.py
```

Open http://127.0.0.1:5000, register two accounts, and send a message between them.

## Known limitations and next steps

This is an academic prototype. Honest limitations, and how I would address them in production:

- **Server-side encryption, not end-to-end.** The server holds the key, so an attacker with full server access could read messages. Next step: per-user key pairs (e.g. libsodium) so only the recipient can decrypt.
- **No transport encryption built in.** Run behind a reverse proxy (Nginx/Caddy) with TLS.
- **No multi-factor authentication.** Next step: TOTP-based MFA.
- **Login messages reveal whether a username exists** (via the lockout counter). Next step: uniform error messages and IP-based rate limiting.
- **No key rotation.** Next step: Fernet `MultiFernet` to rotate keys without losing old messages.
- **SQLite and Flask's development server** are fine for a demo, not for many users. Next step: PostgreSQL and Gunicorn, containerised with Docker.

## Author

**Abdul Rehman**, BSc (Hons) Computer Science (Cyber Security and Networks), University of Hertfordshire, Upper Second Class Honours.
