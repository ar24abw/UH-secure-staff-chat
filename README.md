# UH Secure Staff Chat

A secure internal messaging web app for University of Hertfordshire staff, built as my **final year project** for the BSc (Hons) Computer Science (Cyber Security and Networks).

Staff in the School of Engineering & Computer Science sometimes need to discuss confidential matters. General-purpose chat tools store that data on third-party servers. This project explores how a small, self-hosted chat system on the university LAN can protect those conversations using standard security controls.

**Tech stack:** Python, Flask, SQLite, `cryptography` (Fernet / AES-128-CBC + HMAC-SHA256), Werkzeug, Jinja2, HTML/CSS

---

## Security features

Every item below is implemented in `web_app/app.py` and the templates.

### Built for the final year project

| Threat | Control |
|---|---|
| Stolen password database | Passwords are stored only as salted scrypt hashes (Werkzeug `generate_password_hash`), never in plain text |
| Someone copies the database file | Messages are encrypted with Fernet (AES-128-CBC with an HMAC-SHA256 integrity check) before they are saved, and decrypted only when shown to the sender or recipient |
| Password guessing | After 3 wrong passwords an account is locked for 1 minute; the login page shows how many attempts are left |
| Unattended logged-in computer | Sessions expire after 5 minutes of inactivity |
| Access without logging in | A `login_required` decorator sends anyone without a session back to the login page (dashboard and logout) |
| SQL injection | Every database query uses parameterised `?` placeholders |
| Cross-site scripting (XSS) | Messages, usernames and logs are rendered through Jinja2 templates with auto-escaping on, and no output is marked `safe` |
| Lack of accountability | An audit log records registrations, logins, failed logins against existing accounts, logouts and messages sent |
| Bad input | Empty fields are rejected, passwords must be confirmed, and duplicate usernames are refused |

### Hardening added after submission

| Threat | Control |
|---|---|
| Secrets leaked through source control | The Flask secret key and the message encryption key are read from environment variables (`generate_keys.py` creates them); the database and `.env` are git-ignored |
| Cross-site request forgery (CSRF) | Every POST form carries a random per-session token that is checked on submit |
| Session fixation | The session is cleared and recreated at login |
| Cookie theft | Session cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` when `SESSION_COOKIE_SECURE=1` |
| Weak passwords | New passwords must be at least 8 characters |
| Tampered form data | Messages can only be sent to an existing user other than yourself |
| Information leaking between users | Each user's dashboard shows only their own audit entries |
| Debug console exposed | Flask debug mode is off unless `FLASK_DEBUG=1` is set |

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
- **Login messages reveal whether a username exists** (only existing accounts show an attempts counter), and failed logins for unknown usernames are not logged. Next step: identical error messages, logging every failure, and IP-based rate limiting.
- **Logout is a GET link**, so it is not covered by the CSRF check. Next step: make logout a POST form.
- **No key rotation.** Next step: Fernet `MultiFernet` to rotate keys without losing old messages.
- **SQLite and Flask's development server** are fine for a demo, not for many users. Next step: PostgreSQL and Gunicorn, containerised with Docker.

## Author

**Abdul Rehman**, BSc (Hons) Computer Science (Cyber Security and Networks), University of Hertfordshire, Upper Second Class Honours.
