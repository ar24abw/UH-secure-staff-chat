"""Print fresh secret values for the app's environment variables."""
import secrets

from cryptography.fernet import Fernet

print(f"FLASK_SECRET_KEY={secrets.token_hex(32)}")
print(f"MESSAGE_ENCRYPTION_KEY={Fernet.generate_key().decode()}")
