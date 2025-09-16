# Password Manager with MFA (Flask + SQLite)

This is a simple Flask-based password manager demo with email OTP MFA and encrypted credential storage.

**Features**
- User registration & login (bcrypt via werkzeug.security)
- Email OTP for second-factor authentication (SMTP)
- Encrypted credentials using Fernet (AES-based) from cryptography
- SQLite for storage (no DB server required)
- Minimal HTML templates (Jinja2)

## Setup (local)
1. Create a virtualenv and activate it:
   ```bash
   python -m venv venv
   source venv/bin/activate  # on Windows use venv\Scripts\activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and fill in values (SMTP, SECRET_KEY, APP_KEY).
4. Run the app:
   ```bash
   flask run
   ```
   or
   ```bash
   python app.py
   ```
5. Open http://127.0.0.1:5000

## Security notes
- Do not commit `.env` to GitHub.
- Use a strong `APP_KEY` (kept secret) and `SECRET_KEY` for Flask sessions.
- For production use HTTPS and a proper mail provider.
