from flask import Flask, render_template, request, redirect, url_for, session, flash
import os, sqlite3, smtplib, random, string, base64, hashlib
from datetime import datetime, timedelta
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev_secret_key')
DB_PATH = os.getenv('DATABASE', './data/password_manager.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# Derive a URL-safe Fernet key from APP_KEY env var
def derive_fernet_key(app_key):
    # hash and base64-url encode first 32 bytes
    h = hashlib.sha256(app_key.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(h)

APP_KEY = os.getenv('APP_KEY', 'default_app_key_change_me_please')
FERNET = Fernet(derive_fernet_key(APP_KEY))

def send_otp_email(to_email, otp):
    smtp_host = os.getenv('SMTP_HOST')
    smtp_port = int(os.getenv('SMTP_PORT', '587'))
    smtp_user = os.getenv('SMTP_USER')
    smtp_pass = os.getenv('SMTP_PASS')
    smtp_from = os.getenv('SMTP_FROM', smtp_user)

    body = f"""Subject: Your OTP\n\nYour OTP code: {otp}\nIt expires in 5 minutes."""

    try:
        server = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
        server.starttls()
        server.login(smtp_user, smtp_pass)
        server.sendmail(smtp_from, to_email, body)
        server.quit()
        return True
    except Exception as e:
        print('SMTP error:', e)
        return False

def generate_otp(length=6):
    return ''.join(random.choices(string.digits, k=length))

@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip()
        password = request.form['password']
        password2 = request.form['password2']
        if password != password2:
            flash('Passwords do not match', 'error')
            return redirect(url_for('register'))
        db = get_db()
        c = db.cursor()
        try:
            c.execute('INSERT INTO users (email, password_hash) VALUES (?, ?)', (email, generate_password_hash(password)))
            db.commit()
            flash('Registered. Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Email already registered', 'error')
            return redirect(url_for('register'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip()
        password = request.form['password']
        db = get_db()
        c = db.cursor()
        c.execute('SELECT id, password_hash FROM users WHERE email = ?', (email,))
        user = c.fetchone()
        if not user or not check_password_hash(user['password_hash'], password):
            flash('Invalid credentials', 'error')
            return redirect(url_for('login'))
        # generate and store OTP
        otp = generate_otp(6)
        expires = (datetime.utcnow() + timedelta(minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
        c.execute('INSERT INTO otps (user_id, otp_code, expires_at) VALUES (?, ?, ?)', (user['id'], otp, expires))
        db.commit()
        sent = send_otp_email(email, otp)
        if not sent:
            flash('Failed to send OTP. Check SMTP settings.', 'error')
            return redirect(url_for('login'))
        session['mfa_user_id'] = user['id']
        session['mfa_email'] = email
        return redirect(url_for('verify_otp'))
    return render_template('login.html')

@app.route('/verify_otp', methods=['GET', 'POST'])
def verify_otp():
    if 'mfa_user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        otp_sub = request.form['otp'].strip()
        db = get_db()
        c = db.cursor()
        c.execute('SELECT id, otp_code, expires_at, used FROM otps WHERE user_id = ? ORDER BY id DESC LIMIT 1', (session['mfa_user_id'],))
        row = c.fetchone()
        if not row or row['used'] == 1 or row['otp_code'] != otp_sub or datetime.strptime(row['expires_at'], '%Y-%m-%d %H:%M:%S') < datetime.utcnow():
            flash('Invalid or expired OTP', 'error')
            return redirect(url_for('verify_otp'))
        c.execute('UPDATE otps SET used = 1 WHERE id = ?', (row['id'],))
        db.commit()
        session['user_id'] = session.pop('mfa_user_id')
        session.pop('mfa_email', None)
        return redirect(url_for('dashboard'))
    return render_template('verify_otp.html')

def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    db = get_db()
    c = db.cursor()
    user_id = session['user_id']
    if request.method == 'POST' and request.form.get('action') == 'add':
        title = request.form['title'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        if not title or not username or not password:
            flash('All fields required', 'error')
            return redirect(url_for('dashboard'))
        token = FERNET.encrypt(password.encode()).decode()
        c.execute('INSERT INTO credentials (user_id, title, username, encrypted_password) VALUES (?, ?, ?, ?)', (user_id, title, username, token))
        db.commit()
        flash('Credential saved', 'success')
        return redirect(url_for('dashboard'))
    c.execute('SELECT * FROM credentials WHERE user_id = ? ORDER BY id DESC', (user_id,))
    creds = c.fetchall()
    # decrypt passwords for display (demo only)
    rows = []
    for r in creds:
        try:
            dec = FERNET.decrypt(r['encrypted_password'].encode()).decode()
        except Exception:
            dec = '[decryption failed]'
        rows.append({'title': r['title'], 'username': r['username'], 'password': dec})
    return render_template('dashboard.html', creds=rows)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    # create DB if missing
    import create_db
    app.run(debug=True)
