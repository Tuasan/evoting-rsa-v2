from datetime import datetime, timedelta
import hashlib
import os
import secrets
import smtplib

import requests
from email.message import EmailMessage
from pathlib import Path
from functools import wraps
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import Index, text, or_
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError, VerificationError, InvalidHashError
)


BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(
    os.environ.get("APP_DATA_DIR", BASE_DIR / "storage")
)

DATA_DIR.mkdir(parents=True, exist_ok=True)

KEY_DIR = DATA_DIR / "keys"
KEY_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL:
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace(
            "postgres://", "postgresql://", 1
        )
    app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
else:
    app.config["SQLALCHEMY_DATABASE_URI"] = (
        "sqlite:///" + (DATA_DIR / "evoting.db").as_posix()
    )

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("FLASK_SECRET_KEY chua duoc cau hinh")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)

password_hasher = PasswordHasher()


@app.after_request
def set_security_headers(response):
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net "
        "https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com "
        "https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    return response


@app.errorhandler(429)
def rate_limit_exceeded(error):
    return render_template("rate_limited.html"), 429


def login_limit_key():
    identifier = ""
    try:
        identifier = request.form.get("identifier", "").strip().lower()
    except Exception:
        identifier = ""
    return get_remote_address() + ":" + identifier


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=True)
    phone = db.Column(db.String(20), unique=True, nullable=True)
    identity_id = db.Column(db.String(100), unique=True, nullable=False)
    address = db.Column(db.String(255), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), nullable=False, default="voter")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    is_deleted = db.Column(db.Boolean, nullable=False, default=False)
    email_verified = db.Column(db.Boolean, nullable=False, default=False)

    __table_args__ = (
        db.CheckConstraint(
            "role IN ('admin', 'voter')",
            name="check_valid_role",
        ),
        db.CheckConstraint(
            "email IS NOT NULL OR phone IS NOT NULL",
            name="check_login_identifier",
        ),
        Index(
            "one_admin_only",
            "role",
            unique=True,
            sqlite_where=text("role = 'admin'"),
            postgresql_where=text("role = 'admin'"),
        ),
    )


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=datetime.utcnow,
    )

    user = db.relationship("User")


class EmailVerificationToken(db.Model):
    __tablename__ = "email_verification_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=datetime.utcnow,
    )

    user = db.relationship("User")


class Election(db.Model):
    __tablename__ = "elections"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=True)
    start_at = db.Column(db.DateTime, nullable=False)
    end_at = db.Column(db.DateTime, nullable=False)
    status = db.Column(
        db.String(10), nullable=False, default="draft"
    )

    candidates = db.relationship(
        "Candidate",
        back_populates="election",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        db.CheckConstraint(
            "status IN ('draft', 'open', 'closed')",
            name="check_election_status",
        ),
    )


class Candidate(db.Model):
    __tablename__ = "candidates"

    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(
        db.Integer,
        db.ForeignKey("elections.id", ondelete="CASCADE"),
        nullable=False,
    )
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=True)

    election = db.relationship(
        "Election", back_populates="candidates"
    )


class ElectionEligibility(db.Model):
    __tablename__ = "election_eligibility"

    id = db.Column(db.Integer, primary_key=True)

    election_id = db.Column(
        db.Integer,
        db.ForeignKey("elections.id"),
        nullable=False,
    )

    identity_id = db.Column(db.String(100), nullable=False)
    voted = db.Column(db.Boolean, nullable=False, default=False)

    election = db.relationship("Election")

    __table_args__ = (
        db.UniqueConstraint(
            "election_id",
            "identity_id",
            name="unique_eligible_voter_per_election",
        ),
    )


class Ballot(db.Model):
    __tablename__ = "ballots"

    id = db.Column(db.Integer, primary_key=True)

    election_id = db.Column(
        db.Integer,
        db.ForeignKey("elections.id"),
        nullable=False,
        index=True,
    )

    encrypted_key = db.Column(db.LargeBinary, nullable=False)
    nonce = db.Column(db.LargeBinary, nullable=False)
    ciphertext = db.Column(db.LargeBinary, nullable=False)

    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=datetime.utcnow,
    )


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Vui long dang nhap truoc.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            user = db.session.get(User, session["user_id"])

            if user is None or not user.is_active:
                session.clear()
                flash("Tai khoan khong con hoat dong.", "error")
                return redirect(url_for("login"))

            if user.role != role:
                flash("Ban khong co quyen truy cap trang nay.", "error")
                return redirect(url_for("dashboard"))

            return view(*args, **kwargs)
        return wrapped
    return decorator


def encrypt_ballot(election_id, candidate_id):

    key_path = KEY_DIR / "public_key.pem"

    if not key_path.exists():
        raise RuntimeError("Chua tao khoa RSA cong khai.")

    public_key = serialization.load_pem_public_key(
        key_path.read_bytes()
    )

    aes_key = AESGCM.generate_key(bit_length=256)
    aes = AESGCM(aes_key)
    nonce = os.urandom(12)

    ballot_data = json.dumps({
        "election_id": election_id,
        "candidate_id": candidate_id,
    }).encode("utf-8")

    ciphertext = aes.encrypt(nonce, ballot_data, None)

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return encrypted_key, nonce, ciphertext


def decrypt_ballot(encrypted_key, nonce, ciphertext):

    private_key_path = KEY_DIR / "private_key.pem"

    if not private_key_path.exists():
        raise RuntimeError("Khong tim thay khoa rieng RSA.")

    private_key = serialization.load_pem_private_key(
        private_key_path.read_bytes(),
        password=None,
    )

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aes = AESGCM(aes_key)
    plaintext = aes.decrypt(nonce, ciphertext, None)

    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        
        old_data = plaintext.decode("utf-8")
        parts = dict(
            item.split("=", 1)
            for item in old_data.split(";")
        )
        data = {
            "election_id": int(parts["election"]),
            "candidate_id": int(parts["candidate"]),
        }

    return data


def _smtp_configured():
    return bool(
        os.environ.get("SMTP_HOST")
        and os.environ.get("SMTP_USER")
        and os.environ.get("SMTP_PASSWORD")
    )


def send_reset_email(user, reset_link):
    if not _smtp_configured():
        return False

    smtp_from = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER")
    msg = EmailMessage()
    msg["Subject"] = "Dat lai mat khau - He thong Bo phieu Dien tu"
    msg["From"] = smtp_from
    if user.email:
        msg["To"] = user.email
    else:
        return False
    msg.set_content(
        "Ban vua yeu cau dat lai mat khau.\n"
        "Nhan vao lien ket sau trong vong 30 phut (chi dung 1 lan):\n"
        f"{reset_link}\n"
        "Neu ban khong yeu cau, hay bo qua email nay."
    )

    host = os.environ.get("SMTP_HOST")
    port = int(os.environ.get("SMTP_PORT", "587"))
    use_tls = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"

    if use_tls:
        server = smtplib.SMTP(host, port, timeout=20)
        server.starttls()
    else:
        server = smtplib.SMTP_SSL(host, port, timeout=20)
    try:
        server.login(
            os.environ.get("SMTP_USER"),
            os.environ.get("SMTP_PASSWORD"),
        )
        server.send_message(msg)
    finally:
        server.quit()
    return True


def send_email_via_resend(to_email, subject, html_body, text_body=""):
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    if not api_key or not to_email:
        return False
    sender = os.environ.get("RESEND_FROM", "onboarding@resend.dev").strip()
    try:
        response = requests.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "from": sender,
                "to": [to_email],
                "subject": subject,
                "html": html_body,
                "text": text_body or subject,
            },
            timeout=20,
        )
    except Exception:
        app.logger.exception("Failed to call Resend API")
        return False
    if response.status_code not in (200, 201):
        app.logger.warning(
            "Resend API tra %s: %s",
            response.status_code,
            response.text[:500],
        )
        return False
    return True


def create_and_send_verification(user):
    if not user.email:
        return False, None
    EmailVerificationToken.query.filter_by(
        user_id=user.id, used=False
    ).delete()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    token = EmailVerificationToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=datetime.utcnow() + timedelta(hours=24),
        used=False,
    )
    db.session.add(token)
    db.session.commit()
    verify_link = url_for(
        "verify_email", token=raw_token, _external=True
    )
    sent = send_email_via_resend(
        user.email,
        "Xac minh email - He thong Bo phieu Dien tu",
        (
            "<p>Ban vua dang ky tai khoan bo phieu dien tu.</p>"
            "<p>Nhan vao lien ket sau trong vong 24 gio de xac minh "
            "email cua ban. Chi sau khi xac minh, ban moi duoc vao "
            "phong bo phieu.</p>"
            f'<p><a href="{verify_link}">Xac minh email cua toi</a></p>'
            f"<p>Neu nut khong mo duoc, copy lien ket nay vao trinh "
            f"duyet:<br>{verify_link}</p>"
            "<p>Neu ban khong dang ky, hay bo qua email nay.</p>"
        ),
        (
            "Nhan vao lien ket sau trong vong 24 gio de xac minh "
            f"email cua ban:\n{verify_link}\n"
            "Chi sau khi xac minh, ban moi duoc vao phong bo phieu."
        ),
    )
    if not sent:
        app.logger.warning(
            "Chua cau hinh Resend, link xac minh email "
            "(chi dung de test local): %s",
            verify_link,
        )
    return sent, verify_link


def email_verified_or_redirect(user):
    if user is None or user.role == "admin":
        return None
    if not user.email or not user.email_verified:
        flash(
            "Ban can xac minh email truoc khi bo phieu. "
            "He thong da gui link xac minh vao email cua ban.",
            "error",
        )
        return redirect(url_for("verify_email_page"))
    return None


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        identity_id = request.form.get("identity_id", "").strip()
        email = request.form.get("email", "").strip().lower() or None
        phone = request.form.get("phone", "").strip() or None
        address = request.form.get("address", "").strip() or None
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not full_name or not identity_id:
            flash("Vui long nhap ho ten va ma dinh danh.", "error")
            return render_template("register.html")

        if not email and not phone:
            flash("Ban phai nhap email hoac so dien thoai.", "error")
            return render_template("register.html")

        if len(password) < 12:
            flash("Mat khau phai co it nhat 12 ky tu.", "error")
            return render_template("register.html")

        if password != confirm:
            flash("Hai mat khau khong khop.", "error")
            return render_template("register.html")

        duplicate = False
        if email and User.query.filter_by(email=email).first():
            duplicate = True
        if phone and User.query.filter_by(phone=phone).first():
            duplicate = True
        if User.query.filter_by(identity_id=identity_id).first():
            duplicate = True
        if duplicate:
            flash("Thong tin dang ky da duoc su dung.", "error")
            return render_template("register.html")

        user = User(
            full_name=full_name,
            identity_id=identity_id,
            email=email,
            phone=phone,
            address=address,
            password_hash=password_hasher.hash(password),
            role="voter",
            is_active=True,
        )

        try:
            db.session.add(user)
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception("Registration failed")
            flash("Khong the tao tai khoan. Hay kiem tra du lieu.", "error")
            return render_template("register.html")

        if user.email:
            try:
                create_and_send_verification(user)
            except Exception:
                app.logger.exception("Failed to send verification email")
                db.session.rollback()

        flash(
            "Dang ky thanh cong. Hay mo email cua ban va nhan link "
            "xac minh truoc khi bo phieu.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per 15 minutes", key_func=login_limit_key)
def login():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter(
            or_(
                User.email == identifier.lower(),
                User.phone == identifier,
            )
        ).first()

        valid_password = False

        if user and user.is_active:
            try:
                valid_password = password_hasher.verify(
                    user.password_hash, password
                )
            except (
                VerifyMismatchError,
                VerificationError,
                InvalidHashError,
            ):
                valid_password = False

        if not valid_password:
            flash("Thong tin dang nhap khong hop le.", "error")
            return render_template("login.html")

        session.clear()
        session.permanent = True
        session["user_id"] = user.id

        if user.role == "admin":
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("3 per hour")
def forgot_password():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()

        
        
        generic_message = (
            "Neu thong tin ton tai, he thong da gui huong dan "
            "dat lai mat khau."
        )

        user = None
        if identifier:
            user = User.query.filter(
                or_(
                    User.email == identifier.lower(),
                    User.phone == identifier,
                )
            ).first()

        if user and user.is_active and user.email:
            
            PasswordResetToken.query.filter_by(
                user_id=user.id, used=False
            ).delete()
            raw_token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(
                raw_token.encode("utf-8")
            ).hexdigest()
            token = PasswordResetToken(
                user_id=user.id,
                token_hash=token_hash,
                expires_at=datetime.utcnow() + timedelta(minutes=30),
                used=False,
            )
            db.session.add(token)
            db.session.commit()
            reset_link = url_for(
                "reset_password", token=raw_token, _external=True
            )
            try:
                sent = send_reset_email(user, reset_link)
            except Exception:
                app.logger.exception("Failed to send reset email")
                sent = False
            if not sent:
                
                
                app.logger.warning(
                    "Chua cau hinh SMTP, link dat lai mat khau "
                    "(chi dung de test local): %s",
                    reset_link,
                )

        flash(generic_message, "success")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    reset_token = PasswordResetToken.query.filter_by(
        token_hash=token_hash, used=False
    ).first()

    if (
        reset_token is None
        or reset_token.expires_at < datetime.utcnow()
    ):
        flash(
            "Lien ket dat lai mat khau khong hop le hoac da het han.",
            "error",
        )
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(password) < 12:
            flash("Mat khau phai co it nhat 12 ky tu.", "error")
            return render_template("reset_password.html", token=token)

        if password != confirm:
            flash("Hai mat khau khong khop.", "error")
            return render_template("reset_password.html", token=token)

        user = db.session.get(User, reset_token.user_id)
        if user is None or not user.is_active:
            flash(
                "Lien ket dat lai mat khau khong hop le.",
                "error",
            )
            return redirect(url_for("forgot_password"))

        user.password_hash = password_hasher.hash(password)
        reset_token.used = True
        db.session.commit()

        flash(
            "Dat lai mat khau thanh cong. Ban co the dang nhap.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("reset_password.html", token=token)


@app.route("/verify-email")
@login_required
def verify_email_page():
    user = db.session.get(User, session["user_id"])
    return render_template("verify_email.html", user=user)


@app.route("/verify-email/<token>")
def verify_email(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    record = EmailVerificationToken.query.filter_by(
        token_hash=token_hash, used=False
    ).first()

    if record is None or record.expires_at < datetime.utcnow():
        flash(
            "Lien ket xac minh email khong hop le hoac da het han. "
            "Hay dang nhap va gui lai email xac minh.",
            "error",
        )
        return redirect(url_for("login"))

    user = db.session.get(User, record.user_id)
    if user is None or not user.is_active:
        flash("Lien ket xac minh email khong hop le.", "error")
        return redirect(url_for("login"))

    user.email_verified = True
    record.used = True
    db.session.commit()

    flash(
        "Xac minh email thanh cong. Ban da duoc vao phong bo phieu.",
        "success",
    )
    return redirect(url_for("dashboard"))


@app.route("/resend-verification", methods=["POST"])
@login_required
@limiter.limit("3 per hour")
def resend_verification():
    user = db.session.get(User, session["user_id"])
    if user is None or not user.is_active:
        session.clear()
        return redirect(url_for("login"))
    if user.role == "admin":
        flash("Tai khoan admin khong can xac minh email.", "error")
        return redirect(url_for("dashboard"))
    if not user.email:
        flash(
            "Tai khoan cua ban chua co email. Hay them email o trang "
            "Ho so truoc khi xac minh.",
            "error",
        )
        return redirect(url_for("profile"))
    if user.email_verified:
        flash("Email cua ban da duoc xac minh roi.", "success")
        return redirect(url_for("dashboard"))
    try:
        create_and_send_verification(user)
    except Exception:
        app.logger.exception("Failed to resend verification email")
        db.session.rollback()
    flash(
        "He thong da gui lai email xac minh. Hay kiem tra hop thu "
        "va ca muc Spam trong vong 24 gio.",
        "success",
    )
    return redirect(url_for("verify_email_page"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = db.session.get(User, session["user_id"])

    if user is None or not user.is_active:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower() or None
        phone = request.form.get("phone", "").strip() or None
        address = request.form.get("address", "").strip() or None
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        

        if not full_name:
            flash("Ho ten khong duoc de trong.", "error")
            return render_template("profile.html", user=user)

        if not email and not phone:
            flash("Ban phai nhap email hoac so dien thoai.", "error")
            return render_template("profile.html", user=user)

        email_changed = email != user.email
        phone_changed = phone != user.phone
        password_change = bool(new_password or confirm_password)

        if email_changed or phone_changed or password_change:
            
            
            try:
                password_ok = password_hasher.verify(
                    user.password_hash, current_password
                )
            except (
                VerifyMismatchError,
                VerificationError,
                InvalidHashError,
            ):
                password_ok = False
            if not password_ok:
                flash("Mat khau hien tai khong dung.", "error")
                return render_template("profile.html", user=user)

        if email_changed or phone_changed:
            
            duplicate = False
            if email_changed and email and User.query.filter_by(
                email=email
            ).first():
                duplicate = True
            if phone_changed and phone and User.query.filter_by(
                phone=phone
            ).first():
                duplicate = True
            if duplicate:
                flash("Thong tin dang ky da duoc su dung.", "error")
                return render_template("profile.html", user=user)

        if password_change:
            if len(new_password) < 12:
                flash("Mat khau moi phai co it nhat 12 ky tu.", "error")
                return render_template("profile.html", user=user)
            if new_password != confirm_password:
                flash("Hai mat khau moi khong khop.", "error")
                return render_template("profile.html", user=user)
            user.password_hash = password_hasher.hash(new_password)

        
        if email_changed:
            user.email_verified = False

        user.full_name = full_name
        user.email = email
        user.phone = phone
        user.address = address
        db.session.commit()

        if email_changed and email:
            try:
                create_and_send_verification(user)
            except Exception:
                app.logger.exception("Failed to send verification email")
                db.session.rollback()
            flash(
                "Cap nhat thong tin thanh cong. Email moi cua ban can "
                "duoc xac minh lai truoc khi bo phieu, hay mo email "
                "va nhan link xac minh.",
                "success",
            )
            return redirect(url_for("verify_email_page"))

        flash("Cap nhat thong tin thanh cong.", "success")
        return redirect(url_for("profile"))

    return render_template("profile.html", user=user)


@app.route("/dashboard")
@login_required
def dashboard():
    user = db.session.get(User, session["user_id"])

    if user is None or not user.is_active:
        session.clear()
        return redirect(url_for("login"))

    if user.role == "admin":
        return redirect(url_for("admin_dashboard"))

    return render_template("dashboard.html", user=user)


@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    user = db.session.get(User, session["user_id"])
    voter_count = User.query.filter_by(role="voter").count()

    return render_template(
        "dashboard.html",
        user=user,
        voter_count=voter_count,
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("Ban da dang xuat.", "success")
    return redirect(url_for("index"))


@app.route("/admin/users")
@role_required("admin")
def manage_users():
    users = User.query.order_by(User.id.asc()).all()
    return render_template("admin_users.html", users=users)


@app.route("/admin/users/<int:user_id>/deactivate", methods=["POST"])
@role_required("admin")
def deactivate_user(user_id):
    target = db.get_or_404(User, user_id)
    current = db.session.get(User, session["user_id"])

    if target.id == current.id:
        flash("Ban khong the khoa chinh tai khoan cua minh.", "error")
        return redirect(url_for("manage_users"))

    if target.role == "admin":
        flash("Khong the khoa tai khoan admin duy nhat.", "error")
        return redirect(url_for("manage_users"))

    target.is_active = False
    db.session.commit()
    flash("Da khoa tai khoan.", "success")
    return redirect(url_for("manage_users"))


@app.route("/admin/users/<int:user_id>/activate", methods=["POST"])
@role_required("admin")
def activate_user(user_id):
    target = db.get_or_404(User, user_id)

    if target.is_deleted:
        flash(
            "Tai khoan da bi xoa, khong the mo lai. "
            "Hay tao tai khoan moi neu can.",
            "error",
        )
        return redirect(url_for("manage_users"))

    target.is_active = True
    db.session.commit()
    flash("Da mo lai tai khoan.", "success")
    return redirect(url_for("manage_users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@role_required("admin")
def delete_user(user_id):
    target = db.get_or_404(User, user_id)
    current = db.session.get(User, session["user_id"])

    if target.id == current.id:
        flash("Ban khong the xoa chinh tai khoan cua minh.", "error")
        return redirect(url_for("manage_users"))

    if target.role == "admin":
        flash("Khong the xoa tai khoan admin duy nhat.", "error")
        return redirect(url_for("manage_users"))

    
    
    
    target.is_active = False
    target.is_deleted = True
    db.session.commit()
    flash("Da xoa tai khoan (xoa mem). Phieu bau da bo van duoc giu.", "success")
    return redirect(url_for("manage_users"))


@app.route("/admin/elections")
@role_required("admin")
def manage_elections():
    elections = Election.query.order_by(Election.id.desc()).all()
    return render_template(
        "admin_elections.html", elections=elections
    )


@app.route("/admin/elections/create", methods=["GET", "POST"])
@role_required("admin")
def create_election():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        try:
            start_at = datetime.strptime(
                request.form.get("start_at", ""),
                "%Y-%m-%dT%H:%M",
            )
            end_at = datetime.strptime(
                request.form.get("end_at", ""),
                "%Y-%m-%dT%H:%M",
            )
        except ValueError:
            flash("Ngay gio khong hop le.", "error")
            return render_template("election_form.html", election=None)

        if not title:
            flash("Ten cuoc bo phieu khong duoc de trong.", "error")
        elif start_at >= end_at:
            flash("Thoi gian ket thuc phai sau thoi gian bat dau.", "error")
        else:
            election = Election(
                title=title,
                description=description,
                start_at=start_at,
                end_at=end_at,
                status="draft",
            )
            db.session.add(election)
            db.session.commit()
            flash("Da tao cuoc bo phieu o trang thai nhap.", "success")
            return redirect(url_for("manage_elections"))

    return render_template("election_form.html", election=None)


@app.route("/admin/elections/<int:election_id>/edit",
           methods=["GET", "POST"])
@role_required("admin")
def edit_election(election_id):
    election = db.get_or_404(Election, election_id)

    if election.status != "draft":
        flash("Chi co the sua cuoc bo phieu o trang thai nhap.", "error")
        return redirect(url_for("manage_elections"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        try:
            start_at = datetime.strptime(
                request.form.get("start_at", ""),
                "%Y-%m-%dT%H:%M",
            )
            end_at = datetime.strptime(
                request.form.get("end_at", ""),
                "%Y-%m-%dT%H:%M",
            )
        except ValueError:
            flash("Ngay gio khong hop le.", "error")
            return render_template(
                "election_form.html", election=election
            )

        if not title:
            flash("Ten cuoc bo phieu khong duoc de trong.", "error")
        elif start_at >= end_at:
            flash("Thoi gian ket thuc phai sau thoi gian bat dau.", "error")
        else:
            election.title = title
            election.description = description
            election.start_at = start_at
            election.end_at = end_at
            db.session.commit()
            flash("Da cap nhat cuoc bo phieu.", "success")
            return redirect(url_for("manage_elections"))

    return render_template("election_form.html", election=election)


@app.route("/admin/elections/<int:election_id>")
@role_required("admin")
def election_detail(election_id):
    election = db.get_or_404(Election, election_id)
    return render_template(
        "admin_election_detail.html",
        election=election,
        now=datetime.now(),
    )


@app.route("/admin/elections/<int:election_id>/candidates/add",
           methods=["POST"])
@role_required("admin")
def add_candidate(election_id):
    election = db.get_or_404(Election, election_id)

    if election.status != "draft":
        flash("Khong the them ung vien sau khi mo cuoc bo phieu.", "error")
        return redirect(url_for("election_detail", election_id=election.id))

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()

    if not name:
        flash("Ten ung vien khong duoc de trong.", "error")
    else:
        db.session.add(Candidate(
            election_id=election.id,
            name=name,
            description=description,
        ))
        db.session.commit()
        flash("Da them ung vien.", "success")

    return redirect(url_for("election_detail", election_id=election.id))


@app.route("/admin/elections/<int:election_id>/candidates/<int:candidate_id>/delete",
           methods=["POST"])
@role_required("admin")
def delete_candidate(election_id, candidate_id):
    election = db.get_or_404(Election, election_id)
    candidate = db.get_or_404(Candidate, candidate_id)

    if candidate.election_id != election.id:
        return "Ung vien khong thuoc cuoc bo phieu nay.", 404

    if election.status != "draft":
        flash("Chi co the xoa ung vien khi cuoc bo phieu con o trang thai nhap.", "error")
    else:
        db.session.delete(candidate)
        db.session.commit()
        flash("Da xoa ung vien.", "success")

    return redirect(url_for("election_detail", election_id=election.id))


@app.route("/admin/elections/<int:election_id>/open", methods=["POST"])
@role_required("admin")
def open_election(election_id):
    election = db.get_or_404(Election, election_id)
    now = datetime.now()

    if election.status != "draft":
        flash("Cuoc bo phieu khong con o trang thai nhap.", "error")
    elif len(election.candidates) < 2:
        flash("Can it nhat hai ung vien de mo cuoc bo phieu.", "error")
    elif not (election.start_at <= now < election.end_at):
        flash("Chi co the mo trong khoang thoi gian da thiet lap.", "error")
    else:
        election.status = "open"
        db.session.commit()
        flash("Cuoc bo phieu da duoc mo.", "success")

    return redirect(url_for("election_detail", election_id=election.id))


@app.route("/admin/elections/<int:election_id>/close", methods=["POST"])
@role_required("admin")
def close_election(election_id):
    election = db.get_or_404(Election, election_id)

    if election.status == "closed":
        flash("Cuoc bo phieu da dong.", "error")
    else:
        election.status = "closed"
        db.session.commit()
        flash("Cuoc bo phieu da dong.", "success")

    return redirect(url_for("election_detail", election_id=election.id))


@app.route("/admin/elections/<int:election_id>/delete", methods=["POST"])
@role_required("admin")
def delete_election(election_id):
    election = db.get_or_404(Election, election_id)

    if election.status != "draft":
        flash("Chi co the xoa cuoc bo phieu o trang thai nhap.", "error")
    else:
        db.session.delete(election)
        db.session.commit()
        flash("Da xoa cuoc bo phieu nhap.", "success")
        return redirect(url_for("manage_elections"))

    return redirect(url_for("election_detail", election_id=election.id))


@app.route(
    "/admin/elections/<int:election_id>/eligibility",
    methods=["GET", "POST"],
)
@role_required("admin")
def manage_eligibility(election_id):
    election = db.get_or_404(Election, election_id)

    if request.method == "POST":
        if election.status != "draft":
            flash(
                "Chi duoc sua danh sach khi cuoc bo phieu con o trang thai nhap.",
                "error",
            )
            return redirect(
                url_for("manage_eligibility", election_id=election.id)
            )

        identity_id = request.form.get("identity_id", "").strip()

        if not identity_id:
            flash("Ma dinh danh khong duoc de trong.", "error")
        elif ElectionEligibility.query.filter_by(
            election_id=election.id,
            identity_id=identity_id,
        ).first():
            flash("Ma dinh danh da co trong danh sach.", "error")
        else:
            entry = ElectionEligibility(
                election_id=election.id,
                identity_id=identity_id,
            )
            db.session.add(entry)
            db.session.commit()
            flash("Da them ma dinh danh vao danh sach.", "success")

        return redirect(
            url_for("manage_eligibility", election_id=election.id)
        )

    entries = ElectionEligibility.query.filter_by(
        election_id=election.id
    ).order_by(ElectionEligibility.id.desc()).all()

    return render_template(
        "admin_eligibility.html",
        election=election,
        entries=entries,
    )


@app.route(
    "/admin/elections/<int:election_id>/eligibility/<int:entry_id>/delete",
    methods=["POST"],
)
@role_required("admin")
def delete_eligibility(election_id, entry_id):
    election = db.get_or_404(Election, election_id)
    entry = db.get_or_404(ElectionEligibility, entry_id)

    if entry.election_id != election.id:
        return "Muc danh sach khong thuoc cuoc bo phieu nay.", 404

    if election.status != "draft":
        flash(
            "Chi duoc sua danh sach khi cuoc bo phieu con o trang thai nhap.",
            "error",
        )
    else:
        db.session.delete(entry)
        db.session.commit()
        flash("Da xoa ma dinh danh khoi danh sach.", "success")

    return redirect(
        url_for("manage_eligibility", election_id=election.id)
    )


def election_is_open(election):
    now = datetime.now()
    return (
        election.status == "open"
        and election.start_at <= now < election.end_at
    )


@app.route("/voter/elections")
@role_required("voter")
def voter_elections():
    user = db.session.get(User, session["user_id"])

    blocked = email_verified_or_redirect(user)
    if blocked is not None:
        return blocked

    eligible_entries = ElectionEligibility.query.filter_by(
        identity_id=user.identity_id
    ).all()

    eligible_ids = [entry.election_id for entry in eligible_entries]

    elections = []
    if eligible_ids:
        elections = (
            Election.query
            .filter(Election.id.in_(eligible_ids))
            .order_by(Election.start_at.desc())
            .all()
        )

    return render_template(
        "voter_elections.html",
        elections=elections,
        election_is_open=election_is_open,
        now=datetime.now(),
    )


@app.route("/voter/elections/<int:election_id>")
@role_required("voter")
def voter_election_detail(election_id):
    user = db.session.get(User, session["user_id"])

    blocked = email_verified_or_redirect(user)
    if blocked is not None:
        return blocked

    election = db.get_or_404(Election, election_id)

    eligibility = ElectionEligibility.query.filter_by(
        election_id=election.id,
        identity_id=user.identity_id,
    ).first()

    if eligibility is None:
        flash(
            "Ban khong co trong danh sach cu tri cua cuoc bo phieu nay.",
            "error",
        )
        return redirect(url_for("voter_elections"))

    return render_template(
        "voter_election_detail.html",
        election=election,
        is_open=election_is_open(election),
        now=datetime.now(),
        has_voted=eligibility.voted,
    )


@app.route(
    "/voter/elections/<int:election_id>/vote",
    methods=["POST"],
)
@role_required("voter")
def cast_vote(election_id):
    user = db.session.get(User, session["user_id"])

    if user is None or not user.is_active:
        session.clear()
        flash("Tai khoan khong con hoat dong.", "error")
        return redirect(url_for("login"))

    
    
    blocked = email_verified_or_redirect(user)
    if blocked is not None:
        return blocked

    election = db.get_or_404(Election, election_id)

    
    if not election_is_open(election):
        flash("Cuoc bo phieu hien khong nhan phieu.", "error")
        return redirect(
            url_for("voter_election_detail", election_id=election.id)
        )

    eligibility = ElectionEligibility.query.filter_by(
        election_id=election.id,
        identity_id=user.identity_id,
    ).first()

    if eligibility is None:
        flash("Ban khong co quyen tham gia cuoc bo phieu nay.", "error")
        return redirect(url_for("voter_elections"))

    if eligibility.voted:
        flash("Quyen bo phieu cua ban da duoc su dung.", "error")
        return redirect(
            url_for("voter_election_detail", election_id=election.id)
        )

    candidate_value = request.form.get("candidate_id", "")

    try:
        candidate_id = int(candidate_value)
    except (ValueError, TypeError):
        flash("Vui long chon ung vien hop le.", "error")
        return redirect(
            url_for("voter_election_detail", election_id=election.id)
        )

    candidate = Candidate.query.filter_by(
        id=candidate_id,
        election_id=election.id,
    ).first()

    if candidate is None:
        flash("Ung vien khong hop le.", "error")
        return redirect(
            url_for("voter_election_detail", election_id=election.id)
        )

    try:
        encrypted_key, nonce, ciphertext = encrypt_ballot(
            election.id,
            candidate.id,
        )

        
        
        updated = (
            db.session.query(ElectionEligibility)
            .filter_by(
                id=eligibility.id,
                voted=False,
            )
            .update(
                {ElectionEligibility.voted: True},
                synchronize_session=False,
            )
        )

        if updated != 1:
            db.session.rollback()
            flash("Quyen bo phieu da duoc su dung.", "error")
            return redirect(
                url_for(
                    "voter_election_detail",
                    election_id=election.id,
                )
            )

        ballot = Ballot(
            election_id=election.id,
            encrypted_key=encrypted_key,
            nonce=nonce,
            ciphertext=ciphertext,
        )

        db.session.add(ballot)
        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Failed to record encrypted ballot")
        flash("Khong the ghi nhan phieu. Vui long thu lai.", "error")
        return redirect(
            url_for("voter_election_detail", election_id=election.id)
        )

    
    flash("He thong da ghi nhan phieu cua ban.", "success")
    return redirect(
        url_for("voter_election_detail", election_id=election.id)
    )


@app.route("/elections/<int:election_id>/results")
@login_required
def election_results(election_id):
    election = db.get_or_404(Election, election_id)

    
    if election.status != "closed" and datetime.now() < election.end_at:
        flash("Ket qua chua duoc cong bo.", "error")
        if session.get("user_id"):
            user = db.session.get(User, session["user_id"])
            if user and user.role == "admin":
                return redirect(
                    url_for("election_detail", election_id=election.id)
                )
        return redirect(url_for("voter_elections"))

    candidates = Candidate.query.filter_by(
        election_id=election.id
    ).order_by(Candidate.id).all()

    candidate_ids = {candidate.id for candidate in candidates}
    vote_counts = {candidate.id: 0 for candidate in candidates}

    ballots = Ballot.query.filter_by(
        election_id=election.id
    ).all()

    valid_ballots = 0

    try:
        for ballot in ballots:
            data = decrypt_ballot(
                ballot.encrypted_key,
                ballot.nonce,
                ballot.ciphertext,
            )

            
            
            ballot_election_id = data.get("election_id")
            candidate_id = data.get("candidate_id")

            if ballot_election_id != election.id:
                raise ValueError("Sai ma cuoc bo phieu.")

            if (
                not isinstance(candidate_id, int)
                or isinstance(candidate_id, bool)
                or candidate_id not in candidate_ids
            ):
                raise ValueError("Ma ung vien khong hop le.")

            vote_counts[candidate_id] += 1
            valid_ballots += 1

    except Exception:
        app.logger.exception(
            "Ballot verification failed for election %s",
            election.id,
        )
        return (
            "Khong the cong bo ket qua vi co phieu khong hop le "
            "hoac khong giai ma duoc. Can kiem tra he thong.",
            500,
        )

    total_votes = valid_ballots
    results = []

    for candidate in candidates:
        count = vote_counts[candidate.id]
        percentage = (
            round(count * 100 / total_votes, 2)
            if total_votes > 0 else 0.0
        )

        results.append({
            "name": candidate.name,
            "votes": count,
            "percentage": percentage,
        })

    return render_template(
        "election_results.html",
        election=election,
        results=results,
        total_votes=total_votes,
    )


if __name__ == "__main__":
    
    app.run(debug=False)
