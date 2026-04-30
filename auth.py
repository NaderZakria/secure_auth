import jwt
import bcrypt
import pyotp
import qrcode
import io
import base64
import datetime
from functools import wraps
from flask import request, jsonify, current_app
from models import User

# ─────────────────────────────────────────
# JWT DECORATORS
# ─────────────────────────────────────────

def token_required(f):
    """Protect a route: valid JWT required."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = _extract_token()
        if not token:
            return jsonify({"error": "Token missing. Please login."}), 401
        user, err = _decode_token(token)
        if err:
            return jsonify({"error": err}), 401
        return f(user, *args, **kwargs)
    return decorated


def role_required(*roles):
    """Protect a route: valid JWT + specific role required."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            token = _extract_token()
            if not token:
                return jsonify({"error": "Token missing. Please login."}), 401
            user, err = _decode_token(token)
            if err:
                return jsonify({"error": err}), 401
            if user.role not in roles:
                return jsonify({"error": f"Access denied. Required role: {' or '.join(roles)}"}), 403
            return f(user, *args, **kwargs)
        return decorated
    return decorator


def _extract_token():
    header = request.headers.get('Authorization', '')
    if header.startswith('Bearer '):
        return header[7:].strip()
    return None


def _decode_token(token):
    try:
        payload = jwt.decode(token, current_app.config['SECRET_KEY'], algorithms=['HS256'])
        user = User.query.get(payload['user_id'])
        if not user:
            return None, "User not found."
        return user, None
    except jwt.ExpiredSignatureError:
        return None, "Token expired. Please login again."
    except jwt.InvalidTokenError:
        return None, "Invalid token."


# ─────────────────────────────────────────
# AUTH HELPERS
# ─────────────────────────────────────────

def hash_password(plain: str) -> bytes:
    return bcrypt.hashpw(plain.encode('utf-8'), bcrypt.gensalt())


def check_password(plain: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(plain.encode('utf-8'), hashed)


def generate_jwt(user: User) -> str:
    payload = {
        'user_id': user.id,
        'role':    user.role,
        'exp':     datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }
    return jwt.encode(payload, current_app.config['SECRET_KEY'], algorithm='HS256')


def generate_otp_secret() -> str:
    return pyotp.random_base32()


def generate_qr_code(email: str, secret: str) -> str:
    """Returns base64-encoded PNG of the QR code."""
    totp = pyotp.TOTP(secret)
    uri  = totp.provisioning_uri(name=email, issuer_name="SecureAuthSystem")
    img  = qrcode.make(uri)
    buf  = io.BytesIO()
    img.save(buf, format='PNG')
    return base64.b64encode(buf.getvalue()).decode('utf-8')


def verify_otp(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code)
