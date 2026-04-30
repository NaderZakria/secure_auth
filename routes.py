from flask import Blueprint, request, jsonify, render_template
from extensions import db
from models import User
from auth import (
    hash_password, check_password,
    generate_jwt, generate_otp_secret,
    generate_qr_code, verify_otp,
    token_required, role_required
)

bp = Blueprint('main', __name__)

# ─────────────────────────────────────────
# PAGE ROUTES
# ─────────────────────────────────────────

@bp.route('/')
def index():
    return render_template('index.html')

@bp.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@bp.route('/profile')
def profile_page():
    return render_template('profile.html')

@bp.route('/admin-panel')
def admin_panel():
    return render_template('admin.html')

@bp.route('/manager-panel')
def manager_panel():
    return render_template('manager.html')

@bp.route('/user-panel')
def user_panel():
    return render_template('user.html')

# ─────────────────────────────────────────
# API: REGISTER
# ─────────────────────────────────────────

@bp.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()

    # Validate required fields
    for field in ['username', 'email', 'password', 'role']:
        if not data.get(field):
            return jsonify({"error": f"Field '{field}' is required."}), 400

    # Check duplicate email
    if User.query.filter_by(email=data['email']).first():
        return jsonify({"error": "Email already registered."}), 409

    # Validate role
    if data['role'] not in ['admin', 'manager', 'user']:
        return jsonify({"error": "Role must be admin, manager, or user."}), 400

    # Hash password + generate 2FA secret
    hashed     = hash_password(data['password'])
    otp_secret = generate_otp_secret()
    qr_code    = generate_qr_code(data['email'], otp_secret)

    # Save to DB
    user = User(
        username=data['username'],
        email=data['email'],
        hashed_password=hashed,
        role=data['role'],
        otp_secret=otp_secret
    )
    db.session.add(user)
    db.session.commit()

    return jsonify({
        "message":  "Registration successful! Scan the QR code with Google Authenticator.",
        "user_id":  user.id,
        "qr_code":  qr_code
    }), 201

# ─────────────────────────────────────────
# API: LOGIN (step 1 — password)
# ─────────────────────────────────────────

@bp.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()

    for field in ['email', 'password']:
        if not data.get(field):
            return jsonify({"error": f"Field '{field}' is required."}), 400

    user = User.query.filter_by(email=data['email']).first()
    if not user:
        return jsonify({"error": "No account found with this email."}), 404

    if user.is_locked:
        return jsonify({"error": "Account locked after 3 failed attempts. Contact admin."}), 403

    if not check_password(data['password'], user.hashed_password):
        user.failed_attempts += 1
        if user.failed_attempts >= 3:
            user.is_locked = True
        db.session.commit()
        remaining = max(0, 3 - user.failed_attempts)
        return jsonify({"error": f"Wrong password. {remaining} attempt(s) remaining."}), 401

    # Password correct — reset counter
    user.failed_attempts = 0
    db.session.commit()

    return jsonify({
        "message": "Password correct. Please enter your 2FA code.",
        "user_id": user.id
    })

# ─────────────────────────────────────────
# API: VERIFY OTP (step 2 — 2FA)
# Token is issued HERE, only after BOTH password + OTP are correct
# ─────────────────────────────────────────

@bp.route('/api/verify-otp', methods=['POST'])
def verify_otp_route():
    data = request.get_json()

    for field in ['user_id', 'otp']:
        if not data.get(field) and data.get(field) != 0:
            return jsonify({"error": f"Field '{field}' is required."}), 400

    user = User.query.get(data['user_id'])
    if not user:
        return jsonify({"error": "User not found."}), 404

    if not verify_otp(user.otp_secret, str(data['otp'])):
        return jsonify({"error": "Invalid or expired OTP code."}), 401

    # Both password AND OTP verified — now generate token
    token = generate_jwt(user)

    return jsonify({
        "message":  "Login successful!",
        "token":    token,          # JWT issued here
        "role":     user.role,
        "username": user.username
    })

# ─────────────────────────────────────────
# API: PROFILE (any logged-in user)
# ─────────────────────────────────────────

@bp.route('/api/profile', methods=['GET'])
@token_required
def get_profile(current_user):
    return jsonify(current_user.to_dict())

# ─────────────────────────────────────────
# API: ADMIN ONLY
# ─────────────────────────────────────────

@bp.route('/api/admin', methods=['GET'])
@role_required('admin')
def admin_data(current_user):
    users = User.query.all()
    return jsonify({
        "message": f"Welcome Admin, {current_user.username}!",
        "users":   [u.to_dict() for u in users]
    })

@bp.route('/api/admin/unlock/<int:user_id>', methods=['POST'])
@role_required('admin')
def unlock_user(current_user, user_id):
    target = User.query.get(user_id)
    if not target:
        return jsonify({"error": "User not found."}), 404
    target.is_locked       = False
    target.failed_attempts = 0
    db.session.commit()
    return jsonify({"message": f"User '{target.username}' has been unlocked."})

# ─────────────────────────────────────────
# API: MANAGER (admin + manager)
# ─────────────────────────────────────────

@bp.route('/api/manager', methods=['GET'])
@role_required('admin', 'manager')
def manager_data(current_user):
    return jsonify({
        "message": f"Welcome, {current_user.username}!",
        "role":    current_user.role,
        "access":  "Team management access granted."
    })

# ─────────────────────────────────────────
# API: USER (all authenticated users)
# ─────────────────────────────────────────

@bp.route('/api/user', methods=['GET'])
@token_required
def user_data(current_user):
    return jsonify({
        "message":  f"Welcome, {current_user.username}!",
        "role":     current_user.role,
        "access":   "Standard user access."
    })
