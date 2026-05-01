import os
import json
import uuid
from datetime import datetime, timedelta

from flask import Flask, request, jsonify, send_from_directory, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

# ── App setup ──────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, 'sky')

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path='/sky')
app.config['SECRET_KEY'] = 'certifyme-secret-key-2026'
app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{os.path.join(BASE_DIR, 'certifyme.db')}"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=30)

CORS(app, supports_credentials=True)
db = SQLAlchemy(app)
login_manager = LoginManager(app)

# ── Models ─────────────────────────────────────────────────────────────────────

class Admin(UserMixin, db.Model):
    __tablename__ = 'admins'
    id           = db.Column(db.Integer, primary_key=True)
    full_name    = db.Column(db.String(120), nullable=False)
    email        = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at   = db.Column(db.DateTime, default=datetime.utcnow)

    opportunities = db.relationship('Opportunity', backref='admin', lazy=True, cascade='all, delete-orphan')
    reset_tokens  = db.relationship('PasswordResetToken', backref='admin', lazy=True, cascade='all, delete-orphan')

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)


class Opportunity(db.Model):
    __tablename__ = 'opportunities'
    id                   = db.Column(db.Integer, primary_key=True)
    admin_id             = db.Column(db.Integer, db.ForeignKey('admins.id'), nullable=False)
    name                 = db.Column(db.String(200), nullable=False)
    category             = db.Column(db.String(100), nullable=False)
    duration             = db.Column(db.String(100), nullable=False)
    start_date           = db.Column(db.String(50), nullable=False)
    description          = db.Column(db.Text, nullable=False)
    skills               = db.Column(db.Text, nullable=False, default='[]')   # JSON array
    future_opportunities = db.Column(db.Text, nullable=False)
    max_applicants       = db.Column(db.Integer, nullable=True)
    created_at           = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at           = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'category': self.category,
            'duration': self.duration,
            'startDate': self.start_date,
            'description': self.description,
            'skills': json.loads(self.skills),
            'futureOpportunities': self.future_opportunities,
            'maxApplicants': self.max_applicants,
            'createdAt': self.created_at.isoformat(),
        }


class PasswordResetToken(db.Model):
    __tablename__ = 'password_reset_tokens'
    id         = db.Column(db.Integer, primary_key=True)
    admin_id   = db.Column(db.Integer, db.ForeignKey('admins.id'), nullable=False)
    token      = db.Column(db.String(64), unique=True, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    used       = db.Column(db.Boolean, default=False)

    def is_valid(self):
        return not self.used and datetime.utcnow() < self.expires_at


# ── Login manager ──────────────────────────────────────────────────────────────

@login_manager.user_loader
def load_user(user_id):
    return Admin.query.get(int(user_id))

@login_manager.unauthorized_handler
def unauthorized():
    return jsonify({'error': 'Authentication required'}), 401


# ── Helper ─────────────────────────────────────────────────────────────────────

def api_ok(data=None, status=200, **kwargs):
    payload = {'ok': True}
    if data is not None:
        payload['data'] = data
    payload.update(kwargs)
    return jsonify(payload), status

def api_err(msg, status=400):
    return jsonify({'ok': False, 'error': msg}), status


# ── Serve frontend ─────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory(FRONTEND_DIR, 'admin.html')

@app.route('/<path:filename>')
def frontend_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)

@app.route('/sky/<path:filename>')
def sky_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


# ── Auth routes ────────────────────────────────────────────────────────────────

@app.route('/api/auth/signup', methods=['POST'])
def signup():
    body = request.get_json(force=True) or {}
    full_name        = (body.get('fullName') or '').strip()
    email            = (body.get('email') or '').strip().lower()
    password         = body.get('password') or ''
    confirm_password = body.get('confirmPassword') or ''

    if not full_name:
        return api_err('Full name is required')
    if not email or '@' not in email:
        return api_err('Valid email is required')
    if len(password) < 8:
        return api_err('Password must be at least 8 characters')
    if password != confirm_password:
        return api_err('Passwords do not match')
    if Admin.query.filter_by(email=email).first():
        return api_err('Email is already registered')

    admin = Admin(full_name=full_name, email=email)
    admin.set_password(password)
    db.session.add(admin)
    db.session.commit()
    return api_ok({'message': 'Account created successfully'}, 201)


@app.route('/api/auth/login', methods=['POST'])
def login():
    body = request.get_json(force=True) or {}
    email       = (body.get('email') or '').strip().lower()
    password    = body.get('password') or ''
    remember_me = bool(body.get('rememberMe', False))

    admin = Admin.query.filter_by(email=email).first()
    if not admin or not admin.check_password(password):
        return api_err('Invalid email or password', 401)

    if remember_me:
        session.permanent = True
    else:
        session.permanent = False

    login_user(admin, remember=remember_me)
    return api_ok({
        'id': admin.id,
        'fullName': admin.full_name,
        'email': admin.email,
    })


@app.route('/api/auth/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    return api_ok({'message': 'Logged out'})


@app.route('/api/auth/me', methods=['GET'])
def me():
    if current_user.is_authenticated:
        return api_ok({
            'id': current_user.id,
            'fullName': current_user.full_name,
            'email': current_user.email,
        })
    return api_err('Not authenticated', 401)


@app.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    body  = request.get_json(force=True) or {}
    email = (body.get('email') or '').strip().lower()

    # Always respond with success (per spec) — generate token internally
    admin = Admin.query.filter_by(email=email).first()
    if admin:
        # Delete old unused tokens for this admin
        PasswordResetToken.query.filter_by(admin_id=admin.id, used=False).delete()
        token = PasswordResetToken(
            admin_id=admin.id,
            token=str(uuid.uuid4()),
            expires_at=datetime.utcnow() + timedelta(hours=1),
        )
        db.session.add(token)
        db.session.commit()
        # In production you'd email the link. Here we just log it.
        print(f'[RESET LINK] http://127.0.0.1:5000/api/auth/reset-password/{token.token}')

    return api_ok({'message': 'If that email exists, a reset link has been generated.'})


@app.route('/api/auth/reset-password/<token>', methods=['GET'])
def validate_reset_token(token):
    prt = PasswordResetToken.query.filter_by(token=token).first()
    if not prt or not prt.is_valid():
        return api_err('Reset link is invalid or has expired.', 410)
    return api_ok({'valid': True})


@app.route('/api/auth/reset-password/<token>', methods=['POST'])
def reset_password(token):
    prt = PasswordResetToken.query.filter_by(token=token).first()
    if not prt or not prt.is_valid():
        return api_err('Reset link is invalid or has expired.', 410)

    body     = request.get_json(force=True) or {}
    password = body.get('password') or ''
    if len(password) < 8:
        return api_err('Password must be at least 8 characters')

    prt.admin.set_password(password)
    prt.used = True
    db.session.commit()
    return api_ok({'message': 'Password updated successfully'})


# ── Opportunity routes ─────────────────────────────────────────────────────────

@app.route('/api/opportunities', methods=['GET'])
@login_required
def list_opportunities():
    opps = Opportunity.query.filter_by(admin_id=current_user.id)\
                            .order_by(Opportunity.created_at.desc()).all()
    return api_ok([o.to_dict() for o in opps])


@app.route('/api/opportunities', methods=['POST'])
@login_required
def create_opportunity():
    body = request.get_json(force=True) or {}

    name                 = (body.get('name') or '').strip()
    category             = (body.get('category') or '').strip()
    duration             = (body.get('duration') or '').strip()
    start_date           = (body.get('startDate') or '').strip()
    description          = (body.get('description') or '').strip()
    skills_raw           = body.get('skills') or []
    future_opportunities = (body.get('futureOpportunities') or '').strip()
    max_applicants       = body.get('maxApplicants')

    if not all([name, category, duration, start_date, description, future_opportunities]):
        return api_err('All required fields must be filled')
    if not skills_raw:
        return api_err('At least one skill is required')

    # skills can arrive as list or comma-separated string
    if isinstance(skills_raw, str):
        skills_list = [s.strip() for s in skills_raw.split(',') if s.strip()]
    else:
        skills_list = [str(s).strip() for s in skills_raw if str(s).strip()]

    if max_applicants is not None:
        try:
            max_applicants = int(max_applicants)
        except (ValueError, TypeError):
            max_applicants = None

    opp = Opportunity(
        admin_id=current_user.id,
        name=name,
        category=category,
        duration=duration,
        start_date=start_date,
        description=description,
        skills=json.dumps(skills_list),
        future_opportunities=future_opportunities,
        max_applicants=max_applicants,
    )
    db.session.add(opp)
    db.session.commit()
    return api_ok(opp.to_dict(), 201)


@app.route('/api/opportunities/<int:opp_id>', methods=['GET'])
@login_required
def get_opportunity(opp_id):
    opp = Opportunity.query.filter_by(id=opp_id, admin_id=current_user.id).first()
    if not opp:
        return api_err('Opportunity not found', 404)
    return api_ok(opp.to_dict())


@app.route('/api/opportunities/<int:opp_id>', methods=['PUT'])
@login_required
def update_opportunity(opp_id):
    opp = Opportunity.query.filter_by(id=opp_id, admin_id=current_user.id).first()
    if not opp:
        return api_err('Opportunity not found', 404)

    body = request.get_json(force=True) or {}

    name                 = (body.get('name') or '').strip()
    category             = (body.get('category') or '').strip()
    duration             = (body.get('duration') or '').strip()
    start_date           = (body.get('startDate') or '').strip()
    description          = (body.get('description') or '').strip()
    skills_raw           = body.get('skills') or []
    future_opportunities = (body.get('futureOpportunities') or '').strip()
    max_applicants       = body.get('maxApplicants')

    if not all([name, category, duration, start_date, description, future_opportunities]):
        return api_err('All required fields must be filled')
    if not skills_raw:
        return api_err('At least one skill is required')

    if isinstance(skills_raw, str):
        skills_list = [s.strip() for s in skills_raw.split(',') if s.strip()]
    else:
        skills_list = [str(s).strip() for s in skills_raw if str(s).strip()]

    if max_applicants is not None:
        try:
            max_applicants = int(max_applicants)
        except (ValueError, TypeError):
            max_applicants = None

    opp.name                 = name
    opp.category             = category
    opp.duration             = duration
    opp.start_date           = start_date
    opp.description          = description
    opp.skills               = json.dumps(skills_list)
    opp.future_opportunities = future_opportunities
    opp.max_applicants       = max_applicants
    opp.updated_at           = datetime.utcnow()
    db.session.commit()
    return api_ok(opp.to_dict())


@app.route('/api/opportunities/<int:opp_id>', methods=['DELETE'])
@login_required
def delete_opportunity(opp_id):
    opp = Opportunity.query.filter_by(id=opp_id, admin_id=current_user.id).first()
    if not opp:
        return api_err('Opportunity not found', 404)
    db.session.delete(opp)
    db.session.commit()
    return api_ok({'message': 'Deleted successfully'})


# ── Bootstrap ──────────────────────────────────────────────────────────────────

with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=True, port=5000)
