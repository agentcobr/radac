from flask_sqlalchemy import SQLAlchemy
from enum import Enum

db = SQLAlchemy()

class AuthnStrength(Enum):
    WEAK = 0
    MODERATE = 1
    STRONG = 2

class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

class AccessPermission(Enum):
    FULL = "full"
    LIMITED = "limited"
    MINIMAL = "minimal"

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(50), default='user')
    mission_need = db.Column(db.String(100), default='standard')
    risk_tolerance = db.Column(db.String(20), default='medium')
    authn_strength = db.Column(db.Integer, default=1)

class AccessLog(db.Model):
    __tablename__ = 'access_logs'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False)
    username = db.Column(db.String(80))
    decision = db.Column(db.String(10))
    permission_granted = db.Column(db.String(20))
    risk_score = db.Column(db.Float)
    risk_level = db.Column(db.String(20))
    context_ip = db.Column(db.String(45))
    context_location = db.Column(db.String(100))
    context_device = db.Column(db.String(200))
    threat_level = db.Column(db.String(20))
