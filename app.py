from flask import Flask, render_template, request, redirect, url_for, session
from datetime import datetime
from models import db, User, AccessLog, RiskLevel, AccessPermission
from risk_engine import RiskEngine

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///radac.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
risk_engine = RiskEngine()

GLOBAL_THREAT_LEVEL = 'normal'

def get_user_failures(username):
    return AccessLog.query.filter_by(username=username, decision='DENY').count()

def collect_context(request):
    ip = request.remote_addr
    location = 'office' if ip.startswith('192.168') else 'unknown'
    user_agent = request.headers.get('User-Agent', '')
    trusted = 'chrome' in user_agent.lower() or 'firefox' in user_agent.lower()
    recent_failures = get_user_failures(session.get('username', '')) if 'username' in session else 0
    return {
        'ip': ip,
        'location': location,
        'timestamp': datetime.now(),
        'device_trusted': trusted,
        'recent_failures': recent_failures,
        'global_threat': GLOBAL_THREAT_LEVEL,
        'user_agent': user_agent
    }

def radac_check(user, context):
    score, level, _ = risk_engine.evaluate_risk(user, context)
    tolerance = user.risk_tolerance
    order = ['low', 'medium', 'high']
    if order.index(level.value) > order.index(tolerance):
        return 'DENY', None, score, level.value
    perm_map = {RiskLevel.LOW: 'full', RiskLevel.MEDIUM: 'limited', RiskLevel.HIGH: 'minimal'}
    permission = perm_map[level]
    return 'ALLOW', permission, score, level.value

def log_access(username, decision, permission, risk_score, risk_level, context):
    log = AccessLog(
        timestamp=context['timestamp'],
        username=username,
        decision=decision,
        permission_granted=permission if permission else '',
        risk_score=risk_score,
        risk_level=risk_level,
        context_ip=context['ip'],
        context_location=context['location'],
        context_device=context['user_agent'][:200],
        threat_level=context['global_threat']
    )
    db.session.add(log)
    db.session.commit()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if not user or user.password_hash != password:
            context = collect_context(request)
            log_access(username, 'DENY', None, 0.0, 'unknown', context)
            return render_template('login.html', error='Invalid credentials')
        session['username'] = username
        session['user_id'] = user.id
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm = request.form['confirm_password']

        if not username or not password:
            return render_template('register.html', error='Username and password required')
        if password != confirm:
            return render_template('register.html', error='Passwords do not match')

        existing = User.query.filter_by(username=username).first()
        if existing:
            return render_template('register.html', error='Username already exists')

        new_user = User(
            username=username,
            password_hash=password,
            role='user',
            mission_need='standard',
            risk_tolerance='medium',
            authn_strength=1
        )
        db.session.add(new_user)
        db.session.commit()

        session['username'] = username
        session['user_id'] = new_user.id
        return redirect(url_for('dashboard'))

    return render_template('register.html')

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    context = collect_context(request)
    decision, permission, risk_score, risk_level = radac_check(user, context)
    log_access(user.username, decision, permission, risk_score, risk_level, context)
    if decision == 'DENY':
        return render_template('denied.html', reason=f'Risk {risk_level} exceeds tolerance (score {risk_score:.2f})')
    return render_template('dashboard.html', permission=permission, risk_score=risk_score, risk_level=risk_level)

@app.route('/admin')
def admin():
    if 'username' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    context = collect_context(request)
    decision, permission, risk_score, risk_level = radac_check(user, context)
    log_access(user.username, decision, permission, risk_score, risk_level, context)
    if decision == 'DENY' or permission != 'full':
        return render_template('denied.html', reason='Admin requires FULL access')
    logs = AccessLog.query.order_by(AccessLog.timestamp.desc()).limit(50).all()
    return render_template('admin.html', logs=logs, threat_level=GLOBAL_THREAT_LEVEL)

@app.route('/reports')
def reports():
    if 'username' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    context = collect_context(request)
    decision, permission, risk_score, risk_level = radac_check(user, context)
    log_access(user.username, decision, permission, risk_score, risk_level, context)
    if decision == 'DENY' or permission == 'minimal':
        return render_template('denied.html', reason='Insufficient permissions for reports')
    return render_template('reports.html', permission=permission)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/set_threat', methods=['POST'])
def set_threat():
    if 'username' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    if user.role != 'admin':
        return 'Forbidden', 403
    global GLOBAL_THREAT_LEVEL
    GLOBAL_THREAT_LEVEL = request.form['threat']
    return redirect(url_for('admin'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        if not User.query.filter_by(username='alice').first():
            alice = User(username='alice', password_hash='pass123', role='user', risk_tolerance='medium', authn_strength=1)
            bob = User(username='bob', password_hash='secure456', role='user', risk_tolerance='low', authn_strength=1)
            admin = User(username='admin', password_hash='admin789', role='admin', risk_tolerance='high', authn_strength=2)
            db.session.add_all([alice, bob, admin])
            db.session.commit()
    app.run(host='0.0.0.0', port=5000, debug=True)
