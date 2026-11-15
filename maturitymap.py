 # MaturityMap - Security Maturity Assessment Tool
# Author: Shannon, MSc Cybersecurity, NCI
# Based on ISO 27001:2022
#MFA
import io
import pyotp
import qrcode

# Reference: Pallets Projects (2024) Flask Documentation
# https://flask.palletsprojects.com/en/3.0.x/
from flask import Flask, render_template, request, redirect, url_for, send_file, abort, session #flask tools
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user #session handling
from flask_sqlalchemy import SQLAlchemy #flask connected to databae
from werkzeug.security import generate_password_hash, check_password_hash #passwords not stored in plain sight but ensures hashed
import logging
import os
import secrets
from datetime import datetime, timedelta
from flask_wtf.csrf import CSRFProtect

from werkzeug.middleware.proxy_fix import ProxyFix
# Security event log written to security.log
# Reference: Python Logging HOWTO https://docs.python.org/3/howto/logging.html
# Reference: OWASP Authentication Cheat Sheet, Logging and Monitoring
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
# Reference: ISO/IEC 27001:2022 Annex A 8.15 Logging
security_log = logging.getLogger('maturitymap.security')
security_log.setLevel(logging.INFO)
_log_handler = logging.FileHandler('security.log')
_log_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
security_log.addHandler(_log_handler)

# One generic message for every login failure, including lockouts, so attackers learn nothing
# Reference: OWASP Authentication Cheat Sheet, Error Messages
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
LOGIN_ERROR = 'Sign in failed. Check your username and password, or try again later.'

app = Flask(__name__)
# Behind Nginx, trust one proxy hop so request.remote_addr is the visitor's real IP
# Only enabled when BEHIND_PROXY=1, so the header cannot be spoofed when running locally without a proxy
# Reference: Flask "Tell Flask it is Behind a Proxy" https://flask.palletsprojects.com/en/3.0.x/deploying/proxy_fix/
# Reference: Werkzeug ProxyFix https://werkzeug.palletsprojects.com/en/3.0.x/middleware/proxy_fix/
if os.environ.get('BEHIND_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# Read the session signing key from an environment variable, never hard-coded
# If none is set (local development), generate a random one at start-up
# Reference: Flask config SECRET_KEY https://flask.palletsprojects.com/en/3.0.x/config/#SECRET_KEY
# Reference: Python secrets module https://docs.python.org/3/library/secrets.html
# Reference: Bandit B105 / CWE-259 https://cwe.mitre.org/data/definitions/259.html

app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
# Only send the session cookie with requests from this site, adding protection against CSRF
# Reference: Flask session cookie settings https://flask.palletsprojects.com/en/3.0.x/config/#SESSION_COOKIE_SAMESITE
# Reference: MDN SameSite cookies https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Only send the session cookie over HTTPS when deployed (HTTPS_ONLY=1)
# Left off locally because the development server uses plain HTTP
# Reference: Flask SESSION_COOKIE_SECURE https://flask.palletsprojects.com/en/3.0.x/config/#SESSION_COOKIE_SECURE
# Reference: OWASP Session Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('HTTPS_ONLY') == '1'
# Protect every POST form against cross-site request forgery (CSRF)
# Reference: Flask-WTF CSRF Protection https://flask-wtf.readthedocs.io/en/1.2.x/csrf/
# Reference: OWASP CSRF Prevention Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
csrf = CSRFProtect(app)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///maturitymap.db'

# Password length limits: 15 minimum (no MFA yet), 64 maximum to allow passphrases
# Reference: OWASP Authentication Cheat Sheet, Password Strength Controls
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 64

# Account lockout settings: 5 failed attempts locks the account for 15 minutes
# Reference: OWASP Authentication Cheat Sheet, Automated Attack Protection
# https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
# Reference: Python datetime https://docs.python.org/3/library/datetime.html
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15 #for testing

db = SQLAlchemy(app) #Connected DB
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Reference: Flask-SQLAlchemy (2024) - Model definition
# https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/models/
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    # Tracks failed logins and when a lock expires
    # Reference: Flask-SQLAlchemy models https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/models/
    failed_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)


    # MFA: each user's TOTP secret, and whether MFA is switched on for their account
    # The secret is stored unencrypted, which is a known limitation (see report)
    # Reference: OWASP Multifactor Authentication Cheat Sheet
    # https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
    mfa_secret = db.Column(db.String(32), nullable=True)
    mfa_enabled = db.Column(db.Boolean, default=False, nullable=False)
# Assessment result model to store Phase 1 and Phase 2 scores per user
# Reference: Flask-SQLAlchemy Models - https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/models/
# Reference: ISO/IEC 27001:2022 - BSI Group (2022) https://www.bsigroup.com/en-GB/iso-27001/
class AssessmentResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    phase = db.Column(db.String(10), nullable=False)
    average = db.Column(db.Float, nullable=False)
    band = db.Column(db.String(20), nullable=False)
    
    # Stores the date and time the assessment was completed
    date_completed = db.Column(db.DateTime, default=db.func.now())
    
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Add security headers to every response
# Reference: Flask after_request https://flask.palletsprojects.com/en/3.0.x/api/#flask.Flask.after_request
# Reference: OWASP HTPT Headers Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
@app.before_request
def require_mfa_enrolment():
    # Every logged-in user must set up MFA before using the app
    # Only the MFA setup pages, logout and static files are allowed until then
    # Reference: Flask before_request https://flask.palletsprojects.com/en/3.0.x/api/#flask.Flask.before_request
    # Reference: OWASP Multifactor Authentication Cheat Sheet
    # https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
    allowed = {'mfa_setup', 'mfa_qr', 'logout', 'static'}
    if current_user.is_authenticated and not current_user.mfa_enabled and request.endpoint not in allowed:
        return redirect(url_for('mfa_setup'))
@app.after_request
def set_security_headers(response):
    # Content Security Policy: only load content from this site, and block framing by other sites
    # 'unsafe-inline' for styles is needed because the templates use inline style attributes
    # Reference: MDN CSP https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    # Anti-clickjacking for older browsers that do not support frame-ancestors
    # Reference: OWASP Clickjacking Defense Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html
    response.headers['X-Frame-Options'] = 'DENY'
    # Stop the browser guessing content types
    # Reference: MDN X-Content-Type-Options https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
    response.headers['X-Content-Type-Options'] = 'nosniff'

        # Stop browsers caching pages that contain assessment data (OWASP Session Management Cheat Sheet)
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    return response

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip().lower()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        # Refuse any login while the account is locked, using the same generic error message
        # Reference: OWASP Authentication Cheat Sheet, Error Messages
        # https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
        if user and user.locked_until and user.locked_until > datetime.utcnow():
            security_log.warning('Login blocked, account locked user=%r ip=%s', username, request.remote_addr) #Update sec.log
            return render_template('login.html', error=LOGIN_ERROR)
        if user and check_password_hash(user.password, password):
            # If MFA is on, the password alone is not enough: send the user to enter their code
            # The failed-attempt counter is NOT reset yet, otherwise someone who knows the password
            # could reset it every time and keep guessing codes
            # Reference: OWASP Multifactor Authentication Cheat Sheet
            # https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
            # Reference: Flask session https://flask.palletsprojects.com/en/3.0.x/api/#flask.session
            if user.mfa_enabled:
                session['mfa_user_id'] = user.id
                security_log.info('Password accepted, MFA required user=%r ip=%s', username, request.remote_addr)
                return redirect(url_for('mfa_verify'))
           # Successful login resets counter
            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()
            security_log.info('Login success user=%r ip=%s', username, request.remote_addr)
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            if user:
                # Count the failure and lock the account after 5 attempts
                # Reference: Python timedelta https://docs.python.org/3/library/datetime.html#timedelta-objects
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
                    user.failed_attempts = 0
                    security_log.warning('Account locked user=%r', username)
                db.session.commit()
            security_log.warning('Login failed user=%r ip=%s', username, request.remote_addr)
            return render_template('login.html', error=LOGIN_ERROR)
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        #Convert to lowercase- Issue with user / User when testing lockout 
        username = request.form['username'].strip().lower()
        raw_password = request.form['password']
        # Check the username is not already taken before saving
        # Reference: Flask-SQLAlchemy queriesS - https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/queries/
        if User.query.filter_by(username=username).first():
            return render_template('register.html', error='That username is already taken')

        # Enforce a minimum password length of 8 characters
        # Reference: NIST SP 800-63B Digital Identity Guidelines - https://pages.nist.gov/800-63-3/sp800-63b.html
        # Reference: ISO/IEC 27001:2022 Annex A 5.17 Authentication information - BSI Group (2022) https://www.bsigroup.com/en-GB/iso-27001/
        #if len(raw_password) < 15:
           # return render_template('register.html', error='Password must be at least 8 characters') #Aligned with NIST https://pages.nist.gov/800-63-3/sp800-63b.html
#https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html will implement authentication
        # Enforce length limits only, no composition rules such as forced symbols or capitals
        # Reference: OWASP Authentication Cheat Sheet, Password Strength Controls
        # https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
        # Reference: NIST SP 800-63B https://pages.nist.gov/800-63-3/sp800-63b.html
        if len(raw_password) < MIN_PASSWORD_LENGTH:
            return render_template('register.html',
                                   error=f'Password must be at least {MIN_PASSWORD_LENGTH} characters')
        if len(raw_password) > MAX_PASSWORD_LENGTH:
            return render_template('register.html',
                                   error=f'Password must be no more than {MAX_PASSWORD_LENGTH} characters')

        password = generate_password_hash(raw_password)
        new_user = User(username=username, password=password)
        db.session.add(new_user)
        db.session.commit()
        return redirect(url_for('login'))
    return render_template('register.html')

# Reference: Flask-Login (2024) - current_user proxy
# https://flask-login.readthedocs.io/en/latest/#flask_login.current_user
@app.route('/dashboard')
@login_required
def dashboard():
    # Show the user's dashboard with their username
    return render_template('dashboard.html', username=current_user.username)

@app.route('/phase1', methods=['GET', 'POST'])
@login_required
def phase1():
    # Reference: Flask request object - Pallets Projects (2024)
    # https://flask.palletsprojects.com/en/3.0.x/reqcontext/
    
    if request.method == 'POST':
        # Collect answers from the form, default to 1 if unanswered
        # Reference: ISO/IEC 27001:2022 Clauses 4-10
        # BSI Group (2022) https://www.bsigroup.com/en-GB/iso-27001/
        
        # Check every question has been answered before scoring
        # Reference: Flask request.form - https://flask.palletsprojects.com/en/3.0.x/api/#flask.Request.form
        # Reference: Python lists - https://docs.python.org/3/tutorial/datastructures.html
        missing = [i for i in range(1, 15) if f'q{i}' not in request.form]
        if missing:
            return render_template('phase1.html',
                                   error=f"Please answer all questions. Q Missing: {len(missing)}")

        scores = [int(request.form[f'q{i}']) for i in range(1, 15)]
       
        # Calculates the average score across all 14 Qs
        average = round(sum(scores) / len(scores), 2)
        
        # Phase 1 Assessment - ISO 27001:2022 Clauses 4-10
        # Assign a maturity band based on the avg score
        # Reference: CMMI Institute (2022) Maturity Levels
        # https://cmmiinstitute.com/learning/appraisals/levels
        
        if average < 2:
            band = "Initial"
            description = "Little or no formal information security processes in place."
        elif average < 3:
            band = "Developing"
            description = "Some controls exist but are inconsistent or undocumented."
        elif average < 3.5:
            band = "Defined"
            description = "Controls are documented and consistently applied."
        elif average < 4:
            band = "Managed"
            description = "Controls are monitored and measured regularly."
        else:
            band = "Optimised"
            description = "Continuous improvement is embedded in the organisation."
            
        # Save the Phase 1 result to the database for this user
        # Reference: Flask-SQLAlchemy - https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/
        # Reference: Flask-Login current_user - https://flask-login.readthedocs.io/en/latest/
        
        result = AssessmentResult(
            user_id=current_user.id,
            phase='Phase 1',
            average=average,
            band=band
        )
        
        db.session.add(result)
        db.session.commit()        
        
        return render_template('results.html',
                               average=average,
                               band=band,
                               description=description,
                               scores=scores)

    # If it's a GET request, just show the Phase 1 assessment page
    return render_template('phase1.html')

@app.route('/phase2', methods=['GET', 'POST'])
@login_required
def phase2():
    # Reference: ISO/IEC 27001:2022 Annex A Controls
    # BSI Group (2022) https://www.bsigroup.com/en-GB/iso-27001/
    
    if request.method == 'POST':
        # Collect answers from all 8 Annex A questions
        # Reference: Flask request object - Pallets Projects (2024)
        # https://flask.palletsprojects.com/en/3.0.x/reqcontext/
        
        # Check every Annex A question has been answered before scoring
        # Reference: Flask request.form - https://flask.palletsprojects.com/en/3.0.x/api/#flask.Request.form
        # Reference: Python lists - https://docs.python.org/3/tutorial/datastructures.html
        missing = [i for i in range(1, 9) if f'q{i}' not in request.form]
        if missing:
            return render_template('phase2.html',
                                   error=f"Please answer all questions. Missing: {len(missing)}")

        scores = [int(request.form[f'q{i}']) for i in range(1, 9)]
        
        # Calculate average score across all 8 questions
        average = round(sum(scores) / len(scores), 2)

        # Assign maturity band based on average score
        if average < 2:
            band = "Initial"
            description = "Little or no Annex A controls are in place."
        elif average < 3:
            band = "Developing"
            description = "Some Annex A controls exist but are inconsistent."
        elif average < 3.5:
            band = "Defined"
            description = "Annex A controls are documented and applied."
        elif average < 4:
            band = "Managed"
            description = "Annex A controls are monitored and measured."
        else:
            band = "Optimised"
            description = "Annex A controls are continuously improved."
       
       # Save the Phase 2 result to the database for this user
       # Reference: Flask-SQLAlchemy - https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/
       # Reference: Flask-Login current_user - https://flask-login.readthedocs.io/en/latest/
        
        result = AssessmentResult(
            user_id=current_user.id,
            phase='Phase 2',
            average=average,
            band=band
        )
        
        db.session.add(result)
        db.session.commit()
       
        return render_template('results2.html',
                               average=average,
                               band=band,
                               description=description,
                               scores=scores)

    # If it's a GET request, just show the Phase 2 assessment page
    return render_template('phase2.html')

@app.route('/history')
@login_required
def history():
    # Fetch all assessment results for the current user, newest first
    # Reference: Flask-SQLAlchemy queries - https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/queries/
    # Reference: Flask-Login current_user - https://flask-login.readthedocs.io/en/latest/
    
    results = AssessmentResult.query.filter_by(
        user_id=current_user.id
    ).order_by(AssessmentResult.date_completed.desc()).all()
    
    return render_template('history.html', results=results)

@app.route('/mfa/setup', methods=['GET', 'POST'])
@login_required
def mfa_setup():
    # MFA setup: create a TOTP secret, show it as a QR code, and switch MFA on once a valid code is entered
    # Reference: OWASP Multifactor Authentication Cheat Sheet
    # https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
    # Reference: pyotp https://pyauth.github.io/pyotp/
    if current_user.mfa_enabled:
        return redirect(url_for('dashboard'))

    # Create the secret once, stored against the user but not active until confirmed
    if not current_user.mfa_secret:
        current_user.mfa_secret = pyotp.random_base32()
        db.session.commit()

    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        # valid_window=1 accepts the previous or next 30-second code, allowing for small clock differences
        if pyotp.TOTP(current_user.mfa_secret).verify(code, valid_window=1):
            current_user.mfa_enabled = True
            db.session.commit()
            security_log.info('MFA enabled user=%r', current_user.username)
            return redirect(url_for('dashboard'))
        return render_template('mfa_setup.html', secret=current_user.mfa_secret,
                               error='That code was not valid. Please try again.')

    return render_template('mfa_setup.html', secret=current_user.mfa_secret)


@app.route('/mfa/qr.png')
@login_required
def mfa_qr():
    # Serve the QR code as a PNG from this site, so the Content Security Policy allows it
    # Only available during setup, so the secret cannot be shown again once MFA is on
    # Reference: pyotp provisioning URI https://pyauth.github.io/pyotp/
    # Reference: qrcode https://pypi.org/project/qrcode/
    # Reference: Flask send_file https://flask.palletsprojects.com/en/3.0.x/api/#flask.send_file
    if current_user.mfa_enabled or not current_user.mfa_secret:
        abort(404)
    uri = pyotp.TOTP(current_user.mfa_secret).provisioning_uri(
        name=current_user.username, issuer_name='MaturityMap')
    buffer = io.BytesIO()
    qrcode.make(uri).save(buffer, format='PNG')
    buffer.seek(0)
    response = send_file(buffer, mimetype='image/png')
    # Do not let the browser cache the QR code, because it contains the secret
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.route('/mfa/verify', methods=['GET', 'POST'])
def mfa_verify():
    # Second login step: the password was correct, now check the 6-digit code from the authenticator app
    # Wrong codes count towards the same lockout as wrong passwords
    # Reference: OWASP Multifactor Authentication Cheat Sheet
    # https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
    # Reference: pyotp https://pyauth.github.io/pyotp/
    user_id = session.get('mfa_user_id')
    if not user_id:
        # Nobody has passed the password step, so there is nothing to verify
        return redirect(url_for('login'))

    user = db.session.get(User, user_id)
    if not user or not user.mfa_enabled:
        session.pop('mfa_user_id', None)
        return redirect(url_for('login'))

    # A locked account cannot log in, even with a correct code
    if user.locked_until and user.locked_until > datetime.utcnow():
        session.pop('mfa_user_id', None)
        security_log.warning('MFA blocked, account locked user=%r ip=%s', user.username, request.remote_addr)
        return render_template('login.html', error=LOGIN_ERROR)

    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        if pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1):
            # Both factors passed: reset the counter and log the user in
            session.pop('mfa_user_id', None)
            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()
            security_log.info('Login success with MFA user=%r ip=%s', user.username, request.remote_addr)
            login_user(user)
            return redirect(url_for('dashboard'))

        # Wrong code: count it, and lock the account at the threshold
        user.failed_attempts += 1
        security_log.warning('MFA code failed user=%r ip=%s', user.username, request.remote_addr)
        if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_attempts = 0
            security_log.warning('Account locked user=%r', user.username)
            db.session.commit()
            session.pop('mfa_user_id', None)
            return render_template('login.html', error=LOGIN_ERROR)
        db.session.commit()
        return render_template('mfa_verify.html', error='That code was not valid. Please try again.')

    return render_template('mfa_verify.html')

@app.route('/logout')
@login_required
def logout():
    # Log out the current user and redirect to login page
    logout_user()
    return redirect(url_for('login'))




# Create the database tables if they do not exist
# Runs on import too, so it works under Gunicorn as well as python maturitymap.py
# Reference: Flask-SQLAlchemy quickstart https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/quickstart/#create-the-tables
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    # Debug mode is off unless explicitly enabled with FLASK_DEBUG=1
    # Reference: Bandit B201 / CWE-94 https://cwe.mitre.org/data/definitions/94.html
    # Reference: Python os.environ https://docs.python.org/3/library/os.html#os.environ
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1')