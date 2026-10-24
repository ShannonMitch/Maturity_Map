# MaturityMap - Security Maturity Assessment Tool
# Author: Shannon, MSc Cybersecurity, NCI
# Based on ISO 27001:2022

# Reference: Pallets Projects (2024) Flask Documentation
# https://flask.palletsprojects.com/en/3.0.x/
from flask import Flask, render_template, request, redirect, url_for #flask tools
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user #session handling
from flask_sqlalchemy import SQLAlchemy #flask connected to databae
from werkzeug.security import generate_password_hash, check_password_hash #passwords not stored in plain sight but ensures hashed

app = Flask(__name__)
app.config['SECRET_KEY'] = 'maturitymap-dev-key-2026' # sessions cookies can't be tampered with https://flask.palletsprojects.com/en/stable/quickstart/#sessions
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///maturitymap.db'

db = SQLAlchemy(app) #Connected DB
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Reference: Flask-SQLAlchemy (2024) - Model definition
# https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/models/
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid username or password')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = generate_password_hash(request.form['password'])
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
    return render_template('dashboard.html', username=current_user.username)

@app.route('/phase1', methods=['GET', 'POST'])
@login_required
def phase1():
# Phase 1 Assessment - ISO 27001:2022 Clauses 4-10
# Covers organisational context, leadership, planning, support,
# operations, performance evaluation and improvement
# Reference: ISO/IEC 27001:2022 Clauses 4-10
# BSI Group (2022) https://www.bsigroup.com/en-GB/iso-27001/
    return render_template('phase1.html')


# Reference: Flask-Login (2024) - logout_user
# https://flask-login.readthedocs.io/en/latest/#flask_login.logout_user
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)