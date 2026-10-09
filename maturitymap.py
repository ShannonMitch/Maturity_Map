
# Reference: Pallets Projects : Flask Documentation
# https://flask.palletsprojects.com/en/3.0.x/quickstart/
from flask import Flask, render_template, request, redirect, url_for

# Application instance
# Reference: Grinberg, M. (2018) Flask Web Development. O'Reilly Media
app = Flask(__name__)

# Secret key for session security
# ISO 27001:2022 Control 8.5 - Secure Authentication
# Reference: Pallets Projects (2024) Sessions https://flask.palletsprojects.com/en/3.0.x/quickstart/#sessions
app.config['SECRET_KEY'] = 'maturitymap-dev-key-2026'

# Database configuration using SQLite
# Reference: Flask-SQLAlchemy (2024) Configuration https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/config/
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///maturitymap.db'


# Database initialisation
# Reference: Pallets Projects (2024) Flask-SQLAlchemy https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# User Model
# ISO 27001:2022 Control 5.15 - Access Control
# ISO 27001:2022 Control 8.3 - Information Access Restriction
# Reference: Flask-SQLAlchemy (2024) Models and Tables https://flask-sqlalchemy.palletsprojects.com/en/3.1.x/models/
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# Route decorator maps URL 
# Reference: Pallets Projects : Flask Routing https://flask.palletsprojects.com/en/3.0.x/quickstart/#routing

@app.route('/')
def index():
    return redirect(url_for('login'))

# Login route
# ISO 27001:2022 Control 8.5 - Secure Authentication
# Reference: Grinberg, M. (2018) Flask Web Development. O'Reilly Media, p.115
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

# Register route
# ISO 27001:2022 Control 5.15 - Access Control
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

# Dashboard - protected route, login required
# ISO 27001:2022 Control 8.3 - Information Access Restriction
@app.route('/dashboard')
@login_required
def dashboard():
    return 'Welcome to MaturityMap, ' + current_user.username

# Create database tables and run
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    # debug=True for development only
    # ISO 27001:2022 Control 8.31 - Separation of development environments
    app.run(debug=True)