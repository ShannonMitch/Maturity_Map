# maturitymap.py - Main Application File (COMPLETELY FIXED)

from flask import Flask, render_template, redirect, url_for, request, session, flash, Blueprint  # <-- Added Blueprint!
import sqlite3
import re

# --- 1. Initialize the Flask App ---
app = Flask(__name__)

# Set a secret key for sessions and flashing messages
app.secret_key = 'your_secret_key_here'  # Replace with a strong random string!

# --- 2. Define the Blueprint (Modular View) - DEFINED FIRST! ---
auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/')  # <-- THIS IS THE MISSING ROUTE!
def index():
    """Main landing page inside the auth blueprint."""
    return render_template('index.html')  # Or whatever your main template is


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Simple in-memory check (Replace with your actual database logic)
        if username and password:
            session['user'] = username
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('auth.index'))  # Now this works!
        
        else:
            flash('Please provide a username and password.', 'error')

    return render_template('login.html')


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Simple in-memory check (Replace with your actual database logic)
        if username and password:
            session['user'] = username
            flash(f'Account created for {username}!', 'success')
            return redirect(url_for('auth.index'))  # Now this works!
        
        else:
            flash('Please provide a username and password.', 'error')

    return render_template('register.html')


# --- 3. Define the Main Application Routes (Optional, if you need them) ---
@app.route('/dashboard')
def dashboard():
    # Example of a protected route that checks for login
    if 'user' not in session:
        flash('Please log in first.', 'warning')
        return redirect(url_for('auth.login'))
    
    return render_template('dashboard.html')


# --- 4. Helper Functions (Optional, but useful) ---

def get_db_connection():
    """Helper function to create a database connection."""
    conn = sqlite3.connect('maturitymap.db')
    conn.row_factory = sqlite3.Row  # Allows accessing columns by name
    return conn

def check_user_exists(username):
    """Check if a user exists in the database (Example)."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username=?", (username,))
        result = cursor.fetchone()
        conn.close()
        return result is not None
    except sqlite3.Error as e:
        print(f"Database error: {e}")
        return False


# --- 5. Register the Blueprint with the App - MUST BE DONE! ---
app.register_blueprint(auth_bp)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
