from flask import Flask, request, jsonify, session, send_from_directory
from flask_cors import CORS
import json
import os
import secrets
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
import time

app = Flask(__name__, static_folder='../Frontend')
app.secret_key = secrets.token_hex(16)
CORS(app, supports_credentials=True)

# Ensure data directory exists
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
os.makedirs(DATA_DIR, exist_ok=True)
USERS_FILE = os.path.join(DATA_DIR, 'users.json')
SESSIONS_FILE = os.path.join(DATA_DIR, 'sessions.json')

# Initialize users file if it doesn't exist
if not os.path.exists(USERS_FILE):
    with open(USERS_FILE, 'w') as f:
        json.dump([], f)

# Initialize sessions file if it doesn't exist
if not os.path.exists(SESSIONS_FILE):
    with open(SESSIONS_FILE, 'w') as f:
        json.dump({}, f)

def get_users():
    try:
        with open(USERS_FILE, 'r') as f:
            return json.load(f)
    except:
        return []

def save_users(users):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)

def get_sessions():
    try:
        with open(SESSIONS_FILE, 'r') as f:
            return json.load(f)
    except:
        return {}

def save_sessions(sessions):
    with open(SESSIONS_FILE, 'w') as f:
        json.dump(sessions, f, indent=2)

def create_session(user_email, user_role, user_usage):
    token = secrets.token_hex(16)
    sessions = get_sessions()
    sessions[token] = {
        'email': user_email,
        'role': user_role,
        'usage': user_usage,
        'created_at': time.time()
    }
    save_sessions(sessions)
    return token

def get_session(token):
    sessions = get_sessions()
    return sessions.get(token)

def delete_session(token):
    sessions = get_sessions()
    if token in sessions:
        del sessions[token]
        save_sessions(sessions)
        return True
    return False

# AES key storage (in-memory for demo)
aes_keys = {}

@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')

@app.route('/auth/aes-key', methods=['GET'])
def get_aes_key():
    # Generate a new AES key
    key = get_random_bytes(32)  # 256 bits
    token = secrets.token_hex(16)
    aes_keys[token] = key
    
    return jsonify({
        'aesToken': token,
        'keyBase64': base64.b64encode(key).decode('utf-8'),
        'alg': 'AES-GCM',
        'keyBits': 256
    })

@app.route('/auth/register', methods=['POST'])
def register():
    data = request.json
    email = data.get('email')
    password = data.get('password')
    role = data.get('role', 'normal')
    
    # Simple validation
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400
    
    users = get_users()
    
    # Check if user already exists
    if any(user['email'] == email for user in users):
        return jsonify({'error': 'User already exists'}), 400
    
    # Hash password using SHA-256
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    
    # Create new user
    new_user = {
        'email': email,
        'password': password_hash,
        'role': role,
        'usage': 0
    }
    
    # Add user to users list
    users.append(new_user)
    save_users(users)
    
    return jsonify({'message': 'User registered successfully'})

@app.route('/auth/login', methods=['POST'])
def login():
    data = request.json
    email = data.get('email')
    password = data.get('password')
    
    # Simple validation
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400
    
    users = get_users()
    
    # Find user
    user = next((user for user in users if user['email'] == email), None)
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Verify password using SHA-256 hash
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    if user['password'] != password_hash:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Create session
    token = create_session(user['email'], user['role'], user['usage'])
    
    return jsonify({
        'token': token,
        'role': user['role'],
        'email': user['email'],
        'usage': user['usage']
    })

@app.route('/me', methods=['GET'])
def me():
    token = request.headers.get('x-session-token')
    if not token:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # Get session data
    session_data = get_session(token)
    if not session_data:
        return jsonify({'error': 'Invalid or expired session'}), 401
    
    # Get user data
    users = get_users()
    user = next((user for user in users if user['email'] == session_data['email']), None)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'email': user['email'],
        'role': user['role'],
        'usage': user['usage']
    })

@app.route('/auth/logout', methods=['POST'])
def logout():
    token = request.headers.get('x-session-token')
    if not token:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # Delete session
    success = delete_session(token)
    
    if success:
        return jsonify({'success': True})
    else:
        return jsonify({'error': 'Invalid session'}), 400

@app.route('/detect/simple', methods=['POST'])
def detect_simple():
    token = request.headers.get('x-session-token')
    if not token:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # Get session data
    session_data = get_session(token)
    if not session_data:
        return jsonify({'error': 'Invalid or expired session'}), 401
    
    # Get the file
    if 'video' not in request.files:
        return jsonify({'error': 'No video file provided'}), 400
    
    # Get user data
    users = get_users()
    user = next((user for user in users if user['email'] == session_data['email']), None)
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Check usage limits for normal users
    if user['role'] == 'normal' and user['usage'] >= 2:
        return jsonify({'error': 'Usage limit reached for normal users'}), 403
    
    # Update usage count
    user['usage'] += 1
    save_users(users)
    
    # Update session data
    sessions = get_sessions()
    sessions[token]['usage'] = user['usage']
    save_sessions(sessions)
    
    # In a real app, process the video file
    # For demo, return a random result
    import random
    is_deepfake = random.choice([True, False])
    
    return jsonify({'isDeepfake': is_deepfake})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=4000, debug=True)