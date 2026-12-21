from flask import jsonify, request
import jwt
import datetime
import os
import sqlite3  
from functools import wraps

from database import execute_query

JWT_ALGORITHM = 'HS256'
JWT_LIFETIME = datetime.timedelta(minutes=15)


def get_signing_key():
    """Return the configured signing key, refusing weak or missing keys."""
    key = os.environ.get('JWT_SECRET_KEY')
    if not isinstance(key, str) or len(key.encode('utf-8')) < 32:
        raise RuntimeError('JWT_SECRET_KEY must contain at least 32 bytes')
    return key


def generate_token(user_id, username, is_admin=False):
    """Issue a short-lived user token signed with the single supported algorithm."""
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        'user_id': user_id,
        'username': username,
        'is_admin': is_admin,
        'iat': now,
        'exp': now + JWT_LIFETIME
    }
    return jwt.encode(payload, get_signing_key(), algorithm=JWT_ALGORITHM)


def verify_token(token):
    """Validate a JWT's signature, fixed algorithm, and required time claims."""
    try:
        if not isinstance(token, str) or not token:
            return None
        return jwt.decode(
            token,
            get_signing_key(),
            algorithms=[JWT_ALGORITHM],
            options={'require': ['iat', 'exp']}
        )
    except Exception:
        # Fail closed for invalid, expired, unsupported, or unverifiable tokens.
        return None


def get_authenticated_user(token):
    """Resolve user identity and authorization state from the primary database."""
    payload = verify_token(token)
    user_id = payload.get('user_id') if payload else None
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        return None

    users = execute_query(
        "SELECT id, username, account_number, is_admin, is_suspended "
        "FROM users WHERE id = %s",
        (user_id,)
    )
    if not users:
        return None

    user_id, username, account_number, is_admin, is_suspended = users[0]
    if is_suspended:
        return None
    return {
        'user_id': user_id,
        'username': username,
        'account_number': account_number,
        'is_admin': bool(is_admin)
    }



def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Try to get token from Authorization header
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            try:
                # Handle 'Bearer' token format
                if 'Bearer' in auth_header:
                    token = auth_header.split(' ')[1]
                else:
                    token = auth_header
            except IndexError:
                token = None
                
        # Vulnerability: Multiple token locations (token hijacking risk)
        # Also check query parameters (vulnerable by design)
        if not token and 'token' in request.args:
            token = request.args['token']
            
        # Also check form data (vulnerable by design)
        if not token and 'token' in request.form:
            token = request.form['token']
            
        # Also check cookies (vulnerable by design)
        if not token and 'token' in request.cookies:
            token = request.cookies['token']
            
        if not token:
            return jsonify({'error': 'Token is missing'}), 401

        try:
            current_user = get_authenticated_user(token)
            if current_user is None:
                return jsonify({'error': 'Invalid token'}), 401
            return f(current_user, *args, **kwargs)
            
        except Exception:
            # Authentication failures never expose token or database details.
            return jsonify({'error': 'Invalid token'}), 401
            
    return decorated

# New API endpoints with JWT authentication
def init_auth_routes(app):
    @app.route('/api/login', methods=['POST'])
    def api_login():
        auth = request.get_json()
        suspension_message = 'Your account has been suspended, contact support or walk in to any of our branch to resolve the issue'
        
        if not auth or not auth.get('username') or not auth.get('password'):
            return jsonify({'error': 'Missing credentials'}), 401
            
        users = execute_query(
            "SELECT * FROM users WHERE username = %s AND password = %s",
            (auth.get('username'), auth.get('password'))
        )
        user = users[0] if users else None
        
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401

        if len(user) > 9 and user[9]:
            return jsonify({'error': suspension_message}), 403
            
        # Generate token
        token = generate_token(user[0], user[1], user[5])
        
        # Vulnerability: Exposed sensitive data in response
        return jsonify({
            'token': token,
            'user_id': user[0],
            'username': user[1],
            'account_number': user[3],
            'is_admin': user[5],
            'debug_info': {
                'login_time': str(datetime.datetime.now()),
                'ip_address': request.remote_addr,
                'user_agent': request.headers.get('User-Agent')
            }
        })

    @app.route('/api/check_balance', methods=['GET'])
    @token_required
    def api_check_balance(current_user):
        # Vulnerability: No additional authorization check
        # Any valid token can check any account balance
        account_number = request.args.get('account_number')
        
        conn = sqlite3.connect('bank.db')
        c = conn.cursor()
        c.execute(f"SELECT username, balance FROM users WHERE account_number='{account_number}'")
        user = c.fetchone()
        conn.close()
        
        if user:
            return jsonify({
                'username': user[0],
                'balance': user[1],
                'checked_by': current_user['username']
            })
        return jsonify({'error': 'Account not found'}), 404

    @app.route('/api/transfer', methods=['POST'])
    @token_required
    def api_transfer(current_user):
        data = request.get_json()
        
        if not data or not data.get('to_account') or not data.get('amount'):
            return jsonify({'error': 'Missing transfer details'}), 400
            
        # Vulnerability: No amount validation
        amount = float(data.get('amount'))
        to_account = data.get('to_account')
        
        conn = sqlite3.connect('bank.db')
        c = conn.cursor()
        
        # Vulnerability: Race condition in transfer
        c.execute(f"SELECT balance FROM users WHERE id={current_user['user_id']}")
        balance = c.fetchone()[0]
        
        if balance >= amount:
            # Vulnerability: SQL injection possible in to_account
            c.execute(f"UPDATE users SET balance = balance - {amount} WHERE id={current_user['user_id']}")
            c.execute(f"UPDATE users SET balance = balance + {amount} WHERE account_number='{to_account}'")
            conn.commit()
            
            # Vulnerability: Information disclosure
            c.execute(f"SELECT username, balance FROM users WHERE account_number='{to_account}'")
            recipient = c.fetchone()
            
            conn.close()
            return jsonify({
                'status': 'success',
                'new_balance': balance - amount,
                'recipient': recipient[0],
                'recipient_new_balance': recipient[1]
            })
            
        conn.close()
        return jsonify({'error': 'Insufficient funds'}), 400
