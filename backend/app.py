import os
import datetime
from datetime import timedelta
from flask import Flask, request, jsonify
from flask_cors import CORS
import jwt

# === Configurations ===
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_ME_SUPER_SECRET")
ACCESS_TOKEN_EXPIRES_MIN = int(os.getenv("ACCESS_TOKEN_EXPIRES", "10"))

app = Flask(__name__)
CORS(app)  # autoriser le front à accéder à l'API

# ==== Fausse base de données ====
USERS = {
    "admin": {"password": "1234", "role": "admin"},
    "user": {"password": "pass", "role": "user"},
}

# === JWT UTILS ===
def create_access_token(sub: str, role: str):
    """
    Crée un token JWT.
    sub = username
    role = rôle de l'utilisateur
    """
    now = datetime.datetime.utcnow()
    payload = {
        "sub": sub,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRES_MIN),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return token

def decode_bearer_token():
    """
    Extraction + validation du token depuis l'en-tête Authorization
    """
    auth_header = request.headers.get("Authorization")
    if not auth_header or " " not in auth_header:
        return None, ("Missing token", 401)

    scheme, token = auth_header.split(" ", 1)
    if scheme.lower() != "bearer":
        return None, ("Invalid or expired token", 401)

    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return decoded, None
    except jwt.ExpiredSignatureError:
        return None, ("Token expired", 401)
    except jwt.InvalidTokenError:
        return None, ("Invalid token", 401)

# === ROUTES ===
@app.get("/ping")
def ping():
    return jsonify({"status": "ok"})

@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(username, user["role"])
    return jsonify({"token": token})

@app.get("/profile")
def profile():
    decoded, err = decode_bearer_token()
    if err:
        msg, code = err
        return jsonify({"error": msg}), code
    return jsonify(decoded)

@app.get("/me")
def me():
    decoded, err = decode_bearer_token()
    if err:
        msg, code = err
        return jsonify({"error": msg}), code

    return jsonify({
        "sub": decoded.get("sub"),
        "role": decoded.get("role"),
        "iat": decoded.get("iat"),
        "exp": decoded.get("exp"),
    })

# === MAIN ===
if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=True)
