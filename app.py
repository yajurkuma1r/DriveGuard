from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import json
import hashlib
import hmac
import base64
import time

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

JWT_SECRET = "traffic-fine-assistant-secret"
USERS_FILE = os.path.join(os.path.dirname(__file__), "users.json")
HISTORY_FILE = os.path.join(os.path.dirname(__file__), "history.json")

TRAFFIC_RULES = {
    "no_helmet": {"fine": 1000, "section": "MV Act 129/194D", "action": "Fine + License Disqualification"},
    "no_seatbelt": {"fine": 1000, "section": "MV Act 194B", "action": "Fine"},
    "red_light_jump": {"fine": 1000, "section": "MV Act 177", "action": "Fine"},
    "overspeeding": {"fine": 2000, "section": "MV Act 183", "action": "Fine + Possible License Suspension"},
    "drunk_driving": {"fine": 10000, "section": "MV Act 185", "action": "License Suspension + Court Case"},
    "no_license": {"fine": 5000, "section": "MV Act 181", "action": "Fine"},
}

DOCUMENT_RULES = {
    "license": {"name": "Driving License", "fine": 5000, "section": "MV Act 181", "action": "Fine"},
    "rc": {"name": "RC", "fine": 5000, "section": "MV Act 130", "action": "Fine"},
    "insurance": {"name": "Insurance", "fine": 2000, "section": "MV Act 196", "action": "Fine"},
    "puc": {"name": "PUC", "fine": 1000, "section": "MV Act 190(2)", "action": "Fine"},
}

# ---------------- HELPERS ----------------

def _read_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r") as f:
            return json.load(f)
    except:
        return default

def _write_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

def _hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def _generate_token(payload):
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    signature = hmac.new(JWT_SECRET.encode(), f"{header}.{payload_b64}".encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    return f"{header}.{payload_b64}.{sig}"

def _decode_token(token):
    try:
        header, payload, sig = token.split(".")
        return json.loads(base64.urlsafe_b64decode(payload + "=="))
    except:
        return None

def _get_user_from_auth_header():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return _decode_token(auth.replace("Bearer ", ""))

# ---------------- ROUTES ----------------

@app.route("/")
def home():
    return "Backend running 🚀"

# ✅ FIXED MAIN ROUTE
@app.route("/api/calculate-fine", methods=["POST"])
def calculate_fine():
    data = request.json or {}

    violations = data.get("violations", [])
    documents = data.get("documents", {})
    repeat = data.get("repeat", 1)

    total = 0
    breakdown = []
    sections = []
    actions = []

    # violations
    for v in violations:
        if v in TRAFFIC_RULES:
            rule = TRAFFIC_RULES[v]
            total += rule["fine"]
            breakdown.append({"violation": v, "fine": rule["fine"]})
            sections.append(rule["section"])
            actions.append(rule["action"])

    # documents
    for doc, rule in DOCUMENT_RULES.items():
        if documents.get(doc) is False:
            total += rule["fine"]
            breakdown.append({"violation": rule["name"], "fine": rule["fine"]})
            sections.append(rule["section"])
            actions.append(rule["action"])

    # repeat logic
    if repeat == 2:
        total *= 1.5
    elif repeat >= 3:
        total *= 2

    return jsonify({
        "violations": violations,
        "total_fine": int(total),
        "breakdown": breakdown,
        "law_sections": sections,
        "actions": actions,
        "state": data.get("state", "Unknown")
    })

# ---------------- AUTH ROUTES ----------------

@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.json or {}

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")

    if not name or not email or not password:
        return jsonify({"error": "All fields required"}), 400

    users = _read_json(USERS_FILE, [])

    if any(u["email"] == email for u in users):
        return jsonify({"error": "User already exists"}), 400

    user = {
        "id": str(int(time.time() * 1000)),
        "name": name,
        "email": email,
        "password_hash": _hash_password(password)
    }

    users.append(user)
    _write_json(USERS_FILE, users)

    return jsonify({"message": "Signup successful"})


@app.route("/api/login", methods=["POST"])
def login():
    data = request.json or {}

    email = data.get("email")
    password = data.get("password")

    users = _read_json(USERS_FILE, [])

    user = next((u for u in users if u["email"] == email), None)

    if not user or user["password_hash"] != _hash_password(password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = _generate_token({
        "sub": user["id"],
        "name": user["name"],
        "email": user["email"],
        "exp": int(time.time()) + 86400
    })

    return jsonify({
        "token": token,
        "user": {
            "name": user["name"],
            "email": user["email"]
        }
    })

# ---------------- SAVE HISTORY ----------------
@app.route("/api/save-history", methods=["POST"])
def save_history():
    user = _get_user_from_auth_header()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.json or {}
    history = _read_json(HISTORY_FILE, [])

    entry = {
        "id": str(int(time.time() * 1000)),
        "user_id": user["sub"],
        "created_at": int(time.time()),
        "violations": data.get("violations", []),
        "total_fine": data.get("total_fine", 0),
        "breakdown": data.get("breakdown", []),
        "law_sections": data.get("law_sections", []),
        "actions": data.get("actions", []),
        "state": data.get("state", "Unknown")
    }

    history.append(entry)
    _write_json(HISTORY_FILE, history)

    return jsonify({"success": True})


# ---------------- GET HISTORY ----------------
@app.route("/api/history", methods=["GET"])
def get_history():
    user = _get_user_from_auth_header()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    history = _read_json(HISTORY_FILE, [])
    user_history = [h for h in history if h.get("user_id") == user["sub"]]

    return jsonify({"history": user_history})

# ✅ CLEAR HISTORY (FIXED)
@app.route("/api/clear-history", methods=["DELETE"])
def clear_history():
    user = _get_user_from_auth_header()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    history = _read_json(HISTORY_FILE, [])
    updated = [h for h in history if h.get("user_id") != user["sub"]]
    _write_json(HISTORY_FILE, updated)

    return jsonify({"message": "History cleared"})

# ---------------- RUN ----------------

if __name__ == "__main__":
    app.run(debug=True)