from flask import Flask, request, jsonify
import uuid
import time

app = Flask(__name__)

# --- "DB" en memoria ---
users = {}   # email -> {"password": "...", "token": "..."}
tasks = []   # lista de {"id": int, "title": str, "done": bool, "owner": str}
task_id_seq = 1

def make_token(email: str) -> str:
    # token simple (no JWT real)
    return f"tok_{email}_{uuid.uuid4().hex[:10]}_{int(time.time())}"

def get_token_from_header():
    auth = request.headers.get("Authorization", "")
    # Se espera: Authorization: Bearer <token>
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1].strip()
    return None

def require_auth():
    token = get_token_from_header()
    if not token:
        return None
    for email, info in users.items():
        if info.get("token") == token:
            return email
    return None

# --- Endpoints ---

@app.post("/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400

    if email in users:
        return jsonify({"error": "email already exists"}), 409

    users[email] = {"password": password, "token": None}
    return jsonify({"message": "registered"}), 201

@app.post("/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400

    user = users.get(email)
    if not user or user["password"] != password:
        return jsonify({"error": "invalid credentials"}), 401

    token = make_token(email)
    users[email]["token"] = token
    return jsonify({"token": token}), 200

@app.get("/tasks")
def list_tasks():
    owner = require_auth()
    if not owner:
        return jsonify({"error": "missing or invalid token"}), 401

    owner_tasks = [t for t in tasks if t["owner"] == owner]
    return jsonify({"tasks": owner_tasks}), 200

@app.post("/tasks")
def create_task():
    global task_id_seq
    owner = require_auth()
    if not owner:
        return jsonify({"error": "missing or invalid token"}), 401

    data = request.get_json(silent=True) or {}
    title = data.get("title")

    # Intencional: validacion simple
    if not title or not str(title).strip():
        return jsonify({"error": "title is required"}), 400

    new_task = {"id": task_id_seq, "title": title, "done": False, "owner": owner}
    task_id_seq += 1
    tasks.append(new_task)
    return jsonify({"task": new_task}), 201

@app.patch("/tasks/<int:task_id>")
def update_task(task_id: int):
    owner = require_auth()
    if not owner:
        return jsonify({"error": "missing or invalid token"}), 401

    data = request.get_json(silent=True) or {}

    # Buscar task del owner
    t = next((x for x in tasks if x["id"] == task_id and x["owner"] == owner), None)
    if not t:
        return jsonify({"error": "task not found"}), 404

    # Permite editar title y done
    if "title" in data:
        if not str(data["title"]).strip():
            return jsonify({"error": "title cannot be empty"}), 400
        t["title"] = data["title"]

    if "done" in data:
        # Intencional: si mandan "true" como string, lo deja pasar mal (bug tipico)
        # Esto te sirve para practicar detectar inconsistencias de tipos.
        t["done"] = data["done"]

    return jsonify({"task": t}), 200

if __name__ == "__main__":
    app.run(debug=True, port=5000)
