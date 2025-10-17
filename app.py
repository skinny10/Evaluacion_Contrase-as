# app.py
from flask import Flask, request, jsonify, send_from_directory
import math
import os
import pathlib
from functools import lru_cache
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_swagger_ui import get_swaggerui_blueprint
from flask_cors import CORS

# ---------- Config ----------
ATTEMPTS_PER_SECOND = 1e11
MAX_PASSWORD_LENGTH = 1024
MIN_PASSWORD_LENGTH = 4
COMMON_PASS_PATH = os.environ.get("COMMON_PASS_PATH", "1millionPasswords.csv")
RATE_LIMIT = "10 per minute"  # 10 requests por minuto por IP

app = Flask(__name__)
CORS(app)

# --- Inicialización correcta de Flask-Limiter ---
limiter = Limiter(
    key_func=get_remote_address,
    app=app,                   # Se pasa aquí directamente
    default_limits=[RATE_LIMIT]
)

# ---------------- Swagger UI ----------------
SWAGGER_URL = '/docs'
API_URL = '/openapi.yaml'  # ruta donde serviremos el archivo
swaggerui_blueprint = get_swaggerui_blueprint(
    SWAGGER_URL,
    API_URL,
    config={'app_name': "Password Evaluator API"}
)
app.register_blueprint(swaggerui_blueprint, url_prefix=SWAGGER_URL)


# Serve openapi.yaml from root
@app.route("/openapi.yaml")
def openapi_yaml():
    return send_from_directory(directory='.', filename='openapi.yaml')


# ---------- Cargar diccionario ----------
@lru_cache(maxsize=1)
def load_common_passwords(path=COMMON_PASS_PATH):
    s = set()
    p = pathlib.Path(path)
    if not p.exists():
        print(f"[ADVERTENCIA] No se encontró el archivo de contraseñas comunes en: {path}")
        return s
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) >= 2:
                candidate = parts[1].strip()
            else:
                candidate = parts[0].strip()
            if candidate:
                s.add(candidate.lower())
    print(f"[INFO] Se cargaron {len(s)} contraseñas comunes desde {path}")
    return s

COMMON_PASSWORDS = load_common_passwords()


# ---------- Utilidades ----------
def calculate_L(password: str) -> int:
    return len(password)

def calculate_N(password: str) -> int:
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any((not c.isalnum()) for c in password)
    N = 0
    if has_lower:
        N += 26
    if has_upper:
        N += 26
    if has_digit:
        N += 10
    if has_symbol:
        N += 32
    return N if N > 0 else 1

def calculate_entropy(password: str) -> float:
    L = calculate_L(password)
    N = calculate_N(password)
    if N <= 1 or L == 0:
        return 0.0
    return L * math.log2(N)

def seconds_to_human(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds:.3f} seconds"
    minute = 60
    hour = 3600
    day = 86400
    year = 365 * day
    if seconds < minute:
        return f"{seconds:.2f} seconds"
    if seconds < hour:
        return f"{seconds/60:.2f} minutes"
    if seconds < day:
        return f"{seconds/hour:.2f} hours"
    if seconds < year:
        return f"{seconds/day:.2f} days"
    return f"{seconds/year:.2f} years"

def estimate_crack_time_seconds(entropy_bits: float, attempts_per_second: float = ATTEMPTS_PER_SECOND) -> float:
    try:
        combinations = 2 ** entropy_bits
    except OverflowError:
        log10_seconds = entropy_bits * math.log10(2) - math.log10(attempts_per_second)
        seconds = 10 ** log10_seconds
        return seconds
    return combinations / attempts_per_second

def dictionary_penalty(password: str, common_set: set) -> (bool, int, str):
    pwd_lower = password.lower()
    if pwd_lower in common_set:
        return True, 40, "exact_match_in_common_list"
    substrings = ["password", "1234", "123456", "qwerty", "admin", "letmein", "welcome"]
    for s in substrings:
        if s in pwd_lower:
            return True, 15, f"contains_common_substring:{s}"
    return False, 0, ""


def check_password_strength(password: str, entropy: float, common_set: set = COMMON_PASSWORDS):
    if entropy < 60:
        base_category = "Débil/Aceptable"
    elif entropy < 80:
        base_category = "Fuerte"
    else:
        base_category = "Muy Fuerte"

    found, penalty_bits, reason = dictionary_penalty(password, common_set)
    entropy_after = max(0.0, entropy - penalty_bits)

    if found and penalty_bits >= 40:
        category = "Muy Predecible (Débil)"
    else:
        if entropy_after < 60:
            category = "Débil/Aceptable"
        elif entropy_after < 80:
            category = "Fuerte"
        else:
            category = "Muy Fuerte"

    t_seconds_before = estimate_crack_time_seconds(entropy)
    t_seconds_after = estimate_crack_time_seconds(entropy_after)

    return {
        "base_category": base_category,
        "category_after_dictionary_check": category,
        "entropy_bits_before": round(entropy, 3),
        "entropy_bits_after": round(entropy_after, 3),
        "dictionary_flag": found,
        "dictionary_reason": reason,
        "penalty_bits": penalty_bits,
        "crack_time_before_seconds": t_seconds_before,
        "crack_time_before_human": seconds_to_human(t_seconds_before),
        "crack_time_after_seconds": t_seconds_after,
        "crack_time_after_human": seconds_to_human(t_seconds_after),
        "attempts_per_second": ATTEMPTS_PER_SECOND
    }


# ---------- Endpoint principal ----------
@app.route("/api/v1/password/evaluate", methods=["POST"])
@limiter.limit(RATE_LIMIT)
def evaluate_password():
    data = request.get_json(silent=True)
    if not data or "password" not in data:
        return jsonify({"error": "Campo 'password' requerido en JSON."}), 400

    password = data.get("password")
    if not isinstance(password, str):
        return jsonify({"error": "El campo 'password' debe ser una cadena."}), 400
    if len(password) == 0:
        return jsonify({"error": "La contraseña no puede ser vacía."}), 400
    if len(password) < MIN_PASSWORD_LENGTH:
        return jsonify({"error": f"La contraseña debe tener al menos {MIN_PASSWORD_LENGTH} caracteres."}), 400
    if len(password) > MAX_PASSWORD_LENGTH:
        return jsonify({"error": f"Longitud máxima permitida: {MAX_PASSWORD_LENGTH}."}), 400

    entropy = calculate_entropy(password)
    evaluation = check_password_strength(password, entropy, COMMON_PASSWORDS)

    response = {
        "entropy_bits_before": evaluation["entropy_bits_before"],
        "entropy_bits_after": evaluation["entropy_bits_after"],
        "category_before": evaluation["base_category"],
        "category_after": evaluation["category_after_dictionary_check"],
        "dictionary_flag": evaluation["dictionary_flag"],
        "dictionary_reason": evaluation["dictionary_reason"],
        "penalty_bits": evaluation["penalty_bits"],
        "crack_time_before_human": evaluation["crack_time_before_human"],
        "crack_time_after_human": evaluation["crack_time_after_human"],
        "attempts_per_second": evaluation["attempts_per_second"],
        "notes": "No se registra ni almacena la contraseña."
    }
    return jsonify(response), 200


# ---------- Errores ----------
@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"error": "Límite de tasa excedido. Intenta más tarde."}), 429


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
