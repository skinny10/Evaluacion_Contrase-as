from flask import Flask, request, jsonify, send_from_directory
import math
import os
import pathlib
from functools import lru_cache
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_swagger_ui import get_swaggerui_blueprint
from flask_cors import CORS
import difflib


LONGITUD_MAXIMA = 1024
LONGITUD_MINIMA = 4
RUTA_CONTRASEÑAS_COMUNES = os.environ.get("COMMON_PASS_PATH", "1millionPasswords.csv")
LIMITE_PETICIONES = "10 per minute"
UMBRAL_SIMILITUD = 0.70 

app = Flask(__name__)
CORS(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[LIMITE_PETICIONES]
)

SWAGGER_URL = '/docs'
API_URL = '/openapi.yaml'
swaggerui_blueprint = get_swaggerui_blueprint(
    SWAGGER_URL,
    API_URL,
    config={'app_name': "Evaluador de Contraseñas API"}
)
app.register_blueprint(swaggerui_blueprint, url_prefix=SWAGGER_URL)


@app.route("/openapi.yaml")
def openapi_yaml():
    return send_from_directory(directory='.', filename='openapi.yaml')


@lru_cache(maxsize=1)
def cargar_contraseñas_comunes(ruta=RUTA_CONTRASEÑAS_COMUNES):
    contraseñas = set()
    p = pathlib.Path(ruta)
    if not p.exists():
        print(f"[ADVERTENCIA] No se encontró el archivo de contraseñas comunes en: {ruta}")
        return contraseñas

    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for linea in f:
            partes = linea.strip().split(",")
            candidata = partes[1].strip() if len(partes) >= 2 else partes[0].strip()
            if candidata:
                contraseñas.add(candidata.lower())

    print(f"[INFO] Se cargaron {len(contraseñas)} contraseñas comunes desde {ruta}")
    return contraseñas


CONTRASEÑAS_COMUNES = cargar_contraseñas_comunes()


def calcular_longitud(contraseña: str) -> int:
    return len(contraseña)


def calcular_N(contraseña: str) -> int:
    tiene_minus = any(c.islower() for c in contraseña)
    tiene_mayus = any(c.isupper() for c in contraseña)
    tiene_digitos = any(c.isdigit() for c in contraseña)
    tiene_simbolos = any((not c.isalnum()) for c in contraseña)

    N = 0
    if tiene_minus:
        N += 26
    if tiene_mayus:
        N += 26
    if tiene_digitos:
        N += 10
    if tiene_simbolos:
        N += 32
    return N if N > 0 else 1


def calcular_entropia(contraseña: str) -> float:
    L = calcular_longitud(contraseña)
    N = calcular_N(contraseña)
    if N <= 1 or L == 0:
        return 0.0
    return L * math.log2(N)


def verificar_diccionario(contraseña: str, conjunto_comun: set, umbral_similitud: float = UMBRAL_SIMILITUD):
    pwd = contraseña.lower()

    if pwd in conjunto_comun:
        return True, 40, "Coincide con una contraseña del diccionario.", pwd, 1.0

    for comun in conjunto_comun:
        if len(comun) >= 4 and comun in pwd:
            return True, 20, f"Contiene parcialmente una contraseña común (subcadena): '{comun}'.", comun, 1.0

    mejor_coincidencia = None
    mejor_ratio = 0.0
    for comun in conjunto_comun:
        if len(comun) < 3:
            continue
        if abs(len(comun) - len(pwd)) > max(3, len(comun) // 2):
            continue
        ratio = difflib.SequenceMatcher(None, pwd, comun).ratio()
        if ratio > mejor_ratio:
            mejor_ratio = ratio
            mejor_coincidencia = comun
            if mejor_ratio == 1.0:
                break

    if mejor_ratio >= umbral_similitud and mejor_coincidencia:
        return True, 20, f"Contraseña similar a una del diccionario: '{mejor_coincidencia}'.", mejor_coincidencia, round(mejor_ratio, 3)

    return False, 0, "", "", 0.0


def evaluar_contraseña(contraseña: str, entropia: float, conjunto_comun: set = CONTRASEÑAS_COMUNES):
    if entropia < 60:
        categoria_base = "Débil / Aceptable"
    elif entropia < 80:
        categoria_base = "Fuerte"
    else:
        categoria_base = "Muy Fuerte"

    encontrada, penalizacion, razon, palabra_coincidente, similitud = verificar_diccionario(contraseña, conjunto_comun)
    entropia_final = max(0.0, entropia - penalizacion)

    if encontrada and penalizacion >= 40:
        categoria = "Muy Predecible (Débil)"
    else:
        if entropia_final < 60:
            categoria = "Débil / Aceptable"
        elif entropia_final < 80:
            categoria = "Fuerte"
        else:
            categoria = "Muy Fuerte"

    return {
        "categoría_inicial": categoria_base,
        "categoría_final": categoria,
        "entropía_inicial": round(entropia, 3),
        "entropía_final": round(entropia_final, 3),
        "en_diccionario": encontrada,
        "razón_diccionario": razon,
        "palabra_coincidente": palabra_coincidente,
        "similitud_diccionario": similitud,
        "penalización_bits": penalizacion
    }


@app.route("/api/v1/password/evaluate", methods=["POST"])
@limiter.limit(LIMITE_PETICIONES)
def evaluar():
    datos = request.get_json(silent=True)
    if not datos or "contraseña" not in datos:
        return jsonify({"error": "Campo 'contraseña' requerido en JSON."}), 400

    contraseña = datos.get("contraseña")
    if not isinstance(contraseña, str):
        return jsonify({"error": "El campo 'contraseña' debe ser una cadena."}), 400
    if len(contraseña) == 0:
        return jsonify({"error": "La contraseña no puede estar vacía."}), 400
    if len(contraseña) < LONGITUD_MINIMA:
        return jsonify({"error": f"La contraseña debe tener al menos {LONGITUD_MINIMA} caracteres."}), 400
    if len(contraseña) > LONGITUD_MAXIMA:
        return jsonify({"error": f"Longitud máxima permitida: {LONGITUD_MAXIMA}."}), 400

    entropia = calcular_entropia(contraseña)
    evaluacion = evaluar_contraseña(contraseña, entropia, CONTRASEÑAS_COMUNES)

    respuesta = {
        "entropía_inicial": evaluacion["entropía_inicial"],
        "entropía_final": evaluacion["entropía_final"],
        "categoría_inicial": evaluacion["categoría_inicial"],
        "categoría_final": evaluacion["categoría_final"],
        "en_diccionario": evaluacion["en_diccionario"],
        "razón_diccionario": evaluacion["razón_diccionario"],
        "palabra_coincidente": evaluacion["palabra_coincidente"],
        "similitud_diccionario": evaluacion["similitud_diccionario"],
        "penalización_bits": evaluacion["penalización_bits"],
        "nota": "No se almacena ni registra la contraseña ingresada."
    }
    return jsonify(respuesta), 200


@app.errorhandler(429)
def manejar_limite(e):
    return jsonify({"error": "Límite de solicitudes excedido. Intenta más tarde."}), 429


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
