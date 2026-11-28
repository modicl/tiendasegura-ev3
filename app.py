"""
TiendaSegura - Aplicación web CORREGIDA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Esta es la versión corregida de la aplicación originalmente vulnerable.
Cada corrección está documentada en docs/matriz_vulnerabilidades.md con su
"antes" y "después". Ejecútala solo en tu equipo o en un contenedor local.
"""
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import time
from collections import defaultdict
from functools import wraps
from urllib.parse import urlsplit

import requests
from flask import (
    Flask,
    abort,
    g,
    redirect,
    render_template_string,
    request,
    session,
)
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
# V01/V03: la clave de sesión y el modo depuración ya no están fijos en el
# código. SECRET_KEY se exige por variable de entorno (falla si falta) para
# que no exista un valor por defecto débil; DEBUG siempre queda en False.
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["DEBUG"] = False
# V02/V12: cookie de sesión protegida contra lectura por JavaScript (XSS),
# envío por HTTP sin cifrar y envío cross-site (CSRF).
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 60 * 30

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

# V04: sin credenciales de administrador fijas en el código. Se definen por
# variable de entorno al inicializar la base de datos (ver init_db).
ADMIN_USER = "admin"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tiendasegura")


class FiltroDatosSensibles(logging.Filter):
    """V07: evita que contraseñas u otros datos sensibles lleguen a los registros."""

    PATRON = re.compile(r"(password|contraseña|token|api_key)=\S+", re.IGNORECASE)

    def filter(self, record):
        record.msg = self.PATRON.sub(r"\1=***", str(record.msg))
        return True


log.addFilter(FiltroDatosSensibles())

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0-corregida")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")
LOGIN_BLOQUEADO = Counter("tiendasegura_login_bloqueado_total", "Intentos bloqueados por fuerza bruta")
ACCESO_DENEGADO = Counter("tiendasegura_acceso_denegado_total", "Accesos denegados por control de acceso")

# V20: protección CSRF en todos los formularios POST. La verificación de
# "Referer" en modo estricto se desactiva porque esta app suele quedar detrás
# de un proxy/balanceador que no siempre preserva esa cabecera; el token de
# sesión sigue siendo obligatorio y es la defensa real contra CSRF.
app.config["WTF_CSRF_SSL_STRICT"] = False
csrf = CSRFProtect(app)

# V21: límite de intentos de login por usuario (fuerza bruta).
INTENTOS = defaultdict(list)
MAX_INTENTOS = 5
VENTANA_SEGUNDOS = 60

# V18: lista blanca de hosts permitidos para la vista previa de imágenes.
HOSTS_PERMITIDOS_PREVIEW = {"images.tiendasegura.cl", "cdn.tiendasegura.cl"}


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    # V06: contraseñas con hash robusto (PBKDF2/scrypt vía Werkzeug), nunca MD5.
    # V04: la contraseña del administrador se recibe por entorno (obligatoria);
    # las de demostración también, con un valor generado si no se definen,
    # para que el entorno de pruebas siga funcionando sin secretos fijos.
    clave_admin = os.environ["ADMIN_PASSWORD"]
    clave_demo = os.environ.get("DEMO_PASSWORD") or secrets.token_urlsafe(12)
    usuarios = [
        (1, ADMIN_USER, generate_password_hash(clave_admin), "admin@tiendasegura.cl",
         "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", generate_password_hash(clave_demo), "jperez@correo.cl",
         "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", generate_password_hash(clave_demo), "mgonzalez@correo.cl",
         "9.876.543-2", "340000000000009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Plantillas (V10/V11: Jinja2 autoescapa por defecto; ya no se usa |safe
# sobre contenido que incluya datos de usuario, ni f-strings con HTML crudo)
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
{% if session.get('rol') == 'admin' %}<a href="/diagnostico">Diagnóstico</a> | {% endif %}
<a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> |
<form method="post" action="/logout" style="display:inline">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button style="all:unset;cursor:pointer">Salir</button>
</form></nav>
<hr>
{{ contenido }}
</body></html>
"""

LOGIN_HTML = """<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
Usuario: <input name="usuario"><br>
Contraseña: <input name="password" type="password"><br>
<button>Ingresar</button></form>"""

INICIO_HTML = "<p>Bienvenido, {{ usuario }}.</p><p>Tu tienda de calzado favorita.</p>"

BUSCAR_HTML = """<form><input name="q" value="{{ q }}"><button>Buscar</button></form>
<p>Resultados para: {{ q }}</p>
<ul>{% for p in productos %}<li>{{ p['nombre'] }} - ${{ p['precio'] }}</li>{% endfor %}</ul>"""

COMENTARIOS_HTML = """<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
Nombre: <input name="autor"><br>
Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
<ul>{% for c in comentarios %}<li><b>{{ c['autor'] }}</b>: {{ c['texto'] }}</li>{% endfor %}</ul>"""

PERFIL_HTML = """<h2>Perfil de {{ fila['usuario'] }}</h2>
<p>Email: {{ fila['email'] }}</p><p>RUT: {{ rut_enmascarado }}</p>
<p>Tarjeta: {{ tarjeta_enmascarada }}</p><p>Rol: {{ fila['rol'] }}</p>
<p><a href="/factura?archivo=factura_{{ fila['id'] }}.txt">Ver factura</a></p>"""

DIAGNOSTICO_HTML = """<form><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
Host a verificar: <input name="host"><button>Ping</button></form>
{% if salida %}<pre>{{ salida }}</pre>{% endif %}"""

PREFERENCIAS_HTML = """<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
Pega tus preferencias exportadas como JSON:<br>
<textarea name="datos" cols="60">{{ ejemplo }}</textarea><br><button>Importar</button></form>
{% if prefs %}<p>Preferencias importadas: {{ prefs }}</p>{% endif %}"""

VISTA_PREVIA_HTML = """<form><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
URL de imagen del producto (solo hosts autorizados): <input name="url"><button>Ver</button></form>
{% if resultado %}<p>Código {{ resultado['codigo'] }}</p><pre>{{ resultado['texto'] }}</pre>{% endif %}"""

ADMIN_HTML = """<h2>Usuarios</h2><ul>
{% for u in usuarios %}<li>{{ u['usuario'] }} - {{ u['email'] }} - {{ u['rol'] }}</li>{% endfor %}
</ul>"""


def pagina(contenido_html, plantilla, **kw):
    cuerpo = render_template_string(plantilla, **kw)
    return render_template_string(BASE, contenido=cuerpo)


def requiere_login(vista):
    @wraps(vista)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            return redirect("/login")
        return vista(*args, **kwargs)

    return envoltura


def requiere_admin(vista):
    @wraps(vista)
    def envoltura(*args, **kwargs):
        if session.get("rol") != "admin":
            ACCESO_DENEGADO.inc()
            abort(403)
        return vista(*args, **kwargs)

    return envoltura


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina(None, INICIO_HTML, usuario=usuario)


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(None, LOGIN_HTML)

    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")

    # V21: límite de intentos por usuario, en ventana deslizante.
    ahora = time.monotonic()
    intentos = [t for t in INTENTOS[usuario] if ahora - t < VENTANA_SEGUNDOS]
    INTENTOS[usuario] = intentos
    if len(intentos) >= MAX_INTENTOS:
        LOGIN_BLOQUEADO.inc()
        log.info("Login bloqueado por fuerza bruta para usuario=%s", usuario)
        return pagina(None, "<p>Demasiados intentos. Intenta de nuevo en un minuto.</p>"), 429

    log.info("Intento de login usuario=%s", usuario)

    # V08/V09: consulta parametrizada, nunca concatenación de cadenas.
    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?", (usuario,)
    ).fetchone()

    if fila and check_password_hash(fila["password"], password):
        INTENTOS.pop(usuario, None)
        LOGIN_OK.inc()
        # V25: se limpia la sesión antes de autenticar para evitar fijación de sesión.
        session.clear()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        session.permanent = True
        return redirect(f"/perfil/{fila['id']}")

    INTENTOS[usuario].append(ahora)
    LOGIN_FAIL.inc()
    return pagina(None, "<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
@requiere_login
def perfil(user_id):
    # V13: control de acceso de objeto directo (IDOR): solo el dueño del
    # perfil o un administrador pueden consultarlo.
    if session["id"] != user_id and session.get("rol") != "admin":
        ACCESO_DENEGADO.inc()
        abort(403)
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        abort(404)
    # V14: datos sensibles enmascarados en pantalla.
    rut_enmascarado = re.sub(r"\d(?=\d{2})", "*", fila["rut"])
    tarjeta_enmascarada = "**** **** **** " + fila["tarjeta"][-4:]
    return pagina(
        None, PERFIL_HTML, fila=fila,
        rut_enmascarado=rut_enmascarado, tarjeta_enmascarada=tarjeta_enmascarada,
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    # V09: consulta parametrizada.
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)
    ).fetchall()
    return pagina(None, BUSCAR_HTML, q=q, productos=filas)


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")[:80]
        texto = request.form.get("texto", "")[:500]
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # V11: el autoescapado de Jinja2 en COMENTARIOS_HTML neutraliza el XSS almacenado.
    return pagina(None, COMENTARIOS_HTML, comentarios=filas)


@app.route("/diagnostico", methods=["GET", "POST"])
@requiere_login
@requiere_admin
def diagnostico():
    # V15: ya no se invoca un shell con entrada del usuario (sin subprocess+shell=True).
    # Se valida que el host sea una IP y se resuelve/alcanza con una librería,
    # sin construir ningún comando de sistema.
    host = request.values.get("host", "").strip()
    salida = None
    if host:
        try:
            ipaddress.ip_address(host)
            inicio_t = time.monotonic()
            socket.create_connection((host, 80), timeout=2).close()
            salida = f"{host} respondió en {time.monotonic() - inicio_t:.3f}s (puerto 80 abierto)"
        except ValueError:
            salida = "El host debe ser una dirección IP válida."
        except OSError as err:
            salida = f"No se pudo conectar a {host}: {err}"
    return pagina(None, DIAGNOSTICO_HTML, salida=salida)


@app.route("/factura")
@requiere_login
def factura():
    archivo = request.args.get("archivo", "")
    # V16: se valida contra una lista de nombres permitidos y se comprueba
    # que el usuario sea dueño de esa factura; nunca se usa la ruta cruda.
    if not re.fullmatch(r"factura_\d+\.txt", archivo):
        abort(400)
    numero = int(archivo.split("_")[1].split(".")[0])
    if numero != session["id"] and session.get("rol") != "admin":
        ACCESO_DENEGADO.inc()
        abort(403)
    ruta = os.path.join(FACTURAS_DIR, archivo)
    if not os.path.isfile(ruta):
        abort(404)
    with open(ruta) as f:
        return pagina(None, "<pre>{{ contenido }}</pre>", contenido=f.read())


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    prefs = None
    if request.method == "POST":
        datos = request.form.get("datos", "")
        try:
            # V17: formato JSON en vez de pickle; nunca se deserializa código ejecutable.
            prefs = json.loads(datos)
        except (ValueError, TypeError):
            prefs = {"error": "Formato inválido. Usa JSON, por ejemplo: {\"tema\": \"oscuro\"}"}
    ejemplo = json.dumps({"tema": "oscuro", "idioma": "es"})
    return pagina(None, PREFERENCIAS_HTML, prefs=prefs, ejemplo=ejemplo)


def _destino_permitido(url):
    """V18: valida esquema, host en lista blanca y que no resuelva a red interna."""
    partes = urlsplit(url)
    if partes.scheme not in ("http", "https") or partes.username or partes.password:
        return False
    if partes.hostname not in HOSTS_PERMITIDOS_PREVIEW:
        return False
    try:
        for info in socket.getaddrinfo(partes.hostname, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
    except socket.gaierror:
        return False
    return True


@app.route("/vista-previa")
@requiere_login
def vista_previa():
    url = request.args.get("url", "")
    resultado = None
    if url:
        if not _destino_permitido(url):
            abort(400, "Host no autorizado para vista previa")
        r = requests.get(url, timeout=5, allow_redirects=False)
        resultado = {"codigo": r.status_code, "texto": r.text[:2000]}
    return pagina(None, VISTA_PREVIA_HTML, resultado=resultado)


@app.route("/admin/usuarios")
@requiere_login
@requiere_admin
def admin_usuarios():
    # V19: ya no se confía en el parámetro ?rol=admin; solo la sesión decide.
    # Además no se exponen hashes de contraseña en el listado.
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    return pagina(None, ADMIN_HTML, usuarios=filas)


@app.route("/api/pagos/config")
@requiere_login
@requiere_admin
def config_pagos():
    # V05: la clave de pagos ya no está en el código ni se expone sin autenticación.
    return {"api_key": "***redactada***", "ambiente": os.environ.get("AMBIENTE_PAGOS", "pruebas")}


@app.after_request
def cabeceras_seguridad(resp):
    # V22: cabeceras de seguridad recomendadas por OWASP.
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return resp


@app.errorhandler(403)
def prohibido(_err):
    return pagina(None, "<p>Acceso denegado.</p>"), 403


@app.errorhandler(404)
def no_encontrado(_err):
    return pagina(None, "<p>No encontrado.</p>"), 404


@app.errorhandler(CSRFError)
def token_invalido(_err):
    # V20: rechaza peticiones sin token CSRF válido.
    return pagina(None, "<p>Solicitud rechazada: token de seguridad inválido o ausente.</p>"), 400


@app.errorhandler(500)
def error_interno(_err):
    # V23: nunca se muestran trazas ni detalles internos al usuario.
    log.exception("Error interno no controlado")
    return pagina(None, "<p>Ocurrió un error. Intenta nuevamente más tarde.</p>"), 500


def _restringir_metricas():
    """V27: protege /metrics para que solo se consulte desde la red interna
    o con un token válido (lo usará Prometheus)."""
    token_configurado = os.environ.get("METRICS_TOKEN")
    if token_configurado:
        cabecera = request.headers.get("Authorization", "")
        if cabecera == f"Bearer {token_configurado}":
            return
    ip = ipaddress.ip_address(request.remote_addr or "0.0.0.0")
    if ip.is_loopback or ip.is_private:
        return
    abort(401)


app.before_request_funcs.setdefault(None, []).insert(
    0, lambda: _restringir_metricas() if request.path == "/metrics" else None
)


if __name__ == "__main__":
    init_db()
    # V24: no se escucha en todas las interfaces por defecto; solo loopback,
    # salvo que se indique explícitamente lo contrario (contenedor Docker).
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    app.run(host=host, port=5000, debug=False)
