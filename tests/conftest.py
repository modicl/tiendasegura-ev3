"""Fixtures compartidas por las pruebas funcionales y de seguridad.

Las pruebas sirven tanto para la línea base vulnerable como para la versión
corregida: así se demuestra que cada corrección cierra un hallazgo real
(rojo -> verde) sin romper la funcionalidad.
"""
import os
import re
import secrets

import pytest

# Credenciales generadas en cada ejecución: no se guardan secretos en el repositorio.
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("ADMIN_PASSWORD", secrets.token_urlsafe(18))
os.environ.setdefault("DEMO_PASSWORD", secrets.token_urlsafe(18))
os.environ.setdefault("DEBUG_METRICS", "1")

import app as tienda  # noqa: E402

BASE_URL = "https://localhost"


def es_linea_base():
    """La versión original define la contraseña del administrador en el código."""
    return hasattr(tienda, "ADMIN_PASS")


def clave(usuario):
    if es_linea_base():
        return {"admin": "admin123", "jperez": "123456", "mgonzalez": "password"}[usuario]
    return os.environ["ADMIN_PASSWORD" if usuario == "admin" else "DEMO_PASSWORD"]


@pytest.fixture
def modulo(tmp_path, monkeypatch):
    monkeypatch.setattr(tienda, "DB_PATH", str(tmp_path / "tienda.db"))
    monkeypatch.setattr(tienda, "FACTURAS_DIR", str(tmp_path / "facturas"))
    tienda.init_db()
    tienda.app.config["PROPAGATE_EXCEPTIONS"] = False
    if hasattr(tienda, "INTENTOS"):
        tienda.INTENTOS.clear()
    return tienda


class Navegador:
    """Cliente de pruebas que envía el token anti-CSRF como lo haría un navegador."""

    def __init__(self, app):
        self.c = app.test_client()

    def get(self, ruta, **kw):
        return self.c.get(ruta, base_url=BASE_URL, **kw)

    def token(self, ruta="/login"):
        html = self.get(ruta).get_data(as_text=True)
        hallado = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return hallado.group(1) if hallado else ""

    def post(self, ruta, data=None, csrf=True):
        data = dict(data or {})
        if csrf:
            data["csrf_token"] = self.token()
        return self.c.post(ruta, data=data, base_url=BASE_URL)

    def entrar(self, usuario):
        respuesta = self.post("/login", {"usuario": usuario, "password": clave(usuario)})
        assert respuesta.status_code == 302, "no fue posible iniciar sesión"
        return respuesta


@pytest.fixture
def anonimo(modulo):
    return Navegador(modulo.app)


@pytest.fixture
def cliente(modulo):
    navegador = Navegador(modulo.app)
    navegador.entrar("jperez")
    return navegador


@pytest.fixture
def admin(modulo):
    navegador = Navegador(modulo.app)
    navegador.entrar("admin")
    return navegador
