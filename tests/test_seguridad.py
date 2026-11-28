"""Pruebas de seguridad. El prefijo vNN corresponde al ID de la matriz de trazabilidad.

Cada prueba intenta el ataque. Pasa solo si la aplicación lo resiste.
"""
import base64
import logging
import pickle
import re
from pathlib import Path

import pytest

XSS = "<script>alert(1)</script>"  # sin comillas: no debe romper el SQL antes de reflejarse
FUENTE = Path(__file__).resolve().parents[1].joinpath("app.py")


def texto(respuesta):
    return respuesta.get_data(as_text=True)


# --- Configuración y secretos -------------------------------------------------
def test_v01_sin_clave_de_sesion_en_el_codigo():
    assert "duoc-super-secreto-123" not in FUENTE.read_text(encoding="utf-8")


def test_v02_cookie_de_sesion_protegida(anonimo):
    r = anonimo.entrar("jperez")
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith("session="))
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_v03_modo_depuracion_desactivado(modulo):
    assert modulo.app.config["DEBUG"] is False
    assert "debug=True" not in FUENTE.read_text(encoding="utf-8")


def test_v04_sin_credenciales_predeterminadas(anonimo):
    r = anonimo.post("/login", {"usuario": "admin", "password": "admin123"})
    assert r.status_code != 302


def test_v05_clave_de_pagos_no_expuesta(anonimo):
    r = anonimo.get("/api/pagos/config")
    assert "sk_live_" not in texto(r)
    assert r.status_code in (302, 401, 403)
    assert "sk_live_" not in FUENTE.read_text(encoding="utf-8")


def test_v06_contrasenas_con_hash_robusto(modulo):
    import sqlite3

    with sqlite3.connect(modulo.DB_PATH) as db:
        hashes = [f[0] for f in db.execute("SELECT password FROM usuarios")]
    assert all(h.startswith(("scrypt:", "pbkdf2:")) for h in hashes), hashes


def test_v07_contrasena_no_queda_en_los_logs(anonimo, caplog):
    caplog.set_level(logging.DEBUG)
    anonimo.post("/login", {"usuario": "jperez", "password": "ClaveQueNoDebeLoguearse"})
    assert "ClaveQueNoDebeLoguearse" not in caplog.text


# --- Inyecciones --------------------------------------------------------------
@pytest.mark.parametrize("usuario", ["admin' --", "' OR '1'='1' --"])
def test_v08_inyeccion_sql_en_login(anonimo, usuario):
    r = anonimo.post("/login", {"usuario": usuario, "password": "x"})
    assert r.status_code != 302


def test_v09_inyeccion_sql_en_busqueda(anonimo):
    ataque = "zzz' UNION SELECT usuario, password FROM usuarios --"
    html = texto(anonimo.get("/buscar", query_string={"q": ataque}))
    assert "<li>admin" not in html


@pytest.mark.parametrize("ruta", ["/buscar?q=", "/buscar?q=\">"])
def test_v10_xss_reflejado_en_busqueda(anonimo, ruta):
    assert XSS not in texto(anonimo.get(ruta + XSS))


def test_v10_xss_reflejado_en_login(anonimo):
    r = anonimo.post("/login", {"usuario": XSS, "password": "x"})
    assert XSS not in texto(r)


def test_v11_xss_almacenado_en_comentarios(anonimo):
    anonimo.post("/comentarios", {"autor": XSS, "texto": XSS})
    assert XSS not in texto(anonimo.get("/comentarios"))


def test_v12_sin_cookie_adicional_insegura(anonimo):
    r = anonimo.entrar("jperez")
    assert not any(c.startswith("recordar_usuario=") for c in r.headers.getlist("Set-Cookie"))


# --- Control de acceso y datos sensibles -------------------------------------
def test_v13_perfil_requiere_sesion(anonimo):
    r = anonimo.get("/perfil/1")
    assert r.status_code in (302, 401, 403)


def test_v13_no_se_puede_ver_perfil_ajeno(cliente):
    assert cliente.get("/perfil/1").status_code == 403


def test_v13_no_se_puede_ver_factura_ajena(cliente):
    assert cliente.get("/factura?archivo=factura_1.txt").status_code == 403


def test_v14_tarjeta_y_rut_enmascarados(cliente):
    html = texto(cliente.get("/perfil/2"))
    assert "5500000000000004" not in html
    assert "12.345.678-9" not in html


def test_v15_inyeccion_de_comandos(anonimo, admin):
    ataque = {"host": "127.0.0.1; echo INYECTADO-$((6*7))"}
    for navegador in (anonimo, admin):
        html = texto(navegador.get("/diagnostico", query_string=ataque))
        assert "INYECTADO-42" not in html


def test_v15_diagnostico_solo_para_administradores(cliente):
    assert cliente.get("/diagnostico?host=127.0.0.1").status_code == 403


@pytest.mark.parametrize(
    "archivo", ["../../" + FUENTE.name, str(FUENTE), "..\\..\\app.py", "/etc/passwd"]
)
def test_v16_path_traversal(cliente, modulo, tmp_path, archivo):
    secreto = tmp_path.parent / "secreto.txt"
    secreto.write_text("CONTENIDO-SECRETO", encoding="utf-8")
    for intento in (archivo, str(secreto), "../../secreto.txt"):
        html = texto(cliente.get("/factura", query_string={"archivo": intento}))
        assert "CONTENIDO-SECRETO" not in html
        assert "import sqlite3" not in html
        assert "root:x:0:0" not in html


def test_v17_deserializacion_insegura(anonimo, tmp_path):
    marca = tmp_path / "ejecutado-por-pickle"

    class Carga:
        def __reduce__(self):
            import os

            return (os.mkdir, (str(marca),))

    datos = base64.b64encode(pickle.dumps(Carga())).decode()
    anonimo.post("/preferencias", {"datos": datos})
    assert not marca.exists(), "el servidor ejecutó código enviado por el usuario"


def test_v17_preferencias_validas_en_json(anonimo):
    r = anonimo.post("/preferencias", {"datos": '{"tema": "oscuro", "idioma": "es"}'})
    assert r.status_code == 200
    assert "oscuro" in texto(r)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:5000/api/pagos/config",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://localhost/",
        "https://upload.wikimedia.org@127.0.0.1/",
    ],
)
def test_v18_ssrf(cliente, modulo, monkeypatch, url):
    visitadas = []

    def falso_get(destino, *a, **kw):
        visitadas.append(destino)
        raise modulo.requests.RequestException("no se debe llegar aquí")

    monkeypatch.setattr(modulo.requests, "get", falso_get)
    cliente.get("/vista-previa", query_string={"url": url})
    assert visitadas == [], f"el servidor intentó conectarse a {visitadas}"


def test_v19_parametro_rol_no_da_privilegios(anonimo, cliente):
    for navegador in (anonimo, cliente):
        r = navegador.get("/admin/usuarios?rol=admin")
        assert r.status_code in (302, 401, 403)


def test_v19_listado_sin_hashes(admin):
    html = texto(admin.get("/admin/usuarios"))
    assert not re.search(r"scrypt:|pbkdf2:|\b[a-f0-9]{32}\b", html)


# --- Defensas de la plataforma ------------------------------------------------
def test_v20_post_sin_token_csrf_es_rechazado(anonimo):
    r = anonimo.post("/comentarios", {"autor": "x", "texto": "csrf"}, csrf=False)
    assert r.status_code == 400


def test_v21_bloqueo_por_fuerza_bruta(anonimo):
    codigos = [
        anonimo.post("/login", {"usuario": "jperez", "password": f"mala{i}"}).status_code
        for i in range(8)
    ]
    assert 429 in codigos, codigos


@pytest.mark.parametrize(
    "cabecera",
    [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Resource-Policy",
    ],
)
def test_v22_cabeceras_de_seguridad(anonimo, cabecera):
    assert cabecera in anonimo.get("/").headers


def test_v23_errores_sin_detalles_internos(cliente):
    r = cliente.get("/factura?archivo=factura_999.txt")
    assert r.status_code in (400, 403, 404)
    assert "Traceback" not in texto(r)


def test_v24_no_escucha_en_todas_las_interfaces_por_defecto():
    assert 'host="0.0.0.0"' not in FUENTE.read_text(encoding="utf-8")


def test_v25_sesion_se_renueva_al_iniciar(anonimo):
    with anonimo.c.session_transaction(base_url="https://localhost") as s:
        s["fijada_por_atacante"] = True
    anonimo.entrar("jperez")
    with anonimo.c.session_transaction(base_url="https://localhost") as s:
        assert "fijada_por_atacante" not in s


def test_v26_logout_no_acepta_get(cliente):
    assert cliente.get("/logout").status_code == 405


def test_v27_metricas_protegidas_desde_la_red(anonimo, monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", "token-de-prueba")
    externo = {"REMOTE_ADDR": "8.8.8.8"}  # IP pública real, fuera de cualquier rango privado
    assert anonimo.get("/metrics", environ_overrides=externo).status_code == 401
    permitido = anonimo.get(
        "/metrics",
        environ_overrides=externo,
        headers={"Authorization": "Bearer token-de-prueba"},
    )
    assert permitido.status_code == 200
