"""Pruebas funcionales: la tienda debe seguir funcionando después de corregirla."""


def test_health(anonimo):
    r = anonimo.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_inicio(anonimo):
    r = anonimo.get("/")
    assert r.status_code == 200
    assert "TiendaSegura" in r.get_data(as_text=True)


def test_busqueda_encuentra_productos(anonimo):
    html = anonimo.get("/buscar?q=Zapat").get_data(as_text=True)
    assert "Zapatilla Running" in html
    assert "Zapato Formal" in html
    assert "Bota Trekking" not in html


def test_login_correcto_redirige_al_perfil(anonimo):
    r = anonimo.entrar("jperez")
    assert "/perfil/2" in r.headers["Location"]


def test_login_incorrecto(anonimo):
    r = anonimo.post("/login", {"usuario": "jperez", "password": "incorrecta"})
    assert r.status_code == 401


def test_perfil_propio(cliente):
    r = cliente.get("/perfil/2")
    assert r.status_code == 200
    assert "jperez@correo.cl" in r.get_data(as_text=True)


def test_factura_propia(cliente):
    r = cliente.get("/factura?archivo=factura_2.txt")
    assert r.status_code == 200
    assert "1002" in r.get_data(as_text=True)


def test_publicar_comentario(anonimo):
    r = anonimo.post("/comentarios", {"autor": "Ana", "texto": "Muy buena tienda"})
    assert r.status_code == 200
    assert "Muy buena tienda" in r.get_data(as_text=True)


def test_preferencias_disponible(anonimo):
    assert anonimo.get("/preferencias").status_code == 200


def test_admin_ve_usuarios(admin):
    r = admin.get("/admin/usuarios")
    assert r.status_code == 200
    assert "mgonzalez" in r.get_data(as_text=True)


def test_metricas_para_prometheus(anonimo):
    r = anonimo.get("/metrics")
    assert r.status_code == 200
    assert "tiendasegura_login_exitoso_total" in r.get_data(as_text=True)
