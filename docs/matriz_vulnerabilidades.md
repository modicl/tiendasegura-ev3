# Matriz de trazabilidad de vulnerabilidades — TiendaSegura (EV3 OCY1102)

Cada fila liga: el hallazgo → dónde se identificó (SAST/manual) → la corrección aplicada en `app.py` → la prueba automatizada que lo verifica (`tests/test_seguridad.py`, prefijo V##) → su categoría OWASP Top 10 (2021).

| ID | Vulnerabilidad | Detectada por | Corrección aplicada | Prueba | OWASP |
|----|----------------|----------------|----------------------|--------|-------|
| V01 | `SECRET_KEY` fija en el código | Manual + Semgrep (`avoid_hardcoded_config_SECRET_KEY`) | Se exige por variable de entorno (`os.environ["SECRET_KEY"]`) | test_v01 | A05 Config. de seguridad incorrecta |
| V02 | Cookie de sesión sin `HttpOnly`/`Secure`/`SameSite` | Manual + Bandit | `SESSION_COOKIE_HTTPONLY/SECURE/SAMESITE` en la config | test_v02 | A05 |
| V03 | `debug=True` en producción (depurador Werkzeug expuesto) | Bandit (B201) | `DEBUG=False` fijo, nunca se activa | test_v03 | A05 |
| V04 | Credenciales de administrador fijas (`admin/admin123`) | Manual | Contraseña de admin obligatoria por entorno, hash seguro | test_v04 | A07 Fallas de identificación |
| V05 | Clave de pagos (`sk_live_...`) expuesta sin autenticación en `/api/pagos/config` | Manual + Semgrep (detected-stripe-api-key) | Ruta protegida (`@requiere_login @requiere_admin`), clave fuera del código | test_v05 | A02 Fallas criptográficas / A01 |
| V06 | Contraseñas con hash MD5 | Manual + Bandit | `werkzeug.security.generate_password_hash` (PBKDF2/scrypt) | test_v06 | A02 |
| V07 | Contraseñas en texto plano en los logs | Manual | Filtro de logging que redacta `password=`, `token=`, etc. | test_v07 | A09 Fallas de registro y monitoreo |
| V08 | Inyección SQL en `/login` (concatenación de cadenas) | Manual + Semgrep (tainted-sql-string) | Consulta parametrizada (`?`) | test_v08 | A03 Inyección |
| V09 | Inyección SQL (UNION) en `/buscar` | Manual + Semgrep | Consulta parametrizada | test_v09 | A03 |
| V10 | XSS reflejado en `/buscar` y `/login` | Manual + Semgrep (raw-html-format) | Autoescapado de Jinja2 (sin `|safe` sobre datos de usuario) | test_v10 | A03 |
| V11 | XSS almacenado en `/comentarios` | Manual | Autoescapado de Jinja2 en la plantilla de comentarios | test_v11 | A03 |
| V12 | Cookie adicional insegura (`recordar_usuario`) | Manual | Se eliminó esa cookie | test_v12 | A05 |
| V13 | IDOR: perfil y factura de otro usuario accesibles | Manual | Verificación de propiedad (`session['id'] == user_id` o rol admin) | test_v13 | A01 Control de acceso roto |
| V14 | RUT y número de tarjeta visibles sin enmascarar | Manual | Enmascarado de RUT y tarjeta en pantalla | test_v14 | A02 |
| V15 | Inyección de comandos en `/diagnostico` (`shell=True`) | Bandit (B602/B605) + Semgrep | Sin `subprocess`; valida IP y usa `socket`; solo administradores | test_v15 | A03 |
| V16 | Path traversal en `/factura` | Manual | Patrón `factura_\d+\.txt` + verificación de dueño | test_v16 | A01 |
| V17 | Deserialización insegura (`pickle.loads`) en `/preferencias` | Bandit (B301) + Semgrep (avoid-pickle) | `json.loads` (sin ejecución de código) | test_v17 | A08 Fallas de integridad de software y datos |
| V18 | SSRF en `/vista-previa` | Semgrep (ssrf-requests) | Lista blanca de hosts + resolución DNS y bloqueo de IP privada/loopback | test_v18 | A10 SSRF |
| V19 | Control de acceso roto vía `?rol=admin` en `/admin/usuarios` | Manual | Solo la sesión decide el rol; hashes ya no se listan | test_v19 | A01 |
| V20 | Sin protección CSRF en formularios POST | Manual | `Flask-WTF` `CSRFProtect` en toda la app | test_v20 | A01 |
| V21 | Sin límite de intentos de login (fuerza bruta) | Manual | Bloqueo tras 5 intentos / 60 s por usuario (HTTP 429) | test_v21 | A07 |
| V22 | Sin cabeceras de seguridad (CSP, X-Frame-Options, etc.) | Manual + OWASP ZAP | `after_request` agrega CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORP | test_v22 | A05 |
| V23 | Errores internos expuestos al usuario | Manual | Manejadores de error genéricos (403/404/500) sin trazas | test_v23 | A05 |
| V24 | Escucha en `0.0.0.0` por defecto | Bandit (B104) + Semgrep | Por defecto `127.0.0.1`; `0.0.0.0` solo explícito en contenedor | test_v24 | A05 |
| V25 | Fijación de sesión (no se renueva al autenticar) | Manual | `session.clear()` antes de fijar la nueva sesión | test_v25 | A07 |
| V26 | `/logout` acepta `GET` (CSRF de logout / prefetch) | Manual | Solo `POST`, con token CSRF | test_v26 | A01 |
| V27 | `/metrics` público sin autenticación | Manual | Restringido a red interna o token `Bearer` | test_v27 | A05 |

**Hallazgos de SAST aceptados como riesgo residual (documentados, no corregidos con más código):**

| Herramienta | Hallazgo | Justificación |
|---|---|---|
| Bandit B104 | "posible bind a todas las interfaces" en la línea que compara `request.remote_addr or "0.0.0.0"` | Es un valor de resguardo para comparar, no un `bind`; falso positivo de patrón. |
| Semgrep `avoid_hardcoded_config_DEBUG` | `DEBUG` "hardcodeado" | Está fijo en `False` (el valor seguro); no hay alternancia por entorno porque nunca debe activarse en este servicio. |
| Semgrep `render-template-string` (x2) | Uso de `render_template_string` | Las plantillas son constantes definidas por el equipo (no construidas con datos de la petición); Jinja2 autoescapa el contenido igualmente. |
| Semgrep `ssrf-requests` (x2) en `/vista-previa` | `requests.get(url)` con `url` de la petición | Mitigado con `_destino_permitido()`: lista blanca de hosts + resolución DNS que descarta IP privada/loopback/reservada antes de la petición. Riesgo residual: DNS rebinding entre la validación y la petición (ventana muy corta); mitigación adicional sugerida: resolver una vez y conectar directo a la IP validada. |

## Resultados de las herramientas

| Herramienta | Línea base (vulnerable) | Corregida |
|---|---|---|
| Bandit | 11 hallazgos (3 altos, 4 medios, 4 bajos) | 1 hallazgo (medio, falso positivo documentado) |
| Semgrep (`--config auto`, 290 reglas) | 38 hallazgos | 5 hallazgos (documentados arriba) |
| Gitleaks | — (no aplicado a la línea base) | 0 hallazgos |
| pytest (`tests/test_seguridad.py`, 27 casos + variantes = 47 pruebas) | 47 fallos / 11 aprobadas | 47 aprobadas |
| pytest (`tests/test_funcional.py`, 11 casos) | 11 aprobadas (la app seguía "funcionando" aun vulnerable) | 11 aprobadas |
| OWASP ZAP (baseline) | — | 0 Fail, 1 Medium, 3 Low, 3 Info (ver `zap-report.html`) |
| pip-audit sobre `requirements.txt` | 55 vulnerabilidades conocidas (Flask, Werkzeug, Jinja2, requests, urllib3) | 0 (con versiones actualizadas vía Dependabot) |
