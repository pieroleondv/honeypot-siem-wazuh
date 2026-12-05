from flask import Flask, request, render_template_string
import json, datetime, logging

# Silenciar logs por defecto de Flask en consola
logging.getLogger('werkzeug').setLevel(logging.ERROR)

app = Flask(__name__)
LOG_FILE = "/var/log/web_honeypot.json"

HTML_LOGIN = """
<!DOCTYPE html>
<html>
<head><title>Panel de Administración</title></head>
<body>
  <h2>Login de Administrador</h2>
  <form method="POST" action="/login">
    Usuario: <input type="text" name="user"><br><br>
    Contraseña: <input type="password" name="pass"><br><br>
    <input type="submit" value="Entrar">
  </form>
  {% if error %}<p style="color:red;">Error: Credenciales inválidas</p>{% endif %}
</body>
</html>
"""

def log_event(event_type, status_code):
    event = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "eventid": event_type,
        "sensor": "HoneyPot",
        "src_ip": request.remote_addr,
        "dst_port": 80,
        "method": request.method,
        "path": request.path,
        "headers": dict(request.headers),
        "form_body": request.form.to_dict(),
        "query_args": request.args.to_dict(),
        "status": status_code
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")

@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        payload = " ".join(request.form.values()).lower()
        # Detectar patrones clásicos de inyección SQL
        sqli_patterns = ["'", "\"", "or 1=1", "or '1'='1", "union", "--", "select", "sleep(", "drop"]
        is_sqli = any(k in payload for k in sqli_patterns)
        log_event("webtrap.sqli" if is_sqli else "webtrap.login_attempt", 401)
        return render_template_string(HTML_LOGIN, error=True), 401

    log_event("webtrap.access", 200)
    return render_template_string(HTML_LOGIN, error=False), 200

@app.route("/<path:subpath>", methods=["GET", "POST"])
def catch_all(subpath):
    # Captura cualquier intento de enumeración de rutas ocultas (ffuf / gobuster)
    log_event("webtrap.not_found", 404)
    return "404 Not Found", 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
