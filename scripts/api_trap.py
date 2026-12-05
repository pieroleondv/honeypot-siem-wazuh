from flask import Flask, request
import json
import datetime
import logging

# Desactivar logs de flask
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)
LOG_FILE = "/var/log/honeytoken_api.json"

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def catch_all(path):
    # Capturar el token
    token_used = request.headers.get('Authorization', 'Sin token')

    # Estructurar el evento en JSON
    event = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "eventid": "honeyapi.request",
        "sensor": "HoneyPot",
        "src_ip": request.remote_addr,
        "dst_port": 8080,
        "method": request.method,
        "path": "/" + path,
        "token_used": token_used
    }

    # Escribir el log para que Wazuh lo lea
    with open(LOG_FILE, 'a') as f:
        f.write(json.dumps(event) + '\n')

    return {"error": "Unauthorized", "message": "Acceso denegado, token invalido o caducado"}, 401

if __name__ == '__main__':
    # Escucha en todas las interfaces, puerto 8080
    app.run(host='0.0.0.0', port=8080)
