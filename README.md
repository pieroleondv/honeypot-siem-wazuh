# Honeypot + SIEM: detección de intrusos con Cowrie y Wazuh

Laboratorio de ciberseguridad defensiva con **cinco servicios señuelo** dentro de una DMZ aislada. Todos envían su telemetría a un **SIEM Wazuh** que la clasifica con **reglas de detección propias**. Los ataques se lanzaron de forma controlada desde Kali Linux para comprobar que cada acción del atacante termina convertida en una alerta.

> Proyecto grupal del curso de Ciberseguridad, Universidad de Lima (2026-2). Equipo de 4 integrantes. Todas las pruebas se hicieron en máquinas virtuales propias y con datos ficticios.

## Resultados destacados

- **5 servicios señuelo** conectados al SIEM: SSH, login web, API REST con honeytoken, servidor SMTP y dispositivo IoT por Telnet.
- **22 reglas personalizadas en Wazuh**, con severidad escalonada: el sondeo genera alertas bajas, el acceso alertas altas y la post-explotación las más altas.
- **Segmentación verificada:** Kali llega al honeypot, pero no al SIEM (ping con 100 % de pérdida y `net.ipv4.ip_forward = 0`).
- **SSH:** Hydra encontró la credencial señuelo en unos 8 segundos y Wazuh registró 133 eventos: logins fallidos, el login exitoso y cada comando escrito en la shell falsa.
- **Web:** sqlmap recibió 147 respuestas 401 sin encontrar nada explotable, pero cada intento de inyección SQL generó una alerta de nivel 12. ffuf hizo 4614 peticiones en 25 segundos y disparó 473 alertas de enumeración.
- **API:** el uso del token filtrado generó una alerta crítica de nivel 12, mapeada a MITRE ATT&CK T1078.
- **IoT:** el intento de descargar y ejecutar un archivo (`wget` + `chmod +x`) generó la alerta más alta del laboratorio, de nivel 14.

## Arquitectura

```mermaid
flowchart LR
    subgraph DMZ["DMZ · 192.168.10.0/24"]
        K["Kali Linux · atacante<br/>192.168.10.30"]
    end
    H["HoneyPot · Ubuntu Server<br/>Cowrie + servicios señuelo + agente Wazuh<br/>DMZ 192.168.10.10 · interna 192.168.20.10<br/>ip_forward = 0"]
    subgraph INT["Red interna · 192.168.20.0/24"]
        S["SIEM Wazuh<br/>Indexer · Server · Dashboard<br/>192.168.20.20"]
    end
    subgraph MGMT["Red de gestión · 192.168.56.0/24"]
        P["PC anfitrión<br/>192.168.56.1"]
    end
    K -->|"ataques a 22 · 23 · 80 · 8080 · 2525"| H
    H -->|"agente Wazuh 1514/1515 TCP"| S
    P -->|"dashboard por HTTPS 443"| S
    K -.-x|"bloqueado: ping con 100 % de pérdida"| S
```

- Tres máquinas virtuales en **Oracle VirtualBox**: HoneyPot (Ubuntu Server), SIEM (Ubuntu Server) y atacante (Kali Linux).
- El honeypot tiene dos interfaces, pero no reenvía paquetes. La conexión hacia el SIEM siempre la inicia el agente de Wazuh, así que la DMZ no tiene un camino hacia la red interna.
- `iptables` redirige los puertos estándar a Cowrie: 22 → 2222 (SSH) y 23 → 2223 (Telnet).

## Casos de uso

| # | Servicio señuelo | Puerto | Ataque desde Kali | Reglas en Wazuh | MITRE ATT&CK |
|---|---|---|---|---|---|
| 1 | SSH con shell emulada (Cowrie) | 22 → 2222 | Diccionario de 1000 contraseñas con crunch, fuerza bruta con Hydra y sesión interactiva | 100100–100104 | T1110, T1059.004 |
| 2 | Panel de login falso (Flask) | 80 | Inyección SQL con sqlmap y enumeración de rutas con ffuf | 100200–100203 | T1190, T1595.003 |
| 3 | API REST con honeytoken (Flask) | 8080 | Peticiones con curl usando un token genérico y luego el token "filtrado" | 100300–100301 | T1078 |
| 4 | SpamTrap: servidor SMTP trampa (aiosmtpd) | 2525 | Sesiones SMTP con swaks (HELO, MAIL FROM, RCPT TO, DATA) y prueba de relay abierto | 100111–100115 | — |
| 5 | Dispositivo IoT por Telnet (Cowrie) | 23 → 2223 | Escaneo con Nmap, Hydra con credenciales por defecto y comandos de descarga | 100500–100505 | T1078.001, T1105 |

<details>
<summary><b>Ver las 22 reglas personalizadas</b></summary>

| Regla | Nivel | Se dispara cuando… |
|---|---|---|
| **Caso 1 · SSH (Cowrie)** | | |
| 100100 | 0 | Llega cualquier evento de Cowrie (regla base, sin alerta) |
| 100101 | 5 | Falla un login (`cowrie.login.failed`) |
| 100102 | 10 | Un login tiene éxito (`cowrie.login.success`) |
| 100103 | 12 | El atacante escribe un comando en la shell falsa (`cowrie.command.input`) |
| 100104 | 12 | Hay 8 logins fallidos en 60 s desde la misma IP (fuerza bruta) |
| **Caso 2 · Login web** | | |
| 100200 | 3 | Llega cualquier evento del login falso (regla base) |
| 100201 | 5 | Alguien intenta iniciar sesión en el panel |
| 100202 | 12 | El formulario trae un patrón de inyección SQL |
| 100203 | 10 | Hay 10 peticiones a rutas inexistentes en 30 s desde la misma IP (enumeración) |
| **Caso 3 · API con honeytoken** | | |
| 100300 | 5 | Llega cualquier petición a la API, con IP, método, ruta y token |
| 100301 | 12 | Se usa el token señuelo (MITRE T1078) |
| **Caso 4 · SpamTrap SMTP** | | |
| 100111 | 5 | Un cliente se conecta y envía HELO |
| 100112 | 7 | Se declara un remitente (MAIL FROM) |
| 100113 | 7 | Se declara un destinatario (RCPT TO) |
| 100114 | 12 | Ni el remitente ni el destinatario son del dominio simulado (posible relay abierto) |
| 100115 | 10 | Se entrega un mensaje completo con asunto (DATA) |
| **Caso 5 · IoT por Telnet** | | |
| 100500 | 3 | Alguien se conecta al puerto 23 |
| 100501 | 7 | Falla un login por Telnet |
| 100502 | 12 | Un login entra con credenciales por defecto |
| 100503 | 12 | El atacante ejecuta un comando en la sesión |
| 100504 | 14 | Aparecen comandos de descarga o ejecución (`wget`, `chmod +x`) |
| 100505 | 12 | Hay 8 logins fallidos en 60 s (fuerza bruta) |

</details>

## Integración con Wazuh

Los servicios propios escriben cada evento como una línea JSON. El agente de Wazuh del honeypot lee esos archivos con bloques `localfile` en `ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/honeytoken_api.json</location>
</localfile>
```

Lo mismo se hizo con `/var/log/web_honeypot.json` (login web), el log JSON de Cowrie y el del SpamTrap. En el servidor, las reglas viven en `local_rules.xml` y se validaron con `wazuh-analysisd -t`.

## Problemas que resolvimos

- **SMTP rechazaba todo con `503 Error: send HELO first`.** El hook `handle_HELO` no guardaba `session.host_name`, así que el servidor creía que nunca hubo saludo. Lo arreglamos asignando el hostname dentro del hook.
- **El comando DATA no terminaba con netcat.** SMTP exige que el mensaje termine con CRLF (`\r\n`) y `nc` en modo interactivo solo envía LF. Cambiamos netcat por **swaks**, que respeta el protocolo.
- **Nmap identifica el puerto 23 como "Cowrie Honeypot telnet".** Es una limitación conocida de los honeypots de interacción media frente al *fingerprinting*. La dejamos documentada: los bots que atacan IoT no suelen revisar banners.
- **Volumen de logs.** ffuf generó miles de peticiones en segundos. La correlación por frecuencia ayuda a agrupar las alertas, pero no reemplaza la rotación de logs.


## Tecnologías

VirtualBox · Ubuntu Server · Kali Linux · Cowrie · Wazuh (Indexer, Server, Dashboard y agente) · Python (Flask, aiosmtpd) · iptables · Netplan · Nmap · Hydra · crunch · sqlmap · ffuf · swaks · curl

## Estructura del repositorio

```text
├── scripts/
│   ├── api_trap.py        # API REST señuelo con honeytoken (Flask, puerto 8080)
│   ├── smtp_trap.py       # Servidor SMTP trampa (aiosmtpd, puerto 2525)
│   └── requirements.txt
└── docs/diagramas/        # Diagramas de casos de uso en PlantUML
```

Para probar los scripts:

```bash
pip install -r scripts/requirements.txt
python3 scripts/api_trap.py    # escribe en /var/log/honeytoken_api.json
python3 scripts/smtp_trap.py   # escribe en ~/smtp_trap/logs/smtp_trap.json
```

## Aviso

Este proyecto es solo para fines educativos. Todos los ataques se hicieron dentro de un laboratorio propio, aislado y con datos ficticios. No uses estas técnicas contra sistemas sin autorización.
## Uso de IA

Los scripts en Python (`api_trap.py`, `smtp_trap.py` y `web_trap.py`) se generaron con asistencia de IA (Google Gemini y Claude). El equipo definió qué debía registrar cada servicio, los desplegó en el honeypot, los integró con Wazuh mediante reglas propias, los probó con ataques reales desde Kali y corrigió los errores que aparecieron, como el fallo de sesión del servidor SMTP. Este README se redactó con apoyo de Claude a partir del informe del proyecto.

---

Autor del repositorio: [Piero León Del Villar](https://github.com/pieroleondv) · Proyecto realizado en equipo.
