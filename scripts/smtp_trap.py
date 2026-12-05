#!/usr/bin/env python3
import asyncio, json, uuid
from datetime import datetime, timezone
from email import message_from_bytes
from pathlib import Path
from aiosmtpd.controller import Controller

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 2525
LOG_DIR = Path.home() / "smtp_trap" / "logs"
LOG_FILE = LOG_DIR / "smtp_trap.json"
TRAP_DOMAIN = "acme-corp.local"

def log_event(eventid, session, **fields):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    peer = session.peer or ("?", 0)
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "eventid": eventid,
        "sensor": "HoneyPot",
        "session": f"{peer[0]}:{peer[1]}",
        "src_ip": peer[0],
        "src_port": peer[1],
        "dst_port": LISTEN_PORT,
        "protocol": "smtp",
    }
    event.update(fields)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    print(json.dumps(event))

class Handler:
    async def handle_HELO(self, server, session, envelope, hostname):
        session.host_name = hostname
        log_event("smtptrap.helo", session, helo_hostname=hostname)
        return "250 mail.acme-corp.local saluda"

    async def handle_MAIL(self, server, session, envelope, address, mail_options):
        envelope.mail_from = address
        log_event("smtptrap.mail_from", session, mail_from=address)
        return "250 OK"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if not hasattr(envelope, "rcpt_tos"):
            envelope.rcpt_tos = []
        envelope.rcpt_tos.append(address)
        mf = getattr(envelope, "mail_from", "") or ""
        relay = TRAP_DOMAIN not in mf.lower() and TRAP_DOMAIN not in address.lower()
        log_event("smtptrap.rcpt_to", session, mail_from=mf, rcpt_to=address, possible_relay=relay)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        subject = "(sin asunto)"
        try:
            subject = message_from_bytes(envelope.content).get("Subject", "(sin asunto)")
        except Exception:
            pass
        log_event("smtptrap.message", session, mail_from=getattr(envelope, "mail_from", ""),
                   rcpt_to=getattr(envelope, "rcpt_tos", []), subject=subject)
        return "250 Mensaje aceptado para la entrega"

def main():
    c = Controller(Handler(), hostname=LISTEN_HOST, port=LISTEN_PORT)
    c.start()
    print(f"[smtp_trap] Escuchando en {LISTEN_HOST}:{LISTEN_PORT}")
    try:
        asyncio.get_event_loop().run_forever()
    except KeyboardInterrupt:
        c.stop()

if __name__ == "__main__":
    main()