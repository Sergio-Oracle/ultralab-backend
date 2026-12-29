"""UltraLab : service de comptes (passerelle d'authentification).

Python standard uniquement (sqlite3, hashlib.scrypt, http.server) : aucune dépendance à installer.
Écoute sur 127.0.0.1 : seul le serveur web frontal l'appelle (même origine, /api/auth/*).

  POST /api/auth/register  {email, password, name}   crée le compte et ouvre la session
  POST /api/auth/login     {email, password}         ouvre la session
  POST /api/auth/logout                              ferme la session
  GET  /api/auth/me                                  {user: {...}} ou 401

Classes virtuelles, devoirs, rendus et notes : voir classes.py (/api/classes, /api/assignments, /api/submissions).
LTI 1.3 (LMS : Moodle, Canvas…) : voir lti.py (/lti/*). Énoncés xAPI : voir xapi.py (/api/assignments/<id>/xapi.json).

Mots de passe : scrypt avec sel aléatoire. Sessions : jeton aléatoire de 256 bits, seule son empreinte SHA-256 est stockée ;
cookie HttpOnly, Secure, SameSite=Lax. Aucun e-mail n'est envoyé.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import select
import socket
import sqlite3
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import classes
import lti
import rooms
import xapi

COOKIE = "ultralab_session"
CLASS_PREFIXES = ("/api/classes", "/api/assignments", "/api/submissions")
XAPI_RE = re.compile(r"^/api/assignments/(\d+)/xapi\.json$")
ROOM_RE = re.compile(r"^/api/rooms/(\d+)/(events|state|send)$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$")


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# Réglages : à valider par l'équipe (valeurs de départ prudentes, modifiables sans toucher au code).
MIN_PASSWORD = env_int("GATEWAY_MIN_PASSWORD", 8)
SESSION_DAYS = env_int("GATEWAY_SESSION_DAYS", 14)
MAX_FAILURES = env_int("GATEWAY_MAX_FAILURES", 5)  # échecs de connexion tolérés…
FAILURE_WINDOW = env_int("GATEWAY_FAILURE_WINDOW_S", 900)  # …sur cette durée (secondes), par e-mail et par adresse


# Derrière un relais (conteneur nginx) : l'adresse du client est lue dans X-Forwarded-For, que le relais réécrit lui-même.
# À n'activer que si la passerelle n'est joignable QUE par ce relais (réseau interne).
TRUST_PROXY = os.environ.get("GATEWAY_TRUST_PROXY") == "1"


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got.hex(), dk)
    except (ValueError, TypeError):
        return False


class Store:
    def __init__(self, path: str, config: "lti.Config | None" = None):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
              pw TEXT NOT NULL, created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              created INTEGER NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS failures (key TEXT NOT NULL, at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS failures_key ON failures(key, at);
            """
        )
        self.classes = classes.ClassStore(self.db, self.lock)
        self.lti = lti.Lti(self.db, self.lock, self.classes, config or lti.Config.from_env(path))
        self.classes.listeners.append(self.lti.on_event)

    def create_user(self, email: str, name: str, password: str) -> int | None:
        with self.lock:
            try:
                cur = self.db.execute("INSERT INTO users(email,name,pw,created) VALUES(?,?,?,?)", (email, name, hash_password(password), int(time.time())))
                return cur.lastrowid
            except sqlite3.IntegrityError:
                return None

    def user_by_email(self, email: str):
        with self.lock:
            return self.db.execute("SELECT id,email,name,pw FROM users WHERE email=?", (email,)).fetchone()

    def open_session(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.lock:
            self.db.execute("DELETE FROM sessions WHERE expires < ?", (now,))
            self.db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), user_id, now, now + SESSION_DAYS * 86400))
        return token

    def user_of(self, token: str):
        with self.lock:
            return self.db.execute(
                "SELECT u.id,u.email,u.name FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",
                (hashlib.sha256(token.encode()).hexdigest(), int(time.time())),
            ).fetchone()

    def close_session(self, token: str) -> None:
        with self.lock:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def too_many_failures(self, keys: list[str]) -> bool:
        since = int(time.time()) - FAILURE_WINDOW
        with self.lock:
            return any(
                self.db.execute("SELECT COUNT(*) FROM failures WHERE key=? AND at>?", (k, since)).fetchone()[0] >= MAX_FAILURES for k in keys
            )

    def note_failure(self, keys: list[str]) -> None:
        now = int(time.time())
        with self.lock:
            self.db.execute("DELETE FROM failures WHERE at<?", (now - FAILURE_WINDOW,))
            self.db.executemany("INSERT INTO failures VALUES(?,?)", [(k, now) for k in keys])

    def clear_failures(self, keys: list[str]) -> None:
        with self.lock:
            self.db.executemany("DELETE FROM failures WHERE key=?", [(k,) for k in keys])


def make_handler(store: Store, secure_cookie: bool = True, hub: rooms.Hub | None = None):
    hub = hub or rooms.Hub()

    class Handler(BaseHTTPRequestHandler):
        server_version = "ultralab-gateway"
        sys_version = ""

        def log_message(self, fmt, *args):  # pas de journal d'adresses ni d'e-mails
            pass

        # -- utilitaires
        def client_ip(self) -> str:
            peer = self.client_address[0]
            fwd = self.headers.get("X-Forwarded-For", "")
            return fwd.split(",")[0].strip() if (peer == "127.0.0.1" or TRUST_PROXY) and fwd else peer

        def send(self, status: int, body: dict, cookie: str | None = None) -> None:
            data = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(data)

        def session_cookie(self, token: str, max_age: int) -> str:
            flags = "; Secure" if secure_cookie else ""
            return f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{flags}"

        def token(self) -> str | None:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return c[COOKIE].value if COOKIE in c else None

        def json_body(self, limit: int = 4096) -> dict | None:
            if not (self.headers.get("Content-Type", "").split(";")[0].strip() == "application/json"):
                return None
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= limit:
                    return None
                obj = json.loads(self.rfile.read(n))
                return obj if isinstance(obj, dict) else None
            except (ValueError, json.JSONDecodeError):
                return None

        # -- classes, devoirs, rendus
        def classes_route(self, method: str) -> None:
            t = self.token()
            u = store.user_of(t) if t else None
            if not u:
                return self.send(401, {"error": "Non connecté"})
            body = None
            if method in ("POST", "PUT", "PATCH"):
                n = int(self.headers.get("Content-Length", "0") or 0)
                if n == 0:
                    body = {}
                else:
                    body = self.json_body(classes.MAX_PAYLOAD)
                    if body is None:
                        return self.send(400, {"error": "Requête invalide"})
            try:
                status, out = classes.route(store.classes, method, urlsplit(self.path).path, u[0], body)
            except classes.Err as e:
                return self.send(e.status, {"error": e.msg})
            if isinstance(out, tuple):
                data = out[1].encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="notes.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return
            self.send(status, out)

        # -- LTI 1.3
        def read_form(self, limit: int = 65536) -> dict | None:
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
                return None
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if not 0 < n <= limit:
                return None
            return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

        def send_html(self, status: int, body: str, cookie: str | None = None, location: str | None = None, nonce: str | None = None) -> None:
            data = body.encode()
            csp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'" + (f"; script-src 'nonce-{nonce}'; form-action *" if nonce else "; form-action 'self'")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if location:
                self.send_header("Location", location)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(data)

        def lti_route(self, method: str) -> None:
            path = urlsplit(self.path).path
            try:
                if path == "/lti/jwks.json" and method == "GET":
                    return self.send(200, store.lti.jwks())
                if path == "/lti/config.json" and method == "GET":
                    return self.send(200, store.lti.config_json())
                if path == "/lti/login":
                    params = dict((k, v[0]) for k, v in parse_qs(urlsplit(self.path).query).items()) if method == "GET" else self.read_form()
                    if params is None:
                        return self.send_html(400, lti.err_page("Requête invalide"))
                    r = store.lti.login(params)
                elif path in ("/lti/launch", "/lti/select") and method == "POST":
                    form = self.read_form()
                    if form is None:
                        return self.send_html(400, lti.err_page("Requête invalide"))
                    r = store.lti.launch(form) if path == "/lti/launch" else store.lti.select(form)
                else:
                    return self.send(404, {"error": "Introuvable"})
            except lti.LtiError as e:
                return self.send_html(e.status, lti.err_page(e.msg))
            except (ValueError, KeyError, json.JSONDecodeError):
                return self.send_html(400, lti.err_page("Requête LTI invalide"))
            except OSError:
                return self.send_html(502, lti.err_page("La plateforme ne répond pas"))
            cookie = self.session_cookie(store.open_session(r.user_id), SESSION_DAYS * 86400) if r.user_id else None
            self.send_html(r.status, r.body, cookie, r.location, r.nonce)

        def xapi_route(self) -> None:
            m = XAPI_RE.match(urlsplit(self.path).path)
            t = self.token()
            u = store.user_of(t) if t else None
            if not u:
                return self.send(401, {"error": "Non connecté"})
            a = store.classes.assignment_row(int(m.group(1)))
            if not a or store.classes.role(a[1], u[0]) != "teacher":
                return self.send(404, {"error": "Devoir introuvable"})
            self.send(200, {"statements": xapi.export(store.lti.cfg.public_url, store.classes, a[0])})

        # -- salle de TP partagée
        def rooms_route(self, method: str) -> None:
            m = ROOM_RE.match(urlsplit(self.path).path)
            if not m or (m.group(2) == "events") != (method == "GET"):
                return self.send(404, {"error": "Introuvable"})
            t = self.token()
            u = store.user_of(t) if t else None
            if not u:
                return self.send(401, {"error": "Non connecté"})
            cid = int(m.group(1))
            role = store.classes.role(cid, u[0])
            if not role:
                return self.send(404, {"error": "Classe introuvable"})
            room = hub.room(cid)
            try:
                if m.group(2) == "events":
                    return self.stream(room, u, role)
                body = self.json_body(8192)
                if body is None:
                    return self.send(400, {"error": "Requête invalide"})
                if m.group(2) == "state":
                    if role != "student":
                        return self.send(403, {"error": "Réservé aux étudiants"})
                    room.post_state(u[0], u[2], body, time.time())
                else:
                    room.send(u[0], u[2], role, body)
                self.send(200, {"ok": True})
            except rooms.Bad as e:
                self.send(e.status, {"error": e.msg})

        def stream(self, room, u, role: str) -> None:
            sub = room.subscribe(u[0], u[2], role)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                self.wfile.flush()
                idle = 0
                while True:
                    try:
                        chunk = "data: " + json.dumps(sub.q.get(timeout=1), ensure_ascii=False) + "\n\n"
                        idle = 0
                    except rooms.queue.Empty:
                        # départ du client : le socket devient lisible et ne renvoie rien
                        if select.select([self.connection], [], [], 0)[0] and not self.connection.recv(1, socket.MSG_PEEK):
                            break
                        idle += 1
                        if idle < 10:
                            continue
                        idle, chunk = 0, ": ping\n\n"
                    self.wfile.write(chunk.encode())
                    self.wfile.flush()
            except OSError:
                pass
            finally:
                room.unsubscribe(sub)

        def do_PUT(self):
            self.classes_route("PUT") if self.path.startswith(CLASS_PREFIXES) else self.send(404, {"error": "Introuvable"})

        def do_PATCH(self):
            self.classes_route("PATCH") if self.path.startswith(CLASS_PREFIXES) else self.send(404, {"error": "Introuvable"})

        def do_DELETE(self):
            self.classes_route("DELETE") if self.path.startswith(CLASS_PREFIXES) else self.send(404, {"error": "Introuvable"})

        # -- routes
        def do_GET(self):
            if self.path.startswith("/lti/"):
                return self.lti_route("GET")
            if XAPI_RE.match(urlsplit(self.path).path):
                return self.xapi_route()
            if self.path.startswith("/api/rooms/"):
                return self.rooms_route("GET")
            if self.path.startswith(CLASS_PREFIXES):
                return self.classes_route("GET")
            if self.path != "/api/auth/me":
                return self.send(404, {"error": "Introuvable"})
            t = self.token()
            u = store.user_of(t) if t else None
            if not u:
                return self.send(401, {"error": "Non connecté"})
            self.send(200, {"user": {"id": u[0], "email": u[1], "name": u[2]}})

        def do_POST(self):
            if self.path.startswith("/lti/"):
                return self.lti_route("POST")
            if self.path.startswith("/api/rooms/"):
                return self.rooms_route("POST")
            if self.path.startswith(CLASS_PREFIXES):
                return self.classes_route("POST")
            if self.path == "/api/auth/logout":
                t = self.token()
                if t:
                    store.close_session(t)
                return self.send(200, {"ok": True}, self.session_cookie("", 0))
            if self.path not in ("/api/auth/register", "/api/auth/login"):
                return self.send(404, {"error": "Introuvable"})
            body = self.json_body()
            if body is None:
                return self.send(400, {"error": "Requête invalide"})
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            if not EMAIL_RE.match(email) or len(password) > 200:
                return self.send(400, {"error": "Adresse e-mail invalide"})
            keys = [f"e:{email}", f"i:{self.client_ip()}"]
            if store.too_many_failures(keys):
                return self.send(429, {"error": "Trop de tentatives. Réessaie dans quelques minutes."})
            if self.path == "/api/auth/register":
                name = " ".join(str(body.get("name", "")).split())[:60] or email.split("@")[0]
                if len(password) < MIN_PASSWORD:
                    return self.send(400, {"error": f"Le mot de passe doit faire au moins {MIN_PASSWORD} caractères"})
                uid = store.create_user(email, name, password)
                if uid is None:
                    return self.send(409, {"error": "Un compte existe déjà avec cette adresse"})
                tok = store.open_session(uid)
                return self.send(201, {"user": {"id": uid, "email": email, "name": name}}, self.session_cookie(tok, SESSION_DAYS * 86400))
            row = store.user_by_email(email)
            # Même temps de calcul que l'e-mail existe ou non : on ne révèle pas quels comptes existent.
            ok = verify_password(password, row[3] if row else hash_password("x" * 12, b"0" * 16))
            if not row or not ok:
                store.note_failure(keys)
                return self.send(401, {"error": "E-mail ou mot de passe incorrect"})
            store.clear_failures(keys)
            tok = store.open_session(row[0])
            self.send(200, {"user": {"id": row[0], "email": row[1], "name": row[2]}}, self.session_cookie(tok, SESSION_DAYS * 86400))

    return Handler


def main() -> None:
    path = os.environ.get("GATEWAY_DB", "/var/lib/ultralab-gateway/gateway.db")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    port = env_int("GATEWAY_PORT", 8090)
    store = Store(path)

    def outbox_worker():  # notes vers le LMS et énoncés xAPI : envoyés ici, avec reprises ; jamais sur le chemin d'une requête
        while True:
            try:
                store.lti.process_outbox()
            except Exception:
                pass
            time.sleep(5)

    threading.Thread(target=outbox_worker, daemon=True).start()
    # 127.0.0.1 par défaut ; en conteneur : GATEWAY_HOST=0.0.0.0, sur un réseau interne que seul le relais web rejoint
    ThreadingHTTPServer((os.environ.get("GATEWAY_HOST", "127.0.0.1"), port), make_handler(store)).serve_forever()


if __name__ == "__main__":
    main()
