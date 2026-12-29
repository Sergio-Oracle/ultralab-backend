"""UltraLab : LTI 1.3 (outil), retour de notes AGS, Deep Linking, et file d'envoi (notes LMS, xAPI).

UltraLab joue le rôle d'OUTIL LTI : un LMS (Moodle, Canvas, Open edX…) l'enregistre, puis ses cours ouvrent UltraLab.

  GET|POST /lti/login        initiation OIDC (le LMS y envoie l'utilisateur), renvoie vers le LMS pour authentification
  POST     /lti/launch       lancement : vérifie le id_token signé par le LMS, relie cours/devoir, ouvre la session
  POST     /lti/select       choix du devoir (page affichée à l'enseignant) : lien de ressource ou Deep Linking
  GET      /lti/jwks.json    clé publique de l'outil (le LMS l'utilise pour vérifier nos jetons)
  GET      /lti/config.json  configuration à copier dans le LMS (URL de lancement, de connexion, de clés)

Correspondances : cours du LMS = classe UltraLab ; premier enseignant qui lance = enseignant de la classe (une classe n'a qu'un
enseignant) ; lien de ressource = devoir. Les comptes créés par LTI portent une adresse interne `…@lti.invalid` : ils ne se
connectent jamais par mot de passe et ne sont JAMAIS rattachés à un compte existant par e-mail (pas de prise de compte).

Dépendance : `cryptography` (RS256), importée seulement quand LTI sert. Sans elle, les routes LTI répondent 503 ; le reste de
la passerelle reste sans dépendance.

Administration (aucun rôle global dans UltraLab : on enregistre un LMS en ligne de commande, sur le serveur) :
  python3 lti.py add-platform --issuer URL --client-id ID --deployment-id ID --auth-url URL --token-url URL --jwks-url URL
  python3 lti.py list | remove ID | outbox
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

CLAIM = "https://purl.imsglobal.org/spec/lti/claim/"
AGS = "https://purl.imsglobal.org/spec/lti-ags/claim/endpoint"
DL = "https://purl.imsglobal.org/spec/lti-dl/claim/deep_linking_settings"
SCOPE_SCORE = "https://purl.imsglobal.org/spec/lti-ags/scope/score"
MSG_LAUNCH, MSG_DL = "LtiResourceLinkRequest", "LtiDeepLinkingRequest"
STATE_TTL = 600
PENDING_TTL = 1800
MAX_ATTEMPTS = 8
INSTRUCTOR = ("#Instructor", "#Administrator")
LEARNER = ("#Learner", "#Student")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class LtiError(Exception):
    def __init__(self, status: int, msg: str):
        self.status, self.msg = status, msg


@dataclass
class Config:
    public_url: str = "https://localhost:8443"  # adresse publique vue par le LMS et le navigateur (sans « / » final)
    key_file: str = ""
    allow_http: bool = False  # tests uniquement : accepte des URL http:// chez le LMS
    xapi_endpoint: str = ""
    xapi_user: str = ""
    xapi_pass: str = ""
    xapi_names: bool = False  # inclure le nom dans les énoncés xAPI (désactivé : données minimales)

    @staticmethod
    def from_env(db_path: str) -> "Config":
        e = os.environ.get
        return Config(
            public_url=(e("GATEWAY_PUBLIC_URL") or "https://localhost:8443").rstrip("/"),
            key_file=e("LTI_KEY_FILE") or os.path.join(os.path.dirname(db_path) or ".", "lti-key.pem"),
            allow_http=e("LTI_ALLOW_HTTP") == "1",
            xapi_endpoint=(e("XAPI_ENDPOINT") or "").rstrip("/"),
            xapi_user=e("XAPI_USER") or "",
            xapi_pass=e("XAPI_PASS") or "",
            xapi_names=e("XAPI_INCLUDE_NAMES") == "1",
        )


@dataclass
class Reply:
    status: int = 200
    body: str = ""  # page HTML
    location: str | None = None
    user_id: int | None = None  # si renseigné : ouvrir la session de cette personne
    nonce: str | None = None  # nonce CSP du script de la page
    json_body: dict | None = None


# ------------------------------------------------------------------ JWT RS256
def _rsa():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as e:  # pragma: no cover - dépend de la machine
        raise LtiError(503, "LTI n'est pas activé sur ce serveur (module « cryptography » absent)") from e
    return hashes, serialization, padding, rsa


class Keys:
    """Paire de clés RSA de l'outil, créée au premier usage dans un fichier réservé à son propriétaire (0600)."""

    def __init__(self, path: str):
        self.path = path
        self._k = None
        self._lock = threading.Lock()

    def key(self):
        with self._lock:
            if self._k:
                return self._k
            hashes, ser, padding, rsa = _rsa()
            if os.path.exists(self.path):
                self._k = ser.load_pem_private_key(open(self.path, "rb").read(), password=None)
            else:
                k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(pem)
                self._k = k
            return self._k

    def jwk(self) -> dict:
        n = self.key().public_key().public_numbers()
        enc = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
        kid = hashlib.sha256(enc(n.n).encode() + b"." + enc(n.e).encode()).hexdigest()[:16]
        return {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": enc(n.n), "e": enc(n.e)}

    def sign(self, payload: dict) -> str:
        hashes, _, padding, _ = _rsa()
        head = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.jwk()["kid"]}).encode())
        body = b64u(json.dumps(payload, separators=(",", ":")).encode())
        sig = self.key().sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{body}.{b64u(sig)}"


def jwt_parts(token: str) -> tuple[dict, dict, bytes, bytes]:
    try:
        h, p, s = token.split(".")
        return json.loads(b64d(h)), json.loads(b64d(p)), b64d(s), f"{h}.{p}".encode()
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise LtiError(400, "Jeton de lancement illisible") from e


def rs256_verify(jwk: dict, sig: bytes, data: bytes) -> bool:
    hashes, _, padding, rsa = _rsa()
    from cryptography.exceptions import InvalidSignature

    try:
        pub = rsa.RSAPublicNumbers(int.from_bytes(b64d(jwk["e"]), "big"), int.from_bytes(b64d(jwk["n"]), "big")).public_key()
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


# ------------------------------------------------------------------ HTTP sortant
def default_http(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(1_000_000)
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536)


def page(title: str, inner: str, nonce: str | None = None) -> str:
    return (
        f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#1c2330}}"
        f"h1{{font-size:1.3rem}}button,a.b{{font:inherit;padding:.5rem 1rem;border:1px solid #2563eb;background:#2563eb;color:#fff;border-radius:6px;cursor:pointer;text-decoration:none}}"
        f"li{{margin:.6rem 0;list-style:none}}ul{{padding:0}}.m{{color:#5b6472}}</style></head><body><h1>{html.escape(title)}</h1>{inner}</body></html>"
    )


def err_page(msg: str) -> str:
    return page("UltraLab", f"<p>{html.escape(msg)}</p>")


# ------------------------------------------------------------------ LTI
class Lti:
    def __init__(self, db: sqlite3.Connection, lock: threading.Lock, classes, cfg: Config, http=default_http):
        self.db, self.lock, self.classes, self.cfg, self.http = db, lock, classes, cfg, http
        self.keys = Keys(cfg.key_file) if cfg.key_file else None
        self._jwks: dict[str, tuple[float, list]] = {}
        self._tokens: dict[tuple, tuple[float, str]] = {}
        with lock:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS lti_platforms (
                  id INTEGER PRIMARY KEY, issuer TEXT NOT NULL, client_id TEXT NOT NULL, deployment_id TEXT NOT NULL,
                  auth_url TEXT NOT NULL, token_url TEXT NOT NULL, jwks_url TEXT NOT NULL, created INTEGER NOT NULL,
                  UNIQUE (issuer, client_id, deployment_id));
                CREATE TABLE IF NOT EXISTS lti_states (state TEXT PRIMARY KEY, nonce TEXT NOT NULL, platform_id INTEGER NOT NULL, created INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS lti_links (
                  platform_id INTEGER NOT NULL REFERENCES lti_platforms(id) ON DELETE CASCADE, sub TEXT NOT NULL,
                  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY (platform_id, sub));
                CREATE TABLE IF NOT EXISTS lti_contexts (
                  platform_id INTEGER NOT NULL REFERENCES lti_platforms(id) ON DELETE CASCADE, context_id TEXT NOT NULL,
                  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE, PRIMARY KEY (platform_id, context_id));
                CREATE TABLE IF NOT EXISTS lti_resources (
                  platform_id INTEGER NOT NULL REFERENCES lti_platforms(id) ON DELETE CASCADE, link_id TEXT NOT NULL,
                  assignment_id INTEGER NOT NULL REFERENCES assignments(id) ON DELETE CASCADE, lineitem TEXT,
                  PRIMARY KEY (platform_id, link_id));
                CREATE TABLE IF NOT EXISTS lti_pending (token TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (
                  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                  next_at INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0, error TEXT, created INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS outbox_todo ON outbox(done, next_at);
                """
            )

    # -- accès base
    def q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def q1(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def run(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args)

    # -- administration
    def add_platform(self, issuer, client_id, deployment_id, auth_url, token_url, jwks_url, now=None) -> int:
        for u in (issuer, auth_url, token_url, jwks_url):
            self.check_url(u)
        cur = self.run(
            "INSERT INTO lti_platforms(issuer,client_id,deployment_id,auth_url,token_url,jwks_url,created) VALUES(?,?,?,?,?,?,?)",
            (issuer, client_id, deployment_id, auth_url, token_url, jwks_url, int(now or time.time())),
        )
        return cur.lastrowid

    def check_url(self, u: str) -> None:
        p = urllib.parse.urlsplit(u)
        if not p.netloc or p.scheme not in (("https", "http") if self.cfg.allow_http else ("https",)):
            raise LtiError(400, f"Adresse refusée (https obligatoire) : {u}")

    def platform(self, pid: int):
        return self.q1("SELECT id,issuer,client_id,deployment_id,auth_url,token_url,jwks_url FROM lti_platforms WHERE id=?", (pid,))

    # -- configuration à donner au LMS
    def config_json(self) -> dict:
        base = self.cfg.public_url
        return {
            "title": "UltraLab",
            "description": "Laboratoires virtuels 3D (UN-CHK)",
            "oidc_initiation_url": f"{base}/lti/login",
            "target_link_uri": f"{base}/lti/launch",
            "redirect_uris": [f"{base}/lti/launch"],
            "public_jwk_url": f"{base}/lti/jwks.json",
            "public_jwk": self.keys.jwk() if self.keys else None,
            "scopes": [SCOPE_SCORE],
            "extensions": [{"platform": "*", "settings": {"placements": [{"message_type": MSG_DL, "target_link_uri": f"{base}/lti/launch"}, {"message_type": MSG_LAUNCH, "target_link_uri": f"{base}/lti/launch"}]}}],
        }

    def jwks(self) -> dict:
        return {"keys": [self.keys.jwk()]}

    # -- 1) initiation de connexion
    def login(self, p: dict, now: int | None = None) -> Reply:
        now = now or int(time.time())
        iss, hint = p.get("iss", ""), p.get("login_hint", "")
        if not iss or not hint or len(hint) > 2000:
            raise LtiError(400, "Requête de connexion LTI incomplète")
        cid, dep = p.get("client_id", ""), p.get("lti_deployment_id", "")
        rows = self.q(
            "SELECT id,issuer,client_id,deployment_id,auth_url,token_url,jwks_url FROM lti_platforms WHERE issuer=?"
            + (" AND client_id=?" if cid else "") + (" AND deployment_id=?" if dep else ""),
            tuple(x for x in (iss, cid, dep) if x),
        )
        if len(rows) != 1:
            raise LtiError(400, "Plateforme inconnue ou ambiguë : demande son enregistrement à l'administrateur d'UltraLab")
        pl = rows[0]
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self.run("DELETE FROM lti_states WHERE created<?", (now - STATE_TTL,))
        self.run("INSERT INTO lti_states VALUES(?,?,?,?)", (state, nonce, pl[0], now))
        q = {
            "scope": "openid", "response_type": "id_token", "response_mode": "form_post", "prompt": "none",
            "client_id": pl[2], "redirect_uri": f"{self.cfg.public_url}/lti/launch", "login_hint": hint, "state": state, "nonce": nonce,
        }
        if p.get("lti_message_hint"):
            q["lti_message_hint"] = p["lti_message_hint"][:4000]
        sep = "&" if "?" in pl[4] else "?"
        return Reply(302, location=pl[4] + sep + urllib.parse.urlencode(q))

    # -- 2) lancement
    def fetch_keys(self, url: str, force: bool = False) -> list:
        t, keys = self._jwks.get(url, (0, []))
        if keys and not force and time.time() - t < 3600:
            return keys
        if keys and force and time.time() - t < 30:  # pas plus d'une relecture toutes les 30 s
            return keys
        self.check_url(url)
        st, data = self.http("GET", url, {"Accept": "application/json"}, None)
        if st != 200:
            raise LtiError(502, "Clés de la plateforme inaccessibles")
        keys = json.loads(data).get("keys", [])
        self._jwks[url] = (time.time(), keys)
        return keys

    def verify(self, token: str, pl, nonce: str, now: int) -> dict:
        head, claims, sig, data = jwt_parts(token)
        if head.get("alg") != "RS256":
            raise LtiError(400, "Algorithme de signature refusé")
        ok = False
        for force in (False, True):
            keys = [k for k in self.fetch_keys(pl[6], force) if k.get("kty") == "RSA" and (not head.get("kid") or k.get("kid") == head.get("kid"))]
            if any(rs256_verify(k, sig, data) for k in keys):
                ok = True
                break
        if not ok:
            raise LtiError(400, "Signature du lancement invalide")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if claims.get("iss") != pl[1] or pl[2] not in auds or (len(auds) > 1 and claims.get("azp") != pl[2]):
            raise LtiError(400, "Émetteur ou destinataire du jeton incorrect")
        exp, iat = claims.get("exp"), claims.get("iat")
        if not isinstance(exp, (int, float)) or exp < now - 60 or not isinstance(iat, (int, float)) or iat > now + 60:
            raise LtiError(400, "Jeton de lancement expiré")
        if claims.get("nonce") != nonce:
            raise LtiError(400, "Jeton de lancement rejoué ou inattendu")
        if claims.get(CLAIM + "deployment_id") != pl[3]:
            raise LtiError(400, "Déploiement inconnu")
        if claims.get(CLAIM + "version") != "1.3.0":
            raise LtiError(400, "Version LTI non prise en charge")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub or len(sub) > 255:
            raise LtiError(400, "Identifiant de l'utilisateur absent")
        return claims

    def launch(self, form: dict, now: int | None = None) -> Reply:
        now = now or int(time.time())
        token, state = form.get("id_token", ""), form.get("state", "")
        with self.lock:
            row = self.db.execute("SELECT nonce,platform_id,created FROM lti_states WHERE state=?", (state,)).fetchone()
            self.db.execute("DELETE FROM lti_states WHERE state=?", (state,))  # usage unique
        if not row or row[2] < now - STATE_TTL:
            raise LtiError(400, "La connexion a expiré : relance le lancement depuis ton cours")
        pl = self.platform(row[1])
        claims = self.verify(token, pl, row[0], now)
        mtype = claims.get(CLAIM + "message_type")
        if mtype not in (MSG_LAUNCH, MSG_DL):
            raise LtiError(400, "Type de message LTI non pris en charge")
        roles = [str(r) for r in claims.get(CLAIM + "roles", [])]
        teacher = any(r.endswith(INSTRUCTOR) or r in ("Instructor", "Administrator") for r in roles)
        if not teacher and not any(r.endswith(LEARNER) or r in ("Learner", "Student") for r in roles):
            raise LtiError(403, "Rôle non pris en charge : seuls enseignants et apprenants sont acceptés")
        ctx = claims.get(CLAIM + "context") or {}
        if not isinstance(ctx.get("id"), str) or not ctx["id"]:
            raise LtiError(400, "Lancement hors d'un cours : non pris en charge")
        uid = self.user_for(pl[0], claims)
        cid = self.class_for(pl[0], ctx, teacher, uid, now)
        if mtype == MSG_DL:
            if not teacher:
                raise LtiError(403, "Le choix de contenu est réservé à l'enseignant")
            s = claims.get(DL) or {}
            ret = s.get("deep_link_return_url", "")
            self.check_url(ret)
            return self.choose_page(uid, cid, {"kind": "dl", "platform": pl[0], "return_url": ret, "data": s.get("data")}, now)
        link = claims.get(CLAIM + "resource_link") or {}
        lid = link.get("id")
        if not isinstance(lid, str) or not lid:
            raise LtiError(400, "Lien de ressource absent")
        lineitem = self.lineitem_of(claims)
        custom = claims.get(CLAIM + "custom") or {}
        aid = self.assignment_for(pl[0], lid, cid, custom.get("assignment"), lineitem)
        if aid:
            return Reply(303, location=f"/lab?devoir={aid}" if not teacher else f"/classes#/classe/{cid}", user_id=uid)
        if teacher:
            return self.choose_page(uid, cid, {"kind": "link", "platform": pl[0], "link": lid, "lineitem": lineitem}, now)
        return Reply(409, body=err_page("Ton enseignant n'a pas encore choisi le devoir UltraLab de cette activité. Reviens un peu plus tard."))

    @staticmethod
    def lineitem_of(claims: dict) -> str | None:
        e = claims.get(AGS) or {}
        return e.get("lineitem") if SCOPE_SCORE in (e.get("scope") or []) and isinstance(e.get("lineitem"), str) else None

    def user_for(self, pid: int, claims: dict) -> int:
        sub = claims["sub"]
        name = " ".join(str(claims.get("name") or f"{claims.get('given_name', '')} {claims.get('family_name', '')}").split())[:60] or "Utilisateur LTI"
        with self.lock:
            r = self.db.execute("SELECT user_id FROM lti_links WHERE platform_id=? AND sub=?", (pid, sub)).fetchone()
            if r:
                self.db.execute("UPDATE users SET name=? WHERE id=?", (name, r[0]))
                return r[0]
            email = "lti." + hashlib.sha256(f"{pid}|{sub}".encode()).hexdigest()[:24] + "@lti.invalid"
            cur = self.db.execute("INSERT INTO users(email,name,pw,created) VALUES(?,?,?,?)", (email, name, "lti$sans-mot-de-passe", int(time.time())))
            self.db.execute("INSERT INTO lti_links VALUES(?,?,?)", (pid, sub, cur.lastrowid))
            return cur.lastrowid

    def class_for(self, pid: int, ctx: dict, teacher: bool, uid: int, now: int) -> int:
        r = self.q1("SELECT class_id FROM lti_contexts WHERE platform_id=? AND context_id=?", (pid, ctx["id"]))
        if not r:
            if not teacher:
                raise LtiError(409, "Ce cours n'est pas encore activé : l'enseignant doit d'abord ouvrir UltraLab depuis le cours")
            name = " ".join(str(ctx.get("title") or ctx.get("label") or "Cours LTI").split())[:80]
            cur = self.run("INSERT INTO classes(owner_id,name,code,created) VALUES(?,?,?,?)", (uid, name, self.classes.new_code(), now))
            self.run("INSERT INTO lti_contexts VALUES(?,?,?)", (pid, ctx["id"], cur.lastrowid))
            return cur.lastrowid
        cid = r[0]
        owner = self.classes.class_row(cid)[1]
        if teacher and owner != uid:
            raise LtiError(403, "Cette classe a déjà un enseignant dans UltraLab (une seule personne par classe pour l'instant)")
        if not teacher:
            self.run("INSERT OR IGNORE INTO members(class_id,user_id,joined) VALUES(?,?,?)", (cid, uid, now))
        return cid

    def assignment_for(self, pid: int, lid: str, cid: int, custom, lineitem) -> int | None:
        if str(custom or "").isdigit():
            a = self.classes.assignment_row(int(custom))
            if a and a[1] == cid:
                self.run("INSERT INTO lti_resources(platform_id,link_id,assignment_id,lineitem) VALUES(?,?,?,?) ON CONFLICT(platform_id,link_id) DO UPDATE SET assignment_id=excluded.assignment_id", (pid, lid, a[0], lineitem))
        r = self.q1("SELECT assignment_id FROM lti_resources WHERE platform_id=? AND link_id=?", (pid, lid))
        if not r:
            return None
        if lineitem:
            self.run("UPDATE lti_resources SET lineitem=? WHERE platform_id=? AND link_id=?", (lineitem, pid, lid))
        a = self.classes.assignment_row(r[0])
        return a[0] if a and a[1] == cid else None

    # -- 3) choix du devoir (lien de ressource ou Deep Linking)
    def choose_page(self, uid: int, cid: int, data: dict, now: int) -> Reply:
        token = secrets.token_urlsafe(24)
        self.run("DELETE FROM lti_pending WHERE expires<?", (now,))
        self.run("INSERT INTO lti_pending VALUES(?,?,?)", (token, json.dumps({**data, "uid": uid, "cid": cid}), now + PENDING_TTL))
        rows = self.classes.q("SELECT id,title FROM assignments WHERE class_id=? AND published=1 ORDER BY created DESC", (cid,))
        if rows:
            items = "".join(
                f'<li><form method="post" action="/lti/select"><input type="hidden" name="token" value="{html.escape(token)}">'
                f'<input type="hidden" name="assignment" value="{r[0]}"><button>{html.escape(r[1])}</button></form></li>' for r in rows
            )
        else:
            items = '<li class="m">Aucun devoir publié dans cette classe pour l\'instant.</li>'
        inner = (
            "<p>Quel devoir UltraLab associer à cette activité du cours ?</p><ul>" + items + "</ul>"
            f'<p><a class="b" href="/classes#/classe/{cid}">Créer un devoir dans UltraLab</a></p>'
            '<p class="m">Après l\'avoir créé, relance cette activité depuis le cours.</p>'
        )
        return Reply(200, body=page("Choisir un devoir", inner), user_id=uid)

    def select(self, form: dict, now: int | None = None) -> Reply:
        now = now or int(time.time())
        with self.lock:
            r = self.db.execute("SELECT data,expires FROM lti_pending WHERE token=?", (form.get("token", ""),)).fetchone()
            self.db.execute("DELETE FROM lti_pending WHERE token=?", (form.get("token", ""),))
        if not r or r[1] < now:
            raise LtiError(400, "Cette page a expiré : relance l'activité depuis ton cours")
        d = json.loads(r[0])
        a = self.classes.assignment_row(int(form["assignment"])) if str(form.get("assignment", "")).isdigit() else None
        if not a or a[1] != d["cid"] or not a[11]:
            raise LtiError(400, "Devoir inconnu")
        if d["kind"] == "link":
            self.run(
                "INSERT INTO lti_resources(platform_id,link_id,assignment_id,lineitem) VALUES(?,?,?,?) ON CONFLICT(platform_id,link_id) DO UPDATE SET assignment_id=excluded.assignment_id,lineitem=excluded.lineitem",
                (d["platform"], d["link"], a[0], d["lineitem"]),
            )
            return Reply(303, location=f"/classes#/classe/{d['cid']}", user_id=d["uid"])
        pl = self.platform(d["platform"])
        total = sum(c["points"] for c in json.loads(a[7]))
        item = {"type": "ltiResourceLink", "title": a[2], "url": f"{self.cfg.public_url}/lti/launch", "custom": {"assignment": str(a[0])}}
        if total > 0:
            item["lineItem"] = {"scoreMaximum": total, "label": a[2]}
        claims = {
            "iss": pl[2], "aud": pl[1], "iat": now, "exp": now + 300, "nonce": secrets.token_urlsafe(16),
            CLAIM + "message_type": "LtiDeepLinkingResponse", CLAIM + "version": "1.3.0", CLAIM + "deployment_id": pl[3],
            "https://purl.imsglobal.org/spec/lti-dl/claim/content_items": [item],
        }
        if d.get("data") is not None:
            claims["https://purl.imsglobal.org/spec/lti-dl/claim/data"] = d["data"]
        jwt = self.keys.sign(claims)
        nonce = secrets.token_urlsafe(12)
        inner = (
            f'<form id="f" method="post" action="{html.escape(d["return_url"])}"><input type="hidden" name="JWT" value="{html.escape(jwt)}">'
            "<p>Retour vers ton cours…</p><button>Continuer</button></form>"
            f'<script nonce="{nonce}">document.getElementById("f").submit()</script>'
        )
        return Reply(200, body=page("Devoir choisi", inner, nonce), nonce=nonce, user_id=d["uid"])

    # -- file d'envoi : notes vers le LMS, énoncés xAPI
    def enqueue(self, kind: str, payload: dict, now: int | None = None) -> None:
        now = int(now or time.time())
        self.run("INSERT INTO outbox(kind,payload,next_at,created) VALUES(?,?,?,?)", (kind, json.dumps(payload), now, now))

    def on_event(self, kind: str, sub_id: int, now: int) -> None:
        """Appelé par ClassStore quand un rendu est commencé, rendu ou noté. Ne fait qu'écrire dans la file : jamais d'accès réseau ici."""
        import xapi

        s = self.classes.q1("SELECT s.user_id,s.assignment_id,s.grade,s.comment,s.help_used,s.late,s.started,s.submitted,s.graded_at FROM submissions s WHERE s.id=?", (sub_id,))
        a = self.classes.assignment_row(s[1]) if s else None
        if not s or not a:
            return
        rubric = json.loads(a[7])
        total = sum(c["points"] for c in rubric)
        if self.cfg.xapi_endpoint:
            self.enqueue("xapi", xapi.statement(self.cfg.public_url, kind, a, s, total, self.q1("SELECT name FROM users WHERE id=?", (s[0],))[0] if self.cfg.xapi_names else None), now)
        if kind == "started":
            return
        for pid, sub in self.q("SELECT platform_id,sub FROM lti_links WHERE user_id=?", (s[0],)):
            for (lineitem,) in self.q("SELECT lineitem FROM lti_resources WHERE platform_id=? AND assignment_id=? AND lineitem IS NOT NULL", (pid, a[0])):
                score = {"userId": sub, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now)), "scoreMaximum": total or 1}
                if kind == "graded":
                    score.update(scoreGiven=s[2], activityProgress="Completed", gradingProgress="FullyGraded", comment=s[3] or None)
                else:
                    score.update(activityProgress="Submitted", gradingProgress="PendingManual")
                self.enqueue("lti-score", {"platform": pid, "lineitem": lineitem, "score": {k: v for k, v in score.items() if v is not None}}, now)

    def access_token(self, pl, scope: str, now: float) -> str:
        c = self._tokens.get((pl[0], scope))
        if c and c[0] > now + 30:
            return c[1]
        self.check_url(pl[5])
        assertion = self.keys.sign({"iss": pl[2], "sub": pl[2], "aud": pl[5], "iat": int(now), "exp": int(now) + 300, "jti": uuid.uuid4().hex})
        form = urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion, "scope": scope,
        }).encode()
        st, data = self.http("POST", pl[5], {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, form)
        if st != 200:
            raise RuntimeError(f"jeton d'accès refusé ({st})")
        j = json.loads(data)
        self._tokens[(pl[0], scope)] = (now + int(j.get("expires_in", 600)), j["access_token"])
        return j["access_token"]

    def deliver(self, kind: str, p: dict, now: float) -> None:
        if kind == "lti-score":
            pl = self.platform(p["platform"])
            if not pl:
                return
            u = urllib.parse.urlsplit(p["lineitem"])
            url = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path.rstrip("/") + "/scores", u.query, ""))
            self.check_url(url)
            tok = self.access_token(pl, SCOPE_SCORE, now)
            st, _ = self.http("POST", url, {"Authorization": f"Bearer {tok}", "Content-Type": "application/vnd.ims.lti.v1.score+json"}, json.dumps(p["score"]).encode())
            if st == 401:
                self._tokens.pop((pl[0], SCOPE_SCORE), None)
            if not 200 <= st < 300:
                raise RuntimeError(f"note refusée par le LMS ({st})")
        elif kind == "xapi":
            auth = base64.b64encode(f"{self.cfg.xapi_user}:{self.cfg.xapi_pass}".encode()).decode()
            st, _ = self.http("POST", self.cfg.xapi_endpoint + "/statements", {"Authorization": f"Basic {auth}", "Content-Type": "application/json", "X-Experience-API-Version": "1.0.3"}, json.dumps(p).encode())
            if not 200 <= st < 300:
                raise RuntimeError(f"énoncé refusé par le LRS ({st})")

    def process_outbox(self, limit: int = 20, now: float | None = None) -> int:
        now = now or time.time()
        done = 0
        for oid, kind, payload, attempts in self.q("SELECT id,kind,payload,attempts FROM outbox WHERE done=0 AND next_at<=? ORDER BY id LIMIT ?", (int(now), limit)):
            try:
                self.deliver(kind, json.loads(payload), now)
                self.run("UPDATE outbox SET done=1,error=NULL WHERE id=?", (oid,))
                done += 1
            except Exception as e:  # réseau, refus du LMS… : on réessaie plus tard, sans jamais gêner la notation
                n = attempts + 1
                self.run("UPDATE outbox SET attempts=?,next_at=?,error=?,done=? WHERE id=?", (n, int(now) + min(3600, 30 * 2**n), str(e)[:300], 2 if n >= MAX_ATTEMPTS else 0, oid))
        return done


# ------------------------------------------------------------------ ligne de commande
def cli(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="lti.py")
    sp = ap.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("add-platform")
    for n in ("issuer", "client-id", "deployment-id", "auth-url", "token-url", "jwks-url"):
        a.add_argument("--" + n, required=True)
    sp.add_parser("list")
    sp.add_parser("outbox")
    r = sp.add_parser("remove")
    r.add_argument("id", type=int)
    args = ap.parse_args(argv)
    import gateway

    path = os.environ.get("GATEWAY_DB", "/var/lib/ultralab-gateway/gateway.db")
    L = gateway.Store(path).lti
    try:
        if args.cmd == "add-platform":
            pid = L.add_platform(args.issuer, args.client_id, args.deployment_id, args.auth_url, args.token_url, args.jwks_url)
            print(f"Plateforme {pid} enregistrée. Configuration à donner au LMS : {L.cfg.public_url}/lti/config.json")
        elif args.cmd == "list":
            for r_ in L.q("SELECT id,issuer,client_id,deployment_id FROM lti_platforms ORDER BY id"):
                print(*r_, sep="\t")
        elif args.cmd == "remove":
            L.run("DELETE FROM lti_platforms WHERE id=?", (args.id,))
        else:
            for r_ in L.q("SELECT id,kind,attempts,done,COALESCE(error,'') FROM outbox WHERE done<>1 ORDER BY id DESC LIMIT 50"):
                print(*r_, sep="\t")
    except (LtiError, sqlite3.IntegrityError) as e:
        print(getattr(e, "msg", e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
