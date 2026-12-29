import base64
import http.client
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gateway
import lti
from lti import AGS, CLAIM, DL, SCOPE_SCORE

CID, DEP = "ultralab-client", "dep-1"


class FakePlatform:
    """Un LMS simulé : publie ses clés, délivre des jetons d'accès, reçoit des notes et des énoncés xAPI. Ses jetons sont réellement signés (RSA)."""

    def __init__(self, tool_keys: lti.Keys, dirname: str):
        self.keys = lti.Keys(os.path.join(dirname, "platform.pem"))
        self.tool_keys, self.scores, self.statements, self.tokens = tool_keys, [], [], 0
        self.fail_scores = False
        self.jwks = {"keys": [self.keys.jwk()]}
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, st, obj):
                d = json.dumps(obj).encode()
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(d)))
                self.end_headers()
                self.wfile.write(d)

            def do_GET(self):
                self.reply(200, me.jwks)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/token":
                    f = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
                    head, claims, sig, data = lti.jwt_parts(f["client_assertion"])
                    ok = lti.rs256_verify(me.tool_keys.jwk(), sig, data) and claims["aud"] == me.url + "/token" and claims["iss"] == CID and f["scope"] == SCOPE_SCORE
                    if not ok:
                        return self.reply(401, {"error": "invalid_client"})
                    me.tokens += 1
                    return self.reply(200, {"access_token": "tok1", "expires_in": 600})
                if self.path.startswith("/lineitem/1/scores"):
                    if self.headers.get("Authorization") != "Bearer tok1" or self.headers.get("Content-Type") != "application/vnd.ims.lti.v1.score+json":
                        return self.reply(401, {})
                    if me.fail_scores:
                        return self.reply(500, {})
                    me.scores.append(json.loads(body))
                    return self.reply(200, {})
                if self.path == "/xapi/statements":
                    if self.headers.get("Authorization") != "Basic " + base64.b64encode(b"lrs:secret").decode():
                        return self.reply(401, {})
                    me.statements.append(json.loads(body))
                    return self.reply(200, [])
                self.reply(404, {})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def id_token(self, nonce, key=None, **o):
        now = int(time.time())
        c = {
            "iss": self.url, "aud": CID, "sub": "u-1", "iat": now, "exp": now + 300, "nonce": nonce, "name": "Awa Diop", "email": "awa@univ.sn",
            CLAIM + "message_type": lti.MSG_LAUNCH, CLAIM + "version": "1.3.0", CLAIM + "deployment_id": DEP,
            CLAIM + "roles": ["http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"],
            CLAIM + "context": {"id": "c1", "title": "Physique L2"}, CLAIM + "resource_link": {"id": "r1"},
            AGS: {"scope": [SCOPE_SCORE], "lineitem": self.url + "/lineitem/1?x=1"},
        }
        c.update(o)
        return (key or self.keys).sign({k: v for k, v in c.items() if v is not None})


INSTR = ["http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"]


class LtiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cfg = lti.Config(public_url="http://tool.test", key_file=os.path.join(self.tmp.name, "tool.pem"), allow_http=True)
        self.store = gateway.Store(":memory:", cfg)
        self.L = self.store.lti
        self.plat = FakePlatform(self.L.keys, self.tmp.name)
        self.L.add_platform(self.plat.url, CID, DEP, self.plat.url + "/auth", self.plat.url + "/token", self.plat.url + "/jwks")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.make_handler(self.store))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        for s in (self.srv, self.plat.srv):
            s.shutdown()
            s.server_close()
        self.tmp.cleanup()

    # -- aides
    def req(self, method, path, form=None, cookie=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        h, data = {}, None
        if form is not None:
            data, h["Content-Type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
        if body is not None:
            data, h["Content-Type"] = json.dumps(body), "application/json"
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, data, h)
        r = c.getresponse()
        raw = r.read().decode()
        sc = r.getheader("Set-Cookie")
        c.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, raw, (sc.split(";")[0] if sc else None)

    def login(self):
        st, h, _, _ = self.req("GET", "/lti/login?" + urllib.parse.urlencode({"iss": self.plat.url, "login_hint": "h1", "client_id": CID, "lti_message_hint": "m", "target_link_uri": "http://tool.test/lti/launch"}))
        self.assertEqual(st, 302)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(h["location"]).query).items()}
        return q

    def launch(self, key=None, **o):
        q = self.login()
        tok = self.plat.id_token(o.pop("nonce", q["nonce"]), key, **o)
        return self.req("POST", "/lti/launch", {"id_token": tok, "state": q["state"]})

    def api(self, cookie, method, path, body=None):
        st, _, raw, _ = self.req(method, path, body=body, cookie=cookie)
        return st, json.loads(raw or "{}")

    def teacher(self):
        st, h, raw, ck = self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1", "name": "Pr Fall"})
        self.assertEqual(st, 200, raw)
        return ck, raw

    def devoir(self, ck):
        cid = self.store.db.execute("select id from classes").fetchone()[0]
        st, b = self.api(ck, "POST", f"/api/classes/{cid}/assignments", {"title": "RC", "equipment": "oscilloscope", "mode": "libre", "rubric": [{"label": "A", "points": 10}, {"label": "B", "points": 10}]})
        self.assertEqual(st, 201, b)
        return cid, b["assignment"]["id"]

    # -- connexion
    def test_login_redirige_vers_la_plateforme(self):
        q = self.login()
        self.assertEqual(q["client_id"], CID)
        self.assertEqual(q["redirect_uri"], "http://tool.test/lti/launch")
        self.assertEqual((q["response_type"], q["response_mode"], q["scope"], q["login_hint"]), ("id_token", "form_post", "openid", "h1"))
        self.assertTrue(len(q["state"]) > 20 and len(q["nonce"]) > 20)

    def test_login_plateforme_inconnue(self):
        st, *_ = self.req("GET", "/lti/login?iss=https%3A%2F%2Fautre.example&login_hint=x")
        self.assertEqual(st, 400)

    def test_cle_publique_et_configuration(self):
        st, _, raw, _ = self.req("GET", "/lti/jwks.json")
        k = json.loads(raw)["keys"][0]
        self.assertEqual((st, k["kty"], k["alg"]), (200, "RSA", "RS256"))
        self.assertNotIn("d", k)  # jamais la partie privée
        cfg = json.loads(self.req("GET", "/lti/config.json")[2])
        self.assertEqual(cfg["oidc_initiation_url"], "http://tool.test/lti/login")
        self.assertEqual(os.stat(os.path.join(self.tmp.name, "tool.pem")).st_mode & 0o777, 0o600)

    # -- sécurité du lancement
    def test_refus_du_lancement(self):
        other = lti.Keys(os.path.join(self.tmp.name, "autre.pem"))
        now = int(time.time())
        cas = {
            "signé par une autre clé": dict(key=other),
            "mauvais nonce": dict(nonce="x"),
            "expiré": dict(exp=now - 3600, iat=now - 4000),
            "mauvais destinataire": dict(aud="autre-client"),
            "mauvais émetteur": dict(iss="http://evil.test"),
            "mauvais déploiement": {CLAIM + "deployment_id": "dep-9"},
            "mauvaise version": {CLAIM + "version": "1.1"},
            "sans sujet": dict(sub=None),
            "rôle inconnu": {CLAIM + "roles": ["http://purl.imsglobal.org/vocab/lis/v2/membership#Mentor"]},
            "message inconnu": {CLAIM + "message_type": "LtiSomething"},
        }
        for nom, o in cas.items():
            st, _, raw, ck = self.launch(**o)
            self.assertEqual(st, 400 if nom != "rôle inconnu" else 403, nom)
            self.assertIsNone(ck, nom)
        self.assertEqual(self.store.db.execute("select count(*) from users").fetchone()[0], 0)

    def test_alg_none_et_jeton_trafique(self):
        q = self.login()
        head = lti.b64u(json.dumps({"alg": "none"}).encode())
        body = lti.b64u(json.dumps({"iss": self.plat.url, "aud": CID, "sub": "x"}).encode())
        st, *_ = self.req("POST", "/lti/launch", {"id_token": f"{head}.{body}.", "state": q["state"]})
        self.assertEqual(st, 400)
        st, *_ = self.req("POST", "/lti/launch", {"id_token": "abc", "state": "inconnu"})
        self.assertEqual(st, 400)

    def test_etat_a_usage_unique(self):
        q = self.login()
        tok = self.plat.id_token(q["nonce"], **{CLAIM + "roles": INSTR})
        self.assertEqual(self.req("POST", "/lti/launch", {"id_token": tok, "state": q["state"]})[0], 200)
        self.assertEqual(self.req("POST", "/lti/launch", {"id_token": tok, "state": q["state"]})[0], 400)

    def test_etat_expire(self):
        q = self.login()
        self.store.db.execute("update lti_states set created=created-3600")
        tok = self.plat.id_token(q["nonce"], **{CLAIM + "roles": INSTR})
        self.assertEqual(self.req("POST", "/lti/launch", {"id_token": tok, "state": q["state"]})[0], 400)

    def test_rotation_des_cles_de_la_plateforme(self):
        self.plat.keys = lti.Keys(os.path.join(self.tmp.name, "p2.pem"))
        self.L._jwks.clear()
        st, *_ = self.launch(**{CLAIM + "roles": INSTR})  # première lecture : nouvelle clé absente du cache
        self.assertEqual(st, 400)  # le jwks publié est encore l'ancien
        self.plat.jwks = {"keys": [self.plat.keys.jwk()]}
        self.L._jwks[self.plat.url + "/jwks"] = (time.time() - 100, self.L._jwks[self.plat.url + "/jwks"][1])
        self.assertEqual(self.launch(**{CLAIM + "roles": INSTR})[0], 200)  # clé inconnue → relecture

    # -- comptes et classes
    def test_enseignant_cree_la_classe_et_un_compte_sans_mot_de_passe(self):
        ck, raw = self.teacher()
        self.assertIn("Choisir un devoir", raw)
        self.assertIn("ultralab_session=", ck)
        u = self.store.db.execute("select email,name,pw from users").fetchone()
        self.assertTrue(u[0].endswith("@lti.invalid"))
        self.assertNotIn("univ.sn", u[0])  # l'e-mail du LMS n'est jamais repris : pas de rattachement à un compte existant
        self.assertEqual(u[1], "Pr Fall")
        st, b = self.api(ck, "GET", "/api/classes")
        self.assertEqual([(c["name"], c["role"]) for c in b["classes"]], [("Physique L2", "teacher")])
        # connexion par mot de passe impossible
        c = self.req("POST", "/api/auth/login", body={"email": u[0], "password": "lti$sans-mot-de-passe"})
        self.assertEqual(c[0], 401)

    def test_pas_de_prise_de_compte_par_email(self):
        self.req("POST", "/api/auth/register", body={"email": "awa@univ.sn", "password": "motdepasse1", "name": "Vraie Awa"})
        self.launch(**{CLAIM + "roles": INSTR, "email": "awa@univ.sn"})
        rows = self.store.db.execute("select email from users order by id").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(self.store.db.execute("select count(*) from classes c join users u on u.id=c.owner_id where u.email='awa@univ.sn'").fetchone()[0], 0)

    def test_etudiant_avant_activation(self):
        st, _, raw, ck = self.launch()
        self.assertEqual(st, 409)
        self.assertIsNone(ck)

    def test_second_enseignant_refuse(self):
        self.teacher()
        st, *_ = self.launch(**{CLAIM + "roles": INSTR, "sub": "t-2"})
        self.assertEqual(st, 403)

    def test_meme_personne_meme_compte(self):
        self.teacher()
        self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1"})
        self.assertEqual(self.store.db.execute("select count(*) from users").fetchone()[0], 1)

    # -- liens, devoirs, notes
    def test_choix_du_devoir_puis_etudiant(self):
        ck, raw = self.teacher()
        cid, aid = self.devoir(ck)
        st, h, raw, ck = self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1"})
        token = re.search(r'name="token" value="([^"]+)"', raw).group(1)
        self.assertIn("RC", raw)
        st, h, _, ck2 = self.req("POST", "/lti/select", {"token": token, "assignment": str(aid)})
        self.assertEqual((st, h["location"]), (303, f"/classes#/classe/{cid}"))
        self.assertEqual(self.req("POST", "/lti/select", {"token": token, "assignment": str(aid)})[0], 400)  # usage unique
        st, h, _, ck3 = self.launch(sub="s-1", name="Ada")
        self.assertEqual((st, h["location"]), (303, f"/lab?devoir={aid}"))
        self.assertEqual(self.api(ck3, "GET", "/api/classes")[1]["classes"][0]["role"], "student")

    def test_choix_dun_devoir_dune_autre_classe_refuse(self):
        ck, _ = self.teacher()
        self.devoir(ck)
        st, _, raw, _ = self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1"})
        token = re.search(r'name="token" value="([^"]+)"', raw).group(1)
        self.assertEqual(self.req("POST", "/lti/select", {"token": token, "assignment": "9999"})[0], 400)

    def test_parametre_personnalise_assignment(self):
        ck, _ = self.teacher()
        cid, aid = self.devoir(ck)
        st, h, *_ = self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1", CLAIM + "custom": {"assignment": str(aid)}})
        self.assertEqual(st, 303)
        st, h, *_ = self.launch(sub="s-1")  # le lien est mémorisé : plus besoin du paramètre
        self.assertEqual(h["location"], f"/lab?devoir={aid}")
        # un devoir d'une autre classe n'est jamais accepté
        self.store.db.execute("delete from lti_resources")
        self.assertEqual(self.launch(sub="s-1", **{CLAIM + "custom": {"assignment": "9999"}})[0], 409)

    def test_etudiant_sans_devoir_choisi(self):
        self.teacher()
        st, _, raw, _ = self.launch(sub="s-1")
        self.assertEqual(st, 409)
        self.assertIn("pas encore choisi", raw)

    def mapped(self):
        ck, _ = self.teacher()
        cid, aid = self.devoir(ck)
        self.launch(**{CLAIM + "roles": INSTR, "sub": "t-1", CLAIM + "custom": {"assignment": str(aid)}})
        _, _, _, sck = self.launch(sub="s-1", name="Ada")
        return ck, sck, cid, aid

    def test_retour_de_notes_vers_le_lms(self):
        ck, sck, cid, aid = self.mapped()
        self.assertEqual(self.api(sck, "POST", f"/api/assignments/{aid}/start", {})[0], 200)
        st, b = self.api(sck, "PUT", f"/api/assignments/{aid}/submission", {"submit": True, "answer": "ok"})
        self.assertEqual(st, 200)
        sid = b["submission"]["id"]
        self.assertEqual(self.L.process_outbox(), 1)
        self.assertEqual(self.plat.scores[0]["userId"], "s-1")
        self.assertEqual((self.plat.scores[0]["activityProgress"], self.plat.scores[0]["gradingProgress"]), ("Submitted", "PendingManual"))
        self.assertNotIn("scoreGiven", self.plat.scores[0])
        self.api(ck, "PUT", f"/api/submissions/{sid}/grade", {"scores": [7, 5.5], "comment": "Bien"})
        self.assertEqual(self.L.process_outbox(), 1)
        s = self.plat.scores[1]
        self.assertEqual((s["scoreGiven"], s["scoreMaximum"], s["activityProgress"], s["gradingProgress"], s["comment"]), (12.5, 20, "Completed", "FullyGraded", "Bien"))
        self.assertEqual(self.plat.tokens, 1)  # jeton d'accès réutilisé
        self.assertEqual(self.L.process_outbox(), 0)

    def test_note_refusee_puis_reprise(self):
        ck, sck, cid, aid = self.mapped()
        self.api(sck, "POST", f"/api/assignments/{aid}/start", {})
        sid = self.api(sck, "PUT", f"/api/assignments/{aid}/submission", {"submit": True})[1]["submission"]["id"]
        self.L.process_outbox()
        self.plat.fail_scores = True
        st, b = self.api(ck, "PUT", f"/api/submissions/{sid}/grade", {"scores": [10, 10]})
        self.assertEqual(st, 200)  # la notation n'est jamais bloquée par le LMS
        self.assertEqual(self.L.process_outbox(), 0)
        row = self.store.db.execute("select attempts,done,error from outbox where done=0").fetchone()
        self.assertEqual((row[0], row[1]), (1, 0))
        self.assertIn("500", row[2])
        self.assertEqual(self.L.process_outbox(), 0)  # trop tôt pour réessayer
        self.plat.fail_scores = False
        self.assertEqual(self.L.process_outbox(now=time.time() + 120), 1)
        self.assertEqual(self.plat.scores[-1]["scoreGiven"], 20)

    def test_abandon_apres_plusieurs_echecs(self):
        self.L.enqueue("lti-score", {"platform": 1, "lineitem": self.plat.url + "/lineitem/9", "score": {}})
        for i in range(lti.MAX_ATTEMPTS):
            self.L.process_outbox(now=time.time() + 10**5 * (i + 1))
        self.assertEqual(self.store.db.execute("select done,attempts from outbox").fetchone(), (2, lti.MAX_ATTEMPTS))

    def test_pas_de_note_sans_lien_lms(self):
        ck, _ = self.teacher()
        cid, aid = self.devoir(ck)
        st, _, _, other = self.req("POST", "/api/auth/register", body={"email": "e@exemple.invalid", "password": "motdepasse1", "name": "E"})[0:4]
        code = self.api(ck, "GET", "/api/classes")[1]["classes"][0]["code"]
        self.api(other, "POST", "/api/classes/join", {"code": code})
        self.api(other, "POST", f"/api/assignments/{aid}/start", {})
        self.api(other, "PUT", f"/api/assignments/{aid}/submission", {"submit": True})
        self.assertEqual(self.store.db.execute("select count(*) from outbox").fetchone()[0], 0)

    # -- Deep Linking
    def test_deep_linking(self):
        ck, _ = self.teacher()
        cid, aid = self.devoir(ck)
        ret = self.plat.url + "/dl-return"
        st, _, raw, _ = self.launch(**{
            CLAIM + "roles": INSTR, "sub": "t-1", CLAIM + "message_type": lti.MSG_DL,
            DL: {"deep_link_return_url": ret, "accept_types": ["ltiResourceLink"], "data": "etat-42"},
        })
        self.assertEqual(st, 200)
        token = re.search(r'name="token" value="([^"]+)"', raw).group(1)
        st, h, raw, _ = self.req("POST", "/lti/select", {"token": token, "assignment": str(aid)})
        self.assertEqual(st, 200)
        self.assertIn(f'action="{ret}"', raw)
        self.assertIn("script-src 'nonce-", h["content-security-policy"])
        jwt = re.search(r'name="JWT" value="([^"]+)"', raw).group(1)
        head, c, sig, data = lti.jwt_parts(jwt)
        self.assertTrue(lti.rs256_verify(self.L.keys.jwk(), sig, data))
        self.assertEqual((c["iss"], c["aud"], c[CLAIM + "message_type"], c[CLAIM + "deployment_id"]), (CID, self.plat.url, "LtiDeepLinkingResponse", DEP))
        self.assertEqual(c["https://purl.imsglobal.org/spec/lti-dl/claim/data"], "etat-42")
        item = c["https://purl.imsglobal.org/spec/lti-dl/claim/content_items"][0]
        self.assertEqual((item["custom"], item["url"], item["lineItem"]["scoreMaximum"]), ({"assignment": str(aid)}, "http://tool.test/lti/launch", 20))

    def test_deep_linking_refuse_aux_etudiants(self):
        self.teacher()
        st, *_ = self.launch(**{CLAIM + "message_type": lti.MSG_DL, DL: {"deep_link_return_url": self.plat.url + "/r"}})
        self.assertEqual(st, 403)

    # -- xAPI
    def test_export_xapi(self):
        ck, sck, cid, aid = self.mapped()
        self.api(sck, "POST", f"/api/assignments/{aid}/start", {})
        sid = self.api(sck, "PUT", f"/api/assignments/{aid}/submission", {"submit": True, "helpUsed": 2})[1]["submission"]["id"]
        self.api(ck, "PUT", f"/api/submissions/{sid}/grade", {"scores": [8, 6], "comment": "ok"})
        st, b = self.api(ck, "GET", f"/api/assignments/{aid}/xapi.json")
        self.assertEqual(st, 200)
        S = b["statements"]
        self.assertEqual([x["verb"]["id"].rsplit("/", 1)[1] for x in S], ["attempted", "completed", "scored"])
        self.assertEqual(S[2]["result"]["score"], {"raw": 14, "min": 0, "max": 20, "scaled": 0.7})
        txt = json.dumps(S)
        self.assertNotIn("success", txt)
        self.assertNotIn("@", txt)  # aucun e-mail
        self.assertNotIn("Ada", txt)  # pas de nom par défaut
        self.assertEqual(len({x["id"] for x in S}), 3)
        self.assertNotIn("context", S[0])
        self.assertEqual(S[1]["context"]["extensions"]["http://tool.test/ext/helpUsed"], 2)
        self.assertEqual(self.api(ck, "GET", f"/api/assignments/{aid}/xapi.json")[1]["statements"][0]["id"], S[0]["id"])  # identifiants stables
        # un étudiant n'y a pas accès
        self.assertEqual(self.api(sck, "GET", f"/api/assignments/{aid}/xapi.json")[0], 404)
        self.assertEqual(self.req("GET", f"/api/assignments/{aid}/xapi.json")[0], 401)

    def test_envoi_xapi_vers_un_lrs(self):
        self.L.cfg.xapi_endpoint = self.plat.url + "/xapi"
        self.L.cfg.xapi_user, self.L.cfg.xapi_pass = "lrs", "secret"
        ck, sck, cid, aid = self.mapped()
        self.api(sck, "POST", f"/api/assignments/{aid}/start", {})
        self.api(sck, "PUT", f"/api/assignments/{aid}/submission", {"submit": True})
        self.L.process_outbox()
        self.assertEqual([s["verb"]["id"].rsplit("/", 1)[1] for s in self.plat.statements], ["attempted", "completed"])
        self.assertEqual(self.plat.scores[0]["activityProgress"], "Submitted")

    def test_xapi_non_envoye_sans_configuration(self):
        ck, sck, cid, aid = self.mapped()
        self.api(sck, "POST", f"/api/assignments/{aid}/start", {})
        self.assertEqual(self.store.db.execute("select count(*) from outbox where kind='xapi'").fetchone()[0], 0)

    # -- divers
    def test_url_http_refusee_en_production(self):
        cfg = lti.Config(public_url="https://x", key_file=os.path.join(self.tmp.name, "k2.pem"))
        L = gateway.Store(":memory:", cfg).lti
        with self.assertRaises(lti.LtiError):
            L.add_platform("https://a", "c", "d", "http://a/auth", "https://a/t", "https://a/j")

    def test_ecouteur_en_panne_ne_bloque_pas_le_rendu(self):
        ck, sck, cid, aid = self.mapped()
        self.store.classes.listeners.append(lambda *a: 1 / 0)
        self.assertEqual(self.api(sck, "POST", f"/api/assignments/{aid}/start", {})[0], 200)


if __name__ == "__main__":
    unittest.main()
