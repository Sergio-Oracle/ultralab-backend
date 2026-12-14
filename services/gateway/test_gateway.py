import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import gateway


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = None

    def call(self, method, path, body=None, ctype="application/json"):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", ctype)
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        try:
            r = urllib.request.urlopen(req)
        except urllib.error.HTTPError as e:
            r = e
        sc = r.headers.get("Set-Cookie")
        if sc:
            self.cookie = sc.split(";")[0] if not sc.startswith(f"{gateway.COOKIE}=;") else None
        return r.status, json.loads(r.read() or b"{}"), sc


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.store = gateway.Store(":memory:")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.make_handler(self.store))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.c = Client(self.srv.server_address[1])

    def tearDown(self):
        self.srv.shutdown()

    def test_register_me_logout(self):
        st, body, sc = self.c.call("POST", "/api/auth/register", {"email": "Ada@Exemple.sn", "password": "motdepasse1", "name": "Ada"})
        self.assertEqual(st, 201)
        self.assertEqual(body["user"]["email"], "ada@exemple.sn")
        self.assertIn("HttpOnly", sc)
        self.assertIn("Secure", sc)
        self.assertIn("SameSite=Lax", sc)
        self.assertEqual(self.c.call("GET", "/api/auth/me")[0], 200)
        self.c.call("POST", "/api/auth/logout", {})
        self.assertEqual(self.c.call("GET", "/api/auth/me")[0], 401)

    def test_password_not_stored_in_clear_and_token_hashed(self):
        self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "motdepasse1"})
        pw = self.store.db.execute("select pw from users").fetchone()[0]
        self.assertNotIn("motdepasse1", pw)
        self.assertTrue(pw.startswith("scrypt$"))
        tok = self.c.cookie.split("=", 1)[1]
        self.assertIsNone(self.store.db.execute("select 1 from sessions where token_hash=?", (tok,)).fetchone())

    def test_validation(self):
        self.assertEqual(self.c.call("POST", "/api/auth/register", {"email": "pas-un-mail", "password": "motdepasse1"})[0], 400)
        self.assertEqual(self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "court"})[0], 400)
        self.assertEqual(self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "motdepasse1"}, ctype="text/plain")[0], 400)

    def test_duplicate_and_login(self):
        self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "motdepasse1"})
        other = Client(self.srv.server_address[1])
        self.assertEqual(other.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "autrechose1"})[0], 409)
        self.assertEqual(other.call("POST", "/api/auth/login", {"email": "a@b.sn", "password": "mauvais"})[0], 401)
        self.assertEqual(other.call("POST", "/api/auth/login", {"email": "inconnu@b.sn", "password": "mauvais"})[0], 401)
        self.assertEqual(other.call("POST", "/api/auth/login", {"email": "a@b.sn", "password": "motdepasse1"})[0], 200)
        self.assertEqual(other.call("GET", "/api/auth/me")[0], 200)

    def test_brute_force_is_throttled(self):
        self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "motdepasse1"})
        o = Client(self.srv.server_address[1])
        codes = [o.call("POST", "/api/auth/login", {"email": "a@b.sn", "password": f"faux{i}"})[0] for i in range(gateway.MAX_FAILURES)]
        self.assertEqual(set(codes), {401})
        self.assertEqual(o.call("POST", "/api/auth/login", {"email": "a@b.sn", "password": "motdepasse1"})[0], 429)

    def test_expired_session_refused(self):
        self.c.call("POST", "/api/auth/register", {"email": "a@b.sn", "password": "motdepasse1"})
        self.store.db.execute("update sessions set expires=1")
        self.assertEqual(self.c.call("GET", "/api/auth/me")[0], 401)


if __name__ == "__main__":
    unittest.main()
