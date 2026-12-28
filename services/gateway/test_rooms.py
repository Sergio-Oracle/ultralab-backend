import http.client
import json
import socket
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

import gateway
import rooms
from test_gateway import Client


class Stream:
    """Lecteur d'un flux d'événements (SSE) : met les événements de côté pour les tests."""

    def __init__(self, port, cookie, cid):
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        self.conn.request("GET", f"/api/rooms/{cid}/events", headers={"Cookie": cookie})
        self.res = self.conn.getresponse()
        self.status = self.res.status
        self.events = []
        self.cv = threading.Condition()
        if self.status == 200:
            threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        try:
            while True:
                line = self.res.fp.readline()
                if not line:
                    break
                if line.startswith(b"data: "):
                    with self.cv:
                        self.events.append(json.loads(line[6:]))
                        self.cv.notify_all()
        except Exception:
            pass

    def wait(self, kind, timeout=3, **match):
        end = time.time() + timeout
        with self.cv:
            while True:
                for e in self.events:
                    if e["type"] == kind and all(e.get(k) == v for k, v in match.items()):
                        return e
                left = end - time.time()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def count(self, kind):
        with self.cv:
            return sum(1 for e in self.events if e["type"] == kind)

    def close(self):
        try:
            self.res.fp.raw._sock.shutdown(socket.SHUT_RDWR)  # le lecteur du flux garde le socket ouvert : on le coupe vraiment
            self.conn.close()
        except Exception:
            pass


class RoomsTest(unittest.TestCase):
    def setUp(self):
        self.store = gateway.Store(":memory:")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.make_handler(self.store))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        self.streams = []
        self.t = self.login("prof@exemple.sn", "Prof")
        self.a = self.login("ada@exemple.sn", "Ada")
        self.b = self.login("bob@exemple.sn", "Bob")
        self.o = self.login("autre@exemple.sn", "Autre")
        self.cid = self.t.call("POST", "/api/classes", {"name": "L2"})[1]["class"]["id"]
        code = self.t.call("GET", "/api/classes")[1]["classes"][0]["code"]
        self.a.call("POST", "/api/classes/join", {"code": code})
        self.b.call("POST", "/api/classes/join", {"code": code})
        self.uid = {n: self.store.db.execute("select id from users where email=?", (e,)).fetchone()[0] for n, e in (("ada", "ada@exemple.sn"), ("bob", "bob@exemple.sn"))}

    def tearDown(self):
        for s in self.streams:
            s.close()
        self.srv.shutdown()

    def login(self, email, name):
        c = Client(self.port)
        c.call("POST", "/api/auth/register", {"email": email, "password": "motdepasse1", "name": name})
        return c

    def open(self, who):
        s = Stream(self.port, who.cookie, self.cid)
        self.streams.append(s)
        return s

    def state(self, who, key="oscilloscope", params=None, readout=None):
        time.sleep(0.25)  # respecte l'intervalle minimal entre deux mises à jour
        return who.call("POST", f"/api/rooms/{self.cid}/state", {"key": key, "params": params or {"f": 3}, "readout": readout or [{"label": "Vpp", "value": "4 V"}]})

    def test_acces_reserve_aux_membres(self):
        self.assertEqual(Stream(self.port, self.o.cookie, self.cid).status, 404)
        self.assertEqual(Client(self.port).call("GET", f"/api/rooms/{self.cid}/events")[0], 401)
        self.assertEqual(self.o.call("POST", f"/api/rooms/{self.cid}/state", {"key": "x", "params": {}})[0], 404)

    def test_enseignant_voit_arrivee_etat_et_depart(self):
        t = self.open(self.t)
        self.assertEqual(t.wait("hello")["role"], "teacher")
        a = self.open(self.a)
        self.assertEqual(a.wait("hello")["role"], "student")
        self.assertIsNotNone(t.wait("join", name="Ada"))
        self.assertEqual(self.state(self.a, params={"f": 5})[0], 200)
        e = t.wait("state")
        self.assertEqual((e["name"], e["key"], e["params"], e["readout"][0]["value"]), ("Ada", "oscilloscope", {"f": 5}, "4 V"))
        a.close()
        self.assertIsNotNone(t.wait("leave", name="Ada"))

    def test_l_etudiant_ne_voit_pas_les_autres(self):
        a, b = self.open(self.a), self.open(self.b)
        a.wait("hello"), b.wait("hello")
        self.state(self.a)
        time.sleep(0.3)
        self.assertEqual(b.count("state"), 0)
        self.assertEqual(b.count("join"), 0)

    def test_enseignant_arrive_apres_recoit_les_presents(self):
        a = self.open(self.a)
        a.wait("hello")
        self.state(self.a, params={"f": 7})
        t = self.open(self.t)
        h = t.wait("hello")
        users = {u["name"]: u for u in h["users"]}
        self.assertEqual(users["Ada"]["params"], {"f": 7})
        self.assertEqual(self.t.call("POST", f"/api/rooms/{self.cid}/state", {"key": "x", "params": {}})[0], 403)

    def test_depannage_set_arrive_au_seul_etudiant_vise(self):
        t, a, b = self.open(self.t), self.open(self.a), self.open(self.b)
        for s in (t, a, b):
            s.wait("hello")
        r = self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "set", "to": self.uid["ada"], "key": "oscilloscope", "params": {"f": 9}})
        self.assertEqual(r[0], 200)
        self.assertEqual(a.wait("set")["params"], {"f": 9})
        time.sleep(0.3)
        self.assertEqual(b.count("set"), 0)
        # un étudiant ne peut pas régler l'instrument d'un autre
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/send", {"type": "set", "to": self.uid["bob"], "key": "x", "params": {"f": 1}})[0], 403)

    def test_projection_pour_toute_la_classe_et_retardataires(self):
        a = self.open(self.a)
        a.wait("hello")
        self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "project", "key": "gbf", "params": {"vpp": 4}})
        self.assertEqual(a.wait("project")["key"], "gbf")
        late = self.open(self.b)
        self.assertEqual(late.wait("hello")["projection"], {"key": "gbf", "params": {"vpp": 4}})
        self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "project_stop"})
        self.assertIsNotNone(a.wait("project_stop"))
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/send", {"type": "project", "key": "gbf", "params": {}})[0], 403)

    def test_main_levee(self):
        t, a = self.open(self.t), self.open(self.a)
        t.wait("hello"), a.wait("hello")
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/send", {"type": "hand", "up": True})[0], 200)
        self.assertTrue(t.wait("hand", name="Ada")["up"])
        self.assertEqual(self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "hand"})[0], 403)

    def test_validation_et_limites(self):
        self.open(self.a).wait("hello")
        time.sleep(0.25)
        bad = [{"key": "x", "params": {"f": "texte"}}, {"key": "x", "params": {"f": True}}, {"key": "x", "params": {str(i): i for i in range(41)}}, {"key": "x", "params": {}, "readout": [1] * 9}]
        for b in bad:
            time.sleep(0.25)
            self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/state", b)[0], 400, b)
        time.sleep(0.25)
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/state", {"key": "x", "params": {}})[0], 200)
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/state", {"key": "x", "params": {}})[0], 429)  # trop vite
        self.assertEqual(self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "set", "to": "ada", "key": "x", "params": {}})[0], 400)
        self.assertEqual(self.t.call("POST", f"/api/rooms/{self.cid}/send", {"type": "inconnu"})[0], 400)

    def test_etat_sans_connexion_refuse_et_connexions_limitees(self):
        time.sleep(0.25)
        self.assertEqual(self.a.call("POST", f"/api/rooms/{self.cid}/state", {"key": "x", "params": {}})[0], 409)
        for _ in range(rooms.MAX_CONN_PER_USER):
            self.assertEqual(self.open(self.a).status, 200)
        self.assertEqual(self.open(self.a).status, 429)


if __name__ == "__main__":
    unittest.main()
