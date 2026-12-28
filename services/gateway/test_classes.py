import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import gateway
from test_gateway import Client


class Api(Client):
    def raw(self, method, path):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method)
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        r = urllib.request.urlopen(req)
        return r.status, r.headers.get("Content-Type"), r.read().decode()


class ClassesTest(unittest.TestCase):
    def setUp(self):
        self.store = gateway.Store(":memory:")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), gateway.make_handler(self.store))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        self.t = self.login("prof@exemple.sn", "Prof")
        self.s = self.login("ada@exemple.sn", "Ada")
        self.o = self.login("autre@exemple.sn", "Autre")
        st, b, _ = self.t.call("POST", "/api/classes", {"name": "L2 Physique"})
        self.cid, self.code = b["class"]["id"], b["class"]["code"]

    def tearDown(self):
        self.srv.shutdown()

    def login(self, email, name):
        c = Api(self.port)
        c.call("POST", "/api/auth/register", {"email": email, "password": "motdepasse1", "name": name})
        return c

    def devoir(self, **o):
        body = {"title": "RC", "equipment": "oscilloscope", "mode": "libre", "rubric": [{"label": "Mesures", "points": 10}, {"label": "Analyse", "points": 10}], **o}
        st, b, _ = self.t.call("POST", f"/api/classes/{self.cid}/assignments", body)
        self.assertEqual(st, 201, b)
        return b["assignment"]["id"]

    def test_acces_sans_connexion(self):
        self.assertEqual(Api(self.port).call("GET", "/api/classes")[0], 401)

    def test_creation_et_code(self):
        self.assertEqual(len(self.code), 6)
        self.assertEqual(self.t.call("GET", "/api/classes")[1]["classes"][0]["code"], self.code)
        st, b, _ = self.s.call("POST", "/api/classes/join", {"code": self.code.lower()})
        self.assertEqual(st, 200)
        mine = self.s.call("GET", "/api/classes")[1]["classes"][0]
        self.assertEqual((mine["role"], mine["code"]), ("student", None))  # l'étudiant ne voit pas le code
        self.assertEqual(self.s.call("POST", "/api/classes/join", {"code": "ZZZZZZ"})[0], 404)
        self.assertEqual(self.t.call("GET", "/api/classes")[1]["classes"][0]["students"], 1)

    def test_classe_privee(self):
        self.assertEqual(self.o.call("GET", f"/api/classes/{self.cid}")[0], 404)
        self.assertEqual(self.o.call("POST", f"/api/classes/{self.cid}/assignments", {"title": "x", "equipment": "gbf"})[0], 404)
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        self.assertEqual(self.s.call("POST", f"/api/classes/{self.cid}/assignments", {"title": "x", "equipment": "gbf"})[0], 404)
        self.assertEqual(self.s.call("POST", f"/api/classes/{self.cid}/code")[0], 404)

    def test_devoir_validation(self):
        for bad in ({"title": ""}, {"mode": "triche"}, {"durationMin": 0}, {"helpPenalty": -1}, {"rubric": [{"label": "", "points": 1}]}, {"rubric": [{"label": "a", "points": 1000}]}):
            body = {"title": "t", "equipment": "gbf", **bad}
            self.assertEqual(self.t.call("POST", f"/api/classes/{self.cid}/assignments", body)[0], 400, bad)

    def test_aucune_penalite_par_defaut(self):
        aid = self.devoir()
        a = self.t.call("GET", f"/api/assignments/{aid}")[1]["assignment"]
        self.assertEqual(a["helpPenalty"], 0)

    def test_brouillon_invisible_aux_etudiants(self):
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir(published=False)
        self.assertEqual(self.s.call("GET", f"/api/classes/{self.cid}")[1]["assignments"], [])
        self.assertEqual(self.s.call("GET", f"/api/assignments/{aid}")[0], 404)
        self.assertEqual(self.s.call("POST", f"/api/assignments/{aid}/start", {})[0], 404)
        self.t.call("PATCH", f"/api/assignments/{aid}", {"published": True})
        self.assertEqual(len(self.s.call("GET", f"/api/classes/{self.cid}")[1]["assignments"]), 1)

    def test_parcours_complet_et_note(self):
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir(helpPenalty=1.5, steps=[{"text": "Règle 1 kHz", "hint": "bouton f", "set": {"param": "f", "value": 3}, "when": {"param": "f", "min": 3, "max": 3}}])
        st, b, _ = self.s.call("POST", f"/api/assignments/{aid}/start", {})
        self.assertEqual(st, 200)
        self.assertEqual(b["submission"]["status"], "en cours")
        nb = [{"t": 1, "equipment": "Oscilloscope", "readings": [{"label": "Vpp", "value": "4 V"}]}]
        st, b, _ = self.s.call("PUT", f"/api/assignments/{aid}/submission", {"notebook": nb, "log": [{"t": 1, "p": "f", "v": 3}], "answer": "Le gain vaut 0,7", "helpUsed": 2})
        self.assertEqual(st, 200)
        st, b, _ = self.s.call("PUT", f"/api/assignments/{aid}/submission", {"submit": True})
        self.assertEqual((st, b["submission"]["status"]), (200, "rendu"))
        self.assertEqual(self.s.call("PUT", f"/api/assignments/{aid}/submission", {"answer": "modif"})[0], 409)  # plus modifiable
        lst = self.t.call("GET", f"/api/assignments/{aid}/submissions")[1]["students"]
        self.assertEqual((lst[0]["name"], lst[0]["status"], lst[0]["helpUsed"]), ("Ada", "rendu", 2))
        sid = lst[0]["submissionId"]
        full = self.t.call("GET", f"/api/submissions/{sid}")[1]
        self.assertEqual(full["submission"]["answer"], "Le gain vaut 0,7")
        self.assertEqual(self.o.call("GET", f"/api/submissions/{sid}")[0], 404)
        st, g, _ = self.t.call("PUT", f"/api/submissions/{sid}/grade", {"scores": [8, 7], "comment": "Bien"})
        self.assertEqual((st, g["grade"], g["penalty"], g["max"]), (200, 12.0, 3.0, 20))  # 15 − 2 aides × 1,5
        self.assertEqual(self.s.call("GET", f"/api/submissions/{sid}")[1]["submission"]["grade"], 12.0)
        self.assertEqual(self.s.call("PUT", f"/api/submissions/{sid}/grade", {"scores": [10, 10]})[0], 404)
        self.assertEqual(self.t.call("PUT", f"/api/submissions/{sid}/grade", {"scores": [11, 0]})[0], 400)  # au-delà du barème
        self.assertEqual(self.t.call("PUT", f"/api/submissions/{sid}/grade", {"scores": [1]})[0], 400)
        st, ctype, text = self.t.raw("GET", f"/api/assignments/{aid}/export.csv")
        self.assertIn("text/csv", ctype)
        self.assertIn("Ada;ada@exemple.sn;rendu", text)
        self.assertIn("12,0", text)
        self.assertEqual(self.t.call("PUT", f"/api/submissions/{sid}/grade", {"reopen": True})[0], 200)
        self.assertEqual(self.s.call("PUT", f"/api/assignments/{aid}/submission", {"answer": "corrigé"})[0], 200)

    def test_evaluation_en_retard(self):
        from classes import route
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir(mode="evaluation", durationMin=10)
        uid = self.store.db.execute("select id from users where email='ada@exemple.sn'").fetchone()[0]
        route(self.store.classes, "POST", f"/api/assignments/{aid}/start", uid, {}, now=1000)
        ok = route(self.store.classes, "PUT", f"/api/assignments/{aid}/submission", uid, {"submit": True}, now=1000 + 600)
        self.assertFalse(ok[1]["submission"]["late"])
        late_id = self.devoir(mode="evaluation", durationMin=10)
        route(self.store.classes, "POST", f"/api/assignments/{late_id}/start", uid, {}, now=1000)
        late = route(self.store.classes, "PUT", f"/api/assignments/{late_id}/submission", uid, {"submit": True}, now=1000 + 700)
        self.assertTrue(late[1]["submission"]["late"])

    def test_echeance_depassee_refuse_le_depart(self):
        from classes import route, Err
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir(due=5000)
        uid = self.store.db.execute("select id from users where email='ada@exemple.sn'").fetchone()[0]
        with self.assertRaises(Err):
            route(self.store.classes, "POST", f"/api/assignments/{aid}/start", uid, {}, now=6000)

    def test_gros_contenu_refuse(self):
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir()
        self.s.call("POST", f"/api/assignments/{aid}/start", {})
        self.assertEqual(self.s.call("PUT", f"/api/assignments/{aid}/submission", {"log": [{"x": 1}] * 2001})[0], 400)

    def test_suppression_en_cascade(self):
        self.s.call("POST", "/api/classes/join", {"code": self.code})
        aid = self.devoir()
        self.s.call("POST", f"/api/assignments/{aid}/start", {})
        self.assertEqual(self.s.call("DELETE", f"/api/assignments/{aid}")[0], 403)
        self.assertEqual(self.t.call("DELETE", f"/api/assignments/{aid}")[0], 200)
        self.assertEqual(self.store.db.execute("select count(*) from submissions").fetchone()[0], 0)

    def test_nouveau_code(self):
        new = self.t.call("POST", f"/api/classes/{self.cid}/code", {})[1]["code"]
        self.assertNotEqual(new, self.code)
        self.assertEqual(self.s.call("POST", "/api/classes/join", {"code": self.code})[0], 404)
        self.assertEqual(self.s.call("POST", "/api/classes/join", {"code": new})[0], 200)


if __name__ == "__main__":
    unittest.main()
