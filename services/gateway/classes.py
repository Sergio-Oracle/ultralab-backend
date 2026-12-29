"""UltraLab : classes virtuelles, devoirs, rendus et notes.

Aucun rôle global : la personne qui crée une classe en est l'enseignante ; les autres la rejoignent avec un code et y sont
étudiantes. Aucun barème ni pénalité n'est imposé par la plateforme : tout est fixé par l'enseignant pour chaque devoir
(critères du barème, points retirés par aide utilisée, durée, échéance). Valeurs par défaut : aucune pénalité.

  POST /api/classes {name}                          crée une classe (l'auteur en est l'enseignant)
  GET  /api/classes                                 mes classes
  POST /api/classes/join {code}                     rejoint une classe
  GET  /api/classes/<id>                            détail : devoirs, élèves (enseignant)
  POST /api/classes/<id>/code                       nouveau code d'accès (enseignant)
  POST /api/classes/<id>/assignments {…}            crée un devoir (enseignant)
  GET/PATCH/DELETE /api/assignments/<id>            lire / modifier / supprimer un devoir
  POST /api/assignments/<id>/start                  commence (l'horloge d'une évaluation démarre ici)
  PUT  /api/assignments/<id>/submission {…}         enregistre ou rend le travail (submit=true)
  GET  /api/assignments/<id>/submissions            rendus de la classe (enseignant)
  GET  /api/assignments/<id>/export.csv             notes en CSV (enseignant)
  GET  /api/submissions/<id>                        un rendu (enseignant ou son auteur)
  PUT  /api/submissions/<id>/grade {scores,comment,reopen}   note un rendu (enseignant)
"""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import sqlite3
import threading
import time

MODES = ("guide", "libre", "evaluation")
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # sans O/0/I/1 : lisibles à voix haute
GRACE_S = 30
MAX_PAYLOAD = 262144


class Err(Exception):
    def __init__(self, status: int, msg: str):
        self.status, self.msg = status, msg


def clean(v, n: int, required: bool = False) -> str:
    s = " ".join(str(v if v is not None else "").split()) if n <= 200 else str(v if v is not None else "").strip()
    if required and not s:
        raise Err(400, "Champ obligatoire manquant")
    return s[:n]


def num(v, lo: float, hi: float, default=None):
    if v is None or v == "":
        return default
    try:
        x = float(v)
    except (TypeError, ValueError):
        raise Err(400, "Nombre invalide")
    if not lo <= x <= hi:
        raise Err(400, f"Valeur hors limites ({lo} à {hi})")
    return x


def valid_steps(raw) -> list:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list) or len(raw) > 30:
        raise Err(400, "Étapes invalides (30 au maximum)")
    out = []
    for s in raw:
        if not isinstance(s, dict):
            raise Err(400, "Étape invalide")
        step = {"text": clean(s.get("text"), 500, True), "hint": clean(s.get("hint"), 500)}
        st = s.get("set")
        if isinstance(st, dict) and st.get("param"):
            step["set"] = {"param": clean(st["param"], 40, True), "value": num(st.get("value"), -1e9, 1e9, 0)}
        wh = s.get("when")
        if isinstance(wh, dict) and wh.get("param"):
            step["when"] = {"param": clean(wh["param"], 40, True), "min": num(wh.get("min"), -1e9, 1e9, -1e9), "max": num(wh.get("max"), -1e9, 1e9, 1e9)}
        out.append(step)
    return out


def valid_rubric(raw) -> list:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list) or len(raw) > 20:
        raise Err(400, "Barème invalide (20 critères au maximum)")
    return [{"label": clean(c.get("label") if isinstance(c, dict) else None, 120, True), "points": num(c.get("points"), 0, 100, 0)} for c in raw]


class ClassStore:
    def __init__(self, db: sqlite3.Connection, lock: threading.Lock):
        self.db, self.lock = db, lock
        self.listeners: list = []  # fonctions (événement, id du rendu, instant) : « started », « submitted », « graded »
        with lock:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS classes (
                  id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                  name TEXT NOT NULL, code TEXT UNIQUE NOT NULL, created INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS members (
                  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
                  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                  joined INTEGER NOT NULL, PRIMARY KEY (class_id, user_id));
                CREATE TABLE IF NOT EXISTS assignments (
                  id INTEGER PRIMARY KEY, class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
                  title TEXT NOT NULL, equipment TEXT NOT NULL, mode TEXT NOT NULL, instructions TEXT NOT NULL DEFAULT '',
                  steps TEXT NOT NULL DEFAULT '[]', rubric TEXT NOT NULL DEFAULT '[]', help_penalty REAL NOT NULL DEFAULT 0,
                  due INTEGER, duration_min INTEGER, published INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS submissions (
                  id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
                  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                  started INTEGER NOT NULL, submitted INTEGER, late INTEGER NOT NULL DEFAULT 0,
                  notebook TEXT NOT NULL DEFAULT '[]', log TEXT NOT NULL DEFAULT '[]', answer TEXT NOT NULL DEFAULT '',
                  help_used INTEGER NOT NULL DEFAULT 0, scores TEXT, penalty REAL NOT NULL DEFAULT 0, grade REAL,
                  comment TEXT NOT NULL DEFAULT '', graded_at INTEGER, updated INTEGER NOT NULL,
                  UNIQUE (assignment_id, user_id));
                """
            )

    def q(self, sql: str, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def q1(self, sql: str, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def run(self, sql: str, args=()):
        with self.lock:
            return self.db.execute(sql, args)

    # ---- accès
    def class_row(self, cid: int):
        return self.q1("SELECT id,owner_id,name,code,created FROM classes WHERE id=?", (cid,))

    def role(self, cid: int, uid: int) -> str | None:
        c = self.class_row(cid)
        if not c:
            return None
        if c[1] == uid:
            return "teacher"
        return "student" if self.q1("SELECT 1 FROM members WHERE class_id=? AND user_id=?", (cid, uid)) else None

    def assignment_row(self, aid: int):
        return self.q1(
            "SELECT id,class_id,title,equipment,mode,instructions,steps,rubric,help_penalty,due,duration_min,published,created FROM assignments WHERE id=?", (aid,)
        )

    def emit(self, kind: str, sub_id: int, now: int) -> None:
        for f in self.listeners:
            try:
                f(kind, sub_id, now)
            except Exception:  # un service branché (LMS, LRS) ne doit jamais empêcher de rendre ou de noter
                pass

    def new_code(self) -> str:
        while True:
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
            if not self.q1("SELECT 1 FROM classes WHERE code=?", (code,)):
                return code


def a_json(r, teacher: bool = True) -> dict:
    d = {
        "id": r[0], "classId": r[1], "title": r[2], "equipment": r[3], "mode": r[4], "instructions": r[5], "steps": json.loads(r[6]),
        "rubric": json.loads(r[7]), "helpPenalty": r[8], "due": r[9], "durationMin": r[10], "published": bool(r[11]), "created": r[12],
    }
    return d  # l'étudiant voit aussi le barème et la pénalité par aide : la notation est transparente


SUB_COLS = "id,assignment_id,user_id,started,submitted,late,notebook,log,answer,help_used,scores,penalty,grade,comment,graded_at,updated"


def s_json(r, full: bool = True) -> dict:
    d = {
        "id": r[0], "assignmentId": r[1], "userId": r[2], "started": r[3], "submitted": r[4], "late": bool(r[5]), "helpUsed": r[9],
        "scores": json.loads(r[10]) if r[10] else None, "penalty": r[11], "grade": r[12], "comment": r[13], "gradedAt": r[14], "updated": r[15],
        "status": "rendu" if r[4] else "en cours",
    }
    if full:
        d.update({"notebook": json.loads(r[6]), "log": json.loads(r[7]), "answer": r[8]})
    return d


def route(st: ClassStore, method: str, path: str, uid: int, body: dict | None, now: int | None = None):
    """Renvoie (statut, corps) ou (statut, ("csv", texte)). Lève Err pour les refus."""
    now = now or int(time.time())
    m = re.fullmatch(r"/api/classes", path)
    if m and method == "GET":
        rows = st.q(
            "SELECT c.id,c.name,c.code,c.owner_id,(SELECT COUNT(*) FROM members WHERE class_id=c.id) FROM classes c "
            "WHERE c.owner_id=? OR c.id IN (SELECT class_id FROM members WHERE user_id=?) ORDER BY c.created DESC",
            (uid, uid),
        )
        return 200, {"classes": [{"id": r[0], "name": r[1], "role": "teacher" if r[3] == uid else "student", "code": r[2] if r[3] == uid else None, "students": r[4]} for r in rows]}
    if m and method == "POST":
        name = clean((body or {}).get("name"), 80, True)
        if st.q1("SELECT COUNT(*) FROM classes WHERE owner_id=?", (uid,))[0] >= 50:
            raise Err(400, "Trop de classes créées")
        cur = st.run("INSERT INTO classes(owner_id,name,code,created) VALUES(?,?,?,?)", (uid, name, st.new_code(), now))
        c = st.class_row(cur.lastrowid)
        return 201, {"class": {"id": c[0], "name": c[2], "role": "teacher", "code": c[3], "students": 0}}
    if re.fullmatch(r"/api/classes/join", path) and method == "POST":
        code = clean((body or {}).get("code"), 12, True).upper().replace(" ", "")
        c = st.q1("SELECT id,owner_id,name FROM classes WHERE code=?", (code,))
        if not c:
            raise Err(404, "Code inconnu")
        if c[1] != uid:
            st.run("INSERT OR IGNORE INTO members(class_id,user_id,joined) VALUES(?,?,?)", (c[0], uid, now))
        return 200, {"class": {"id": c[0], "name": c[2], "role": "teacher" if c[1] == uid else "student"}}
    m = re.fullmatch(r"/api/classes/(\d+)", path)
    if m and method == "GET":
        cid = int(m.group(1))
        role = st.role(cid, uid)
        if not role:
            raise Err(404, "Classe introuvable")
        c = st.class_row(cid)
        teacher = role == "teacher"
        rows = st.q(
            "SELECT id,class_id,title,equipment,mode,instructions,steps,rubric,help_penalty,due,duration_min,published,created FROM assignments WHERE class_id=?"
            + ("" if teacher else " AND published=1")
            + " ORDER BY created DESC",
            (cid,),
        )
        out = {"class": {"id": c[0], "name": c[2], "role": role, "code": c[3] if teacher else None}, "assignments": []}
        for r in rows:
            a = a_json(r, teacher)
            if teacher:
                a["counts"] = {
                    "started": st.q1("SELECT COUNT(*) FROM submissions WHERE assignment_id=?", (r[0],))[0],
                    "submitted": st.q1("SELECT COUNT(*) FROM submissions WHERE assignment_id=? AND submitted IS NOT NULL", (r[0],))[0],
                    "graded": st.q1("SELECT COUNT(*) FROM submissions WHERE assignment_id=? AND grade IS NOT NULL", (r[0],))[0],
                }
            else:
                s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE assignment_id=? AND user_id=?", (r[0], uid))
                a["mine"] = s_json(s, False) if s else None
            out["assignments"].append(a)
        if teacher:
            out["students"] = [{"id": r[0], "name": r[1], "email": r[2], "joined": r[3]} for r in st.q("SELECT u.id,u.name,u.email,m.joined FROM members m JOIN users u ON u.id=m.user_id WHERE m.class_id=? ORDER BY u.name", (cid,))]
        return 200, out
    m = re.fullmatch(r"/api/classes/(\d+)/code", path)
    if m and method == "POST":
        cid = int(m.group(1))
        if st.role(cid, uid) != "teacher":
            raise Err(404, "Classe introuvable")
        code = st.new_code()
        st.run("UPDATE classes SET code=? WHERE id=?", (code, cid))
        return 200, {"code": code}
    m = re.fullmatch(r"/api/classes/(\d+)/assignments", path)
    if m and method == "POST":
        cid = int(m.group(1))
        if st.role(cid, uid) != "teacher":
            raise Err(404, "Classe introuvable")
        v = assignment_fields(body or {}, None)
        cur = st.run(
            "INSERT INTO assignments(class_id,title,equipment,mode,instructions,steps,rubric,help_penalty,due,duration_min,published,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid, v["title"], v["equipment"], v["mode"], v["instructions"], json.dumps(v["steps"], ensure_ascii=False), json.dumps(v["rubric"], ensure_ascii=False), v["helpPenalty"], v["due"], v["durationMin"], int(v["published"]), now),
        )
        return 201, {"assignment": a_json(st.assignment_row(cur.lastrowid), True)}
    m = re.fullmatch(r"/api/assignments/(\d+)", path)
    if m:
        aid = int(m.group(1))
        a = st.assignment_row(aid)
        role = st.role(a[1], uid) if a else None
        if not a or not role or (role == "student" and not a[11]):
            raise Err(404, "Devoir introuvable")
        if method == "GET":
            out = {"assignment": a_json(a, role == "teacher"), "role": role}
            if role == "student":
                s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE assignment_id=? AND user_id=?", (aid, uid))
                out["submission"] = s_json(s) if s else None
            out["now"] = now
            return 200, out
        if role != "teacher":
            raise Err(403, "Réservé à l'enseignant")
        if method == "PATCH":
            v = assignment_fields(body or {}, a)
            st.run(
                "UPDATE assignments SET title=?,equipment=?,mode=?,instructions=?,steps=?,rubric=?,help_penalty=?,due=?,duration_min=?,published=? WHERE id=?",
                (v["title"], v["equipment"], v["mode"], v["instructions"], json.dumps(v["steps"], ensure_ascii=False), json.dumps(v["rubric"], ensure_ascii=False), v["helpPenalty"], v["due"], v["durationMin"], int(v["published"]), aid),
            )
            return 200, {"assignment": a_json(st.assignment_row(aid), True)}
        if method == "DELETE":
            st.run("DELETE FROM assignments WHERE id=?", (aid,))
            return 200, {"ok": True}
    m = re.fullmatch(r"/api/assignments/(\d+)/start", path)
    if m and method == "POST":
        aid = int(m.group(1))
        a = st.assignment_row(aid)
        if not a or st.role(a[1], uid) != "student" or not a[11]:
            raise Err(404, "Devoir introuvable")
        if a[9] and now > a[9] + GRACE_S and not st.q1("SELECT 1 FROM submissions WHERE assignment_id=? AND user_id=?", (aid, uid)):
            raise Err(403, "L'échéance est dépassée")
        fresh = st.run("INSERT OR IGNORE INTO submissions(assignment_id,user_id,started,updated) VALUES(?,?,?,?)", (aid, uid, now, now)).rowcount
        s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE assignment_id=? AND user_id=?", (aid, uid))
        if fresh:
            st.emit("started", s[0], now)
        return 200, {"submission": s_json(s), "now": now}
    m = re.fullmatch(r"/api/assignments/(\d+)/submission", path)
    if m and method == "PUT":
        aid = int(m.group(1))
        a = st.assignment_row(aid)
        if not a or st.role(a[1], uid) != "student":
            raise Err(404, "Devoir introuvable")
        s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE assignment_id=? AND user_id=?", (aid, uid))
        if not s:
            raise Err(409, "Le devoir n'est pas commencé")
        if s[4]:
            raise Err(409, "Ce travail est déjà rendu")
        b = body or {}
        notebook = b.get("notebook", json.loads(s[6]))
        log = b.get("log", json.loads(s[7]))
        if not isinstance(notebook, list) or not isinstance(log, list) or len(notebook) > 300 or len(log) > 2000:
            raise Err(400, "Contenu trop volumineux ou invalide")
        answer = clean(b.get("answer", s[8]), 8000)
        help_used = int(num(b.get("helpUsed", s[9]), 0, 1000, 0))
        submit = bool(b.get("submit"))
        late = 0
        if submit:
            end = []
            if a[10]:
                end.append(s[3] + a[10] * 60)
            if a[9]:
                end.append(a[9])
            late = int(bool(end) and now > min(end) + GRACE_S)
        st.run(
            "UPDATE submissions SET notebook=?,log=?,answer=?,help_used=MAX(help_used,?),submitted=?,late=?,updated=? WHERE id=?",
            (json.dumps(notebook, ensure_ascii=False), json.dumps(log, ensure_ascii=False), answer, help_used, now if submit else None, late, now, s[0]),
        )
        s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE id=?", (s[0],))
        if submit:
            st.emit("submitted", s[0], now)
        return 200, {"submission": s_json(s, False), "now": now}
    m = re.fullmatch(r"/api/assignments/(\d+)/(submissions|export\.csv)", path)
    if m and method == "GET":
        aid = int(m.group(1))
        a = st.assignment_row(aid)
        if not a or st.role(a[1], uid) != "teacher":
            raise Err(404, "Devoir introuvable")
        rows = st.q(
            "SELECT s.id,s.user_id,u.name,u.email,s.started,s.submitted,s.late,s.help_used,s.grade,s.penalty,s.comment,s.scores,s.graded_at "
            "FROM members m JOIN users u ON u.id=m.user_id LEFT JOIN submissions s ON s.user_id=m.user_id AND s.assignment_id=? WHERE m.class_id=? ORDER BY u.name",
            (aid, a[1]),
        )
        rubric = json.loads(a[7])
        if m.group(2) == "export.csv":
            buf = io.StringIO()
            w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
            w.writerow(["Nom", "E-mail", "État", "En retard", "Aides utilisées", *[c["label"] for c in rubric], "Pénalité", "Note", f"Sur (barème)", "Commentaire"])
            for r in rows:
                sc = json.loads(r[11]) if r[11] else [""] * len(rubric)
                w.writerow([r[2], r[3], "non commencé" if r[0] is None else "rendu" if r[5] else "en cours", "oui" if r[6] else "", r[7] if r[0] else "", *sc, r[9] if r[0] else "", "" if r[8] is None else str(r[8]).replace(".", ","), sum(c["points"] for c in rubric), r[10] or ""])
            return 200, ("csv", "\ufeff" + buf.getvalue())
        return 200, {
            "rubric": rubric,
            "students": [
                {"submissionId": r[0], "userId": r[1], "name": r[2], "email": r[3], "started": r[4], "submitted": r[5], "late": bool(r[6]), "helpUsed": r[7], "grade": r[8], "penalty": r[9], "gradedAt": r[12],
                 "status": "non commencé" if r[0] is None else "rendu" if r[5] else "en cours"}
                for r in rows
            ],
        }
    m = re.fullmatch(r"/api/submissions/(\d+)", path)
    if m and method == "GET":
        s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE id=?", (int(m.group(1)),))
        a = st.assignment_row(s[1]) if s else None
        if not s or not a or not (s[2] == uid or st.role(a[1], uid) == "teacher"):
            raise Err(404, "Rendu introuvable")
        u = st.q1("SELECT name,email FROM users WHERE id=?", (s[2],))
        return 200, {"submission": s_json(s), "assignment": a_json(a, True), "student": {"name": u[0], "email": u[1]}}
    m = re.fullmatch(r"/api/submissions/(\d+)/grade", path)
    if m and method == "PUT":
        s = st.q1(f"SELECT {SUB_COLS} FROM submissions WHERE id=?", (int(m.group(1)),))
        a = st.assignment_row(s[1]) if s else None
        if not s or not a or st.role(a[1], uid) != "teacher":
            raise Err(404, "Rendu introuvable")
        b = body or {}
        rubric = json.loads(a[7])
        if b.get("reopen"):
            st.run("UPDATE submissions SET submitted=NULL,late=0,updated=? WHERE id=?", (now, s[0]))
            return 200, {"ok": True}
        scores = b.get("scores", [])
        if not isinstance(scores, list) or len(scores) != len(rubric):
            raise Err(400, "Une note par critère est attendue")
        vals = []
        for c, x in zip(rubric, scores):
            v = num(x, 0, c["points"], 0)
            vals.append(v)
        penalty = round(a[8] * s[9], 4)  # points retirés par aide : fixés par l'enseignant pour ce devoir
        grade = max(0.0, round(sum(vals) - penalty, 4))
        st.run("UPDATE submissions SET scores=?,penalty=?,grade=?,comment=?,graded_at=? WHERE id=?", (json.dumps(vals), penalty, grade, clean(b.get("comment"), 2000), now, s[0]))
        st.emit("graded", s[0], now)
        return 200, {"grade": grade, "penalty": penalty, "max": sum(c["points"] for c in rubric)}
    raise Err(404, "Introuvable")


def assignment_fields(b: dict, old) -> dict:
    cur = a_json(old, True) if old else {"title": "", "equipment": "", "mode": "libre", "instructions": "", "steps": [], "rubric": [], "helpPenalty": 0, "due": None, "durationMin": None, "published": True}
    mode = b.get("mode", cur["mode"])
    if mode not in MODES:
        raise Err(400, "Mode inconnu")
    due = b.get("due", cur["due"])
    dur = b.get("durationMin", cur["durationMin"])
    return {
        "title": clean(b.get("title", cur["title"]), 120, True),
        "equipment": clean(b.get("equipment", cur["equipment"]), 60, True),
        "mode": mode,
        "instructions": clean(b.get("instructions", cur["instructions"]), 4000),
        "steps": valid_steps(b.get("steps", cur["steps"])),
        "rubric": valid_rubric(b.get("rubric", cur["rubric"])),
        "helpPenalty": num(b.get("helpPenalty", cur["helpPenalty"]), 0, 100, 0),
        "due": int(num(due, 0, 4e9)) if due not in (None, "") else None,
        "durationMin": int(num(dur, 1, 480)) if dur not in (None, "") else None,
        "published": bool(b.get("published", cur["published"])),
    }
