"""UltraLab : salle de TP partagée (présence et échanges en direct d'une classe).

Canal propre à la plateforme, sans dépendance : flux d'événements serveur (SSE) pour recevoir, requêtes POST pour envoyer.
État en mémoire seulement (rien n'est conservé quand le service redémarre).

  GET  /api/rooms/<classe>/events            flux d'événements (membres de la classe)
  POST /api/rooms/<classe>/state             l'étudiant publie l'état de sa paillasse (≈ 5 fois par seconde au plus)
  POST /api/rooms/<classe>/send {type,…}     set | project | project_stop (enseignant), hand (étudiant)

Événements reçus :
  hello         {role, users[] (enseignant), hands[], projection}
  state         {uid, name, key, params, readout, ts}                 → enseignant
  join / leave  {uid, name}                                           → enseignant
  hand          {uid, name, up}                                       → enseignant
  set           {key, params}                                         → l'étudiant visé : l'enseignant règle son instrument
  project / project_stop {key, params}                                → étudiants : démonstration de l'enseignant

Pour des milliers de connexions simultanées, ce canal devra passer sur un service dédié (une connexion = un fil ici).
"""
from __future__ import annotations

import queue
import threading

MAX_CONN_PER_USER = 3
MAX_USERS = 600
MIN_STATE_INTERVAL = 0.2


class Bad(Exception):
    def __init__(self, status: int, msg: str):
        self.status, self.msg = status, msg


def _text(v, n: int) -> str:
    return " ".join(str(v if v is not None else "").split())[:n]


def clean_params(raw) -> dict:
    if not isinstance(raw, dict) or len(raw) > 40:
        raise Bad(400, "Réglages invalides")
    out = {}
    for k, v in raw.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or abs(v) > 1e12:
            raise Bad(400, "Réglages invalides")
        out[_text(k, 40)] = v
    return out


def clean_readout(raw) -> list:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list) or len(raw) > 8:
        raise Bad(400, "Mesures invalides")
    return [
        {"label": _text(r.get("label") if isinstance(r, dict) else "", 80), "value": _text(r.get("value") if isinstance(r, dict) else "", 120)}
        for r in raw
    ]


class Sub:
    def __init__(self, uid: int, name: str, role: str):
        self.uid, self.name, self.role = uid, name, role
        self.q: queue.Queue = queue.Queue(maxsize=300)


class Room:
    def __init__(self):
        self.lock = threading.Lock()
        self.subs: list[Sub] = []
        self.states: dict[int, dict] = {}
        self.last_post: dict[int, float] = {}
        self.hands: set[int] = set()
        self.projection: dict | None = None

    def _deliver(self, ev: dict, pred) -> None:
        for s in self.subs:
            if pred(s):
                try:
                    s.q.put_nowait(ev)
                except queue.Full:  # client trop lent : il rattrapera au prochain état
                    pass

    def subscribe(self, uid: int, name: str, role: str) -> Sub:
        with self.lock:
            mine = sum(1 for s in self.subs if s.uid == uid)
            if mine >= MAX_CONN_PER_USER:
                raise Bad(429, "Trop de connexions ouvertes")
            if mine == 0 and len({s.uid for s in self.subs}) >= MAX_USERS:
                raise Bad(503, "Salle pleine")
            sub = Sub(uid, name, role)
            self.subs.append(sub)
            hello: dict = {"type": "hello", "role": role, "projection": self.projection}
            if role == "teacher":
                known = [{"uid": u, **st} for u, st in self.states.items()]
                silent = [
                    {"uid": s.uid, "name": s.name, "key": None, "params": {}, "readout": [], "ts": 0}
                    for s in {s.uid: s for s in self.subs if s.role == "student" and s.uid not in self.states}.values()
                ]
                hello["users"] = known + silent
                hello["hands"] = sorted(self.hands)
            sub.q.put_nowait(hello)
            if mine == 0 and role == "student":
                self._deliver({"type": "join", "uid": uid, "name": name}, lambda s: s.role == "teacher")
            return sub

    def unsubscribe(self, sub: Sub) -> None:
        with self.lock:
            if sub in self.subs:
                self.subs.remove(sub)
            if not any(s.uid == sub.uid for s in self.subs):
                self.states.pop(sub.uid, None)
                self.hands.discard(sub.uid)
                if sub.role == "student":
                    self._deliver({"type": "leave", "uid": sub.uid, "name": sub.name}, lambda s: s.role == "teacher")

    def post_state(self, uid: int, name: str, body: dict, now: float) -> None:
        with self.lock:
            if not any(s.uid == uid for s in self.subs):
                raise Bad(409, "Connexion à la salle requise")
            if now - self.last_post.get(uid, 0) < MIN_STATE_INTERVAL:
                raise Bad(429, "Trop de mises à jour")
            st = {
                "name": name,
                "key": _text(body.get("key"), 60),
                "params": clean_params(body.get("params", {})),
                "readout": clean_readout(body.get("readout")),
                "ts": now,
            }
            if body.get("assignmentId") is not None:
                try:
                    st["assignmentId"] = int(body["assignmentId"])
                except (TypeError, ValueError):
                    raise Bad(400, "Devoir invalide")
            self.last_post[uid] = now
            self.states[uid] = st
            self._deliver({"type": "state", "uid": uid, **st}, lambda s: s.role == "teacher")

    def send(self, uid: int, name: str, role: str, body: dict) -> None:
        kind = body.get("type")
        with self.lock:
            if kind == "hand":
                if role != "student":
                    raise Bad(403, "Réservé aux étudiants")
                up = bool(body.get("up", True))
                (self.hands.add if up else self.hands.discard)(uid)
                self._deliver({"type": "hand", "uid": uid, "name": name, "up": up}, lambda s: s.role == "teacher")
                return
            if role != "teacher":
                raise Bad(403, "Réservé à l'enseignant")
            if kind == "set":
                to = body.get("to")
                if not isinstance(to, int) or isinstance(to, bool):
                    raise Bad(400, "Destinataire invalide")
                ev = {"type": "set", "key": _text(body.get("key"), 60), "params": clean_params(body.get("params", {}))}
                self._deliver(ev, lambda s: s.role == "student" and s.uid == to)
                return
            if kind == "project":
                self.projection = {"key": _text(body.get("key"), 60), "params": clean_params(body.get("params", {}))}
                self._deliver({"type": "project", **self.projection}, lambda s: s.role == "student")
                return
            if kind == "project_stop":
                self.projection = None
                self._deliver({"type": "project_stop"}, lambda s: s.role == "student")
                return
            raise Bad(400, "Type inconnu")


class Hub:
    def __init__(self):
        self.lock = threading.Lock()
        self.rooms: dict[int, Room] = {}

    def room(self, cid: int) -> Room:
        with self.lock:
            return self.rooms.setdefault(cid, Room())
