"""UltraLab : énoncés xAPI (Experience API) tirés des rendus.

Trois événements par rendu : « a commencé » (attempted), « a rendu » (completed), « a été noté » (scored).
Les identifiants d'énoncé sont déterministes (UUID v5) : renvoyer deux fois le même énoncé à un LRS est sans effet.

Données minimales : l'acteur est un compte anonyme `u<identifiant>` rattaché à l'adresse de la plateforme ; le nom n'est inclus
que si l'administrateur le demande (XAPI_INCLUDE_NAMES=1). Aucun e-mail. Aucune notion de « réussite » : c'est l'enseignant
qui fixe les règles, la plateforme ne déclare donc jamais `success`.

  GET /api/assignments/<id>/xapi.json   (enseignant)   énoncés du devoir, pour import dans un LRS
  XAPI_ENDPOINT / XAPI_USER / XAPI_PASS                envoi automatique vers un LRS (via la file d'envoi, avec reprises)
"""
from __future__ import annotations

import json
import time
import uuid

VERBS = {
    "started": ("http://adlnet.gov/expapi/verbs/attempted", "a commencé"),
    "submitted": ("http://adlnet.gov/expapi/verbs/completed", "a rendu"),
    "graded": ("http://adlnet.gov/expapi/verbs/scored", "a été noté"),
}


def iso(t: int | float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))


def statement(base: str, kind: str, a, s, total: float, name: str | None = None) -> dict:
    """a : ligne de devoir (assignment_row) ; s : (user_id, assignment_id, grade, comment, help_used, late, started, submitted, graded_at)."""
    when = {"started": s[6], "submitted": s[7], "graded": s[8]}[kind] or s[6]
    verb, label = VERBS[kind]
    actor = {"objectType": "Agent", "account": {"homePage": base, "name": f"u{s[0]}"}}
    if name:
        actor["name"] = name
    st = {
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{base}/assignments/{a[0]}/users/{s[0]}/{kind}/{when}")),
        "actor": actor,
        "verb": {"id": verb, "display": {"fr": label}},
        "object": {
            "objectType": "Activity", "id": f"{base}/assignments/{a[0]}",
            "definition": {"type": "http://adlnet.gov/expapi/activities/simulation", "name": {"fr": a[2]}, "extensions": {f"{base}/ext/equipment": a[3], f"{base}/ext/mode": a[4]}},
        },
        "timestamp": iso(when),
    }
    if kind != "started":  # aides et retard ne sont connus qu'au rendu
        st["context"] = {"extensions": {f"{base}/ext/helpUsed": s[4], f"{base}/ext/late": bool(s[5])}}
    if kind == "submitted":
        st["result"] = {"completion": True}
    if kind == "graded" and s[2] is not None:
        res = {"score": {"raw": s[2], "min": 0, "max": total}, "completion": True}
        if total > 0:
            res["score"]["scaled"] = round(s[2] / total, 4)
        if s[3]:
            res["response"] = s[3]
        st["result"] = res
    return st


def export(base: str, store, aid: int) -> list[dict]:
    a = store.assignment_row(aid)
    total = sum(c["points"] for c in json.loads(a[7]))
    out = []
    for s in store.q("SELECT user_id,assignment_id,grade,comment,help_used,late,started,submitted,graded_at FROM submissions WHERE assignment_id=? ORDER BY id", (aid,)):
        out.append(statement(base, "started", a, s, total))
        if s[7]:
            out.append(statement(base, "submitted", a, s, total))
        if s[8] and s[2] is not None:
            out.append(statement(base, "graded", a, s, total))
    return out
