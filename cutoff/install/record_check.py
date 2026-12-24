"""Decide whether the cutoff's incident record allows an install or update.

Reads the JSON printed by `aws dynamodb get-item` (whole response) on standard input.
Exit 0 only for: no item at all, or a well-formed record that is watching, or stood down
with nothing owed. Anything else, including anything it cannot parse, exits 1 with a reason.
It checks the top-level fields of the record only; nothing nested can make an open
incident look closed.
"""
import json, re, sys
from datetime import datetime


def problem(text):
    try:
        response = json.loads(text) if text.strip() else {}
    except ValueError:
        return "the read did not return JSON"
    if not isinstance(response, dict):
        return "the read returned something other than an object"
    item = response.get("Item")
    if item is None:
        return None  # the table exists and holds no record: watching
    if not isinstance(item, dict):
        return "the item is malformed"
    rev = item.get("rev", {}).get("N") if isinstance(item.get("rev"), dict) else None
    if not isinstance(rev, str) or not re.fullmatch(r"[1-9][0-9]*", rev):
        return "the record has no valid revision"
    body = item.get("body", {}).get("S") if isinstance(item.get("body"), dict) else None
    if not isinstance(body, str):
        return "the record has no body"
    try:
        state = json.loads(body)
    except ValueError:
        return "the record's body is not JSON"
    if not isinstance(state, dict):
        return "the record's body is not an object"
    status = state.get("status")
    if status == "watching":
        # Watching means no incident. Details of a closed one may sit inside resetOf, nowhere else.
        stray = sorted(set(state) - {"status", "seen", "resetOf"})
        if stray:
            return f"the record says watching but still carries incident fields ({', '.join(stray)})"
        return None
    if status != "stood-down":
        return f"an incident is open (status {status!r}, id {state.get('id')!r}). Disarming does not stop its countdown. Resolve and reset it first"
    if not isinstance(state.get("id"), str) or not re.fullmatch(r"[\w-]{1,64}", state["id"]):
        return "the stood-down record has no valid incident id"
    try:
        times = [datetime.fromisoformat(state[k].replace("Z", "+00:00")) for k in ("at", "deadline")]
    except (KeyError, AttributeError, ValueError):
        return "the stood-down record has no valid times"
    if not times[0] < times[1]:
        return "the stood-down record's times are out of order"
    todo = state.get("todo")
    names = ("disable", "users", "pause", "notices", "alerts")
    if not isinstance(todo, dict) or any(not isinstance(todo.get(n), list) for n in names):
        return "the stood-down record has no valid work lists"
    if any(todo[n] for n in names):
        return "the stood-down incident still owes work"
    if state.get("halted") or state.get("deletion"):
        return "the stood-down record carries a halt or a deletion entry"
    return None


if __name__ == "__main__":
    why = problem(sys.stdin.read())
    if why:
        print(why, file=sys.stderr)
        sys.exit(1)
    print("record: no open incident")
