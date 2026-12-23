"""
Alex Macros launcher: the part inside AlexMacros.exe that never changes.

Every time the app opens it looks at the update page, downloads a newer version if there is one, checks the file is
complete and really signed by Alex, and starts it. No internet, or a broken update? It starts the newest version that works.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
import traceback
import urllib.request
from pathlib import Path

if sys.platform == "darwin":  # where a Mac keeps such things
    os.environ.setdefault("APPDATA", str(Path.home() / "Library" / "Application Support"))
    try:  # Python has no list of trusted sites of its own on a Mac, so the app brings one
        import certifi
        os.environ.setdefault("SSL_CERT_FILE", certifi.where())
    except Exception:
        if os.path.exists("/etc/ssl/cert.pem"):
            os.environ.setdefault("SSL_CERT_FILE", "/etc/ssl/cert.pem")

BASE = "https://raw.githubusercontent.com/aw5r-dev/alex-macros/main"
PUBLIC_KEY = "903a57b0a56fd2a6f3cefe70d3e90ad2f12090194e7ccee48ac48127a343bda3"  # only updates signed with the matching private key are run
LAUNCHER = 2  # goes up only if updates need a new AlexMacros.exe
HOME = Path(os.environ.get("APPDATA", str(Path.home()))) / "AlexMacros" / "versions"
STATE = HOME / "state.json"


def key(v):
    return tuple(int(n) for n in re.findall(r"\d+", str(v))[:4])


# ---- checking the signature (Ed25519, RFC 8032)
P, L = 2 ** 255 - 19, 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
ROOT = pow(2, (P - 1) // 4, P)


def _add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _point(raw):
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * ROOT % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE_POINT = _point((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def signed(message, signature, public_key):
    if len(signature) != 64 or len(public_key) != 32:
        return False
    a, r, s = _point(public_key), _point(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % L
    p, q = _mul(s, BASE_POINT), _add(r, _mul(h, a))
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


class NotSigned(Exception):
    pass


def genuine(d):
    message = f"AlexMacros {d['version']} {d['sha256']} {int(d.get('launcher', 1))}".encode()
    try:
        return signed(message, bytes.fromhex(d["sig"]), bytes.fromhex(PUBLIC_KEY))
    except (KeyError, ValueError, TypeError):
        return False


def fetch(url, timeout, limit):
    if not (url.startswith("https://") or url.startswith("http://127.0.0.1:")):
        raise ValueError("updates only come over https")
    req = urllib.request.Request(f"{url}?t={int(time.time())}", headers={"User-Agent": "AlexMacros", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file too big")
    return data


def load_state():
    try:
        d = json.loads(STATE.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_state(d):
    try:
        HOME.mkdir(parents=True, exist_ok=True)
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        os.replace(tmp, STATE)
    except Exception:
        pass


def online(timeout=5):
    d = json.loads(fetch(BASE + "/update.json", timeout, 100_000))
    if not re.fullmatch(r"\d+(\.\d+){1,3}", d["version"]) or not re.fullmatch(r"[0-9a-f]{64}", d["sha256"]):
        raise ValueError("bad update page")
    if not genuine(d):
        raise NotSigned
    return d


def saved_file(v):
    return HOME / f"alex_macros_{v}.py"


def good_copy(v, sha):
    try:
        return hashlib.sha256(saved_file(v).read_bytes()).hexdigest() == sha
    except Exception:
        return False


def get_update(newest_here, notes):
    """Download a newer version if there is one."""
    state = load_state()
    try:
        d = online()
        v = d["version"]
        if key(v) <= key(newest_here):
            return
        if int(d.get("launcher", 1)) > LAUNCHER:
            notes.append(f"Update {v} needs a new copy of the app. Ask Alex for the new download.")
            return
        if state.get("bad") == [v, d["sha256"]] or good_copy(v, d["sha256"]):
            return
        data = fetch(f"{BASE}/alex_macros_{v}.py", 40, 20_000_000)
        if hashlib.sha256(data).hexdigest() != d["sha256"]:
            raise ValueError("the download was incomplete")
        compile(data, "update", "exec")
        HOME.mkdir(parents=True, exist_ok=True)
        tmp = saved_file(v).with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, saved_file(v))
        for old in HOME.glob("alex_macros_*.py"):  # keep only the one in use before this and the new one
            if old.name not in (saved_file(v).name, saved_file((state.get("good") or ["none"])[0]).name):
                old.unlink(missing_ok=True)
        state["next"] = [v, d["sha256"]]
        save_state(state)
        notes.append(f"Updated to {v}")
    except NotSigned:
        notes.append("Blocked an update that wasn't signed by Alex. Using the version on this PC.")
    except Exception as e:  # noqa: BLE001
        notes.append(f"Couldn't check for updates ({type(e).__name__}). Using the version on this PC.")


def run(module, notes, works=None):
    """Start one version. It calls WORKS once its window is up, which marks the update as good."""
    running = module.VERSION
    module.UPDATER = lambda: (lambda v: v if key(v) > key(running) else None)(online()["version"])
    module.START_NOTES = list(notes)
    module.WORKS = works or (lambda: None)
    module.main()


def load(path):
    spec = importlib.util.spec_from_file_location("alex_macros", path)
    m = importlib.util.module_from_spec(spec)
    sys.modules["alex_macros"] = m
    spec.loader.exec_module(m)
    return m


def start():
    sys.dont_write_bytecode = True
    notes = []
    import alex_macros as built_in
    if "--selftest" in sys.argv:
        built_in.main()
        return
    state = load_state()
    newest = max([built_in.VERSION, (state.get("next") or ["0.0"])[0]], key=key)
    get_update(newest, notes)
    while True:
        state = load_state()
        v, sha = (state.get("next") or ["0.0", ""])[:2]
        if key(v) <= key(built_in.VERSION) or not good_copy(v, sha) or state.get("bad") == [v, sha]:
            break
        if state.get("trying", 0) >= 2:  # its window never came up, twice
            step_back(state, v, sha, notes)
            continue
        state["trying"] = state.get("trying", 0) + 1
        save_state(state)
        try:
            run(load(saved_file(v)), notes, lambda: save_state({**load_state(), "trying": 0, "good": [v, sha]}))  # noqa: B023
            return
        except SystemExit:
            raise
        except Exception:
            try:
                (HOME / "last_error.txt").write_text(traceback.format_exc(), encoding="utf-8")
            except Exception:
                pass
            step_back(state, v, sha, notes)
    sys.modules["alex_macros"] = built_in
    run(built_in, notes)


def step_back(state, v, sha, notes):
    """An update that doesn't start is skipped; the last version that did start is used instead."""
    good = state.get("good")
    state.update(bad=[v, sha], trying=0, next=good if good and good != [v, sha] else None)
    save_state(state)
    notes.append(f"Update {v} didn't start, so the version before it is running.")


if __name__ == "__main__":
    start()
