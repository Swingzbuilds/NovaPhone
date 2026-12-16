"""Nova Phone website.  Run:  python server.py   then open  http://localhost:8000
Only Python's standard library is needed. Data is kept in nova.db next to this file."""
import base64, hashlib, hmac, json, math, os, re, secrets, sqlite3, struct, threading, time, traceback, zlib
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
PAGE = (HERE / "page.html").read_bytes()
DATA = Path(os.environ.get("NOVA_DATA", HERE))  # on a host, point this at the persistent disk
DATA.mkdir(parents=True, exist_ok=True)
db = sqlite3.connect(DATA / "nova.db", check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, number TEXT UNIQUE, name TEXT, salt BLOB, pw BLOB);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, uid INTEGER, made REAL);
CREATE TABLE IF NOT EXISTS contacts(uid INTEGER, number TEXT, label TEXT, PRIMARY KEY(uid, number));
CREATE TABLE IF NOT EXISTS blocks(uid INTEGER, number TEXT, PRIMARY KEY(uid, number));
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, text TEXT, ts REAL);
""")
for sql in ("ALTER TABLE users ADD COLUMN username TEXT", "ALTER TABLE msgs ADD COLUMN gid INTEGER"):
    try:
        db.execute(sql)
    except sqlite3.OperationalError:
        pass  # already added
db.executescript("""
CREATE UNIQUE INDEX IF NOT EXISTS users_username ON users(username);
CREATE TABLE IF NOT EXISTS chatgroups(id INTEGER PRIMARY KEY, name TEXT, owner TEXT);
CREATE TABLE IF NOT EXISTS gmembers(gid INTEGER, number TEXT, PRIMARY KEY(gid, number));
""")
lock = threading.RLock()
signals, seen, hits = defaultdict(deque), {}, defaultdict(list)
TOKEN_DAYS = 90


def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 300_000)


def norm(n):
    d = re.sub(r"\D", "", str(n))
    return "999" + d if len(d) == 7 else d


def limited(ip, kind, limit, per=60):
    now = time.time()
    hits[(ip, kind)] = [t for t in hits[(ip, kind)] if now - t < per]
    hits[(ip, kind)].append(now)
    return len(hits[(ip, kind)]) > limit


def new_token(uid):
    t = secrets.token_urlsafe(32)
    db.execute("INSERT INTO tokens VALUES(?,?,?)", (hashlib.sha256(t.encode()).hexdigest(), uid, time.time()))
    db.commit()
    return t


class Fail(Exception):
    pass


def user_for(token):
    row = db.execute("SELECT u.id,u.number,u.name,t.made,u.username FROM tokens t JOIN users u ON u.id=t.uid WHERE t.hash=?",
                     (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if not row or time.time() - row[3] > TOKEN_DAYS * 86400:
        raise PermissionError
    return {"id": row[0], "number": row[1], "name": row[2], "username": row[4] or ""}


def blocked(by, number):
    return db.execute("SELECT 1 FROM blocks b JOIN users u ON u.id=b.uid WHERE u.number=? AND b.number=?",
                      (by, number)).fetchone() is not None


def contacts(uid):
    return [{"number": n, "label": l or "", "name": nm or "", "username": un or ""} for n, l, nm, un in db.execute(
        "SELECT c.number,c.label,u.name,u.username FROM contacts c LEFT JOIN users u ON u.number=c.number WHERE c.uid=?", (uid,))]


def groups_for(num):
    return [{"id": gid, "name": name, "owner": owner,
             "members": [r[0] for r in db.execute("SELECT number FROM gmembers WHERE gid=?", (gid,))]}
            for gid, name, owner in db.execute(
                "SELECT g.id,g.name,g.owner FROM chatgroups g JOIN gmembers m ON m.gid=g.id WHERE m.number=?", (num,))]


def messages(num, since):
    rows = db.execute(
        "SELECT id,sender,receiver,text,gid,(SELECT name FROM users WHERE number=sender) FROM msgs "
        "WHERE (sender=? OR receiver=? OR gid IN (SELECT gid FROM gmembers WHERE number=?)) AND id>? ORDER BY id LIMIT 300",
        (num, num, num, since)).fetchall()
    msgs = [{"id": i, "from": a, "to": b, "text": t, "gid": g} for i, a, b, t, g, _ in rows]
    return msgs, {a: n for _, a, _, _, _, n in rows if n}


def handle(route, d, ip, token):
    if route == "signup":
        if limited(ip, "signup", 5, 3600):
            raise Fail("Too many sign-ups. Try later.")
        name, pw = str(d.get("name", "")).strip()[:20], str(d.get("password", ""))
        user = str(d.get("username", "")).strip().lstrip("@").lower()
        if not name or not 8 <= len(pw) <= 100:
            raise Fail("Enter a name and a password of 8 or more characters.")
        if not re.fullmatch(r"[a-z0-9_]{3,20}", user) or not re.search(r"[a-z]", user):
            raise Fail("Username: 3 to 20 letters, numbers or _, with at least one letter.")
        if db.execute("SELECT 1 FROM users WHERE username=?", (user,)).fetchone():
            raise Fail("That username is taken.")
        for _ in range(50):
            number = "999" + "".join(secrets.choice("0123456789") for _ in range(7))
            salt = os.urandom(16)
            try:
                cur = db.execute("INSERT INTO users(number,name,salt,pw,username) VALUES(?,?,?,?,?)", (number, name, salt, hash_pw(pw, salt), user))
                db.commit()
                return {"token": new_token(cur.lastrowid), "number": number}
            except sqlite3.IntegrityError:
                continue
        raise Fail("Couldn't make a number. Try again.")
    if route == "login":
        if limited(ip, "login", 10):
            raise Fail("Too many tries. Wait a minute.")
        who = str(d.get("number", "")).strip().lstrip("@").lower()
        row = db.execute("SELECT id,salt,pw FROM users WHERE username=? OR number=?", (who, norm(who))).fetchone()
        pw = str(d.get("password", ""))[:100]
        good = row and hmac.compare_digest(hash_pw(pw, row[1]), row[2])
        if not good:
            raise Fail("Wrong number or password.")
        return {"token": new_token(row[0])}
    me = user_for(token)
    seen[me["number"]] = time.time()
    if route == "logout":
        db.execute("DELETE FROM tokens WHERE hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
        db.commit()
        return {}
    if route == "state":
        msgs, names = messages(me["number"], 0)
        return {"me": {"number": me["number"], "name": me["name"], "username": me["username"]},
                "contacts": contacts(me["id"]), "groups": groups_for(me["number"]), "msgs": msgs, "names": names}
    if route == "find":
        if limited(me["number"], "find", 30):
            raise Fail("Slow down.")
        q = str(d.get("q", "")).strip().lstrip("@").lower()
        row = db.execute("SELECT number,name,username FROM users WHERE username=? OR number=?", (q, norm(q))).fetchone()
        if not q or not row or row[0] == me["number"]:
            raise Fail("No one found with that username or number.")
        return {"user": {"number": row[0], "name": row[1], "username": row[2] or ""}}
    if route == "profile":
        name = str(d.get("name", "")).strip()[:20]
        if not name:
            raise Fail("Enter a name.")
        db.execute("UPDATE users SET name=? WHERE id=?", (name, me["id"]))
        db.commit()
        return {}
    if route in ("group_new", "group_add"):
        nums = {norm(n) for n in list(d.get("members", []))[:30]}
        nums = {n for n in nums if db.execute("SELECT 1 FROM users WHERE number=?", (n,)).fetchone()}
        if route == "group_new":
            name = str(d.get("name", "")).strip()[:30]
            if not name or not nums - {me["number"]}:
                raise Fail("Give the group a name and pick at least one person.")
            gid = db.execute("INSERT INTO chatgroups(name,owner) VALUES(?,?)", (name, me["number"])).lastrowid
        else:
            gid = int(d.get("gid", 0))
        if not db.execute("SELECT 1 FROM gmembers WHERE gid=? AND number=?", (gid, me["number"])).fetchone() and route == "group_add":
            raise Fail("You're not in that group.")
        for n in nums | {me["number"]}:
            if db.execute("SELECT COUNT(*) FROM gmembers WHERE gid=?", (gid,)).fetchone()[0] < 30:
                db.execute("INSERT OR IGNORE INTO gmembers VALUES(?,?)", (gid, n))
        db.commit()
        return {"groups": groups_for(me["number"]), "gid": gid}
    if route == "contact":
        n = norm(d.get("number"))
        if not db.execute("SELECT 1 FROM users WHERE number=?", (n,)).fetchone():
            raise Fail("No Nova user has that number.")
        db.execute("INSERT OR REPLACE INTO contacts VALUES(?,?,?)", (me["id"], n, str(d.get("label", ""))[:20]))
        db.commit()
        return {"contacts": contacts(me["id"])}
    if route == "block":
        db.execute("INSERT OR IGNORE INTO blocks VALUES(?,?)", (me["id"], norm(d.get("number"))))
        db.commit()
        return {}
    if route == "send":
        to, text = norm(d.get("to")), str(d.get("text", "")).strip()[:1000]
        if limited(me["number"], "send", 30):
            raise Fail("Slow down.")
        if d.get("gid"):
            gid = int(d["gid"])
            if not text or not db.execute("SELECT 1 FROM gmembers WHERE gid=? AND number=?", (gid, me["number"])).fetchone():
                raise Fail("You're not in that group.")
            db.execute("INSERT INTO msgs(sender,receiver,text,ts,gid) VALUES(?,?,?,?,?)", (me["number"], "", text, time.time(), gid))
            db.commit()
            return {}
        if not text or not db.execute("SELECT 1 FROM users WHERE number=?", (to,)).fetchone():
            raise Fail("That number doesn't exist.")
        if not blocked(to, me["number"]):
            db.execute("INSERT INTO msgs(sender,receiver,text,ts) VALUES(?,?,?,?)", (me["number"], to, text, time.time()))
            db.commit()
        return {}
    if route == "poll":
        for s in list(d.get("send", []))[:10]:
            to = norm(s.get("to"))
            if time.time() - seen.get(to, 0) > 15 or blocked(to, me["number"]):
                signals[me["number"]].append({"from": to, "msg": {"type": "bye"}})  # offline or blocked
            elif s.get("msg", {}).get("type") in ("offer", "answer", "bye"):
                signals[to].append({"from": me["number"], "msg": s["msg"]})
        out = list(signals[me["number"]])
        signals[me["number"]].clear()
        msgs, names = messages(me["number"], int(d.get("since", 0)))
        return {"msgs": msgs, "signals": out, "names": names, "groups": groups_for(me["number"])}
    raise Fail("Unknown request.")


ICONS = {}


def icon(size):
    """A simple blue-to-purple square with a white circle, drawn without any extra library."""
    if size not in ICONS:
        rows = bytearray()
        c, r = size / 2, size * 0.27
        for y in range(size):
            rows.append(0)
            for x in range(size):
                t = (x + y) / (2 * size)
                px = (10 + int(120 * t), 132 - int(40 * t), 255 - int(40 * t))
                if math.hypot(x - c, y - c) < r:
                    px = (255, 255, 255)
                rows.extend(px)

        def chunk(kind, body):
            data = kind + body
            return struct.pack(">I", len(body)) + data + struct.pack(">I", zlib.crc32(data))
        ICONS[size] = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
                       + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b""))
    return ICONS[size]


MANIFEST = json.dumps({"name": "Nova Phone", "short_name": "Nova", "start_url": "/", "display": "standalone",
                       "background_color": "#000000", "theme_color": "#000000",
                       "icons": [{"src": f"/icon-{n}.png", "sizes": f"{n}x{n}", "type": "image/png", "purpose": "any"} for n in (192, 512)]}).encode()
WORKER = b"self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('fetch',()=>{});"


class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://en.wikipedia.org; media-src 'self' blob: data:; frame-src https: about: data:; worker-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/manifest.webmanifest":
            self.send(200, MANIFEST, "application/manifest+json")
        elif path == "/sw.js":
            self.send(200, WORKER, "application/javascript")
        elif path in ("/icon-192.png", "/icon-512.png"):
            self.send(200, icon(int(path[6:9])), "image/png")
        else:
            self.send(200, PAGE, "text/html; charset=utf-8")

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size < 200_000 or not self.path.startswith("/api/"):
                raise ValueError
            d = json.loads(self.rfile.read(size))
            token = self.headers.get("Authorization", "")[7:]
            ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[-1].strip()
            with lock:
                try:
                    out = handle(self.path[5:], d, ip, token)
                except (ValueError, KeyError, TypeError, AttributeError):
                    traceback.print_exc()
                    raise
            self.send(200, json.dumps(out).encode())
        except Fail as e:
            self.send(400, json.dumps({"error": str(e)}).encode())
        except PermissionError:
            self.send(401, json.dumps({"error": "Please log in again."}).encode())
        except (ValueError, KeyError, TypeError, AttributeError):
            self.send(400, json.dumps({"error": "Bad request."}).encode())
        except Exception:
            traceback.print_exc()  # shows the real problem in this window
            self.send(500, json.dumps({"error": "Server problem. Check the black window."}).encode())


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    print(f"Nova Phone running at http://localhost:{port}")
    ThreadingHTTPServer(("", port), Handler).serve_forever()
