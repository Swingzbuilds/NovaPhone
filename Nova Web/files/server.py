"""Nova Phone website.  Run:  python server.py   then open  http://localhost:8000
Only Python's standard library is needed. Data is kept in nova.db next to this file."""
import hashlib, hmac, json, os, re, secrets, sqlite3, threading, time, traceback
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
PAGE = (HERE / "page.html").read_bytes()
db = sqlite3.connect(HERE / "nova.db", check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, number TEXT UNIQUE, name TEXT, salt BLOB, pw BLOB);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, uid INTEGER, made REAL);
CREATE TABLE IF NOT EXISTS contacts(uid INTEGER, number TEXT, label TEXT, PRIMARY KEY(uid, number));
CREATE TABLE IF NOT EXISTS blocks(uid INTEGER, number TEXT, PRIMARY KEY(uid, number));
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, text TEXT, ts REAL);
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
    row = db.execute("SELECT u.id,u.number,u.name,t.made FROM tokens t JOIN users u ON u.id=t.uid WHERE t.hash=?",
                     (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if not row or time.time() - row[3] > TOKEN_DAYS * 86400:
        raise PermissionError
    return {"id": row[0], "number": row[1], "name": row[2]}


def blocked(by, number):
    return db.execute("SELECT 1 FROM blocks b JOIN users u ON u.id=b.uid WHERE u.number=? AND b.number=?",
                      (by, number)).fetchone() is not None


def contacts(uid):
    return [{"number": n, "label": l} for n, l in db.execute("SELECT number,label FROM contacts WHERE uid=?", (uid,))]


def messages(num, since):
    return [{"id": i, "from": a, "to": b, "text": t} for i, a, b, t in db.execute(
        "SELECT id,sender,receiver,text FROM msgs WHERE (sender=? OR receiver=?) AND id>? ORDER BY id LIMIT 300",
        (num, num, since))]


def handle(route, d, ip, token):
    if route == "signup":
        if limited(ip, "signup", 5, 3600):
            raise Fail("Too many sign-ups. Try later.")
        name, pw = str(d.get("name", "")).strip()[:20], str(d.get("password", ""))
        if not name or not 8 <= len(pw) <= 100:
            raise Fail("Enter a name and a password of 8 or more characters.")
        for _ in range(50):
            number = "999" + "".join(secrets.choice("0123456789") for _ in range(7))
            salt = os.urandom(16)
            try:
                cur = db.execute("INSERT INTO users(number,name,salt,pw) VALUES(?,?,?,?)", (number, name, salt, hash_pw(pw, salt)))
                db.commit()
                return {"token": new_token(cur.lastrowid), "number": number}
            except sqlite3.IntegrityError:
                continue
        raise Fail("Couldn't make a number. Try again.")
    if route == "login":
        if limited(ip, "login", 10):
            raise Fail("Too many tries. Wait a minute.")
        row = db.execute("SELECT id,salt,pw FROM users WHERE number=?", (norm(d.get("number")),)).fetchone()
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
        return {"me": {"number": me["number"], "name": me["name"]}, "contacts": contacts(me["id"]), "msgs": messages(me["number"], 0)}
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
        return {"msgs": messages(me["number"], int(d.get("since", 0))), "signals": out}
    raise Fail("Unknown request.")


class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://en.wikipedia.org; media-src 'self' blob: data:; frame-src about: data:; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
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
