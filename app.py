import os, re, json, hmac, hashlib, secrets, sqlite3, time, urllib.parse
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

DB = os.getenv("DATABASE_PATH", "replicatedgiefn.db")
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_TELEGRAM_ID = os.getenv("ADMIN_TELEGRAM_ID", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
if not SESSION_SECRET:
    raise RuntimeError("Set SESSION_SECRET to a long random secret before starting.")
if not ADMIN_TELEGRAM_ID or not ADMIN_TELEGRAM_ID.isdigit():
    raise RuntimeError("Set ADMIN_TELEGRAM_ID to your numeric Telegram ID.")

app = FastAPI(title="REPLICATEDGIEFN")
app.mount("/static", StaticFiles(directory="static"), name="static")
login_attempts = {}

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS workers(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          worker_code TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          name TEXT NOT NULL,
          balance_cents INTEGER NOT NULL DEFAULT 0,
          total_earned_cents INTEGER NOT NULL DEFAULT 0,
          total_paid_cents INTEGER NOT NULL DEFAULT 0,
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY, worker_id INTEGER NOT NULL,
          expires_at INTEGER NOT NULL, FOREIGN KEY(worker_id) REFERENCES workers(id)
        );
        CREATE TABLE IF NOT EXISTS payouts(
          id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id INTEGER NOT NULL,
          amount_cents INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL, FOREIGN KEY(worker_id) REFERENCES workers(id)
        );
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
          action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL
        );
        """)
init_db()

def now():
    return datetime.now(timezone.utc).isoformat()

def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return salt.hex() + "$" + digest.hex()

def password_ok(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 310000).hex(), digest_hex)
    except Exception:
        return False

def audit(actor, action, details):
    with db() as c:
        c.execute("INSERT INTO audit(actor,action,details,created_at) VALUES(?,?,?,?)",
                  (str(actor), action, details[:1000], now()))

def get_session(request):
    token = request.cookies.get("rg_session", "")
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        row = c.execute("""SELECT w.* FROM sessions s JOIN workers w ON w.id=s.worker_id
                           WHERE s.token_hash=? AND s.expires_at>? AND w.active=1""",
                        (th, int(time.time()))).fetchone()
    return row

def require_worker(request):
    w = get_session(request)
    if not w:
        raise HTTPException(401, "Войдите в аккаунт")
    return w

def require_admin(request):
    # Admin authority is never taken from client input; only server-side env configuration.
    admin_cookie = request.cookies.get("rg_admin", "")
    expected = hmac.new(SESSION_SECRET.encode(), ("admin:"+ADMIN_TELEGRAM_ID).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(admin_cookie, expected):
        raise HTTPException(403, "Нет доступа администратора")
    return ADMIN_TELEGRAM_ID

@app.get("/", response_class=HTMLResponse)
def home():
    return pathlib.Path("static/index.html").read_text(encoding="utf-8")

@app.get("/health")
def health():
    return {"ok": True, "service": "REPLICATEDGIEFN"}

@app.post("/api/login")
async def login(request: Request):
    data = await request.json()
    code = str(data.get("worker_id","")).strip().upper()
    password = str(data.get("password",""))
    ip = request.client.host if request.client else "unknown"
    key = ip + ":" + code
    recent = [t for t in login_attempts.get(key, []) if time.time()-t < 900]
    if len(recent) >= 8:
        raise HTTPException(429, "Слишком много попыток. Попробуйте позже.")
    with db() as c:
        w = c.execute("SELECT * FROM workers WHERE worker_code=? AND active=1", (code,)).fetchone()
    if not w or not password_ok(password, w["password_hash"]):
        recent.append(time.time()); login_attempts[key] = recent
        raise HTTPException(401, "Неверный ID или пароль")
    login_attempts.pop(key, None)
    token = secrets.token_urlsafe(32)
    th = hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        c.execute("INSERT INTO sessions(token_hash,worker_id,expires_at) VALUES(?,?,?)",
                  (th, w["id"], int(time.time())+60*60*12))
    response = JSONResponse({"ok": True})
    response.set_cookie("rg_session", token, httponly=True, secure=True, samesite="strict", max_age=43200)
    return response

@app.post("/api/logout")
def logout(request: Request):
    token = request.cookies.get("rg_session","")
    if token:
        with db() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
    response = JSONResponse({"ok": True})
    response.delete_cookie("rg_session")
    return response

@app.get("/api/me")
def me(request: Request):
    w = require_worker(request)
    with db() as c:
        rank = c.execute("SELECT COUNT(*)+1 n FROM workers WHERE active=1 AND total_earned_cents>?", (w["total_earned_cents"],)).fetchone()["n"]
    return {"worker_id":w["worker_code"],"name":w["name"],"balance":w["balance_cents"]/100,
            "earned":w["total_earned_cents"]/100,"paid":w["total_paid_cents"]/100,"rank":rank}

@app.get("/api/leaderboard")
def leaderboard(request: Request):
    require_worker(request)
    with db() as c:
        rows = c.execute("SELECT name,total_earned_cents FROM workers WHERE active=1 ORDER BY total_earned_cents DESC LIMIT 3").fetchall()
    return [{"name":r["name"],"earned":r["total_earned_cents"]/100} for r in rows]

@app.post("/api/payout")
async def payout(request: Request):
    w = require_worker(request)
    data = await request.json()
    try: amount = int(round(float(data.get("amount",0))*100))
    except Exception: amount = 0
    if amount <= 0 or amount > w["balance_cents"]:
        raise HTTPException(400, "Проверьте сумму и доступный баланс")
    with db() as c:
        c.execute("UPDATE workers SET balance_cents=balance_cents-? WHERE id=?", (amount,w["id"]))
        c.execute("INSERT INTO payouts(worker_id,amount_cents,created_at) VALUES(?,?,?)",(w["id"],amount,now()))
    audit(w["worker_code"],"payout_requested",str(amount))
    return {"ok":True}

@app.get("/api/admin/check")
def admin_check(request: Request):
    require_admin(request)
    return {"ok":True}

@app.post("/api/admin/login")
async def admin_login(request: Request):
    # This endpoint requires a one-time admin setup code; no public self-registration.
    data = await request.json()
    setup = os.getenv("ADMIN_SETUP_CODE","")
    if not setup or not hmac.compare_digest(str(data.get("setup_code","")), setup):
        raise HTTPException(403,"Неверный код администратора")
    token = hmac.new(SESSION_SECRET.encode(), ("admin:"+ADMIN_TELEGRAM_ID).encode(), hashlib.sha256).hexdigest()
    response = JSONResponse({"ok":True})
    response.set_cookie("rg_admin",token,httponly=True,secure=True,samesite="strict",max_age=3600)
    return response

@app.post("/api/admin/workers")
async def create_worker(request: Request):
    actor = require_admin(request)
    data = await request.json()
    name = str(data.get("name","")).strip()[:60]
    if not name: raise HTTPException(400,"Укажите имя")
    code = "WG-" + secrets.token_hex(3).upper()
    password = secrets.token_urlsafe(9)
    with db() as c:
        c.execute("INSERT INTO workers(worker_code,password_hash,name,created_at) VALUES(?,?,?,?)",
                  (code,password_hash(password),name,now()))
    audit(actor,"worker_created",code)
    # Password is returned exactly once and is never stored in plaintext.
    return {"worker_id":code,"password":password,"notice":"Сохраните пароль: повторно он не показывается."}

@app.get("/api/admin/workers")
def admin_workers(request: Request):
    require_admin(request)
    with db() as c:
        rows=c.execute("SELECT worker_code,name,balance_cents,total_earned_cents,active FROM workers ORDER BY id DESC").fetchall()
    return [dict(worker_id=r["worker_code"],name=r["name"],balance=r["balance_cents"]/100,
                 earned=r["total_earned_cents"]/100,active=bool(r["active"])) for r in rows]

@app.post("/api/admin/adjust")
async def adjust(request: Request):
    actor=require_admin(request); data=await request.json()
    code=str(data.get("worker_id","")).upper()
    try: amount=int(round(float(data.get("amount",0))*100))
    except Exception: amount=0
    if amount==0: raise HTTPException(400,"Сумма не может быть нулевой")
    with db() as c:
        w=c.execute("SELECT id,balance_cents,total_earned_cents FROM workers WHERE worker_code=?",(code,)).fetchone()
        if not w: raise HTTPException(404,"Воркер не найден")
        if w["balance_cents"]+amount<0: raise HTTPException(400,"Недостаточно средств")
        c.execute("UPDATE workers SET balance_cents=balance_cents+?, total_earned_cents=total_earned_cents+? WHERE id=?",
                  (amount,max(0,amount),w["id"]))
    audit(actor,"balance_adjusted",f"{code}:{amount}")
    return {"ok":True}

@app.post("/api/admin/reset-password")
async def reset_password(request: Request):
    actor=require_admin(request); data=await request.json(); code=str(data.get("worker_id","")).upper()
    password=secrets.token_urlsafe(9)
    with db() as c:
        cur=c.execute("UPDATE workers SET password_hash=? WHERE worker_code=?",(password_hash(password),code))
        if cur.rowcount==0: raise HTTPException(404,"Воркер не найден")
        w=c.execute("SELECT id FROM workers WHERE worker_code=?",(code,)).fetchone()
        c.execute("DELETE FROM sessions WHERE worker_id=?",(w["id"],))
    audit(actor,"password_reset",code)
    return {"worker_id":code,"password":password,"notice":"Новый пароль показан один раз."}

@app.post("/api/admin/toggle-worker")
async def toggle_worker(request: Request):
    actor=require_admin(request); data=await request.json(); code=str(data.get("worker_id","")).upper()
    with db() as c:
        cur=c.execute("UPDATE workers SET active=1-active WHERE worker_code=?",(code,))
        if cur.rowcount==0: raise HTTPException(404,"Воркер не найден")
    audit(actor,"worker_status_toggled",code)
    return {"ok":True}

@app.get("/api/admin/payouts")
def admin_payouts(request: Request):
    require_admin(request)
    with db() as c:
        rows=c.execute("""SELECT p.id,w.worker_code,w.name,p.amount_cents,p.status,p.created_at
                          FROM payouts p JOIN workers w ON w.id=p.worker_id ORDER BY p.id DESC""").fetchall()
    return [dict(id=r["id"],worker_id=r["worker_code"],name=r["name"],amount=r["amount_cents"]/100,
                 status=r["status"],created_at=r["created_at"]) for r in rows]

@app.post("/api/admin/payout-status")
async def payout_status(request: Request):
    actor=require_admin(request); data=await request.json()
    pid=int(data.get("id",0)); status=str(data.get("status",""))
    if status not in ("paid","rejected"): raise HTTPException(400,"Недопустимый статус")
    with db() as c:
        p=c.execute("SELECT * FROM payouts WHERE id=? AND status='pending'",(pid,)).fetchone()
        if not p: raise HTTPException(404,"Заявка не найдена или уже обработана")
        if status=="rejected":
            c.execute("UPDATE workers SET balance_cents=balance_cents+? WHERE id=?",(p["amount_cents"],p["worker_id"]))
        else:
            c.execute("UPDATE workers SET total_paid_cents=total_paid_cents+? WHERE id=?",(p["amount_cents"],p["worker_id"]))
        c.execute("UPDATE payouts SET status=? WHERE id=?",(status,pid))
    audit(actor,"payout_"+status,str(pid))
    return {"ok":True}

@app.get("/api/admin/audit")
def admin_audit(request: Request):
    require_admin(request)
    with db() as c:
        rows=c.execute("SELECT actor,action,details,created_at FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return [dict(r) for r in rows]

# Admin access cookie is issued only after setup-code validation. Keep setup code private.
