"""
MMark — простой мессенджер в духе Telegram.
Backend: FastAPI + WebSocket + SQLite.

Запуск:
    pip install -r requirements.txt
    uvicorn app:app --reload
Открыть: http://127.0.0.1:8000

Для теста откройте вкладку в двух окнах браузера и зарегистрируйте два аккаунта.
"""
import os
import time
import secrets
import hashlib
import threading
import sqlite3
from typing import Optional

from fastapi import FastAPI, HTTPException, Header, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "mmark.db")

_lock = threading.Lock()
online = {}  # user_id -> WebSocket

app = FastAPI(title="MMark")


def get_conn():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


conn = get_conn()
conn.executescript(
    """
    CREATE TABLE IF NOT EXISTS users(
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT UNIQUE NOT NULL,
        phash         TEXT NOT NULL,
        salt          TEXT NOT NULL,
        display_name  TEXT,
        about         TEXT DEFAULT '',
        avatar_color  TEXT DEFAULT '#4a7cff',
        theme         TEXT DEFAULT 'dark',
        sound         INTEGER DEFAULT 1,
        created_at    INTEGER
    );
    CREATE TABLE IF NOT EXISTS tokens(
        token       TEXT PRIMARY KEY,
        user_id     INTEGER NOT NULL,
        created_at  INTEGER
    );
    CREATE TABLE IF NOT EXISTS messages(
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        sender    INTEGER NOT NULL,
        receiver  INTEGER NOT NULL,
        text      TEXT NOT NULL,
        ts        INTEGER NOT NULL,
        read      INTEGER DEFAULT 0
    );
    """
)
conn.commit()


def q(sql, args=(), fetch="all"):
    with _lock:
        cur = conn.execute(sql, args)
        if fetch == "one":
            return cur.fetchone()
        return cur.fetchall()


def execute(sql, args=()):
    with _lock:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur.lastrowid


def hash_pw(pw, salt):
    return hashlib.sha256((salt + pw).encode()).hexdigest()


def get_user_by_token(token):
    if not token:
        return None
    return q(
        "SELECT u.* FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token = ?",
        (token,),
        fetch="one",
    )


def auth(header_token):
    user = get_user_by_token(header_token)
    if not user:
        raise HTTPException(401, "Требуется вход")
    return user


def public_user(u):
    return {
        "id": u["id"],
        "username": u["username"],
        "display_name": u["display_name"] or u["username"],
        "about": u["about"] or "",
        "avatar_color": u["avatar_color"],
        "theme": u["theme"] or "dark",
        "sound": bool(u["sound"]),
    }


class Credentials(BaseModel):
    username: str
    password: str


class SettingsIn(BaseModel):
    display_name: Optional[str] = None
    about: Optional[str] = None
    avatar_color: Optional[str] = None
    theme: Optional[str] = None
    sound: Optional[bool] = None
    old_password: Optional[str] = None
    new_password: Optional[str] = None


@app.get("/")
def index():
    return FileResponse(os.path.join(BASE_DIR, "static", "index.html"))


@app.post("/api/register")
def register(c: Credentials):
    username = c.username.strip().lower()
    if len(username) < 3:
        raise HTTPException(400, "Логин: минимум 3 символа")
    if len(c.password) < 6:
        raise HTTPException(400, "Пароль: минимум 6 символов")
    salt = secrets.token_hex(8)
    with _lock:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise HTTPException(400, "Этот логин уже занят")
    uid = execute(
        "INSERT INTO users(username, phash, salt, display_name, created_at) VALUES(?,?,?,?,?)",
        (username, hash_pw(c.password, salt), salt, username, int(time.time())),
    )
    token = secrets.token_hex(24)
    execute("INSERT INTO tokens(token, user_id, created_at) VALUES(?,?,?)", (token, uid, int(time.time())))
    return {"token": token}


@app.post("/api/login")
def login(c: Credentials):
    u = q("SELECT * FROM users WHERE username = ?", (c.username.strip().lower(),), fetch="one")
    if not u or hash_pw(c.password, u["salt"]) != u["phash"]:
        raise HTTPException(401, "Неверный логин или пароль")
    token = secrets.token_hex(24)
    execute("INSERT INTO tokens(token, user_id, created_at) VALUES(?,?,?)", (token, u["id"], int(time.time())))
    return {"token": token}


@app.post("/api/logout")
def logout(authorization: str = Header(None)):
    execute("DELETE FROM tokens WHERE token = ?", (authorization,))
    return {"ok": True}


@app.get("/api/me")
def me(authorization: str = Header(None)):
    u = auth(authorization)
    return public_user(u)


@app.post("/api/settings")
def update_settings(s: SettingsIn, authorization: str = Header(None)):
    u = auth(authorization)
    fields = {}
    if s.display_name is not None:
        name = s.display_name.strip()
        if not name:
            raise HTTPException(400, "Имя не может быть пустым")
        if len(name) > 40:
            raise HTTPException(400, "Имя слишком длинное (до 40 символов)")
        fields["display_name"] = name
    if s.about is not None:
        fields["about"] = s.about.strip()[:200]
    if s.avatar_color is not None:
        color = s.avatar_color.strip()
        if not (color.startswith("#") and len(color) == 7):
            raise HTTPException(400, "Цвет в формате #RRGGBB")
        fields["avatar_color"] = color
    if s.theme is not None:
        if s.theme not in ("dark", "light"):
            raise HTTPException(400, "Неизвестная тема")
        fields["theme"] = s.theme
    if s.sound is not None:
        fields["sound"] = 1 if s.sound else 0
    if s.new_password:
        if not s.old_password or hash_pw(s.old_password, u["salt"]) != u["phash"]:
            raise HTTPException(400, "Текущий пароль неверен")
        if len(s.new_password) < 6:
            raise HTTPException(400, "Новый пароль: минимум 6 символов")
        salt = secrets.token_hex(8)
        fields["phash"] = hash_pw(s.new_password, salt)
        fields["salt"] = salt
        execute("DELETE FROM tokens WHERE token = ?", (authorization,))
        token = secrets.token_hex(24)
        execute("INSERT INTO tokens(token, user_id, created_at) VALUES(?,?,?)", (token, u["id"], int(time.time())))
    if fields:
        sets = ", ".join(k + " = ?" for k in fields)
        execute("UPDATE users SET " + sets + " WHERE id = ?", (*fields.values(), u["id"]))
    fresh = q("SELECT * FROM users WHERE id = ?", (u["id"],), fetch="one")
    resp = public_user(fresh)
    if s.new_password:
        resp["token"] = token
    return resp


@app.get("/api/users")
def users_list(authorization: str = Header(None)):
    u = auth(authorization)
    me = u["id"]
    rows = q(
        """
        SELECT u.id, u.username, u.display_name, u.about, u.avatar_color,
          (SELECT m.text FROM messages m
             WHERE (m.sender = u.id AND m.receiver = ?) OR (m.sender = ? AND m.receiver = u.id)
             ORDER BY m.ts DESC LIMIT 1) AS last_text,
          (SELECT m.ts FROM messages m
             WHERE (m.sender = u.id AND m.receiver = ?) OR (m.sender = ? AND m.receiver = u.id)
             ORDER BY m.ts DESC LIMIT 1) AS last_ts,
          (SELECT COUNT(*) FROM messages m WHERE m.sender = u.id AND m.receiver = ? AND m.read = 0) AS unread
        FROM users u WHERE u.id <> ?
        ORDER BY (last_ts IS NULL), last_ts DESC, u.username
        """,
        (me, me, me, me, me, me),
    )
    return [
        {
            "id": r["id"],
            "username": r["username"],
            "display_name": r["display_name"] or r["username"],
            "about": r["about"] or "",
            "avatar_color": r["avatar_color"],
            "online": r["id"] in online,
            "last_text": r["last_text"],
            "last_ts": r["last_ts"],
            "unread": r["unread"],
        }
        for r in rows
    ]


@app.get("/api/history/{user_id}")
def history(user_id: int, authorization: str = Header(None)):
    u = auth(authorization)
    rows = q(
        "SELECT * FROM messages WHERE (sender = ? AND receiver = ?) OR (sender = ? AND receiver = ?) ORDER BY ts",
        (u["id"], user_id, user_id, u["id"]),
    )
    return [dict(r) for r in rows]


@app.post("/api/read/{user_id}")
async def mark_read(user_id: int, authorization: str = Header(None)):
    u = auth(authorization)
    q("UPDATE messages SET read = 1 WHERE sender = ? AND receiver = ?", (user_id, u["id"]))
    ws = online.get(user_id)
    if ws:
        try:
            await ws.send_json({"type": "read", "reader": u["id"]})
        except Exception:
            pass
    return {"ok": True}


@app.delete("/api/account")
def delete_account(authorization: str = Header(None)):
    u = auth(authorization)
    execute("DELETE FROM messages WHERE sender = ? OR receiver = ?", (u["id"], u["id"]))
    execute("DELETE FROM tokens WHERE user_id = ?", (u["id"],))
    execute("DELETE FROM users WHERE id = ?", (u["id"],))
    online.pop(u["id"], None)
    return {"ok": True}


async def broadcast(payload):
    for ws in list(online.values()):
        try:
            await ws.send_json(payload)
        except Exception:
            pass


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    user = get_user_by_token(ws.query_params.get("token"))
    if not user:
        await ws.close(code=4401)
        return
    uid = user["id"]
    online[uid] = ws
    await broadcast({"type": "presence", "user_id": uid, "online": True})
    try:
        while True:
            data = await ws.receive_json()
            kind = data.get("type")
            if kind == "msg":
                text = str(data.get("text", "")).strip()[:4000]
                to = int(data.get("to", 0))
                if not text:
                    continue
                if not q("SELECT 1 FROM users WHERE id = ?", (to,), fetch="one"):
                    continue
                ts = int(time.time())
                mid = execute(
                    "INSERT INTO messages(sender, receiver, text, ts) VALUES(?,?,?,?)",
                    (uid, to, text, ts),
                )
                await ws.send_json({"type": "sent", "temp_id": data.get("temp_id"), "id": mid, "ts": ts})
                peer = online.get(to)
                if peer:
                    await peer.send_json(
                        {"type": "message", "id": mid, "from": uid, "text": text, "ts": ts}
                    )
            elif kind == "typing":
                peer = online.get(int(data.get("to", 0)))
                if peer:
                    await peer.send_json({"type": "typing", "from": uid})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if online.get(uid) is ws:
            del online[uid]
            await broadcast({"type": "presence", "user_id": uid, "online": False})
