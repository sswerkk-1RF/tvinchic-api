import hashlib
import hmac
import json
import os
import sqlite3
from urllib.parse import parse_qsl
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

BOT_TOKEN = os.environ["ORBIT_BOT_TOKEN"]
ALLOW_UNVERIFIED = os.environ.get("ALLOW_UNVERIFIED_INIT_DATA", "0") == "1"
DB_PATH = "tvinchic.db"

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "user_id INTEGER PRIMARY KEY, username TEXT, name TEXT, "
        "age INT, city TEXT, photo TEXT, bio TEXT)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS swipes ("
        "from_id INT, to_id INT, action TEXT, UNIQUE(from_id, to_id))"
    )
    con.commit()
    con.close()


init_db()


def verify_init_data(init_data: str, dev_user_id: str = "") -> dict:
    if ALLOW_UNVERIFIED:
        if init_data:
            pairs = dict(parse_qsl(init_data, keep_blank_values=True))
            if "user" in pairs:
                try:
                    return json.loads(pairs["user"])
                except Exception:
                    pass
        if dev_user_id.isdigit():
            return {"id": int(dev_user_id), "username": f"dev_{dev_user_id}"}
        return {"id": 1001, "username": "orbit_test"}

    if not init_data:
        raise HTTPException(401, "Missing initData")
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        raise HTTPException(401, "Missing hash")
    check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc_hash = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc_hash, received_hash):
        raise HTTPException(401, "Invalid initData signature")
    return json.loads(pairs["user"])


class ProfileIn(BaseModel):
    name: str
    age: int
    city: str
    photo: str = ""
    bio: str = ""


class SwipeIn(BaseModel):
    target_id: int
    action: str


@app.post("/api/profile")
def save_profile(
    body: ProfileIn,
    x_init_data: str = Header(default=""),
    x_dev_user: str = Header(default=""),
):
    user = verify_init_data(x_init_data, x_dev_user)
    con = sqlite3.connect(DB_PATH)
    con.execute(
        """
        INSERT INTO users (user_id, username, name, age, city, photo, bio)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
          username=excluded.username, name=excluded.name, age=excluded.age,
          city=excluded.city, photo=excluded.photo, bio=excluded.bio
        """,
        (
            user["id"],
            user.get("username", ""),
            body.name,
            body.age,
            body.city,
            body.photo,
            body.bio,
        ),
    )
    con.commit()
    con.close()
    return {"ok": True}


@app.get("/api/feed")
def get_feed(
    x_init_data: str = Header(default=""),
    x_dev_user: str = Header(default=""),
):
    user = verify_init_data(x_init_data, x_dev_user)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        """
        SELECT * FROM users
        WHERE user_id != ?
          AND user_id NOT IN (SELECT to_id FROM swipes WHERE from_id = ?)
        LIMIT 30
        """,
        (user["id"], user["id"]),
    ).fetchall()
    con.close()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/swipe")
def swipe(
    body: SwipeIn,
    x_init_data: str = Header(default=""),
    x_dev_user: str = Header(default=""),
):
    user = verify_init_data(x_init_data, x_dev_user)
    uid = user["id"]
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "INSERT OR REPLACE INTO swipes (from_id, to_id, action) VALUES (?, ?, ?)",
        (uid, body.target_id, body.action),
    )
    matched = False
    if body.action == "like":
        row = con.execute(
            "SELECT 1 FROM swipes WHERE from_id = ? AND to_id = ? AND action = 'like'",
            (body.target_id, uid),
        ).fetchone()
        matched = bool(row)
    con.commit()
    con.close()
    return {"ok": True, "matched": matched}


@app.get("/api/matches")
def matches(
    x_init_data: str = Header(default=""),
    x_dev_user: str = Header(default=""),
):
    user = verify_init_data(x_init_data, x_dev_user)
    uid = user["id"]
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        """
        SELECT u.* FROM swipes s1
        JOIN swipes s2 ON s1.from_id = s2.to_id AND s1.to_id = s2.from_id
        JOIN users u ON u.user_id = s1.to_id
        WHERE s1.from_id = ? AND s1.action = 'like' AND s2.action = 'like'
        """,
        (uid,),
    ).fetchall()
    con.close()
    return {"items": [dict(r) for r in rows]}
@app.get("/api/debug/users")
def debug_users():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    users = [dict(r) for r in con.execute("SELECT * FROM users").fetchall()]
    swipes = [dict(r) for r in con.execute("SELECT * FROM swipes").fetchall()]
    con.close()
    return {"users_count": len(users), "users": users, "swipes": swipes}
    
