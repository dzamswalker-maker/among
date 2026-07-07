#!/usr/bin/env python3
"""Among — serveur : mur partagé + comptes utilisateurs."""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE, "wall.json")
USERS_FILE = os.path.join(BASE, "users.json")
SESSIONS_FILE = os.path.join(BASE, "sessions.json")
STATIC_DIR = BASE
LOCK = threading.Lock()
REACTION_EMOJIS = {"❤️", "👍", "😂", "😮", "😢"}

LOGIN_ATTEMPTS = {}  # ip -> [timestamps]
MAX_ATTEMPTS = 6
WINDOW_SECONDS = 120

RESET_CODES = {}  # identifier -> {"code": str, "expires": ts, "attempts": int}
RESET_CODE_TTL = 600  # 10 minutes
MAX_CODE_ATTEMPTS = 5

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
BREVO_SENDER_EMAIL = os.environ.get("BREVO_SENDER_EMAIL", "")
BREVO_SENDER_NAME = os.environ.get("BREVO_SENDER_NAME", "Among")


def send_verification_email(to_email, code):
    if not BREVO_API_KEY or not BREVO_SENDER_EMAIL:
        print("[among] BREVO_API_KEY / BREVO_SENDER_EMAIL non configurés, email non envoyé")
        return False
    payload = {
        "sender": {"email": BREVO_SENDER_EMAIL, "name": BREVO_SENDER_NAME},
        "to": [{"email": to_email}],
        "subject": "Among — Code de vérification",
        "textContent": (
            f"Ton code de vérification Among est : {code}\n\n"
            f"Ce code expire dans 10 minutes. Si tu n'es pas à l'origine de cette demande, ignore cet email."
        ),
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=data,
        headers={
            "accept": "application/json",
            "api-key": BREVO_API_KEY,
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        return True
    except urllib.error.HTTPError as e:
        print("[among] échec envoi email (HTTPError):", e.code, e.read())
        return False
    except Exception as e:
        print("[among] échec envoi email:", e)
        return False


def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def load_users():
    return load_json(USERS_FILE, {"users": []})


def save_users(data):
    save_json(USERS_FILE, data)


def load_sessions():
    return load_json(SESSIONS_FILE, {})


def save_sessions(data):
    save_json(SESSIONS_FILE, data)


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 120_000
    ).hex()
    return salt, pwd_hash


def verify_password(password, salt, expected_hash):
    _, computed = hash_password(password, salt)
    return hmac.compare_digest(computed, expected_hash)


def public_user(u):
    return {
        "id": u["id"],
        "first_name": u["first_name"],
        "last_name": u["last_name"],
        "display_name": f"{u['first_name']} {u['last_name']}".strip(),
        "gender": u.get("gender", ""),
        "birthdate": u.get("birthdate", ""),
        "email": u.get("email", ""),
        "phone": u.get("phone", ""),
        "bio": u.get("bio", ""),
        "location": u.get("location", ""),
        "hometown": u.get("hometown", ""),
        "avatar_data": u.get("avatar_data", ""),
        "cover_data": u.get("cover_data", ""),
    }


def find_user_by_identifier(users, identifier):
    identifier = (identifier or "").strip().lower()
    for u in users["users"]:
        if u.get("email", "").lower() == identifier or u.get("phone", "") == identifier:
            return u
    return None


def find_user_by_id(users, user_id):
    for u in users["users"]:
        if u["id"] == user_id:
            return u
    return None


def rate_limited(ip):
    now = time.time()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < WINDOW_SECONDS]
    LOGIN_ATTEMPTS[ip] = attempts
    return len(attempts) >= MAX_ATTEMPTS


def record_attempt(ip):
    LOGIN_ATTEMPTS.setdefault(ip, []).append(time.time())


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def _client_ip(self):
        return self.client_address[0]

    def _auth_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:]
        with LOCK:
            sessions = load_sessions()
            user_id = sessions.get(token)
            if not user_id:
                return None
            users = load_users()
            return find_user_by_id(users, user_id)

    def _serve_static(self, path):
        if path == "/":
            path = "/login.html"
        safe_path = os.path.normpath(path).lstrip("/")
        full_path = os.path.join(STATIC_DIR, safe_path)
        if not full_path.startswith(STATIC_DIR) or not os.path.isfile(full_path):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return
        ctype = "text/html; charset=utf-8"
        if full_path.endswith(".js"):
            ctype = "application/javascript"
        elif full_path.endswith(".css"):
            ctype = "text/css"
        with open(full_path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---------- GET ----------
    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/me":
            user = self._auth_user()
            if not user:
                self._send_json({"error": "unauthorized"}, 401)
                return
            self._send_json({"user": public_user(user)})
            return

        if parsed.path == "/api/posts":
            user = self._auth_user()
            viewer_id = user["id"] if user else None
            with LOCK:
                data = load_json(DATA_FILE, {"posts": []})
            posts = sorted(data["posts"], key=lambda p: p["ts"], reverse=True)
            out = []
            for p in posts:
                p = dict(p)
                reactor_map = p.pop("reactor_map", {})
                p["my_reaction"] = reactor_map.get(viewer_id) if viewer_id else None
                out.append(p)
            self._send_json({"posts": out})
            return

        self._serve_static(parsed.path)

    # ---------- POST ----------
    def do_POST(self):
        parsed = urlparse(self.path)
        body = self._read_json_body()
        ip = self._client_ip()

        if parsed.path == "/api/signup":
            first_name = (body.get("first_name") or "").strip()[:50]
            last_name = (body.get("last_name") or "").strip()[:50]
            gender = (body.get("gender") or "").strip()[:20]
            birthdate = (body.get("birthdate") or "").strip()[:10]
            identifier = (body.get("identifier") or "").strip().lower()[:100]
            password = body.get("password") or ""

            if not first_name or not last_name or not identifier or len(password) < 6:
                self._send_json({"error": "champs invalides ou mot de passe trop court (6+ caractères)"}, 400)
                return

            with LOCK:
                users = load_users()
                if find_user_by_identifier(users, identifier):
                    self._send_json({"error": "un compte existe déjà avec cet identifiant"}, 409)
                    return
                salt, pwd_hash = hash_password(password)
                user = {
                    "id": uuid.uuid4().hex[:12],
                    "first_name": first_name,
                    "last_name": last_name,
                    "gender": gender,
                    "birthdate": birthdate,
                    "email": identifier if "@" in identifier else "",
                    "phone": identifier if "@" not in identifier else "",
                    "salt": salt,
                    "password_hash": pwd_hash,
                    "created_at": int(time.time() * 1000),
                }
                users["users"].append(user)
                save_users(users)

                token = secrets.token_hex(32)
                sessions = load_sessions()
                sessions[token] = user["id"]
                save_sessions(sessions)

            self._send_json({"token": token, "user": public_user(user)}, 201)
            return

        if parsed.path == "/api/login":
            if rate_limited(ip):
                self._send_json({"error": "trop de tentatives, réessaie dans quelques minutes"}, 429)
                return
            identifier = (body.get("identifier") or "").strip().lower()
            password = body.get("password") or ""

            with LOCK:
                users = load_users()
                user = find_user_by_identifier(users, identifier)
                if not user or not verify_password(password, user["salt"], user["password_hash"]):
                    record_attempt(ip)
                    self._send_json({"error": "identifiant ou mot de passe incorrect"}, 401)
                    return

                token = secrets.token_hex(32)
                sessions = load_sessions()
                sessions[token] = user["id"]
                save_sessions(sessions)

            self._send_json({"token": token, "user": public_user(user)})
            return

        if parsed.path == "/api/logout":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                token = auth[7:]
                with LOCK:
                    sessions = load_sessions()
                    sessions.pop(token, None)
                    save_sessions(sessions)
            self._send_json({"ok": True})
            return

        if parsed.path == "/api/profile/update":
            user = self._auth_user()
            if not user:
                self._send_json({"error": "unauthorized"}, 401)
                return
            with LOCK:
                users = load_users()
                u = find_user_by_id(users, user["id"])
                if not u:
                    self._send_json({"error": "not found"}, 404)
                    return
                u["bio"] = (body.get("bio") or "").strip()[:160]
                u["location"] = (body.get("location") or "").strip()[:80]
                u["hometown"] = (body.get("hometown") or "").strip()[:80]
                save_users(users)
                self._send_json({"user": public_user(u)})
            return

        if parsed.path == "/api/profile/photo":
            user = self._auth_user()
            if not user:
                self._send_json({"error": "unauthorized"}, 401)
                return
            photo_type = body.get("type")
            data = body.get("data") or ""
            if photo_type not in ("avatar", "cover"):
                self._send_json({"error": "type invalide"}, 400)
                return
            if not data.startswith("data:image/"):
                self._send_json({"error": "image invalide"}, 400)
                return
            if len(data) > 900_000:
                self._send_json({"error": "image trop volumineuse, choisis-en une plus petite"}, 413)
                return
            with LOCK:
                users = load_users()
                u = find_user_by_id(users, user["id"])
                if not u:
                    self._send_json({"error": "not found"}, 404)
                    return
                u[f"{photo_type}_data"] = data
                save_users(users)
                self._send_json({"user": public_user(u)})
            return

        if parsed.path == "/api/account/search":
            identifier = (body.get("identifier") or "").strip().lower()
            with LOCK:
                users = load_users()
                user = find_user_by_identifier(users, identifier)
            if not user:
                self._send_json({"error": "aucun compte trouvé"}, 404)
                return
            if not user.get("email"):
                self._send_json({"error": "ce compte n'a pas d'email associé, réinitialisation impossible pour l'instant"}, 400)
                return
            code = f"{secrets.randbelow(1000000):06d}"
            RESET_CODES[identifier] = {
                "code": code,
                "expires": time.time() + RESET_CODE_TTL,
                "attempts": 0,
            }
            sent = send_verification_email(user["email"], code)
            if not sent:
                self._send_json({"error": "impossible d'envoyer l'email de vérification, réessaie plus tard"}, 500)
                return
            masked = identifier[:2] + "•••" + identifier[-4:] if len(identifier) > 6 else "•••"
            self._send_json({"found": True, "masked": masked, "code_sent": True})
            return

        if parsed.path == "/api/account/verify-code":
            identifier = (body.get("identifier") or "").strip().lower()
            code = (body.get("code") or "").strip()
            entry = RESET_CODES.get(identifier)
            if not entry:
                self._send_json({"error": "aucune demande en cours pour cet identifiant"}, 400)
                return
            if time.time() > entry["expires"]:
                RESET_CODES.pop(identifier, None)
                self._send_json({"error": "code expiré, refais une demande"}, 400)
                return
            if entry["attempts"] >= MAX_CODE_ATTEMPTS:
                RESET_CODES.pop(identifier, None)
                self._send_json({"error": "trop de tentatives, refais une demande"}, 429)
                return
            if not hmac.compare_digest(code, entry["code"]):
                entry["attempts"] += 1
                self._send_json({"error": "code incorrect"}, 401)
                return
            entry["verified"] = True
            self._send_json({"ok": True})
            return

        if parsed.path == "/api/account/reset-password":
            identifier = (body.get("identifier") or "").strip().lower()
            new_password = body.get("new_password") or ""
            entry = RESET_CODES.get(identifier)
            if not entry or not entry.get("verified") or time.time() > entry["expires"]:
                self._send_json({"error": "vérification requise avant de changer le mot de passe"}, 403)
                return
            if len(new_password) < 6:
                self._send_json({"error": "mot de passe trop court (6+ caractères)"}, 400)
                return
            with LOCK:
                users = load_users()
                user = find_user_by_identifier(users, identifier)
                if not user:
                    self._send_json({"error": "aucun compte trouvé"}, 404)
                    return
                salt, pwd_hash = hash_password(new_password)
                user["salt"] = salt
                user["password_hash"] = pwd_hash
                save_users(users)
            RESET_CODES.pop(identifier, None)
            self._send_json({"ok": True})
            return

        # ----- posts (mur) -----
        m = re.match(r"^/api/posts/([^/]+)/react$", parsed.path)
        if m:
            user = self._auth_user()
            if not user:
                self._send_json({"error": "unauthorized"}, 401)
                return
            post_id = m.group(1)
            emoji = body.get("emoji", "❤️")
            if emoji not in REACTION_EMOJIS:
                emoji = "❤️"
            with LOCK:
                data = load_json(DATA_FILE, {"posts": []})
                for p in data["posts"]:
                    if p["id"] == post_id:
                        p.setdefault("reactions", {})
                        p.setdefault("reactor_map", {})
                        prev = p["reactor_map"].get(user["id"])
                        if prev == emoji:
                            # même réaction -> on l'annule
                            p["reactions"][emoji] = max(0, p["reactions"].get(emoji, 0) - 1)
                            del p["reactor_map"][user["id"]]
                        else:
                            if prev:
                                p["reactions"][prev] = max(0, p["reactions"].get(prev, 0) - 1)
                            p["reactions"][emoji] = p["reactions"].get(emoji, 0) + 1
                            p["reactor_map"][user["id"]] = emoji
                        save_json(DATA_FILE, data)
                        out = dict(p)
                        out["my_reaction"] = p["reactor_map"].get(user["id"])
                        out.pop("reactor_map", None)
                        self._send_json(out)
                        return
            self._send_json({"error": "not found"}, 404)
            return

        m = re.match(r"^/api/posts/([^/]+)/reply$", parsed.path)
        if m:
            post_id = m.group(1)
            text = (body.get("text") or "").strip()[:500]
            if not text:
                self._send_json({"error": "empty"}, 400)
                return
            anon = bool(body.get("anon"))
            owner_id = body.get("owner_id", "")
            author_avatar = ""
            if not anon and owner_id:
                with LOCK:
                    users = load_users()
                    au = find_user_by_id(users, owner_id)
                    if au:
                        author_avatar = au.get("avatar_data", "")
            reply = {
                "id": uuid.uuid4().hex[:10],
                "text": text,
                "author": body.get("author") or "Anonyme",
                "anon": anon,
                "owner_id": owner_id,
                "author_avatar": author_avatar,
                "ts": int(time.time() * 1000),
            }
            with LOCK:
                data = load_json(DATA_FILE, {"posts": []})
                for p in data["posts"]:
                    if p["id"] == post_id:
                        p.setdefault("replies", []).append(reply)
                        save_json(DATA_FILE, data)
                        self._send_json(p)
                        return
            self._send_json({"error": "not found"}, 404)
            return

        if parsed.path == "/api/posts":
            text = (body.get("text") or "").strip()[:500]
            if not text:
                self._send_json({"error": "empty"}, 400)
                return
            anon = bool(body.get("anon"))
            owner_id = body.get("owner_id", "")
            author_avatar = ""
            if not anon and owner_id:
                with LOCK:
                    users = load_users()
                    au = find_user_by_id(users, owner_id)
                    if au:
                        author_avatar = au.get("avatar_data", "")
            post = {
                "id": uuid.uuid4().hex[:10],
                "text": text,
                "author": body.get("author") or "Anonyme",
                "anon": anon,
                "owner_id": owner_id,
                "author_avatar": author_avatar,
                "ts": int(time.time() * 1000),
                "reactions": {},
                "reactor_map": {},
                "replies": [],
            }
            with LOCK:
                data = load_json(DATA_FILE, {"posts": []})
                data["posts"].append(post)
                save_json(DATA_FILE, data)
            out = dict(post)
            out["my_reaction"] = None
            out.pop("reactor_map", None)
            self._send_json(out, 201)
            return

        self._send_json({"error": "not found"}, 404)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        m = re.match(r"^/api/posts/([^/]+)$", parsed.path)
        if not m:
            self._send_json({"error": "not found"}, 404)
            return
        post_id = m.group(1)
        qs = parse_qs(parsed.query)
        owner_id = (qs.get("owner_id") or [""])[0]
        with LOCK:
            data = load_json(DATA_FILE, {"posts": []})
            before = len(data["posts"])
            data["posts"] = [
                p for p in data["posts"]
                if not (p["id"] == post_id and p.get("owner_id") == owner_id and owner_id)
            ]
            if len(data["posts"]) == before:
                self._send_json({"error": "not found or not owner"}, 403)
                return
            save_json(DATA_FILE, data)
        self._send_json({"ok": True})

    def log_message(self, fmt, *args):
        print("[among]", fmt % args)


def main():
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    if not os.path.exists(DATA_FILE):
        save_json(DATA_FILE, {"posts": []})
    if not os.path.exists(USERS_FILE):
        save_json(USERS_FILE, {"users": []})
    if not os.path.exists(SESSIONS_FILE):
        save_json(SESSIONS_FILE, {})
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"Among tourne sur http://0.0.0.0:{port}  (ouvre http://localhost:{port}/)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur.")


if __name__ == "__main__":
    main()
