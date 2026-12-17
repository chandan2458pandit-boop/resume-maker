import json, os, re, secrets, sqlite3, time
from flask import Flask, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "resume.db")
KEY_FILE = os.path.join(HERE, "secret.key")
if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, "w") as f:
        f.write(secrets.token_hex(32))

app = Flask(__name__, static_folder=HERE, static_url_path="")
with open(KEY_FILE) as f:
    app.secret_key = f.read()
app.config.update(SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=2_000_000)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()


with sqlite3.connect(DB) as con, open(os.path.join(HERE, "schema.sql")) as f:
    con.executescript(f.read())


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def fail(message, status=400):
    return jsonify(error=message), status


def find(email):
    return db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def current_user():
    user = db().execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    # A password change ends older sessions.
    if user and session.get("v") == user["password_hash"][-16:]:
        return user


def sign_in(user):
    session["uid"] = user["id"]
    session["v"] = user["password_hash"][-16:]


def credentials():
    d = body()
    return str(d.get("email", "")).strip().lower(), str(d.get("password", ""))


@app.get("/")
def home():
    return app.send_static_file("index.html")


@app.post("/api/register")
def register():
    email, password = credentials()
    if not re.fullmatch(r"\S+@\S+\.\S+", email):
        return fail("Enter a valid email address.")
    if len(password) < 4:
        return fail("Use a password of at least 4 characters.")
    try:
        with db():
            db().execute("INSERT INTO users(email,password_hash) VALUES(?,?)",
                         (email, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return fail("That email already has an account. Sign in instead.")
    sign_in(find(email))
    return jsonify(ok=True)


@app.route("/api/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return app.send_static_file("index.html")
    email, password = credentials()
    user = find(email)
    if not user or not check_password_hash(user["password_hash"], password):
        return fail("Email or password doesn’t match.", 401)
    sign_in(user)
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/forgot")
def forgot():
    email, _ = credentials()
    user = find(email)
    code = None
    if user:
        code = f"{secrets.randbelow(10**6):06d}"
        with db():
            db().execute("UPDATE users SET reset_hash=?, reset_expires=?, reset_tries=0 WHERE id=?",
                         (generate_password_hash(code), int(time.time()) + 600, user["id"]))
        # Stands in for an email. Send this by SMTP before putting the site online.
        print(f"\n*** Reset code for {email}: {code} (valid 10 minutes) ***\n", flush=True)
    return jsonify(ok=True, code=code)


@app.post("/api/reset")
def reset():
    email, password = credentials()
    code = str(body().get("code", "")).strip()
    user = find(email)
    if len(password) < 4:
        return fail("Use a password of at least 4 characters.")
    bad = "That code is wrong or has expired."
    if not user or not user["reset_hash"] or user["reset_expires"] < time.time() or user["reset_tries"] >= 5:
        return fail(bad)
    if not check_password_hash(user["reset_hash"], code):
        with db():
            db().execute("UPDATE users SET reset_tries=reset_tries+1 WHERE id=?", (user["id"],))
        return fail(bad)
    with db():
        db().execute("UPDATE users SET password_hash=?, reset_hash=NULL, reset_expires=NULL, reset_tries=0 WHERE id=?",
                     (generate_password_hash(password), user["id"]))
    return jsonify(ok=True)


@app.route("/api/resume", methods=["GET", "PUT"])
def resume():
    user = current_user()
    if not user:
        return fail("Sign in first.", 401)
    if request.method == "PUT":
        with db():
            db().execute("UPDATE users SET resume=? WHERE id=?", (json.dumps(body()), user["id"]))
        return jsonify(ok=True)
    return jsonify(resume=json.loads(user["resume"]) if user["resume"] else None)


@app.route("/api/ratings", methods=["GET", "POST"])
def ratings():
    user = current_user()
    if not user:
        return fail("Sign in first.", 401)
    if request.method == "POST":
        stars = body().get("stars")
        if stars not in (1, 2, 3, 4, 5):
            return fail("Choose 1 to 5 stars.")
        comment = str(body().get("comment", "")).strip()[:500]
        with db():
            db().execute("INSERT INTO ratings VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE "
                         "SET stars=excluded.stars, comment=excluded.comment",
                         (user["id"], stars, comment))
    total = db().execute("SELECT COUNT(*) n, ROUND(AVG(stars),1) a FROM ratings").fetchone()
    rows = db().execute("SELECT stars, comment FROM ratings WHERE comment<>'' "
                        "ORDER BY rowid DESC LIMIT 10").fetchall()
    return jsonify(count=total["n"], average=total["a"], reviews=[dict(r) for r in rows])


@app.errorhandler(404)
def not_found(error):
    if request.method == "GET" and not request.path.startswith("/api/"):
        return app.send_static_file("index.html")
    return fail("Not found.", 404)


if __name__ == "__main__":
    app.run(port=5000)
