import os
import string
import random

from cs50 import SQL
from datetime import timedelta
from dotenv import load_dotenv
from flask import Flask, flash, jsonify, redirect, render_template, request, session, url_for
from flask_session import Session
from cryptography.fernet import Fernet
from werkzeug.security import check_password_hash, generate_password_hash

from helpers import apology, login_required

app = Flask(__name__)
app.config["SESSION_PERMANENT"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=5)
app.config["SESSION_REFRESH_EACH_REQUEST"] = True
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

db = SQL("sqlite:///passwd_manager.db")

load_dotenv()

FERNET_KEY = os.environ.get("FERNET_KEY")

if not FERNET_KEY:
    raise RuntimeError("Set FERNET_KEY env var")
fernet = Fernet(FERNET_KEY.encode())


@app.after_request
def after_request(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.route("/")
@login_required
def dashboard():
    rows = db.execute("SELECT * FROM credentials WHERE user_id = ?", session["user_id"])
    creds = []
    for r in rows:
        r["password"] = fernet.decrypt(r["password_enc"].encode()).decode()
        creds.append(r)
    user = db.execute("SELECT username FROM users WHERE id = ?", session["user_id"])[0]["username"]
    return render_template("dashboard.html", credentials=creds, username=user)


@app.route("/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        name = request.form.get("name")
        url = request.form.get("url")
        username = request.form.get("username")
        password = request.form.get("password")
        category = request.form.get("category")

        if not username or not password:
            return apology("Brakuje nazwy użytkownika lub hasła", 400)

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        token = fernet.encrypt(password.encode()).decode()
        db.execute(
            "INSERT INTO credentials (user_id, name, url, username, password_enc, category) VALUES (?,?,?,?,?,?)",
            session["user_id"], name, url, username, token, category
        )
        return redirect(url_for("dashboard"))

    return render_template("add.html")


@app.route("/edit/<int:cred_id>", methods=["POST"])
@login_required
def edit(cred_id):
    rows = db.execute("SELECT * FROM credentials WHERE id = ?", cred_id)
    if len(rows) != 1 or rows[0]["user_id"] != session["user_id"]:
        return apology("Nieprawidłowe dane logowania", 400)

    name = request.form.get("name") or rows[0]["name"]
    url = request.form.get("url") or rows[0]["url"]
    username = request.form.get("username") or rows[0]["username"]
    password = request.form.get("password") or fernet.decrypt(rows[0]["password_enc"].encode()).decode()
    category = request.form.get("category") or rows[0]["category"]

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    token = fernet.encrypt(password.encode()).decode()
    db.execute(
        "UPDATE credentials SET name=?, url=?, username=?, password_enc=?, category=?, modified=DATETIME('now') WHERE id=?",
        name, url, username, token, category, cred_id
    )
    return redirect(url_for("dashboard"))


@app.route("/remove", methods=["POST"])
@login_required
def remove():
    cred_id = request.form.get("id")
    db.execute("DELETE FROM credentials WHERE id = ? AND user_id = ?", cred_id, session["user_id"])
    return redirect(url_for("dashboard"))


@app.route("/generate")
@login_required
def generate():
    return render_template("generate.html")


@app.route("/api/generate")
@login_required
def api_generate():
    length = int(request.args.get("len", 16))
    if length < 1 or length > 64:
        return jsonify(password="Długość hasła musi być między 1 a 64")
    alphabet = string.ascii_letters + string.digits + string.punctuation
    pwd = "".join(random.choice(alphabet) for _ in range(length))
    return jsonify(password=pwd)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        new = request.form.get("new_master")
        confirm = request.form.get("confirm_master")
        if not new or new != confirm:
            return apology("Hasła nie pasują do siebie", 400)

        hashed = generate_password_hash(new)
        db.execute(
            "UPDATE users SET hash = ? WHERE id = ?",
            hashed, session["user_id"]
        )
        flash("Hasło zostało zaktualizowane!")
        return redirect(url_for("settings"))

    return render_template("settings.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    session.clear()
    if request.method == "POST":
        user = request.form.get("username")
        pwd = request.form.get("password")
        if not user or not pwd:
            return apology("Musisz podać nazwę użytkownika i hasło", 403)

        rows = db.execute("SELECT * FROM users WHERE username = ?", user)
        if len(rows) != 1 or not check_password_hash(rows[0]["hash"], pwd):
            return apology("Nieprawidłowa nazwa użytkownika/hasło", 403)

        session["user_id"] = rows[0]["id"]
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        user = request.form.get("username")
        pwd = request.form.get("password")
        conf = request.form.get("confirmation")
        if not user or not pwd or pwd != conf:
            return apology("Nieprawidłowa rejestracja", 400)

        if db.execute("SELECT id FROM users WHERE username = ?", user):
            return apology("Nazwa użytkownika jest zajęta", 400)

        db.execute(
            "INSERT INTO users (username, hash) VALUES (?,?)",
            user, generate_password_hash(pwd)
        )
        flash("Zarejestrowano! Zaloguj się.")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/stats")
@login_required
def stats():
    rows = db.execute(
        "SELECT category, COUNT(*) AS cnt FROM credentials WHERE user_id = ? GROUP BY category",
        session["user_id"]
    )
    
    labels = [r["category"] or "Bez kategorii" for r in rows]
    counts = [r["cnt"] for r in rows]
    return render_template("stats.html", labels=labels, counts=counts)


if __name__ == "__main__":
    app.run(debug=True)
