import os
import secrets
import requests

from flask import (
    Flask, render_template, redirect,
    request, session, url_for
)

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-key")
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

CLIENT_ID = os.environ.get("DISCORD_CLIENT_ID")
CLIENT_SECRET = os.environ.get("DISCORD_CLIENT_SECRET")
REDIRECT_URI = os.environ.get("DISCORD_REDIRECT_URI")

DISCORD_API = "https://discord.com/api/v10"


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login")
def login():
    if not CLIENT_ID or not CLIENT_SECRET or not REDIRECT_URI:
        return "إعدادات Discord غير مكتملة في Render", 500

    state = secrets.token_urlsafe(32)
    session["oauth_state"] = state

    discord_url = (
        "https://discord.com/oauth2/authorize"
        f"?client_id={CLIENT_ID}"
        "&response_type=code"
        f"&redirect_uri={requests.utils.quote(REDIRECT_URI, safe='')}"
        "&scope=identify"
        f"&state={state}"
    )

    return redirect(discord_url)


@app.route("/callback")
def callback():
    if request.args.get("error"):
        return "تم إلغاء تسجيل الدخول.", 400

    code = request.args.get("code")
    state = request.args.get("state")
    saved_state = session.pop("oauth_state", None)

    if not code or not saved_state or not state:
        return "بيانات تسجيل الدخول ناقصة.", 400

    if not secrets.compare_digest(state, saved_state):
        return "طلب تسجيل دخول غير صالح.", 400

    try:
        token_response = requests.post(
            f"{DISCORD_API}/oauth2/token",
            data={
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded"
            },
            timeout=15
        )

        token_response.raise_for_status()
        access_token = token_response.json()["access_token"]

        user_response = requests.get(
            f"{DISCORD_API}/users/@me",
            headers={
                "Authorization": f"Bearer {access_token}"
            },
            timeout=15
        )

        user_response.raise_for_status()
        user = user_response.json()

        session.clear()
        session["user"] = {
            "id": user["id"],
            "username": user["username"],
            "avatar": user.get("avatar")
        }

        return redirect(url_for("dashboard"))

    except requests.RequestException:
        return "حدث خطأ أثناء الاتصال بـ Discord. حاول مرة أخرى.", 502


@app.route("/dashboard")
def dashboard():
    user = session.get("user")

    if not user:
        return redirect(url_for("home"))

    return render_template("dashboard.html", user=user)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
