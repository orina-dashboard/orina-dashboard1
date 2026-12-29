
import os
import secrets
import requests

from urllib.parse import urlencode
from datetime import timedelta

from flask import (
    Flask, render_template, redirect,
    request, session, url_for
)

app = Flask(__name__)

# إعدادات الجلسة
SECRET_KEY = os.environ.get("FLASK_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError("FLASK_SECRET_KEY غير موجود في Render")

app.secret_key = SECRET_KEY
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=15)

# إعدادات Discord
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

    session.clear()
    session.permanent = True
    session["oauth_state"] = state

    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": "identify",
        "state": state
    }

    discord_url = (
        "https://discord.com/oauth2/authorize?"
        + urlencode(params)
    )

    return redirect(discord_url)


@app.route("/callback")
def callback():
    if request.args.get("error"):
        return "تم إلغاء تسجيل الدخول.", 400

    code = request.args.get("code")
    state = request.args.get("state")
    saved_state = session.get("oauth_state")

    if not code:
        return "Discord لم يرسل code", 400

    if not state:
        return "Discord لم يرسل state", 400

    if not saved_state:
        return "جلسة الموقع لم تُحفظ. حاول تسجيل الدخول من جديد.", 400

    if not secrets.compare_digest(state, saved_state):
        return "رمز التحقق غير متطابق. حاول تسجيل الدخول من جديد.", 400

    session.pop("oauth_state", None)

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
        session.permanent = True
        session["user"] = {
            "id": user["id"],
            "username": user["username"],
            "avatar": user.get("avatar")
        }

        return redirect(url_for("dashboard"))

    except requests.RequestException as error:
        app.logger.exception("Discord OAuth request failed")
        return "حدث خطأ أثناء الاتصال بـ Discord. حاول مرة أخرى.", 502

    except (KeyError, ValueError):
        app.logger.exception("Invalid Discord response")
        return "وصل رد غير مكتمل من Discord.", 502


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
