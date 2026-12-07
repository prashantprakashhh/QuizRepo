import html as _html
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets as _secrets
import time
from copy import deepcopy
from datetime import datetime
from typing import Any, Optional

import streamlit as st
import streamlit.components.v1 as components

try:
    import pdfplumber as _pdfplumber
except ImportError:
    _pdfplumber = None  # type: ignore

APP_TITLE = "QuizRepo"
ADMIN_QUERY_TOKEN = "admin"
PUBLIC_QUERY_TOKEN = "public"
HISTORY_QUERY_TOKEN = "history"
AUTH_COOKIE_NAME = "quizrepo_auth"
ADMIN_COOKIE_NAME = "quizrepo_admin"
AUTH_COOKIE_MAX_AGE = 60 * 60 * 24 * 30
ATTEMPTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quiz_attempts.json")
QUIZZES_FILE  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quizzes.json")
USER_DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "user_data.json")
FEEDBACK_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quiz_feedback.json")
_LOCAL_ENV_CACHE: Optional[dict[str, str]] = None
QUIZ_SUBJECTS = [
    "General Knowledge",
    "Science",
    "Physics",
    "Chemistry",
    "Biology",
    "Mathematics",
    "Logic & Reasoning",
    "Aptitude",
    "History",
    "Geography",
    "Civics & Politics",
    "Economics",
    "Business & Finance",
    "Current Affairs",
    "Technology",
    "Computer Science",
    "Programming",
    "Data Science & AI",
    "English & Literature",
    "Languages",
    "Art & Design",
    "Music",
    "Movies & TV",
    "Sports",
    "Health & Medicine",
]
DEFAULT_SUBJECT = "General Knowledge"
DEFAULT_MEMORY_TIP = "Revisit this topic and try the question again."
LEGACY_MEMORY_TIPS = {DEFAULT_MEMORY_TIP, "Review this topic in your NEET PG notes."}
# Marking schemes: (points for a correct answer, points for a wrong answer).
SCORING_PRESETS = {
    "Classic (+1 / 0)": (1, 0),
    "Exam (+4 / −1)": (4, -1),
    "Competitive (+3 / −1)": (3, -1),
    "High stakes (+2 / −2)": (2, -2),
}
DEFAULT_SCORING_PRESET = "Classic (+1 / 0)"
# Quizzes saved before marking schemes existed always used +4 / -1.
LEGACY_SCORING = (4, -1)


def get_secret(name: str, default: str = "") -> str:
    try:
        value = st.secrets.get(name, default)
    except Exception:
        value = default
    return os.getenv(name, value)


def _load_local_env_values() -> dict[str, str]:
    global _LOCAL_ENV_CACHE
    if _LOCAL_ENV_CACHE is not None:
        return _LOCAL_ENV_CACHE

    values: dict[str, str] = {}
    base_dir = os.path.dirname(os.path.abspath(__file__))
    for filename in (".env",):
        path = os.path.join(base_dir, filename)
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r") as env_file:
                for raw_line in env_file:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip().strip('"').strip("'")
                    if key:
                        values[key] = value
        except Exception:
            pass

    _LOCAL_ENV_CACHE = values
    return values


def _get_env_config(*names: str) -> str:
    local_values = _load_local_env_values()
    for name in names:
        value = os.getenv(name) or local_values.get(name, "")
        if value:
            return value
    return ""


def _auth_cookie_secret() -> str:
    explicit_secret = get_secret("AUTH_COOKIE_SECRET", "")
    if explicit_secret:
        return explicit_secret
    try:
        clerk_secret = _clerk_config().get("client_secret", "")
    except Exception:
        clerk_secret = ""
    return clerk_secret or get_secret("ADMIN_PASSWORD", "")


def _sign_auth_payload(payload_b64: str) -> str:
    secret = _auth_cookie_secret().encode("utf-8")
    return hmac.new(secret, payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()


def _encode_auth_cookie(user: dict) -> str:
    payload = {
        "user": {
            "name": user.get("name", ""),
            "email": user.get("email", ""),
            "id": user.get("id", user.get("email", "")),
        },
        "exp": int(time.time()) + AUTH_COOKIE_MAX_AGE,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode("utf-8").rstrip("=")
    return f"{payload_b64}.{_sign_auth_payload(payload_b64)}"


def _encode_admin_cookie() -> str:
    payload = {
        "admin": True,
        "exp": int(time.time()) + AUTH_COOKIE_MAX_AGE,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode("utf-8").rstrip("=")
    return f"{payload_b64}.{_sign_auth_payload(payload_b64)}"


def _decode_auth_cookie(token: str) -> Optional[dict]:
    if not token or "." not in token or not _auth_cookie_secret():
        return None
    payload_b64, signature = token.split(".", 1)
    expected_signature = _sign_auth_payload(payload_b64)
    if not hmac.compare_digest(signature, expected_signature):
        return None
    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")))
    except Exception:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    user = payload.get("user", {})
    if not user.get("email"):
        return None
    return user


def _decode_admin_cookie(token: str) -> bool:
    if not token or "." not in token or not _auth_cookie_secret():
        return False
    payload_b64, signature = token.split(".", 1)
    expected_signature = _sign_auth_payload(payload_b64)
    if not hmac.compare_digest(signature, expected_signature):
        return False
    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")))
    except Exception:
        return False
    return bool(payload.get("admin") and int(payload.get("exp", 0)) >= int(time.time()))


def _browser_auth_cookie() -> str:
    try:
        return st.context.cookies.get(AUTH_COOKIE_NAME, "")
    except Exception:
        return ""


def _browser_admin_cookie() -> str:
    try:
        return st.context.cookies.get(ADMIN_COOKIE_NAME, "")
    except Exception:
        return ""


def _restore_auth_from_cookie() -> None:
    user = _decode_auth_cookie(_browser_auth_cookie())
    if user:
        st.session_state["clerk_user"] = user


def _restore_admin_from_cookie() -> None:
    if _decode_admin_cookie(_browser_admin_cookie()):
        st.session_state["admin_authenticated"] = True
        st.session_state["role"] = "admin"


def _write_auth_cookie(token: str, max_age: int) -> None:
    name_js = json.dumps(AUTH_COOKIE_NAME)
    token_js = json.dumps(token)
    components.html(
        f"""
        <script>
        const secure = window.location.protocol === "https:" ? "; Secure" : "";
        document.cookie = {name_js} + "=" + {token_js} + "; path=/; max-age={max_age}; SameSite=Lax" + secure;
        </script>
        """,
        height=0,
        width=0,
    )


def _write_named_cookie(name: str, token: str, max_age: int) -> None:
    name_js = json.dumps(name)
    token_js = json.dumps(token)
    components.html(
        f"""
        <script>
        const secure = window.location.protocol === "https:" ? "; Secure" : "";
        document.cookie = {name_js} + "=" + {token_js} + "; path=/; max-age={max_age}; SameSite=Lax" + secure;
        </script>
        """,
        height=0,
        width=0,
    )


def _sync_auth_cookie() -> None:
    if st.session_state.pop("_clear_auth_cookie", False):
        _write_auth_cookie("", 0)
        _write_named_cookie(ADMIN_COOKIE_NAME, "", 0)
        return
    user = st.session_state.get("clerk_user")
    if user:
        _write_auth_cookie(_encode_auth_cookie(user), AUTH_COOKIE_MAX_AGE)
    if st.session_state.get("admin_authenticated"):
        _write_named_cookie(ADMIN_COOKIE_NAME, _encode_admin_cookie(), AUTH_COOKIE_MAX_AGE)


def inject_css() -> None:
    st.markdown(
        """
        <style>
        :root {
            --bg: #141414;
            --bg-deep: #000000;
            --surface: #1b1b1b;
            --surface-2: #232323;
            --surface-3: #2e2e2e;
            --line: #2c2c2c;
            --line-strong: #444444;
            --text: #ffffff;
            --text-2: #b3b3b3;
            --text-3: #808080;
            --red: #e50914;
            --red-hover: #f6121d;
            --red-dark: #b20710;
            --red-soft: rgba(229, 9, 20, 0.12);
            --radius: 6px;
            --radius-sm: 4px;
            --shadow: 0 16px 40px rgba(0, 0, 0, 0.45);
            --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
        }

        /* ── Base ─────────────────────────────────────────────────────────── */
        .stApp {
            background: linear-gradient(180deg, #000000 0, var(--bg) 360px) var(--bg);
            color: var(--text);
        }

        .block-container {
            max-width: 1200px;
            padding-top: 1rem;
            padding-bottom: 5rem;
        }

        header[data-testid="stHeader"],
        div[data-testid="stDecoration"],
        div[data-testid="stToolbar"],
        section[data-testid="stSidebar"],
        #MainMenu { display: none; }

        h1, h2, h3, h4 { color: var(--text); letter-spacing: -0.01em; }

        a { color: var(--text); }

        .muted { color: var(--text-2); line-height: 1.6; }

        ::selection { background: var(--red); color: #fff; }

        ::-webkit-scrollbar { width: 10px; height: 10px; }
        ::-webkit-scrollbar-track { background: var(--bg); }
        ::-webkit-scrollbar-thumb { background: #333; border-radius: 10px; border: 2px solid var(--bg); }
        ::-webkit-scrollbar-thumb:hover { background: #4a4a4a; }

        /* ── Top navigation ───────────────────────────────────────────────── */
        .st-key-topnav {
            padding: 0.25rem 0 0.9rem;
            margin-bottom: 1.75rem;
            border-bottom: 1px solid var(--line);
        }

        .st-key-nav-home button p {
            color: var(--red) !important;
            font-size: 1.55rem !important;
            font-weight: 800 !important;
            letter-spacing: 0.01em;
            text-transform: uppercase;
        }

        .st-key-nav-home button:hover p { color: var(--red-hover) !important; }

        .st-key-topnav button { min-height: 2.5rem; }
        .st-key-topnav button[kind="tertiary"] p { color: var(--text-2); font-weight: 500; }
        .st-key-topnav button[kind="tertiary"]:hover p { color: var(--text); }

        /* ── Buttons ──────────────────────────────────────────────────────── */
        .stButton > button,
        .stFormSubmitButton > button,
        .stDownloadButton > button {
            border-radius: var(--radius-sm);
            font-weight: 600;
            min-height: 2.5rem;
            transition: background-color 150ms var(--ease), border-color 150ms var(--ease), color 150ms var(--ease);
        }

        button[kind="primary"],
        button[kind="primaryFormSubmit"] {
            background: var(--red);
            border: 1px solid var(--red);
            color: #fff;
        }

        button[kind="primary"]:hover,
        button[kind="primaryFormSubmit"]:hover {
            background: var(--red-hover);
            border-color: var(--red-hover);
            color: #fff;
        }

        button[kind="primary"]:active,
        button[kind="primaryFormSubmit"]:active { background: var(--red-dark); border-color: var(--red-dark); }

        button[kind="secondary"],
        button[kind="secondaryFormSubmit"] {
            background: rgba(109, 109, 110, 0.35);
            border: 1px solid transparent;
            color: var(--text);
        }

        button[kind="secondary"]:hover,
        button[kind="secondaryFormSubmit"]:hover {
            background: rgba(109, 109, 110, 0.55);
            border-color: transparent;
            color: var(--text);
        }

        button[kind="tertiary"] { min-height: 2rem; }

        a.btn-primary {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 100%;
            min-height: 2.5rem;
            padding: 0 1.25rem;
            border-radius: var(--radius-sm);
            background: var(--red);
            color: #fff !important;
            font-weight: 600;
            text-decoration: none;
            margin-top: 0.15rem;
            transition: background-color 150ms var(--ease);
        }

        a.btn-primary:hover { background: var(--red-hover); }

        .stButton, .stFormSubmitButton { margin-top: 0.15rem; }

        /* ── Widgets ──────────────────────────────────────────────────────── */
        div[data-testid="stMetric"] {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1rem 1.15rem;
        }

        div[data-testid="stMetricLabel"],
        div[data-testid="stMetricLabel"] p {
            color: var(--text-2);
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.06em;
            text-transform: uppercase;
        }

        div[data-testid="stMetricValue"] { color: var(--text); font-weight: 700; }

        div[data-testid="stExpander"] details {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
        }

        div[data-testid="stExpander"] summary:hover { color: var(--text); }
        div[data-testid="stExpander"] summary:hover svg { fill: var(--red); }

        div[data-testid="stTabs"] button[role="tab"] p { color: var(--text-2); font-weight: 600; }
        div[data-testid="stTabs"] button[role="tab"][aria-selected="true"] p { color: var(--text); }

        div[data-testid="stAlertContainer"] {
            background: var(--surface);
            border: 1px solid var(--line);
            border-left: 3px solid var(--text-3);
            border-radius: var(--radius-sm);
            color: var(--text);
        }

        div[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]),
        div[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) { border-left-color: var(--red); }

        div[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) { border-left-color: var(--text); }

        div[data-testid="stAlertContainer"] p { color: var(--text); }

        div[data-testid="stAlertContainer"] svg { fill: var(--text-2); color: var(--text-2); }

        button[data-testid="stBaseButton-pills"] {
            background: transparent;
            border: 1px solid var(--line-strong);
            color: var(--text-2);
        }

        button[data-testid="stBaseButton-pills"]:hover { border-color: var(--text-2); color: var(--text); }

        button[data-testid="stBaseButton-pillsActive"] {
            background: var(--text);
            border: 1px solid var(--text);
            color: #000;
        }

        button[data-testid="stBaseButton-pillsActive"] p { color: #000; font-weight: 600; }

        div[data-testid="stForm"] {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.25rem 1.35rem;
        }

        hr { border-color: var(--line) !important; }

        /* ── Layout primitives ────────────────────────────────────────────── */
        .eyebrow {
            color: var(--red);
            font-size: 0.75rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            margin: 0 0 0.4rem;
        }

        .page-header { margin: 0 0 1.5rem; }
        .page-header h1 { font-size: 2rem; font-weight: 700; margin: 0; padding: 0; line-height: 1.2; }
        .page-header p { color: var(--text-2); margin: 0.45rem 0 0; font-size: 1rem; }

        .section-title { font-size: 1.2rem; font-weight: 700; margin: 2.25rem 0 0.9rem; padding: 0; }

        .panel {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.25rem 1.35rem;
            margin-bottom: 1rem;
        }

        .panel h3 { font-size: 1rem; font-weight: 700; margin: 0 0 0.85rem; padding: 0; }

        .tag {
            display: inline-flex;
            align-items: center;
            padding: 0.12rem 0.5rem;
            border: 1px solid var(--line-strong);
            border-radius: 3px;
            color: var(--text-2);
            font-size: 0.75rem;
            font-weight: 600;
            line-height: 1.5;
            white-space: nowrap;
        }

        .tag-red { border-color: rgba(229, 9, 20, 0.55); color: #ff4d55; background: var(--red-soft); }
        .tag-solid { border-color: var(--text); color: #000; background: var(--text); }

        .tag-row { display: flex; flex-wrap: wrap; gap: 0.4rem; }

        .meta-row {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 0.35rem 0.9rem;
            color: var(--text-3);
            font-size: 0.85rem;
        }

        .meta-row span + span::before { content: "·"; margin-right: 0.9rem; color: var(--line-strong); }

        .empty-state {
            text-align: center;
            padding: 3rem 1.5rem;
            border: 1px dashed var(--line-strong);
            border-radius: var(--radius);
            color: var(--text-2);
        }

        .empty-state h3 { margin: 0 0 0.35rem; padding: 0; font-size: 1.1rem; }

        /* ── Landing ──────────────────────────────────────────────────────── */
        .stApp:has(.space) { background: #000; }
        .block-container { position: relative; z-index: 1; }

        /* The signed-out landing is a single screen: hero + steps fit the viewport. */
        .stApp:has(.st-key-hero) .block-container { padding-bottom: 1rem; }

        .st-key-hero {
            gap: 0;
            padding: clamp(1.25rem, 8vh, 5.5rem) 0 0;
        }

        .st-key-welcome { padding: 2.5rem 0 0.5rem; }

        /* ── Space scene (landing only, fixed behind the page) ───────────── */
        div[data-testid="stElementContainer"]:has(.space) {
            position: absolute !important;
            width: 0 !important;
            height: 0 !important;
            margin: 0 !important;
        }

        .space { position: fixed; inset: 0; z-index: -1; overflow: hidden; pointer-events: none; }

        .space::before {
            content: "";
            position: absolute;
            inset: 0;
            background: radial-gradient(ellipse 60% 45% at 50% 0%, rgba(229, 9, 20, 0.10), transparent 70%);
        }

        .star-layer { position: absolute; top: 0; left: 0; width: 100%; height: 2400px; animation: starDrift linear infinite; }
        .star-layer i { position: absolute; left: 0; top: 0; display: block; border-radius: 50%; background: transparent; }
        .star-far i { width: 1px; height: 1px; }
        .star-mid i { width: 2px; height: 2px; }
        .star-near i { width: 3px; height: 3px; }
        .star-far { animation-duration: 300s; opacity: 0.55; }
        .star-mid { opacity: 0.75; animation-name: starDrift, twinkle; animation-timing-function: linear, ease-in-out; animation-duration: 190s, 5s; animation-iteration-count: infinite, infinite; animation-direction: normal, alternate; }
        .star-near { animation-duration: 120s; }

        .orbit {
            position: absolute;
            left: 50%;
            top: 46%;
            border-radius: 50%;
            transform: translate(-50%, -50%) rotate(-14deg) scaleY(0.32);
        }

        .orbit-1 { width: max(1040px, 78vw); height: max(1040px, 78vw); }
        .orbit-2 { width: max(760px, 56vw); height: max(760px, 56vw); }

        .orbit-path {
            position: absolute;
            inset: 0;
            border-radius: 50%;
            border: 1px solid rgba(255, 255, 255, 0.07);
            animation: orbitSpin 60s linear infinite;
        }

        .orbit-2 .orbit-path { border-style: dashed; border-color: rgba(255, 255, 255, 0.05); animation-duration: 90s; animation-direction: reverse; }

        .satellite {
            position: absolute;
            top: -5px;
            left: 50%;
            width: 10px;
            height: 10px;
            margin-left: -5px;
            border-radius: 50%;
            background: var(--red);
            box-shadow: 0 0 12px 3px rgba(229, 9, 20, 0.7);
        }

        .horizon {
            position: absolute;
            left: -20%;
            right: -20%;
            bottom: -91vh;
            height: 100vh;
            border-radius: 50%;
            border-top: 2px solid var(--red);
            background: radial-gradient(ellipse at 50% 0%, rgba(229, 9, 20, 0.32), transparent 50%);
            box-shadow: 0 -18px 70px rgba(229, 9, 20, 0.35);
            animation: horizonGlow 7s ease-in-out infinite;
        }

        .shooting-star {
            position: absolute;
            top: 12%;
            left: 70%;
            width: 140px;
            height: 1px;
            background: linear-gradient(90deg, rgba(255, 255, 255, 0.9), transparent);
            transform: rotate(-24deg);
            opacity: 0;
            animation: shoot 11s ease-out infinite;
        }

        .shooting-star.s2 { top: 26%; left: 34%; width: 100px; animation-delay: 6.5s; animation-duration: 14s; }

        @keyframes starDrift { from { transform: translateY(0); } to { transform: translateY(-1200px); } }
        @keyframes twinkle { from { opacity: 0.45; } to { opacity: 0.9; } }
        @keyframes orbitSpin { to { transform: rotate(360deg); } }
        @keyframes horizonGlow {
            0%, 100% { box-shadow: 0 -18px 70px rgba(229, 9, 20, 0.30); opacity: 0.9; }
            50% { box-shadow: 0 -24px 100px rgba(229, 9, 20, 0.50); opacity: 1; }
        }
        @keyframes shoot {
            0% { opacity: 0; transform: translate(0, 0) rotate(-24deg); }
            2% { opacity: 1; }
            8% { opacity: 0; transform: translate(-320px, 145px) rotate(-24deg); }
            100% { opacity: 0; transform: translate(-320px, 145px) rotate(-24deg); }
        }

        .step { animation: riseIn 600ms var(--ease) both; transition: border-color 180ms var(--ease), transform 180ms var(--ease); }
        .step:nth-child(2) { animation-delay: 120ms; }
        .step:nth-child(3) { animation-delay: 240ms; }
        .step:hover { border-color: rgba(229, 9, 20, 0.45); transform: translateY(-2px); }

        .hero-copy { animation: riseIn 700ms var(--ease) both; }

        @keyframes riseIn { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }

        .hero-copy { text-align: center; margin-bottom: clamp(1.25rem, 3.5vh, 2rem); }

        .hero-copy h1 {
            max-width: 760px;
            margin: 0 auto;
            padding: 0;
            font-size: clamp(2rem, min(5vw, 6.4vh), 3.5rem);
            font-weight: 800;
            line-height: 1.08;
            letter-spacing: -0.025em;
            text-wrap: balance;
        }

        .hero-copy p {
            max-width: 620px;
            margin: 1.1rem auto 0;
            color: var(--text-2);
            font-size: 1.15rem;
            line-height: 1.6;
        }

        .hero-copy .eyebrow { margin-bottom: 1rem; }

        .steps {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 1rem;
            margin-top: clamp(1.5rem, 7vh, 4rem);
        }

        .step {
            background: rgba(20, 20, 20, 0.78);
            backdrop-filter: blur(6px);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.4rem 1.4rem 1.5rem;
        }

        .step-num { color: var(--red); font-weight: 800; font-size: 0.85rem; letter-spacing: 0.1em; }
        .step h3 { font-size: 1.05rem; font-weight: 700; margin: 0.55rem 0 0.4rem; padding: 0; }
        .step p { color: var(--text-2); margin: 0; line-height: 1.6; font-size: 0.95rem; }

        /* ── Bars & lists ─────────────────────────────────────────────────── */
        .bar-row {
            display: grid;
            grid-template-columns: minmax(110px, 1fr) 2fr 3.2rem;
            align-items: center;
            gap: 0.9rem;
            padding: 0.55rem 0;
            border-bottom: 1px solid var(--line);
            font-size: 0.9rem;
        }

        .bar-row:last-child { border-bottom: 0; }
        .bar-row .label { color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .bar-row .value { color: var(--text-2); text-align: right; font-variant-numeric: tabular-nums; }

        .bar { height: 4px; border-radius: 2px; background: var(--surface-3); overflow: hidden; }
        .bar > span { display: block; height: 100%; background: var(--red); border-radius: 2px; }

        .list-row {
            display: grid;
            grid-template-columns: 1fr auto auto;
            gap: 1rem;
            align-items: center;
            padding: 0.6rem 0;
            border-bottom: 1px solid var(--line);
            font-size: 0.9rem;
        }

        .list-row:last-child { border-bottom: 0; }
        .list-row .title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .list-row .num { font-weight: 700; font-variant-numeric: tabular-nums; }
        .list-row .date { color: var(--text-3); font-variant-numeric: tabular-nums; }

        /* ── Quiz catalogue ───────────────────────────────────────────────── */
        div[class*="st-key-quizcard-"] {
            height: 100%;
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.25rem 1.25rem 1.1rem;
            transition: border-color 180ms var(--ease), transform 180ms var(--ease), box-shadow 180ms var(--ease);
        }

        div[class*="st-key-quizcard-"]:hover {
            border-color: var(--line-strong);
            transform: translateY(-2px);
            box-shadow: var(--shadow);
        }

        .qc-title { font-size: 1.12rem; font-weight: 700; line-height: 1.35; margin: 0 0 0.45rem; }

        .qc-desc {
            color: var(--text-2);
            font-size: 0.92rem;
            line-height: 1.55;
            height: 3.1em;
            margin: 0 0 0.9rem;
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        .qc-foot { display: flex; flex-direction: column; gap: 0.7rem; margin-bottom: 0.35rem; }

        /* ── Quiz player ──────────────────────────────────────────────────── */
        .player-head {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            gap: 1rem;
            margin-bottom: 0.75rem;
        }

        .player-head h2 { font-size: 1.25rem; font-weight: 700; margin: 0; padding: 0; }
        .player-head .counter { color: var(--text-2); font-size: 0.9rem; font-variant-numeric: tabular-nums; white-space: nowrap; }
        .player-head .counter strong { color: var(--text); }

        .progress { height: 4px; background: var(--surface-3); border-radius: 2px; overflow: hidden; margin-bottom: 1.5rem; }
        .progress > span { display: block; height: 100%; background: var(--red); transition: width 300ms var(--ease); }

        .answer-note {
            display: flex;
            gap: 0.6rem;
            align-items: baseline;
            padding: 0.7rem 1rem;
            margin-bottom: 1rem;
            background: var(--surface);
            border: 1px solid var(--line);
            border-left: 3px solid var(--text);
            border-radius: var(--radius-sm);
            font-size: 0.92rem;
            color: var(--text-2);
        }

        .answer-note strong { color: var(--text); }
        .answer-note.incorrect { border-left-color: var(--red); }
        .answer-note.incorrect strong { color: #ff4d55; }

        .question-card {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.6rem 1.75rem;
            margin-bottom: 1.25rem;
        }

        .question-card .q-meta {
            color: var(--text-3);
            font-size: 0.75rem;
            font-weight: 700;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            margin-bottom: 0.75rem;
        }

        .question-card .q-text { font-size: 1.3rem; font-weight: 600; line-height: 1.5; margin: 0; white-space: pre-wrap; }

        div[class*="st-key-answer-"],
        div[class*="st-key-answer-"] div[data-testid="stRadio"],
        div[class*="st-key-answer-"] div[data-testid="stRadio"] > div { width: 100%; }

        div[class*="st-key-answer-"] div[role="radiogroup"] { gap: 0.55rem; width: 100%; }

        div[class*="st-key-answer-"] div[role="radiogroup"] > label {
            width: 100%;
            margin: 0;
            padding: 0.85rem 1rem;
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            cursor: pointer;
            transition: border-color 150ms var(--ease), background-color 150ms var(--ease);
        }

        div[class*="st-key-answer-"] div[role="radiogroup"] > label:hover {
            background: var(--surface-2);
            border-color: var(--line-strong);
        }

        div[class*="st-key-answer-"] div[role="radiogroup"] > label:has(input:checked) {
            background: var(--red-soft);
            border-color: var(--red);
        }

        div[class*="st-key-answer-"] div[role="radiogroup"] > label p { font-size: 1rem; }

        /* ── Results ──────────────────────────────────────────────────────── */
        .result-hero {
            display: grid;
            grid-template-columns: auto 1fr;
            gap: 2rem;
            align-items: center;
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.75rem 2rem;
            margin-bottom: 1rem;
        }

        .score-ring {
            --p: 0;
            position: relative;
            width: 132px;
            height: 132px;
            border-radius: 50%;
            background: conic-gradient(var(--red) calc(var(--p) * 1%), var(--surface-3) 0);
            display: grid;
            place-items: center;
        }

        .score-ring::before {
            content: "";
            position: absolute;
            inset: 8px;
            border-radius: 50%;
            background: var(--surface);
        }

        .score-ring div { position: relative; text-align: center; line-height: 1.1; }
        .score-ring strong { display: block; font-size: 1.85rem; font-weight: 800; font-variant-numeric: tabular-nums; }
        .score-ring span { color: var(--text-3); font-size: 0.72rem; font-weight: 600; letter-spacing: 0.1em; text-transform: uppercase; }

        .result-hero h1 { font-size: 1.85rem; font-weight: 800; margin: 0; padding: 0; line-height: 1.2; }
        .result-hero p { color: var(--text-2); margin: 0.5rem 0 0; font-size: 1rem; }

        .review-card {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 1.15rem 1.25rem;
            margin-bottom: 0.75rem;
        }

        .review-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: 0.6rem; }
        .review-head .q-num { color: var(--text-3); font-size: 0.78rem; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; }
        .review-card .q-text { font-weight: 600; line-height: 1.5; margin: 0 0 0.8rem; }

        .answer-grid {
            display: grid;
            grid-template-columns: 9rem 1fr;
            gap: 0.35rem 1rem;
            font-size: 0.92rem;
            margin: 0;
        }

        .answer-grid dt { color: var(--text-3); }
        .answer-grid dd { margin: 0; color: var(--text); }
        .answer-grid dd.wrong { color: #ff4d55; text-decoration: line-through; text-decoration-color: rgba(255, 77, 85, 0.5); }

        .review-card .explanation { color: var(--text-2); line-height: 1.6; font-size: 0.92rem; margin: 0.85rem 0 0; }

        .tip {
            margin-top: 0.85rem;
            padding: 0.7rem 0.9rem;
            background: var(--surface-2);
            border-left: 3px solid var(--red);
            border-radius: var(--radius-sm);
            font-size: 0.9rem;
            color: var(--text-2);
        }

        .tip strong { color: var(--text); font-weight: 600; }

        /* ── Admin ────────────────────────────────────────────────────────── */
        .library-card { display: flex; flex-direction: column; gap: 0.6rem; }
        .library-card h3 { margin: 0; padding: 0; font-size: 1.05rem; }
        .library-card p { margin: 0; }
        .library-card code { background: var(--surface-2); color: var(--text-2); padding: 0.1rem 0.35rem; border-radius: 3px; }

        .st-key-admin-login {
            max-width: 440px;
            margin: 2.5rem auto 0;
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            padding: 2rem 2rem 1.5rem;
        }

        /* ── Diagram frames ───────────────────────────────────────────────── */
        .diag-frame {
            margin: 0 0 1.25rem;
            border-radius: var(--radius);
            overflow: hidden;
            border: 1px solid var(--line);
            background: var(--surface);
        }

        .diag-title-bar {
            display: flex;
            align-items: center;
            gap: 0.55rem;
            padding: 0.45rem 0.8rem;
            background: var(--surface-2);
            border-bottom: 1px solid var(--line);
        }

        .diag-badge {
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            padding: 0.12rem 0.45rem;
            border-radius: 3px;
            border: 1px solid var(--line-strong);
            color: var(--text-2);
        }

        .diag-badge-info { font-size: 0.72rem; color: var(--text-3); letter-spacing: 0.04em; }

        .diag-footer {
            padding: 0.5rem 0.85rem;
            font-size: 0.82rem;
            color: var(--text-2);
            border-top: 1px solid var(--line);
            line-height: 1.5;
        }

        .code-block {
            margin: 0;
            padding: 1rem 1.1rem;
            font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
            font-size: 0.92rem;
            line-height: 1.6;
            color: #e6e6e6;
            background: #0d0d0d;
            white-space: pre-wrap;
            overflow-x: auto;
        }

        .lab-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
        .lab-table th {
            background: var(--surface-2);
            padding: 0.45rem 0.85rem;
            text-align: left;
            font-size: 0.72rem;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: var(--text-3);
            border-bottom: 1px solid var(--line);
        }
        .lab-table td { padding: 0.4rem 0.85rem; border-bottom: 1px solid var(--line); }
        .lab-val { font-weight: 700; color: var(--text); font-family: ui-monospace, Menlo, monospace; }

        /* ── Loading screen (the one playful moment) ──────────────────────── */
        /* Utility elements (stylesheets, cookie writers, loader) must not take layout space. */
        div[data-testid="stElementContainer"]:has(style),
        div[data-testid="stElementContainer"]:has(iframe[data-testid="stIFrame"]),
        div[data-testid="stElementContainer"]:has(.boot-layer) {
            position: absolute !important;
            width: 0 !important;
            height: 0 !important;
            overflow: visible !important;
        }

        .boot-screen {
            position: fixed;
            inset: 0;
            z-index: 1000000;
            display: grid;
            place-items: center;
            background: #000;
            animation: bootExit 450ms ease 1.75s forwards;
        }

        .boot-core { display: flex; flex-direction: column; align-items: center; gap: 1.4rem; }

        .boot-grid { display: grid; grid-template-columns: repeat(3, 18px); gap: 5px; }

        .boot-grid span {
            width: 18px;
            height: 18px;
            border-radius: 3px;
            background: var(--red);
            animation: bootWave 1.2s ease-in-out infinite;
        }

        .boot-grid span:nth-child(1) { animation-delay: 0.2s; }
        .boot-grid span:nth-child(2) { animation-delay: 0.3s; background: var(--red-dark); }
        .boot-grid span:nth-child(3) { animation-delay: 0.4s; }
        .boot-grid span:nth-child(4) { animation-delay: 0.1s; background: var(--red-dark); }
        .boot-grid span:nth-child(5) { animation-delay: 0.2s; }
        .boot-grid span:nth-child(6) { animation-delay: 0.3s; background: var(--red-dark); }
        .boot-grid span:nth-child(7) { animation-delay: 0s; }
        .boot-grid span:nth-child(8) { animation-delay: 0.1s; background: var(--red-dark); }
        .boot-grid span:nth-child(9) { animation-delay: 0.2s; }

        .boot-word { color: var(--red); font-size: 1.35rem; font-weight: 800; letter-spacing: 0.32em; text-indent: 0.32em; }

        .boot-bar { width: 180px; height: 2px; background: #222; overflow: hidden; border-radius: 2px; }
        .boot-bar span { display: block; height: 100%; width: 0; background: var(--red); animation: bootLoad 1.6s var(--ease) forwards; }

        @keyframes bootWave {
            0%, 70%, 100% { transform: scale(1); opacity: 1; }
            35% { transform: scale(0.25); opacity: 0.35; }
        }

        @keyframes bootLoad { to { width: 100%; } }
        @keyframes bootExit { to { opacity: 0; visibility: hidden; } }

        /* ── Responsive ───────────────────────────────────────────────────── */
        @media (max-width: 640px) {
            .st-key-topnav [data-testid="stHorizontalBlock"] { flex-wrap: nowrap; gap: 0.25rem; }
            .st-key-topnav [data-testid="stColumn"] { width: auto !important; min-width: 0 !important; flex: 0 0 auto !important; }
            .st-key-topnav [data-testid="stColumn"]:nth-child(2) { flex: 1 1 auto !important; }
            .st-key-topnav [data-testid="stColumn"]:first-child button p { font-size: 1.2rem !important; }
            .st-key-topnav button { padding-left: 0.5rem; padding-right: 0.5rem; }
        }

        @media (max-width: 820px) {
            .st-key-hero { padding-top: 1.5rem; }
            .hero-copy p { font-size: 1rem; }
            .step { display: flex; align-items: baseline; gap: 0.85rem; padding: 0.85rem 1rem; }
            .step h3 { margin: 0; font-size: 0.98rem; }
            .step p { display: none; }
            .steps { gap: 0.6rem; margin-top: 1.75rem; }
            .horizon { bottom: -94vh; left: -60%; right: -60%; }
            .orbit-2 { display: none; }
            .steps { grid-template-columns: 1fr; }
            .result-hero { grid-template-columns: 1fr; justify-items: start; padding: 1.5rem; }
            .answer-grid { grid-template-columns: 1fr; }
            .question-card { padding: 1.25rem; }
            .question-card .q-text { font-size: 1.12rem; }
        }

        @media (max-width: 640px) and (max-height: 720px) {
            .hero-copy p { display: none; }
        }

        @media (max-height: 800px) and (min-width: 641px) {
            .hero-copy p { font-size: 1.02rem; margin-top: 0.8rem; }
            .hero-copy .eyebrow { margin-bottom: 0.7rem; }
            .step { padding: 1rem 1.2rem; }
            .step h3 { margin: 0.35rem 0 0.3rem; }
            .step p { font-size: 0.9rem; line-height: 1.5; }
        }

        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after { animation: none !important; transition: none !important; }
            .boot-screen { display: none !important; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def initialize_state() -> None:
    defaults = {
        "stage": "landing",
        "role": "guest",
        "admin_authenticated": False,
        "quizzes": load_quizzes(),
        "active_quiz_id": None,
        "current_question_index": 0,
        "score": 0,
        "responses": [],
        "incorrect": [],
        "user_details": {},
        "draft_questions": [],
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = deepcopy(value)

    if not st.session_state.get("clerk_user"):
        _restore_auth_from_cookie()
    if not st.session_state.get("admin_authenticated"):
        _restore_admin_from_cookie()

    st.session_state.quizzes = [
        quiz for quiz in st.session_state.quizzes if quiz.get("id") != "neet-pg-clinical-core"
    ]
    if st.session_state.active_quiz_id == "neet-pg-clinical-core":
        st.session_state.active_quiz_id = None

    # ─ Process Clerk OAuth callback ───────────────────────────────────────────────────
    if st.query_params.get("error"):
        desc = st.query_params.get("error_description", st.query_params.get("error", "Unknown OAuth error"))
        st.session_state["_clerk_error"] = desc
        st.query_params.clear()
        st.rerun()

    # When Clerk redirects back with ?code=... exchange it immediately.
    if not st.session_state.get("clerk_user") and st.query_params.get("code"):
        expected_state = st.session_state.get("_clerk_oauth_state", "")
        returned_state = st.query_params.get("state", "")
        if expected_state and returned_state != expected_state:
            st.session_state["_clerk_error"] = "OAuth state mismatch. Please try signing in again."
            st.query_params.clear()
            st.rerun()
        with st.spinner("Verifying your identity…"):
            user = _clerk_exchange_code(st.query_params.get("code", ""))
        st.query_params.clear()
        if user:
            st.session_state.pop("_clerk_oauth_state", None)
            st.rerun()
        # If user is None, _clerk_exchange_code stored the error in _clerk_error.

    view = st.query_params.get("view")
    quiz_id = st.query_params.get("quiz_id")
    public_stages = {"public_dashboard", "registration", "quiz_active", "results"}
    admin_stages = {"admin_login", "admin_dashboard"}
    if view == HISTORY_QUERY_TOKEN:
        st.session_state.role = "guest"
        st.session_state.stage = "user_history" if _get_auth_user() else "landing"
    elif view == PUBLIC_QUERY_TOKEN and st.session_state.stage not in public_stages:
        st.session_state.role = "guest"
        st.session_state.stage = "public_dashboard"
        if quiz_id:
            st.session_state.active_quiz_id = quiz_id
    elif view == ADMIN_QUERY_TOKEN and st.session_state.stage not in admin_stages:
        st.session_state.stage = "admin_dashboard" if st.session_state.get("admin_authenticated") else "admin_login"


def set_stage(stage: str) -> None:
    st.session_state.stage = stage


def navigate(stage: str, **params: str) -> None:
    set_stage(stage)
    st.query_params.clear()
    if stage in {"public_dashboard", "registration", "quiz_active", "results"}:
        st.query_params["view"] = PUBLIC_QUERY_TOKEN
        quiz_id = params.get("quiz_id") or st.session_state.get("active_quiz_id")
        if quiz_id:
            st.query_params["quiz_id"] = quiz_id
    elif stage in {"admin_login", "admin_dashboard"}:
        st.query_params["view"] = ADMIN_QUERY_TOKEN
    elif stage == "user_history":
        st.query_params["view"] = HISTORY_QUERY_TOKEN


def reset_attempt() -> None:
    st.session_state.current_question_index = 0
    st.session_state.score = 0
    st.session_state.responses = []
    st.session_state.incorrect = []
    st.session_state["result_saved"] = False
    st.session_state["attempt_id"] = None
    st.session_state["feedback_submitted"] = False
    st.session_state.pop("last_answer", None)
    st.session_state.pop("finished_at", None)


def render_boot_screen() -> None:
    """Show the branded loading screen once per browser session.

    The slot is rendered on every run so element positions stay stable and
    the animation never replays on reruns.
    """
    markup = ""
    if not st.session_state.get("_boot_shown"):
        st.session_state["_boot_shown"] = True
        markup = (
            '<div class="boot-screen" aria-hidden="true"><div class="boot-core">'
            f'<div class="boot-grid">{"<span></span>" * 9}</div>'
            '<div class="boot-word">QUIZREPO</div>'
            '<div class="boot-bar"><span></span></div>'
            "</div></div>"
        )
    st.markdown(f'<div class="boot-layer">{markup}</div>', unsafe_allow_html=True)


def start_registration(quiz_id: str) -> None:
    reset_attempt()
    st.session_state.active_quiz_id = quiz_id
    navigate("registration", quiz_id=quiz_id)


def get_active_quiz() -> Optional[dict[str, Any]]:
    for quiz in st.session_state.quizzes:
        if quiz["id"] == st.session_state.active_quiz_id:
            return quiz
    return None


def subject_options(extra: Optional[list] = None) -> list[str]:
    """Built-in subjects plus any custom subjects already used by saved quizzes."""
    options = list(QUIZ_SUBJECTS)
    custom: list[str] = list(extra or [])
    for quiz in st.session_state.get("quizzes", []) or []:
        custom.extend(quiz.get("subjects", []) or [])
        custom.extend(q.get("specialty", "") for q in quiz.get("questions", []) or [])
    for subject in custom:
        if subject and subject not in options:
            options.append(subject)
    return options


def quiz_scoring(quiz: Optional[dict]) -> tuple[int, int]:
    """Return (points for correct, points for wrong) for a quiz."""
    scoring = (quiz or {}).get("scoring")
    if isinstance(scoring, dict):
        try:
            return int(scoring.get("correct", 1)), int(scoring.get("wrong", 0))
        except (TypeError, ValueError):
            pass
    return LEGACY_SCORING


def scoring_label(quiz: Optional[dict]) -> str:
    correct, wrong = quiz_scoring(quiz)
    wrong_text = f"−{abs(wrong)}" if wrong < 0 else str(wrong)
    return f"+{correct} / {wrong_text}"


def performance_headline(accuracy: float) -> str:
    if accuracy >= 90:
        return "Excellent result"
    if accuracy >= 75:
        return "Strong result"
    if accuracy >= 50:
        return "Good effort"
    return "Keep practising"


def estimated_minutes(question_count: int) -> int:
    return max(1, round(question_count * 0.75))


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    minutes, secs = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def format_timestamp(value: str) -> str:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return str(value or "")[:16].replace("T", " ")


def page_header(title: str, subtitle: str = "", eyebrow: str = "") -> None:
    parts = ['<div class="page-header">']
    if eyebrow:
        parts.append(f'<div class="eyebrow">{_html.escape(eyebrow)}</div>')
    parts.append(f"<h1>{_html.escape(title)}</h1>")
    if subtitle:
        parts.append(f"<p>{_html.escape(subtitle)}</p>")
    parts.append("</div>")
    st.markdown("".join(parts), unsafe_allow_html=True)


def is_default_tip(tip: str) -> bool:
    return not tip or tip in LEGACY_MEMORY_TIPS


def validate_question(raw: dict[str, Any], index: int) -> dict[str, Any]:
    required = ["specialty", "difficulty", "question", "options", "answer", "rationale", "memory_tip"]
    for field in required:
        if field not in raw:
            raise ValueError(f"Question {index + 1} is missing {field}.")
    if not isinstance(raw["options"], list) or not 2 <= len(raw["options"]) <= 6:
        raise ValueError(f"Question {index + 1} must have between two and six options.")
    if raw["answer"] not in raw["options"]:
        raise ValueError(f"Question {index + 1} answer must match one option exactly.")
    difficulty = str(raw["difficulty"]).title()
    if difficulty not in {"Easy", "Medium", "Hard"}:
        raise ValueError(f"Question {index + 1} difficulty must be Easy, Medium, or Hard.")

    return {
        "id": raw.get("id") or f"generated-{index + 1:03d}",
        "specialty": str(raw["specialty"]),
        "difficulty": difficulty,
        "question": str(raw["question"]),
        "options": [str(option) for option in raw["options"]],
        "answer": str(raw["answer"]),
        "rationale": str(raw["rationale"]),
        "memory_tip": str(raw["memory_tip"]),
        "red_flags": raw.get("red_flags", []),
        "visual_type": raw.get("visual_type", "none"),
        "diagram_prompt": raw.get("diagram_prompt", ""),
        "diagram_image": raw.get("diagram_image", ""),
    }


def _database_url() -> str:
    return get_secret("DATABASE_URL", "")


def _db_connect():
    import psycopg
    return psycopg.connect(_database_url())


def _db_available() -> bool:
    return bool(_database_url())


def _ensure_db_schema() -> None:
    if not _db_available():
        return
    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS quiz_attempts (
                    id BIGSERIAL PRIMARY KEY,
                    quiz_id TEXT NOT NULL,
                    quiz_title TEXT NOT NULL,
                    candidate TEXT NOT NULL,
                    email TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    max_score INTEGER NOT NULL,
                    accuracy DOUBLE PRECISION NOT NULL,
                    correct INTEGER NOT NULL,
                    incorrect INTEGER NOT NULL,
                    total INTEGER NOT NULL,
                    subject_accuracy JSONB NOT NULL DEFAULT '{}'::jsonb,
                    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    payload JSONB NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS quiz_feedback (
                    id BIGSERIAL PRIMARY KEY,
                    attempt_id BIGINT REFERENCES quiz_attempts(id) ON DELETE SET NULL,
                    quiz_id TEXT NOT NULL,
                    quiz_title TEXT NOT NULL,
                    candidate TEXT NOT NULL,
                    email TEXT NOT NULL,
                    rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
                    comments TEXT NOT NULL DEFAULT '',
                    next_quiz TEXT NOT NULL DEFAULT '',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS quiz_library (
                    id TEXT PRIMARY KEY,
                    position INTEGER NOT NULL,
                    payload JSONB NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_quiz_attempts_email ON quiz_attempts (LOWER(email))")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_quiz_feedback_email ON quiz_feedback (LOWER(email))")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_quiz_library_position ON quiz_library (position)")


def _load_attempts_from_db() -> list:
    from psycopg.rows import dict_row

    _ensure_db_schema()
    with _db_connect() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT payload, id FROM quiz_attempts ORDER BY completed_at DESC, id DESC")
            attempts = []
            for row in cur.fetchall():
                payload = dict(row["payload"])
                payload.setdefault("id", row["id"])
                attempts.append(payload)
            return attempts


def _save_attempt_to_db(attempt: dict) -> Optional[int]:
    from psycopg.types.json import Jsonb

    _ensure_db_schema()
    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO quiz_attempts (
                    quiz_id, quiz_title, candidate, email, score, max_score, accuracy,
                    correct, incorrect, total, subject_accuracy, completed_at, payload
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    attempt.get("quiz_id", ""),
                    attempt.get("quiz_title", "Quiz"),
                    attempt.get("candidate", ""),
                    attempt.get("email", ""),
                    int(attempt.get("score", 0)),
                    int(attempt.get("max_score", 0)),
                    float(attempt.get("accuracy", 0)),
                    int(attempt.get("correct", 0)),
                    int(attempt.get("incorrect", 0)),
                    int(attempt.get("total", 0)),
                    Jsonb(attempt.get("subject_accuracy", {})),
                    attempt.get("completed_at") or datetime.now().isoformat(timespec="seconds"),
                    Jsonb(attempt),
                ),
            )
            row = cur.fetchone()
            return int(row[0]) if row else None


def _load_feedback_from_db() -> list:
    from psycopg.rows import dict_row

    _ensure_db_schema()
    with _db_connect() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(
                """
                SELECT attempt_id, quiz_id, quiz_title, candidate, email,
                       rating, comments, next_quiz, created_at
                FROM quiz_feedback
                ORDER BY created_at DESC, id DESC
                """
            )
            return [dict(row) for row in cur.fetchall()]


def load_attempts() -> list:
    """Load all quiz attempt records from the configured database or local fallback file."""
    if _db_available():
        try:
            return _load_attempts_from_db()
        except Exception as exc:
            st.warning(f"Database read failed; using local fallback. {exc}")
    try:
        if os.path.exists(ATTEMPTS_FILE):
            with open(ATTEMPTS_FILE, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return []


def save_attempt(attempt: dict) -> Optional[int]:
    """Append a quiz attempt record to the configured database or local fallback file."""
    if _db_available():
        try:
            return _save_attempt_to_db(attempt)
        except Exception as exc:
            st.warning(f"Database write failed; using local fallback. {exc}")
    try:
        records = load_attempts()
        records.append(attempt)
        with open(ATTEMPTS_FILE, "w") as f:
            json.dump(records, f, indent=2)
        return len(records)
    except Exception:
        return None


def save_feedback(feedback: dict) -> bool:
    """Persist quiz feedback to the database, or to a local fallback JSON file."""
    if _db_available():
        try:
            _ensure_db_schema()
            with _db_connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO quiz_feedback (
                            attempt_id, quiz_id, quiz_title, candidate, email,
                            rating, comments, next_quiz, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            feedback.get("attempt_id"),
                            feedback.get("quiz_id", ""),
                            feedback.get("quiz_title", "Quiz"),
                            feedback.get("candidate", ""),
                            feedback.get("email", ""),
                            int(feedback.get("rating", 0)),
                            feedback.get("comments", ""),
                            feedback.get("next_quiz", ""),
                            feedback.get("created_at") or datetime.now().isoformat(timespec="seconds"),
                        ),
                    )
            return True
        except Exception as exc:
            st.warning(f"Database feedback write failed; using local fallback. {exc}")

    try:
        records = []
        if os.path.exists(FEEDBACK_FILE):
            with open(FEEDBACK_FILE, "r") as f:
                records = json.load(f)
        records.append(feedback)
        with open(FEEDBACK_FILE, "w") as f:
            json.dump(records, f, indent=2)
        return True
    except Exception:
        return False


def load_feedback() -> list:
    """Load quiz feedback from the configured database or local fallback file."""
    if _db_available():
        try:
            return _load_feedback_from_db()
        except Exception as exc:
            st.warning(f"Database feedback read failed; using local fallback. {exc}")
    try:
        if os.path.exists(FEEDBACK_FILE):
            with open(FEEDBACK_FILE, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return []


def load_quizzes() -> list:
    """Load all published/draft quizzes from the configured database or local fallback file."""
    if _db_available():
        try:
            return _load_quizzes_from_db()
        except Exception as exc:
            st.warning(f"Database quiz read failed; using local fallback. {exc}")
    try:
        if os.path.exists(QUIZZES_FILE):
            with open(QUIZZES_FILE, "r") as f:
                data = json.load(f)
            return _normalize_quizzes(data)
    except Exception:
        pass
    return []


def save_quizzes(quizzes: list) -> None:
    """Persist the full quiz list to the configured database or local fallback file."""
    if _db_available():
        try:
            _save_quizzes_to_db(quizzes)
            return
        except Exception as exc:
            st.warning(f"Database quiz write failed; using local fallback. {exc}")
    try:
        with open(QUIZZES_FILE, "w") as f:
            json.dump(quizzes, f, indent=2)
    except Exception:
        pass


def _normalize_quizzes(data: list) -> list:
    for quiz in data:
        for q in quiz.get("questions", []):
            q.setdefault("visual_type",   "none")
            q.setdefault("diagram_prompt", "")
            q.setdefault("diagram_image",  "")
            q.setdefault("rationale",      "")
            q.setdefault("memory_tip",     DEFAULT_MEMORY_TIP)
            q.setdefault("red_flags",      [])
    return data


def _load_quizzes_from_db() -> list:
    from psycopg.rows import dict_row

    _ensure_db_schema()
    with _db_connect() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT payload FROM quiz_library ORDER BY position ASC")
            return _normalize_quizzes([dict(row["payload"]) for row in cur.fetchall()])


def _save_quizzes_to_db(quizzes: list) -> None:
    from psycopg.types.json import Jsonb

    _ensure_db_schema()
    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM quiz_library")
            for position, quiz in enumerate(quizzes):
                cur.execute(
                    """
                    INSERT INTO quiz_library (id, position, payload, updated_at)
                    VALUES (%s, %s, %s, NOW())
                    """,
                    (quiz.get("id", f"quiz-{position}"), position, Jsonb(quiz)),
                )


# ── Clerk / OIDC authentication helpers ──────────────────────────────────────

def _clerk_fapi_url_from_publishable_key(publishable_key: str) -> str:
    if not publishable_key:
        return ""
    encoded = re.sub(r"^pk_(?:test|live)_", "", publishable_key).strip()
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        decoded = base64.b64decode(padded).decode("utf-8").rstrip("$")
        return f"https://{decoded}" if decoded else ""
    except Exception:
        return ""


def _clerk_config() -> dict[str, str]:
    try:
        clerk = st.secrets.get("clerk", {})
    except Exception:
        clerk = {}

    client_secret = _get_env_config("CLERK_CLIENT_SECRET", "CLERK_OAUTH_CLIENT_SECRET")
    secret_key = _get_env_config("CLERK_SECRET_KEY")
    if not client_secret and secret_key and not secret_key.startswith(("sk_test_", "sk_live_")):
        client_secret = secret_key

    fapi_url = (
        _get_env_config("CLERK_FAPI_URL", "CLERK_FRONTEND_API_URL")
        or clerk.get("fapi_url", "")
        or _clerk_fapi_url_from_publishable_key(
            _get_env_config("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY", "CLERK_PUBLISHABLE_KEY")
        )
    )

    return {
        "client_id": _get_env_config("CLERK_CLIENT_ID", "CLERK_OAUTH_CLIENT_ID") or clerk.get("client_id", ""),
        "client_secret": client_secret or clerk.get("client_secret", ""),
        "redirect_uri": _get_env_config("CLERK_REDIRECT_URI", "CLERK_OAUTH_REDIRECT_URI") or clerk.get("redirect_uri", "http://localhost:8501"),
        "fapi_url": fapi_url.rstrip("/"),
    }


def _clerk_oauth_state() -> str:
    state = st.session_state.get("_clerk_oauth_state", "")
    if len(state) < 8:
        state = _secrets.token_urlsafe(24)
        st.session_state["_clerk_oauth_state"] = state
    return state


def _clerk_request_headers(extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    }
    if extra:
        headers.update(extra)
    return headers

def _clerk_auth_available() -> bool:
    """True when Clerk OAuth config is available from secrets or env-style keys."""
    clerk = _clerk_config()
    return bool(clerk["client_id"] and clerk["client_secret"] and clerk["fapi_url"])


def _clerk_base_url() -> str:
    """Return the Clerk Frontend API base URL."""
    return _clerk_config()["fapi_url"]


def _clerk_build_auth_url() -> str:
    """
    Build the Clerk OAuth2 authorization URL.
    prompt=login forces Clerk to show the sign-in form even when the user
    already has an active Clerk browser session.
    """
    try:
        import urllib.parse
        clerk  = _clerk_config()
        redir  = clerk["redirect_uri"]
        base   = _clerk_base_url()
        params = urllib.parse.urlencode({
            "client_id":     clerk["client_id"],
            "redirect_uri":  redir,
            "response_type": "code",
            "scope":         "openid email profile",
            "state":         _clerk_oauth_state(),
            "prompt":        "login",   # always show the sign-in form
        })
        return f"{base}/oauth/authorize?{params}"
    except Exception:
        return ""


def _clerk_exchange_code(code: str) -> Optional[dict]:
    """
    Exchange an OAuth authorization code for user info.
    Returns {name, email, id} on success, None on any error.
    Stores a human-readable error in session_state['_clerk_error'] on failure.
    """
    import urllib.request, urllib.parse
    try:
        clerk  = _clerk_config()
        redir  = clerk["redirect_uri"]
        base   = _clerk_base_url()

        # Step 1 — exchange code for tokens
        token_data = urllib.parse.urlencode({
            "grant_type":    "authorization_code",
            "code":          code,
            "redirect_uri":  redir,
            "client_id":     clerk["client_id"],
            "client_secret": clerk["client_secret"],
        }).encode()
        req = urllib.request.Request(
            f"{base}/oauth/token",
            data=token_data,
            headers=_clerk_request_headers({"Content-Type": "application/x-www-form-urlencoded"}),
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                tokens = json.loads(resp.read())
        except urllib.error.HTTPError as http_err:
            body = http_err.read().decode("utf-8", errors="replace")
            st.session_state["_clerk_error"] = f"Token exchange failed ({http_err.code}): {body[:300]}"
            return None

        access_token = tokens.get("access_token", "")
        if not access_token:
            st.session_state["_clerk_error"] = f"No access_token in Clerk response: {str(tokens)[:200]}"
            return None

        # Step 2 — fetch user info
        req2 = urllib.request.Request(
            f"{base}/oauth/userinfo",
            headers=_clerk_request_headers({"Authorization": f"Bearer {access_token}"}),
        )
        with urllib.request.urlopen(req2, timeout=10) as resp:
            info = json.loads(resp.read())

        email = info.get("email", "")
        name  = info.get("name", "") or email.split("@")[0]
        user  = {"name": name, "email": email, "id": info.get("sub", email)}
        st.session_state["clerk_user"] = user
        return user
    except Exception:
        return None


def _clerk_sign_out() -> None:
    """Sign the user out by clearing the Clerk session cache."""
    st.session_state.pop("clerk_user", None)
    st.session_state["_clear_auth_cookie"] = True
    st.query_params.clear()


def _get_auth_user() -> Optional[dict]:
    """Return current signed-in user from session cache."""
    return st.session_state.get("clerk_user")


def _is_admin_email() -> bool:
    """
    Return True when the signed-in Clerk user's email matches ADMIN_EMAIL.
    Falls back to True when password-based admin is authenticated.
    """
    if st.session_state.get("admin_authenticated"):
        return True
    admin_email = get_secret("ADMIN_EMAIL", "")
    user = _get_auth_user()
    return bool(admin_email and user and user["email"].lower() == admin_email.lower())


def _sign_out_and_return_home() -> None:
    _clerk_sign_out()
    st.session_state["admin_authenticated"] = False
    st.session_state["role"] = "guest"
    st.session_state["user_details"] = {}
    navigate("landing")
    st.rerun()


# ── PDF parsing helpers ──────────────────────────────────────────────────────

def _extract_pdf_text(file_bytes: bytes) -> str:
    """Extract all text from a PDF given its raw bytes."""
    if _pdfplumber is None:
        raise RuntimeError("pdfplumber is not installed. Run: python3 -m pip install pdfplumber")
    import io
    pages = []
    with _pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
        for page in pdf.pages:
            t = page.extract_text()
            if t:
                pages.append(t)
    return "\n".join(pages)


def _clean_pdf_text(text: str) -> str:
    """Normalise common PDF extraction artefacts."""
    text = re.sub(r"\r\n|\r", "\n", text)
    text = re.sub(r"\nPage \d+ of \d+\n?", "\n", text)  # strip page markers
    text = re.sub(r"\n{3,}", "\n\n", text)              # collapse blank lines
    return text.strip()


def _parse_structured_question_paper(text: str) -> list:
    """
    Parse 'Question N / Type / Difficulty / stem / options / Hint' format.
    Extracts difficulty, diagram flag, and hint for each question.
    """
    questions = []
    parts = re.split(r"(?:^|\n)Question\s+(\d+)\s*\n", text, flags=re.MULTILINE)
    i = 1
    while i + 1 < len(parts):
        q_num = int(parts[i])
        body = parts[i + 1].strip()
        i += 2

        # Difficulty from header line
        diff_match = re.search(r"Difficulty:\s*(TOUGH|HARD|MEDIUM|EASY)", body, re.IGNORECASE)
        difficulty = "Hard" if diff_match and diff_match.group(1).upper() in ("TOUGH", "HARD") else "Medium"

        # Remove Type/Difficulty header line
        body = re.sub(r"Type:.*?(?:\n|$)", "", body, count=1)

        # Diagram flag
        has_diagram = bool(re.search(r"\[diagram available", body, re.IGNORECASE))
        body = re.sub(r"\[Diagram available[^\]]*\]\n?", "", body, flags=re.IGNORECASE)

        # Hint (remove from body, save separately)
        hint = ""
        hint_m = re.search(r"\nHint:\s*(.+?)$", body, re.DOTALL)
        if hint_m:
            hint = re.sub(r"\s+", " ", hint_m.group(1)).strip()
            body = body[: hint_m.start()].strip()

        # Options: A. / B. / C. / D. (may have spurious spaces like "C . ")
        opt_re = re.compile(
            r"\n\s*([A-D])\s*\.\s+(.+?)(?=\n\s*[A-D]\s*\.\s+|\Z)",
            re.DOTALL,
        )
        opts = opt_re.findall(body)
        if len(opts) == 4:
            first = opt_re.search(body)
            stem = body[: first.start()].strip() if first else body
            stem = re.sub(r"\s{2,}", " ", stem).strip()
            options = [re.sub(r"\s+", " ", v).strip() for _, v in opts]
            questions.append({
                "num": q_num,
                "question": stem,
                "options": options,
                "difficulty": difficulty,
                "hint": hint,
                "has_diagram": has_diagram,
            })
    return questions


def _parse_numbered_question_paper(text: str) -> list:
    """Parse legacy '1. question ... A. opt ...' format (backward compatibility)."""
    questions = []
    parts = re.split(r"(?:^|\n)\s*(?:Q[\. ]?)?\s*(\d+)\s*[.):][ \t]+", text, flags=re.MULTILINE)
    i = 1
    while i + 1 < len(parts):
        q_num = int(parts[i])
        body = parts[i + 1].strip()
        i += 2
        opt_re = re.compile(
            r"(?:^|\n)\s*[\(\[]?([A-Da-d])[\)\].:][ \t]+"
            r"(.+?)(?=(?:^|\n)\s*[\(\[]?[A-Da-d][\)\].:][ \t]+|\Z)",
            re.DOTALL,
        )
        opts = opt_re.findall(body)
        if len(opts) == 4:
            first = opt_re.search(body)
            stem = body[: first.start()].strip() if first else body
            stem = re.sub(r" {2,}", " ", stem).strip()
            options = [re.sub(r"\s+", " ", v).strip() for _, v in opts]
            questions.append({
                "num": q_num,
                "question": stem,
                "options": options,
                "difficulty": "Medium",
                "hint": "",
                "has_diagram": False,
            })
    return questions


def _parse_question_paper(text: str) -> list:
    """Dispatcher: detect format and call the correct parser."""
    text = _clean_pdf_text(text)
    if re.search(r"(?:^|\n)Question\s+\d+\s*\n", text):
        return _parse_structured_question_paper(text)
    return _parse_numbered_question_paper(text)


def _parse_structured_answer_key(text: str) -> dict:
    """
    Parse structured answer key format:
      [CORRECT] A. option text   ← correct answer marker
      Correct Answer: A          ← fallback
      Explanation: ...           ← rationale
      Memory Tip: ...            ← memory tip
    Returns {q_num: (answer_letter, memory_tip, rationale)}
    """
    answers: dict = {}
    parts = re.split(r"(?:^|\n)Question\s+(\d+)\s*\n", text, flags=re.MULTILINE)
    i = 1
    while i + 1 < len(parts):
        q_num = int(parts[i])
        body = parts[i + 1].strip()
        i += 2

        # Correct answer: prefer [CORRECT] marker, fallback to "Correct Answer: X"
        correct_opt = re.search(r"\[CORRECT\]\s+([A-D])\s*\.", body)
        ca_line     = re.search(r"Correct Answer:\s*([A-D])", body)
        ans_letter  = (correct_opt.group(1) if correct_opt else
                       ca_line.group(1)     if ca_line     else "")

        # Rationale (Explanation field)
        exp_m = re.search(
            r"Explanation:\s*(.+?)(?=\nMemory Tip:|\nExpected Answer|\nSource:|\Z)",
            body, re.DOTALL,
        )
        rationale = re.sub(r"\s+", " ", exp_m.group(1)).strip() if exp_m else ""

        # Memory Tip
        tip_m = re.search(
            r"Memory Tip:\s*(.+?)(?=\nExpected Answer|\nSource:|\Z)",
            body, re.DOTALL,
        )
        memory_tip = re.sub(r"\s+", " ", tip_m.group(1)).strip() if tip_m else ""
        # Remove any trailing Source/Expected content that leaked in
        memory_tip = re.split(r"Source:|Expected Answer", memory_tip)[0].strip()

        if ans_letter:
            answers[q_num] = (ans_letter, memory_tip, rationale)
    return answers


def _parse_simple_answer_key(text: str) -> dict:
    """Parse legacy simple answer-key formats (1. A / table / pipe-separated)."""
    answers: dict = {}
    # Table-style
    table_rows = re.findall(r"(\d+)\s*[|\t]\s*([A-Da-d])\s*[|\t]?\s*(.*?)(?=\n|\Z)", text)
    if table_rows:
        for num_s, ans, tip in table_rows:
            answers[int(num_s)] = (ans.upper(), tip.strip(), "")
        return answers
    # Line-style
    line_re = re.compile(
        r"(?:^|\n)\s*(?:Q[\. ]?)?\s*(\d+)\s*[.):]?\s*([A-Da-d])\b"
        r"(?:\s*[-\u2013\u2014|:]\s*(.+?))?(?=\n\s*(?:Q[\. ]?)?\s*\d+\s*[.):]?\s*[A-Da-d]|\Z)",
        re.DOTALL,
    )
    for m in line_re.finditer(text):
        q_num = int(m.group(1))
        ans   = m.group(2).upper()
        rest  = re.sub(r"\s+", " ", m.group(3) or "").strip()
        if "|" in rest:
            parts = [p.strip() for p in rest.split("|", 1)]
            answers[q_num] = (ans, parts[1] if len(parts) > 1 else "", parts[0])
        else:
            answers[q_num] = (ans, rest, "")
    return answers


def _parse_answer_key(text: str) -> dict:
    """Dispatcher: detect format and call the correct parser."""
    text = _clean_pdf_text(text)
    if re.search(r"\[CORRECT\]", text) or re.search(r"Memory Tip:", text):
        return _parse_structured_answer_key(text)
    if re.search(r"(?:^|\n)Question\s+\d+\s*\n", text):
        return _parse_structured_answer_key(text)
    return _parse_simple_answer_key(text)


def _merge_pdf_questions(parsed_qs: list, answers: dict, subjects: list, default_difficulty: str = "Medium") -> tuple:
    """
    Merge parsed questions with answer key.
    Uses per-question difficulty from the question paper.
    Uses hint as memory_tip fallback if answer key provides none.
    Sets visual_type=image for questions that had a diagram marker.
    Rotates through `subjects` when assigning specialty.
    """
    merged = []
    unmatched = []
    sub_count = len(subjects)
    for idx_q, q in enumerate(parsed_qs):
        num = q["num"]
        specialty  = subjects[idx_q % sub_count] if sub_count else DEFAULT_SUBJECT
        difficulty = q.get("difficulty", default_difficulty)
        has_diagram = q.get("has_diagram", False)
        hint = q.get("hint", "")

        if num in answers:
            ans_letter, memory_tip, rationale = answers[num]
            idx = ord(ans_letter) - ord("A")
            answer_text = q["options"][idx] if 0 <= idx < len(q["options"]) else ""
        else:
            answer_text = ""
            memory_tip  = ""
            rationale   = ""
            unmatched.append(num)

        merged.append({
            "id": f"pdf-{num:03d}-{datetime.now().strftime('%H%M%S')}",
            "specialty": specialty,
            "difficulty": difficulty,
            "question": q["question"],
            "options": q["options"],
            "answer": answer_text,
            "rationale": rationale,
            "memory_tip": memory_tip or DEFAULT_MEMORY_TIP,
            "red_flags": [],
            "visual_type": "image" if has_diagram else "none",
            "diagram_prompt": (
                "See the diagram/image referenced in this question for additional visual context."
                if has_diagram else ""
            ),
            "diagram_image": q.get("diagram_image", ""),
        })
    return merged, unmatched


# ── PDF image extraction helpers ─────────────────────────────────────────────

def _extract_pdf_pages(file_bytes: bytes) -> list:
    """Return [(page_text, page_object), ...] for every page in the PDF."""
    if _pdfplumber is None:
        raise RuntimeError("pdfplumber is not installed.")
    import io
    result = []
    with _pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
        for page in pdf.pages:
            result.append((page.extract_text() or "", page))
    return result


def _extract_diagram_from_page(page: Any) -> str:
    """
    Extract the diagram region from a PDF page as a base64 PNG data URI.
    Strategy 1 — embedded raster images (via page.images).
    Strategy 2 — text-position crop: find [Diagram available] Y, crop to first option.
    Returns data:image/png;base64,... or empty string.
    """
    import io, base64

    def _b64(pil_img: Any) -> str:
        buf = io.BytesIO()
        pil_img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    RES = 150
    scale = RES / 72

    # Strategy 1: largest embedded image object on the page
    if page.images:
        try:
            pil = page.to_image(resolution=RES).original
            best = max(
                page.images,
                key=lambda i: (i.get("x1", 0) - i.get("x0", 0)) * (i.get("bottom", 0) - i.get("top", 0)),
            )
            x0 = max(0, best.get("x0", 0) * scale - 8)
            y0 = max(0, best.get("top", 0) * scale - 8)
            x1 = min(pil.width,  best.get("x1", pil.width / scale) * scale + 8)
            y1 = min(pil.height, best.get("bottom", pil.height / scale) * scale + 8)
            if (x1 - x0) > 20 and (y1 - y0) > 20:
                return _b64(pil.crop((int(x0), int(y0), int(x1), int(y1))))
        except Exception:
            pass

    # Strategy 2: text-guided crop (catches vector / drawn diagrams)
    try:
        words = page.extract_words()
        diag_y: Optional[float] = None
        for w in words:
            if "diagram" in w.get("text", "").lower():
                diag_y = float(w.get("top", 0))
                break
        if diag_y is not None:
            opts_y: Optional[float] = None
            for w in words:
                if re.match(r"^[A-D]$", w.get("text", "")) and float(w.get("top", 0)) > diag_y + 10:
                    opts_y = float(w.get("top", 0))
                    break
            end_y = (opts_y - 5) if opts_y else min(diag_y + 260, float(page.height))
            bbox = (0.0, diag_y + 14, float(page.width), end_y)
            pil = page.crop(bbox).to_image(resolution=RES).original
            if pil.width > 20 and pil.height > 20:
                return _b64(pil)
    except Exception:
        pass

    return ""


def _assign_diagrams_to_questions(parsed_qs: list, pages: list) -> None:
    """
    For each question with has_diagram=True, extract the real image from the
    corresponding PDF page and store it as 'diagram_image' (data URI or '').
    Modifies parsed_qs in place.
    """
    q_page: dict = {}
    for page_idx, (page_text, _) in enumerate(pages):
        for q_str in re.findall(r"Question\s+(\d+)", page_text):
            q_page[int(q_str)] = page_idx

    for q in parsed_qs:
        if not q.get("has_diagram"):
            q["diagram_image"] = ""
            continue
        page_idx = q_page.get(q["num"])
        if page_idx is None:
            q["diagram_image"] = ""
            continue
        _, page_obj = pages[page_idx]
        q["diagram_image"] = _extract_diagram_from_page(page_obj)


# ── Diagram rendering helpers (SVG / text-based fallback) ────────────────────

def _parse_lab_rows(text: str) -> list:
    pairs = []
    pattern = r'([A-Za-z][A-Za-z0-9\s/]+?)\s+([\d.]+\s*(?:mg/dL|mEq/L|mmol/L|g/dL|IU/L|cells/mm3|%|mL|kPa|mmHg|mm Hg)?)'
    for m in re.finditer(pattern, text):
        name = m.group(1).strip().rstrip(',').strip()
        val = m.group(2).strip()
        if 2 < len(name) < 35:
            pairs.append((name.title(), val))
    return pairs or [("Finding", text[:90])]


def _ecg_svg() -> str:
    b = 90

    def one_complex(ox: int) -> list:
        return [
            (ox, b), (ox + 10, b),
            (ox + 12, b - 2), (ox + 16, b - 11), (ox + 19, b - 2), (ox + 22, b),
            (ox + 30, b), (ox + 31, b + 5),
            (ox + 33, b - 62), (ox + 35, b + 16), (ox + 38, b),
            (ox + 54, b - 3),
            (ox + 58, b - 8), (ox + 64, b - 20), (ox + 71, b - 8), (ox + 76, b - 3), (ox + 80, b),
            (ox + 200, b),
        ]

    def pts_to_d(pts: list) -> str:
        return " ".join(("M" if i == 0 else "L") + str(x) + "," + str(y) for i, (x, y) in enumerate(pts))

    all_pts = one_complex(0) + one_complex(200)[1:] + one_complex(400)[1:]
    path_d = pts_to_d(all_pts)

    grid_mh = "".join('<line x1="0" y1="' + str(y) + '" x2="600" y2="' + str(y) + '" stroke="rgba(0,200,100,0.13)" stroke-width="0.5"/>' for y in range(0, 181, 20))
    grid_mv = "".join('<line x1="' + str(x) + '" y1="0" x2="' + str(x) + '" y2="180" stroke="rgba(0,200,100,0.13)" stroke-width="0.5"/>' for x in range(0, 601, 20))
    grid_Mh = "".join('<line x1="0" y1="' + str(y) + '" x2="600" y2="' + str(y) + '" stroke="rgba(0,200,100,0.28)" stroke-width="0.9"/>' for y in range(0, 181, 100))
    grid_Mv = "".join('<line x1="' + str(x) + '" y1="0" x2="' + str(x) + '" y2="180" stroke="rgba(0,200,100,0.28)" stroke-width="0.9"/>' for x in range(0, 601, 200))

    return (
        '<svg viewBox="0 0 600 180" xmlns="http://www.w3.org/2000/svg" '
        'style="width:100%;height:155px;display:block;background:#040d06;">'
        + grid_mh + grid_mv + grid_Mh + grid_Mv
        + '<path d="' + path_d + '" stroke="#33ff88" stroke-width="2" fill="none" stroke-linejoin="round"/>'
        + '</svg>'
    )


def _film_svg(modality: str, prompt: str) -> str:
    cfgs = {
        "xray": ("#111", "#ccc"),
        "ct":   ("#0a0a0a", "#8ab4c8"),
        "mri":  ("#080810", "#b09ad8"),
    }
    bg, col = cfgs.get(modality, ("#111", "#aaa"))
    labels = {"xray": "Chest X-Ray · PA", "ct": "CT Scan · Axial", "mri": "MRI · Coronal"}
    label = labels.get(modality, modality.upper())
    if modality == "xray":
        body = ('<ellipse cx="300" cy="100" rx="140" ry="88" fill="none" stroke="#444" stroke-width="0.8"/>'
                '<ellipse cx="265" cy="82" rx="50" ry="65" fill="rgba(60,60,60,0.35)" stroke="#555" stroke-width="0.6"/>'
                '<ellipse cx="335" cy="82" rx="50" ry="65" fill="rgba(60,60,60,0.35)" stroke="#555" stroke-width="0.6"/>'
                '<ellipse cx="300" cy="86" rx="23" ry="74" fill="rgba(85,85,85,0.45)" stroke="#666" stroke-width="0.5"/>')
    elif modality == "ct":
        body = ('<circle cx="300" cy="110" r="104" fill="rgba(14,24,34,0.7)" stroke="#334" stroke-width="1"/>'
                '<ellipse cx="300" cy="110" rx="74" ry="68" fill="rgba(24,44,64,0.5)" stroke="#446" stroke-width="0.7"/>'
                '<circle cx="300" cy="110" r="28" fill="rgba(44,64,90,0.4)" stroke="#558" stroke-width="0.5"/>')
    else:
        body = ('<circle cx="300" cy="105" r="94" fill="rgba(14,14,30,0.7)" stroke="#333" stroke-width="1"/>'
                '<ellipse cx="300" cy="86" rx="66" ry="78" fill="rgba(28,28,64,0.5)" stroke="#446" stroke-width="0.7"/>'
                '<ellipse cx="300" cy="86" rx="30" ry="36" fill="rgba(54,54,95,0.4)" stroke="#558" stroke-width="0.5"/>')
    safe = prompt[:82] + ("..." if len(prompt) > 82 else "")
    return (
        '<svg viewBox="0 0 600 218" xmlns="http://www.w3.org/2000/svg" '
        'style="width:100%;height:190px;display:block;background:' + bg + ';">'
        '<rect width="600" height="218" fill="' + bg + '"/>'
        + body
        + '<text x="10" y="17" fill="' + col + '" font-size="8" font-family="monospace" opacity="0.65">' + label + '</text>'
        + '<text x="10" y="212" fill="' + col + '" font-size="7.5" font-family="monospace" opacity="0.5">' + safe + '</text>'
        + '</svg>'
    )


def _us_svg(prompt: str) -> str:
    speckles = "".join(
        '<circle cx="' + str(80 + (i * 71) % 440) + '" cy="' + str(28 + (i * 43) % 158)
        + '" r="' + str(round(0.6 + (i % 4) * 0.35, 1))
        + '" fill="rgba(160,200,160,' + str(round(0.05 + (i % 9) * 0.023, 3)) + ')"/>'
        for i in range(260)
    )
    safe = prompt[:82] + ("..." if len(prompt) > 82 else "")
    return (
        '<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg" '
        'style="width:100%;height:175px;display:block;background:#030904;">'
        '<path d="M300,5 L58,195 L542,195 Z" fill="rgba(0,22,5,0.55)" stroke="rgba(0,175,80,0.22)" stroke-width="0.8"/>'
        + speckles
        + '<text x="10" y="17" fill="#44aa66" font-size="8" font-family="monospace" opacity="0.8">ULTRASOUND · B-MODE</text>'
        + '<text x="10" y="193" fill="#44aa66" font-size="7.5" font-family="monospace" opacity="0.5">' + safe + '</text>'
        + '</svg>'
    )


def _histo_svg(prompt: str) -> str:
    cells = "".join(
        '<ellipse cx="' + str(28 + (i * 89) % 544) + '" cy="' + str(22 + (i * 67) % 168)
        + '" rx="' + str(8 + i % 5) + '" ry="' + str(6 + i % 4)
        + '" fill="rgba(' + str(155 + i % 38) + ',' + str(98 + i % 42) + ',200,0.30)"'
        + ' stroke="rgba(100,58,152,0.38)" stroke-width="0.7"/>'
        for i in range(52)
    )
    nuclei = "".join(
        '<ellipse cx="' + str(30 + (i * 89) % 544) + '" cy="' + str(24 + (i * 67) % 168)
        + '" rx="' + str(3 + i % 2) + '" ry="' + str(2 + i % 2) + '" fill="rgba(46,12,88,0.75)"/>'
        for i in range(52)
    )
    safe = prompt[:82] + ("..." if len(prompt) > 82 else "")
    return (
        '<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg" '
        'style="width:100%;height:175px;display:block;background:#f4eefb;">'
        + cells + nuclei
        + '<text x="8" y="15" fill="#3d0b60" font-size="8" font-family="monospace" opacity="0.68">HISTOLOGY · H&amp;E STAIN · 40×</text>'
        + '<text x="8" y="194" fill="#3d0b60" font-size="7.5" font-family="monospace" opacity="0.58">' + safe + '</text>'
        + '</svg>'
    )


def render_diagram(visual_type: str, prompt: str) -> None:
    """Render a question diagram (code, chart, lab table, scan, …) as styled HTML."""
    if not visual_type or visual_type == "none" or not prompt:
        return
    vt = visual_type.lower()

    if vt == "lab_table":
        rows = _parse_lab_rows(prompt)
        tbody = "".join("<tr><td>" + k + "</td><td class='lab-val'>" + v + "</td></tr>" for k, v in rows)
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-lab">LAB RESULTS</span></div>'
            '<table class="lab-table"><thead><tr><th>Parameter</th><th>Value</th></tr></thead>'
            '<tbody>' + tbody + '</tbody></table>'
            '<div class="diag-footer">' + prompt + '</div></div>'
        )
    elif vt == "ecg":
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-ecg">ECG STRIP</span>'
            '<span class="diag-badge-info">&nbsp;25 mm/s &nbsp;·&nbsp; 10 mm/mV</span></div>'
            + _ecg_svg()
            + '<div class="diag-footer">' + prompt + '</div></div>'
        )
    elif vt in ("xray", "ct", "mri"):
        labels = {"xray": "X-RAY", "ct": "CT SCAN", "mri": "MRI"}
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-film">' + labels[vt] + '</span></div>'
            + _film_svg(vt, prompt)
            + '<div class="diag-footer">' + prompt + '</div></div>'
        )
    elif vt in ("ultrasound", "ultrasound_prompt", "diagram"):
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-us">ULTRASOUND</span>'
            '<span class="diag-badge-info">&nbsp;B-MODE</span></div>'
            + _us_svg(prompt)
            + '<div class="diag-footer">' + prompt + '</div></div>'
        )
    elif vt == "histology":
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-histo">HISTOLOGY</span>'
            '<span class="diag-badge-info">&nbsp;H&amp;E Stain</span></div>'
            + _histo_svg(prompt)
            + '<div class="diag-footer">' + prompt + '</div></div>'
        )
    elif vt == "code":
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-code">CODE</span></div>'
            '<pre class="code-block">' + _html.escape(prompt).replace("\n", "&#10;") + '</pre></div>'
        )
    else:
        html = (
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge diag-badge-dflt">' + _html.escape(visual_type.replace("_", " ").upper()) + '</span></div>'
            '<div style="padding:1rem;color:var(--text-2);font-size:0.9rem">' + _html.escape(prompt) + '</div></div>'
        )

    st.markdown(html, unsafe_allow_html=True)


def render_top_nav() -> None:
    stage = st.session_state.get("stage", "landing")
    auth_user = _get_auth_user() if _clerk_auth_available() else None
    is_admin = bool(st.session_state.get("admin_authenticated"))

    with st.container(key="topnav"):
        if stage == "quiz_active":
            # Keep the player distraction-free; leaving is an explicit action inside the quiz.
            st.markdown('<div class="eyebrow" style="font-size:1.55rem;letter-spacing:0.01em;margin:0.2rem 0">QuizRepo</div>', unsafe_allow_html=True)
            return

        items: list[tuple[str, str, str]] = [("quizzes", "Quizzes", "public_dashboard")]
        if auth_user:
            items.append(("history", "History", "user_history"))
        if is_admin or not auth_user or _is_admin_email():
            items.append(("admin", "Admin", "admin_dashboard" if is_admin else "admin_login"))
        active = {
            "public_dashboard": "quizzes", "registration": "quizzes", "results": "quizzes",
            "user_history": "history", "admin_login": "admin", "admin_dashboard": "admin",
        }.get(stage, "")
        show_sign_in = not auth_user and not is_admin and _clerk_auth_available()
        show_sign_out = bool(auth_user or is_admin)

        widths = [3.2, 4] + [0.9] * len(items) + ([1.1] if show_sign_in or show_sign_out else [])
        cols = st.columns(widths, vertical_alignment="center")
        with cols[0]:
            if st.button("QuizRepo", key="nav-home", type="tertiary"):
                navigate("landing")
                st.rerun()
        for col, (key, label, target) in zip(cols[2:], items):
            with col:
                if st.button(label, key=f"nav-{key}", type="tertiary", use_container_width=True):
                    navigate(target)
                    st.rerun()
        if show_sign_out:
            with cols[-1]:
                if st.button("Sign out", key="nav-sign-out", use_container_width=True):
                    _sign_out_and_return_home()
        elif show_sign_in:
            auth_url = _clerk_build_auth_url()
            if auth_url:
                cols[-1].markdown(f'<a class="btn-primary" href="{_html.escape(auth_url)}">Sign in</a>', unsafe_allow_html=True)
        if active:
            st.markdown(
                f"<style>.st-key-nav-{active} button p {{ color: var(--text) !important; font-weight: 700 !important; }}</style>",
                unsafe_allow_html=True,
            )


def _compute_user_stats(email: str) -> Optional[dict]:
    """
    Aggregate all quiz attempts for a user and return a stats dict used
    by the personalised landing dashboard.
    Returns None if the user has no recorded attempts.
    """
    all_attempts = load_attempts()
    my  = [a for a in all_attempts if a.get("email", "").lower() == email.lower()]
    if not my:
        return None

    total_quizzes     = len(my)
    avg_accuracy      = sum(a.get("accuracy", 0) for a in my) / total_quizzes
    best_accuracy     = max(a.get("accuracy", 0) for a in my)
    total_questions   = sum(a.get("total",    0) for a in my)
    total_correct     = sum(a.get("correct",  0) for a in my)

    # Aggregate subject accuracy across all attempts
    subj_pool: dict[str, list] = {}
    for a in my:
        for subj, pct in a.get("subject_accuracy", {}).items():
            subj_pool.setdefault(subj, []).append(pct)
    subj_avg = {s: round(sum(v) / len(v)) for s, v in subj_pool.items()}

    # Weak subjects: accuracy below 65 % or below the user's own average
    threshold = min(65, avg_accuracy - 5)
    weak = sorted(
        [(s, p) for s, p in subj_avg.items() if p < threshold],
        key=lambda x: x[1],
    )
    strong = sorted(
        [(s, p) for s, p in subj_avg.items() if p >= threshold],
        key=lambda x: -x[1],
    )

    return {
        "total_quizzes":    total_quizzes,
        "avg_accuracy":     round(avg_accuracy, 1),
        "best_accuracy":    best_accuracy,
        "total_questions":  total_questions,
        "total_correct":    total_correct,
        "subject_avg":      subj_avg,
        "weak_subjects":    weak,
        "strong_subjects":  strong,
        "recent_attempts":  sorted(my, key=lambda x: x.get("completed_at", ""), reverse=True)[:5],
    }


def _bar_rows(rows: list[tuple[str, int, str]]) -> str:
    """rows: (label, percent, value text)."""
    return "".join(
        '<div class="bar-row">'
        f'<span class="label" title="{_html.escape(label)}">{_html.escape(label)}</span>'
        f'<div class="bar"><span style="width:{max(0, min(100, pct))}%"></span></div>'
        f'<span class="value">{_html.escape(value)}</span>'
        "</div>"
        for label, pct, value in rows
    )


SPACE_FIELD_WIDTH = 2560
SPACE_FIELD_HEIGHT = 1200


def _star_shadows(count: int, seed: int, red_every: int = 0) -> str:
    """Deterministic box-shadow star map for one starfield layer."""
    rng = random.Random(seed)
    stars = []
    for i in range(count):
        x, y = rng.randint(0, SPACE_FIELD_WIDTH), rng.randint(0, SPACE_FIELD_HEIGHT)
        if red_every and i % red_every == 0:
            colour = "rgba(229,9,20,0.75)"
        else:
            colour = f"rgba(255,255,255,{rng.uniform(0.25, 0.9):.2f})"
        stars.append(f"{x}px {y}px {colour}")
    return ",".join(stars)


def _space_scene_html(orbit: bool = True) -> str:
    """Full-viewport animated backdrop for the landing screen (pure CSS)."""
    layers = []
    for name, count, seed, red_every in (("far", 260, 11, 0), ("mid", 110, 23, 9), ("near", 36, 37, 5)):
        shadows = _star_shadows(count, seed, red_every)
        layers.append(
            f'<div class="star-layer star-{name}">'
            f'<i style="box-shadow:{shadows}"></i>'
            f'<i style="top:{SPACE_FIELD_HEIGHT}px;box-shadow:{shadows}"></i>'
            "</div>"
        )
    extras = ""
    if orbit:
        extras = (
            '<div class="orbit orbit-1"><div class="orbit-path"><span class="satellite"></span></div></div>'
            '<div class="orbit orbit-2"><div class="orbit-path"></div></div>'
            '<span class="shooting-star s1"></span><span class="shooting-star s2"></span>'
        )
    return f'<div class="space" aria-hidden="true">{"".join(layers)}{extras}<div class="horizon"></div></div>'


def render_landing() -> None:
    auth_user = _get_auth_user() if _clerk_auth_available() else None

    if auth_user:
        name = (auth_user.get("name") or auth_user.get("email") or "").strip()
        first_name = name.split()[0] if name else "there"
        st.markdown(_space_scene_html(orbit=False), unsafe_allow_html=True)
        with st.container(key="welcome"):
            page_header(f"Welcome back, {first_name}", "Pick up where you left off or start something new.")
        c1, c2, _ = st.columns([1, 1, 3])
        with c1:
            if st.button("Browse quizzes", type="primary", use_container_width=True):
                navigate("public_dashboard")
                st.rerun()
        with c2:
            if st.button("View history", use_container_width=True):
                navigate("user_history")
                st.rerun()

        stats = _compute_user_stats(auth_user["email"])
        if not stats:
            st.markdown(
                '<div class="empty-state" style="margin-top:2rem"><h3>No attempts yet</h3>'
                "<p>Your scores and subject performance will appear here after your first quiz.</p></div>",
                unsafe_allow_html=True,
            )
            return

        st.markdown('<h2 class="section-title">Overview</h2>', unsafe_allow_html=True)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Quizzes taken", stats["total_quizzes"])
        m2.metric("Average accuracy", f"{stats['avg_accuracy']}%")
        m3.metric("Best accuracy", f"{stats['best_accuracy']}%")
        m4.metric("Questions answered", stats["total_questions"])

        subjects = sorted(stats["subject_avg"].items(), key=lambda kv: kv[1])[:8]
        subject_rows = _bar_rows([(s, p, f"{p}%") for s, p in subjects])
        focus = ""
        if stats["weak_subjects"]:
            names = ", ".join(_html.escape(s) for s, _ in stats["weak_subjects"][:3])
            focus = f'<p class="muted" style="margin:0.9rem 0 0;font-size:0.9rem">Focus areas: <strong style="color:var(--text)">{names}</strong></p>'
        recent_rows = "".join(
            '<div class="list-row">'
            f'<span class="title">{_html.escape(a.get("quiz_title", "Quiz"))}</span>'
            f'<span class="num">{a.get("accuracy", 0)}%</span>'
            f'<span class="date">{_html.escape(format_timestamp(a.get("completed_at", ""))[:11])}</span>'
            "</div>"
            for a in stats["recent_attempts"]
        )
        left, right = st.columns(2)
        left.markdown(f'<div class="panel"><h3>Subject performance</h3>{subject_rows}{focus}</div>', unsafe_allow_html=True)
        right.markdown(f'<div class="panel"><h3>Recent attempts</h3>{recent_rows}</div>', unsafe_allow_html=True)
        return

    clerk_err = st.session_state.pop("_clerk_error", None)
    if clerk_err:
        st.error(f"Sign-in failed: {clerk_err}")

    auth_url = _clerk_build_auth_url() if _clerk_auth_available() else ""
    st.markdown(_space_scene_html(), unsafe_allow_html=True)
    with st.container(key="hero"):
        st.markdown(
            '<div class="hero-copy">'
            '<div class="eyebrow">Practice · Assess · Improve</div>'
            "<h1>Quizzes for every subject, all in one place.</h1>"
            "<p>Take curated quizzes across science, technology, history, aptitude and more. "
            "Get instant scoring, a per-subject breakdown and explanations for every answer.</p>"
            "</div>",
            unsafe_allow_html=True,
        )
        if auth_url:
            _, a, b, _ = st.columns([1, 1, 1, 1])
            a.markdown(f'<a class="btn-primary" href="{_html.escape(auth_url)}">Sign in</a>', unsafe_allow_html=True)
            browse_col = b
        else:
            _, browse_col, _ = st.columns([1.4, 1, 1.4])
        with browse_col:
            if st.button("Browse quizzes", key="hero-browse", type="secondary" if auth_url else "primary", use_container_width=True):
                navigate("public_dashboard")
                st.rerun()

    st.markdown(
        '<div class="steps">'
        '<div class="step"><div class="step-num">01</div><h3>Choose a quiz</h3>'
        "<p>Browse the library by subject or search by title. Every quiz shows its length and marking scheme up front.</p></div>"
        '<div class="step"><div class="step-num">02</div><h3>Answer at your pace</h3>'
        "<p>One question at a time with immediate confirmation of the previous answer. No timers, no pressure.</p></div>"
        '<div class="step"><div class="step-num">03</div><h3>Review and improve</h3>'
        "<p>See your score, accuracy by subject and difficulty, and the explanation behind every question you missed.</p></div>"
        "</div>",
        unsafe_allow_html=True,
    )


def render_admin_login() -> None:
    if st.session_state.get("admin_authenticated"):
        navigate("admin_dashboard")
        st.rerun()
    # A signed-in user whose email matches ADMIN_EMAIL skips the password form.
    if _clerk_auth_available() and _is_admin_email() and _get_auth_user():
        st.session_state.admin_authenticated = True
        st.session_state.role = "admin"
        navigate("admin_dashboard")
        st.rerun()
    auth_user = _get_auth_user() if _clerk_auth_available() else None
    if auth_user and not _is_admin_email():
        page_header("Admin access required", "This account does not have permission to manage quizzes.")
        if st.button("Back to home"):
            navigate("landing")
            st.rerun()
        return

    expected_password = get_secret("ADMIN_PASSWORD", "")
    with st.container(key="admin-login"):
        page_header("Admin sign in", "Manage quizzes, attempts and feedback.")
        if not expected_password:
            st.error("Admin access is not configured. Set ADMIN_PASSWORD in the app secrets.")
            return
        with st.form("admin_login_form", border=False):
            password = st.text_input("Password", type="password")
            login_clicked = st.form_submit_button("Sign in", type="primary", use_container_width=True)
        if login_clicked:
            if password == expected_password:
                st.session_state.admin_authenticated = True
                st.session_state.role = "admin"
                navigate("admin_dashboard")
                st.rerun()
            else:
                st.error("Incorrect password.")


def _review_item_html(item: dict, number: int) -> str:
    is_correct = bool(item.get("is_correct"))
    verdict = '<span class="tag tag-solid">Correct</span>' if is_correct else '<span class="tag tag-red">Incorrect</span>'
    tags = "".join(
        f'<span class="tag">{_html.escape(str(value))}</span>'
        for value in (item.get("specialty"), item.get("difficulty"))
        if value
    )
    rationale = str(item.get("rationale") or "").strip()
    tip = str(item.get("memory_tip") or "").strip()
    parts = [
        '<div class="review-card">',
        f'<div class="review-head"><span class="q-num">Question {number}</span><div class="tag-row">{tags}{verdict}</div></div>',
        f'<p class="q-text">{_html.escape(str(item.get("question", ""))).replace(chr(10), "<br>")}</p>',
        '<dl class="answer-grid">',
        f'<dt>Your answer</dt><dd class="{"" if is_correct else "wrong"}">{_html.escape(str(item.get("selected", "—")))}</dd>',
    ]
    if not is_correct:
        parts.append(f'<dt>Correct answer</dt><dd>{_html.escape(str(item.get("answer", "—")))}</dd>')
    parts.append("</dl>")
    if rationale:
        parts.append(f'<p class="explanation">{_html.escape(rationale)}</p>')
    if not is_correct and not is_default_tip(tip):
        parts.append(f'<div class="tip"><strong>Remember:</strong> {_html.escape(tip)}</div>')
    parts.append("</div>")
    return "".join(parts)


def render_answer_review(responses: list) -> None:
    numbered = list(enumerate(responses, start=1))
    missed = [(n, item) for n, item in numbered if not item.get("is_correct")]
    tab_missed, tab_all = st.tabs([f"Incorrect ({len(missed)})", f"All answers ({len(numbered)})"])
    with tab_missed:
        if missed:
            st.markdown("".join(_review_item_html(item, n) for n, item in missed), unsafe_allow_html=True)
        else:
            st.markdown('<p class="muted">No incorrect answers in this attempt.</p>', unsafe_allow_html=True)
    with tab_all:
        st.markdown("".join(_review_item_html(item, n) for n, item in numbered), unsafe_allow_html=True)


def render_attempt_review(attempt: dict) -> None:
    responses = attempt.get("responses") or []
    if not responses:
        st.caption("A detailed answer review is not available for this attempt.")
        return
    render_answer_review(responses)


def render_admin_dashboard() -> None:
    if not st.session_state.admin_authenticated:
        navigate("admin_login")
        st.rerun()

    page_header("Admin", "Build, publish and review quizzes.", eyebrow="Workspace")

    if not _db_available():
        st.info("**Local storage mode.** Quizzes, attempts and feedback are saved to JSON files on this server. Set `DATABASE_URL` to persist them in PostgreSQL.")
    elif os.path.exists(QUIZZES_FILE):
        with st.expander("One-time local quiz migration"):
            st.caption("A local quizzes.json file exists. If these quizzes are not already in the database, copy them into PostgreSQL once.")
            if st.button("Copy local quizzes to database", use_container_width=True):
                try:
                    with open(QUIZZES_FILE, "r") as f:
                        local_quizzes = _normalize_quizzes(json.load(f))
                    save_quizzes(local_quizzes)
                    st.session_state.quizzes = local_quizzes
                    st.success(f"Copied {len(local_quizzes)} quiz(es) to the database.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not migrate local quizzes: {exc}")

    tab_build, tab_lib, tab_att, tab_feedback = st.tabs(["Build Quiz", "Quiz Library", "Attempts", "Feedback"])

    # ── TAB 1: BUILD QUIZ ───────────────────────────────────────────────
    with tab_build:
        st.markdown('<p class="muted">Create a quiz from a question paper PDF and answer key, enter questions manually, or paste JSON.</p>', unsafe_allow_html=True)

        # Values queued by the sample loader must be applied before the widgets are created.
        for key, value in (st.session_state.pop("_bld_pending", None) or {}).items():
            st.session_state[key] = value
        st.session_state.setdefault("bld_scoring", DEFAULT_SCORING_PRESET)

        with st.container(border=True):
            st.subheader("Quiz details")
            q_title  = st.text_input("Quiz title", placeholder="e.g. World Capitals Speed Round", key="bld_title")
            q_desc   = st.text_input("Short description (optional)", key="bld_desc")
            q_subjs  = st.multiselect(
                "Subjects covered",
                subject_options(st.session_state.get("bld_subjects")),
                key="bld_subjects",
                accept_new_options=True,
                help="Pick from the list or type a new subject and press Enter.",
            )
            sc1, sc2 = st.columns(2)
            with sc1:
                st.selectbox(
                    "Marking scheme",
                    list(SCORING_PRESETS),
                    key="bld_scoring",
                    help="Points awarded for a correct answer / deducted for a wrong one.",
                )
            with sc2:
                q_status = st.radio("Status after saving", ["draft", "published"], horizontal=True, key="bld_status")

        draft = st.session_state.setdefault("draft_questions", [])
        st.caption(f"{len(draft)} question(s) in current draft.")

        in_pdf, in_manual, in_json = st.tabs(["PDF Upload", "Manual entry", "Paste JSON"])

        # ─ PDF UPLOAD ────────────────────────────────────────────────────────
        with in_pdf:
            # One-click demo loader
            SAMPLE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_quiz.json")
            if os.path.exists(SAMPLE_FILE):
                st.markdown("Load the bundled mixed-subject sample quiz to try the full flow.")
                if st.button("Load sample quiz into draft", use_container_width=True):
                    try:
                        with open(SAMPLE_FILE) as f:
                            sample = json.load(f)
                        qs = sample.get("questions", [])
                        for q in qs:
                            q.setdefault("rationale", "")
                            q.setdefault("memory_tip", DEFAULT_MEMORY_TIP)
                            q.setdefault("red_flags", [])
                            q.setdefault("visual_type", "none")
                            q.setdefault("diagram_prompt", "")
                        draft.extend(qs)
                        pending = {}
                        if not st.session_state.get("bld_title"):
                            pending["bld_title"] = sample.get("title", "QuizRepo Sample Quiz")
                        if not st.session_state.get("bld_desc") and sample.get("description"):
                            pending["bld_desc"] = sample["description"]
                        if not st.session_state.get("bld_subjects"):
                            pending["bld_subjects"] = sample.get("subjects", [])
                        sample_scoring = quiz_scoring(sample)
                        for preset_name, preset_values in SCORING_PRESETS.items():
                            if preset_values == sample_scoring:
                                pending["bld_scoring"] = preset_name
                        st.session_state["_bld_pending"] = pending
                        st.rerun()
                    except Exception as e:
                        st.error(f"Could not load sample: {e}")
                st.divider()

            if _pdfplumber is None:
                st.warning("pdfplumber not installed. Run `python3 -m pip install pdfplumber` then restart the app.")
            else:
                col_paper, col_key = st.columns(2)
                with col_paper:
                    paper_file = st.file_uploader(
                        "Question paper PDF",
                        type=["pdf"],
                        key="paper_pdf",
                        help="PDF with numbered questions and A/B/C/D options.",
                    )
                with col_key:
                    key_file = st.file_uploader(
                        "Answer key PDF",
                        type=["pdf"],
                        key="key_pdf",
                        help="PDF with answers per question number, optionally with memory tips after a dash.",
                    )
                pdf_subjs = st.multiselect(
                        "Subjects in this paper",
                        subject_options(),
                        default=[DEFAULT_SUBJECT],
                        accept_new_options=True,
                        key="pdf_subjs",
                        help="Select all subjects present. Questions are distributed across subjects in order — edit individual questions in the draft to reassign.",
                    )

                with st.expander("Supported answer key formats"):
                    st.code("""# Format 1 – plain list
1. A
2. C - "My Very Educated Mother" orders the planets
3. B

# Format 2 – explanation pipe memory tip
1. A - Mars looks red because of iron oxide | Rusty planet = Red planet

# Format 3 – table (Q.No | Answer | Memory Tip)
1 | A | Rusty planet = Red planet
2 | C | My Very Educated Mother""", language="text")

                if st.button("Parse PDFs and add to draft", type="primary", use_container_width=True):
                    if not paper_file:
                        st.error("Upload the question paper PDF.")
                    elif not key_file:
                        st.error("Upload the answer key PDF.")
                    elif not pdf_subjs:
                        st.error("Select at least one subject.")
                    else:
                        with st.spinner("Extracting and parsing PDFs…"):
                            try:
                                paper_bytes = paper_file.read()
                                pdf_pages   = _extract_pdf_pages(paper_bytes)
                                q_text = "\n".join(t for t, _ in pdf_pages)
                                a_text = _extract_pdf_text(key_file.read())
                                parsed_qs = _parse_question_paper(q_text)
                                with st.spinner("Extracting diagram images from PDF\u2026"):
                                    _assign_diagrams_to_questions(parsed_qs, pdf_pages)
                                answers   = _parse_answer_key(a_text)
                                merged, unmatched = _merge_pdf_questions(
                                    parsed_qs, answers, pdf_subjs
                                )
                                valid    = [q for q in merged if len(q["options"]) == 4 and q["answer"]]
                                no_ans   = [q for q in merged if not q["answer"]]
                                draft.extend(valid)
                                if valid:
                                    st.success(
                                        f"Added {len(valid)} question(s) to draft." +
                                        (f" {len(no_ans)} had no matching answer and were skipped." if no_ans else "")
                                    )
                                else:
                                    st.error(
                                        "No parseable questions found. Make sure the question paper uses numbered "
                                        "questions with A/B/C/D options and the answer key has matching numbers."
                                    )
                                if unmatched:
                                    shown = ", ".join(map(str, sorted(unmatched[:10])))
                                    st.warning(f"No answer found for question(s): {shown}" + ("…" if len(unmatched) > 10 else ""))
                            except Exception as exc:
                                st.error(f"Parse error: {exc}")

        # ─ MANUAL ENTRY ──────────────────────────────────────────────────────
        with in_manual:
            with st.form("q_form", clear_on_submit=True):
                q_text = st.text_area("Question text", height=120)
                st.caption("Options A and B are required. Leave C/D blank for true/false or two-choice questions.")
                c1, c2 = st.columns(2)
                with c1:
                    oa = st.text_input("Option A")
                    oc = st.text_input("Option C (optional)")
                with c2:
                    ob = st.text_input("Option B")
                    od = st.text_input("Option D (optional)")
                r1, r2, r3 = st.columns(3)
                with r1:
                    correct_label = st.selectbox("Correct option", ["A", "B", "C", "D"])
                with r2:
                    diff = st.selectbox("Difficulty", ["Medium", "Hard", "Easy"])
                with r3:
                    subj = st.selectbox("Subject", subject_options(), accept_new_options=True)
                mem = st.text_input("Memory tip / mnemonic (optional)")
                rat = st.text_area("Explanation (optional)", height=68)
                add_clicked = st.form_submit_button("Add question to draft", type="primary")

            if add_clicked:
                label_map = {"A": oa, "B": ob, "C": oc, "D": od}
                ans_text = label_map[correct_label]
                opts = [o for o in (oa, ob, oc, od) if o.strip()]
                if not q_text.strip() or not oa.strip() or not ob.strip():
                    st.error("Fill in the question and at least options A and B.")
                elif oc.strip() == "" and od.strip():
                    st.error("Fill option C before option D.")
                elif not ans_text.strip():
                    st.error(f"Option {correct_label} is marked correct but is empty.")
                elif len({o.strip() for o in opts}) != len(opts):
                    st.error("Options must be unique.")
                else:
                    qid = f"manual-{len(draft)+1:03d}-{datetime.now().strftime('%H%M%S')}"
                    draft.append({
                        "id": qid,
                        "specialty": (subj or DEFAULT_SUBJECT).strip(),
                        "difficulty": diff,
                        "question": q_text.strip(),
                        "options": [o.strip() for o in opts],
                        "answer": ans_text.strip(),
                        "rationale": rat.strip(),
                        "memory_tip": mem.strip() or DEFAULT_MEMORY_TIP,
                        "red_flags": [],
                        "visual_type": "none",
                        "diagram_prompt": "",
                    })
                    st.success(f"Q{len(draft)} added: {q_text.strip()[:70]}…")

        # ─ PASTE JSON ────────────────────────────────────────────────────────
        with in_json:
            st.markdown("Paste a **JSON array** `[...]` of question objects. Each object needs: `question`, `options` (2–6 items), `answer` (exact text or letter A-F).")
            TEMPLATE = json.dumps([{
                "question": "Which planet is known as the Red Planet?",
                "options": ["Venus", "Mars", "Jupiter", "Mercury"],
                "answer": "Mars",
                "subject": "Science",
                "difficulty": "Easy",
                "memory_tip": "Optional mnemonic (shown only for wrong answers)",
                "rationale": "Optional explanation shown in results"
            }, {
                "question": "The Pacific is the largest ocean on Earth.",
                "options": ["True", "False"],
                "answer": "A",
                "subject": "Geography",
                "difficulty": "Easy"
            }], indent=2)
            with st.expander("JSON format — click to see template"):
                st.code(TEMPLATE, language="json")
                st.caption("'answer' can be the option letter (\"A\", \"B\", …) or the exact option text.  Use \"subject\" or \"specialty\" interchangeably.")
            raw_json = st.text_area("Paste JSON here", height=220, key="json_paste",
                                    placeholder='[{"question": "...", "options": [...], "answer": "..."}]')
            if st.button("Import questions", type="primary", use_container_width=True):
                if not raw_json.strip():
                    st.error("Paste a JSON array first.")
                else:
                    try:
                        parsed = json.loads(raw_json)
                        if isinstance(parsed, dict) and "questions" in parsed:
                            parsed = parsed["questions"]
                        if not isinstance(parsed, list):
                            st.error("JSON must be an array [...] of question objects.")
                        else:
                            imported, errors = [], []
                            for i, raw in enumerate(parsed):
                                try:
                                    if "subject" in raw and "specialty" not in raw:
                                        raw["specialty"] = raw.pop("subject")
                                    raw.setdefault("specialty", DEFAULT_SUBJECT)
                                    raw.setdefault("difficulty", "Medium")
                                    raw.setdefault("rationale", "")
                                    raw.setdefault("memory_tip", DEFAULT_MEMORY_TIP)
                                    raw.setdefault("red_flags", [])
                                    raw.setdefault("visual_type", "none")
                                    raw.setdefault("diagram_prompt", "")
                                    ans = raw.get("answer", "")
                                    opts_list = raw.get("options") if isinstance(raw.get("options"), list) else []
                                    if (
                                        isinstance(ans, str)
                                        and ans not in opts_list
                                        and len(ans.strip()) == 1
                                        and 0 <= ord(ans.strip().upper()) - ord("A") < len(opts_list)
                                    ):
                                        raw["answer"] = opts_list[ord(ans.strip().upper()) - ord("A")]
                                    q = validate_question(raw, i)
                                    imported.append(q)
                                except Exception as e:
                                    errors.append(f"Q{i+1}: {e}")
                            draft.extend(imported)
                            msg = f"Imported {len(imported)} question(s)."
                            if errors:
                                msg += f" Skipped {len(errors)}: " + " | ".join(errors[:3])
                                st.warning(msg)
                            elif imported:
                                st.success(msg)
                            else:
                                st.error("No questions could be imported. Check the format and try again.")
                    except json.JSONDecodeError as e:
                        st.error(f"Invalid JSON — {e}")

        if draft:
            st.divider()
            st.subheader(f"Draft — {len(draft)} question(s)")
            diag_edit_id = st.session_state.get("diag_edit_id")
            DIAG_TYPES = [
                "code", "image", "chart", "flowchart", "lab_table",
                "ecg", "xray", "ct", "mri", "ultrasound", "histology",
                "pedigree", "clinical_image", "public_health_chart",
            ]
            for i, q in enumerate(list(draft)):
                has_diag = q.get("visual_type", "none") != "none"
                diag_badge = f" • [{q['visual_type'].upper()}]" if has_diag else ""
                label = f"Q{i+1} · {q['difficulty']} · {q['specialty']}{diag_badge} · {q['question'][:55]}…"
                with st.expander(label):
                    for j, opt in enumerate(q["options"]):
                        marker = "✓ " if opt == q["answer"] else "   "
                        st.write(f"{marker}{chr(65+j)}. {opt}")
                    if q.get("rationale"):
                        st.caption(f"Rationale: {q['rationale'][:130]}")
                    if not is_default_tip(q.get("memory_tip", "")):
                        st.caption(f"Memory tip: {q['memory_tip']}")

                    # Diagram status badge
                    if has_diag:
                        st.markdown(
                            f'<div class="diag-title-bar" style="margin:0.5rem 0;border-radius:6px">'
                            f'<span class="diag-badge diag-badge-dflt">{q["visual_type"].upper()}</span>'
                            f'<span class="diag-badge-info">&nbsp;{q["diagram_prompt"][:80]}</span></div>',
                            unsafe_allow_html=True,
                        )

                    # Action row
                    act1, act2, act3 = st.columns(3)
                    with act1:
                        diag_label = "Edit diagram" if has_diag else "Attach diagram"
                        if st.button(diag_label, key=f"diag-open-{q['id']}"):
                            st.session_state["diag_edit_id"] = q["id"] if diag_edit_id != q["id"] else None
                            st.rerun()
                    with act2:
                        if has_diag and st.button("Remove diagram", key=f"diag-rm-{q['id']}"):
                            draft[i]["visual_type"] = "none"
                            draft[i]["diagram_prompt"] = ""
                            if diag_edit_id == q["id"]:
                                st.session_state["diag_edit_id"] = None
                            st.rerun()
                    with act3:
                        if st.button("Remove question", key=f"rm-{q['id']}"):
                            draft.pop(i)
                            if diag_edit_id == q["id"]:
                                st.session_state["diag_edit_id"] = None
                            st.rerun()

                    # Inline diagram editor — shown only for the question being edited
                    if diag_edit_id == q["id"]:
                        st.markdown("---")
                        st.markdown("**Attach diagram to this question**")
                        type_opts = ["(select type)"] + DIAG_TYPES
                        cur_type = q.get("visual_type", "none")
                        cur_idx  = DIAG_TYPES.index(cur_type) + 1 if cur_type in DIAG_TYPES else 0
                        chosen_type = st.selectbox(
                            "Diagram / investigation type",
                            type_opts,
                            index=cur_idx,
                            key=f"diag-type-{q['id']}",
                            help="Code snippet · Image · Chart · Flowchart · Data table · plus science/medical visuals (ECG, X-ray, CT, MRI, ultrasound, histology, pedigree).",
                        )
                        chosen_prompt = st.text_area(
                            "Describe what the image/diagram shows",
                            value=q.get("diagram_prompt", ""),
                            height=90,
                            key=f"diag-prompt-{q['id']}",
                            placeholder="e.g. for code: the snippet itself; otherwise describe what the image/chart shows",
                        )
                        col_save_d, col_cancel_d = st.columns(2)
                        with col_save_d:
                            if st.button("Save diagram", key=f"diag-save-{q['id']}"):
                                if chosen_type == "(select type)":
                                    st.error("Select a diagram type first.")
                                elif not chosen_prompt.strip():
                                    st.error("Describe what the diagram shows.")
                                else:
                                    draft[i]["visual_type"]   = chosen_type
                                    draft[i]["diagram_prompt"] = chosen_prompt.strip()
                                    st.session_state["diag_edit_id"] = None
                                    st.rerun()
                        with col_cancel_d:
                            if st.button("Cancel", key=f"diag-cancel-{q['id']}"):
                                st.session_state["diag_edit_id"] = None
                                st.rerun()

            col_sv, col_cl = st.columns(2)
            with col_sv:
                if st.button("Save quiz", type="primary", use_container_width=True):
                    title = st.session_state.get("bld_title", "").strip()
                    if not title:
                        st.error("Enter a quiz title before saving.")
                    else:
                        subjs  = st.session_state.get("bld_subjects") or list(
                            dict.fromkeys(q.get("specialty") for q in draft if q.get("specialty"))
                        )
                        status = st.session_state.get("bld_status", "draft")
                        desc   = st.session_state.get("bld_desc", "").strip() or f"{len(draft)}-question quiz."
                        correct_pts, wrong_pts = SCORING_PRESETS.get(
                            st.session_state.get("bld_scoring", DEFAULT_SCORING_PRESET),
                            SCORING_PRESETS[DEFAULT_SCORING_PRESET],
                        )
                        slug   = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
                        new_quiz = {
                            "id": f"{slug}-{datetime.now().strftime('%Y%m%d%H%M%S')}",
                            "title": title,
                            "description": desc,
                            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
                            "source": "Admin upload",
                            "subjects": subjs,
                            "status": status,
                            "scoring": {"correct": correct_pts, "wrong": wrong_pts},
                            "questions": list(draft),
                        }
                        st.session_state.quizzes.insert(0, new_quiz)
                        save_quizzes(st.session_state.quizzes)
                        st.session_state.draft_questions = []
                        st.success(f"Saved \u2018{title}\u2019 with {len(new_quiz['questions'])} questions as {status}.")
                        st.rerun()
            with col_cl:
                if st.button("Clear draft", use_container_width=True):
                    st.session_state.draft_questions = []
                    st.rerun()

    # ── TAB 2: QUIZ LIBRARY ─────────────────────────────────────────────
    with tab_lib:
        if not st.session_state.quizzes:
            st.info("No quizzes yet. Build one in the \u2018Build Quiz\u2019 tab.")
        for index, quiz in enumerate(st.session_state.quizzes):
            quiz.setdefault("status", "published")
            quiz.setdefault("subjects", [])
            public_link = f"?view={PUBLIC_QUERY_TOKEN}&quiz_id={quiz['id']}"
            status_tag = (
                '<span class="tag tag-red">Published</span>' if quiz["status"] == "published"
                else '<span class="tag">Draft</span>'
            )
            subjects_text = ", ".join(quiz.get("subjects", [])) or "Mixed"
            st.markdown(
                '<div class="panel library-card">'
                f'<div class="review-head" style="margin:0"><h3>{_html.escape(quiz["title"])}</h3>{status_tag}</div>'
                f'<p class="muted">{_html.escape(quiz.get("description", ""))}</p>'
                '<div class="meta-row">'
                f'<span>{len(quiz["questions"])} questions</span>'
                f'<span>{_html.escape(subjects_text)}</span>'
                f'<span>{scoring_label(quiz)}</span>'
                f'<span>{_html.escape(quiz.get("source", "Admin upload"))}</span>'
                f'<span>{_html.escape(str(quiz.get("created_at", "")))}</span>'
                "</div>"
                f'<p class="muted" style="font-size:0.85rem">Share link: <code>{_html.escape(public_link)}</code></p>'
                "</div>",
                unsafe_allow_html=True,
            )
            col_s, col_p, col_d = st.columns([1, 3, 1])
            with col_s:
                if quiz["status"] == "published":
                    if st.button("Unpublish", key=f"unp-{quiz['id']}", use_container_width=True):
                        st.session_state.quizzes[index]["status"] = "draft"
                        save_quizzes(st.session_state.quizzes)
                        st.rerun()
                else:
                    if st.button("Publish", key=f"pub-{quiz['id']}", use_container_width=True):
                        st.session_state.quizzes[index]["status"] = "published"
                        save_quizzes(st.session_state.quizzes)
                        st.rerun()
            with col_p:
                with st.expander(f"Preview: {quiz['title']}"):
                    diffs: dict[str, int] = {}
                    for q in quiz["questions"]:
                        d = q.get("difficulty", "Medium")
                        diffs[d] = diffs.get(d, 0) + 1
                    st.write("  ·  ".join(f"{d}: {n}" for d, n in sorted(diffs.items())))
                    diag_n = sum(1 for q in quiz["questions"] if q.get("visual_type", "none") != "none")
                    if diag_n:
                        st.write(f"Diagram questions: {diag_n}")
            with col_d:
                if st.button("Delete", key=f"del-{quiz['id']}", use_container_width=True):
                    st.session_state.quizzes.pop(index)
                    save_quizzes(st.session_state.quizzes)
                    st.rerun()

    # ── TAB 3: ATTEMPTS ───────────────────────────────────────────────────
    with tab_att:
        all_attempts = load_attempts()
        if not all_attempts:
            st.info("No quiz attempts recorded yet. Results appear here once candidates complete a quiz.")
        else:
            quiz_map = {q["id"]: q["title"] for q in st.session_state.quizzes}
            unique_students = {att.get("email", "").lower() for att in all_attempts if att.get("email")}
            avg_accuracy = sum(float(att.get("accuracy", 0)) for att in all_attempts) / len(all_attempts)
            c_total, c_students, c_avg = st.columns(3)
            c_total.metric("Total attempts", len(all_attempts))
            c_students.metric("Participants", len(unique_students))
            c_avg.metric("Average accuracy", f"{avg_accuracy:.1f}%")
            st.divider()

            by_quiz: dict[str, list] = {}
            for att in all_attempts:
                by_quiz.setdefault(att.get("quiz_id", "unknown"), []).append(att)
            for qid, atts in sorted(by_quiz.items(), key=lambda item: quiz_map.get(item[0], item[0])):
                title = quiz_map.get(qid, atts[0].get("quiz_title", qid))
                quiz_avg = sum(float(att.get("accuracy", 0)) for att in atts) / len(atts)
                students = {att.get("email", "").lower() for att in atts if att.get("email")}
                with st.expander(f"{title} — {len(atts)} attempt(s) · {len(students)} participant(s) · avg {quiz_avg:.1f}%"):
                    for att in sorted(atts, key=lambda x: x.get("completed_at", ""), reverse=True):
                        completed_at = att.get("completed_at", "")[:19]
                        label = (
                            f"{att.get('candidate', 'Participant')} · {att.get('email', '—')} · "
                            f"{att.get('accuracy', 0)}% · {completed_at}"
                        )
                        with st.container(border=True):
                            st.markdown(f"**{label}**")
                            c1, c2, c3, c4 = st.columns(4)
                            c1.metric("Score", f"{att.get('score', 0)}/{att.get('max_score', 0)}")
                            c2.metric("Accuracy", f"{att.get('accuracy', 0)}%")
                            c3.metric("Correct", f"{att.get('correct', 0)}/{att.get('total', 0)}")
                            c4.metric("Incorrect", att.get("incorrect", 0))
                            st.caption(f"Completed: {completed_at or '—'}")
                            render_attempt_review(att)

    # ── TAB 4: FEEDBACK ───────────────────────────────────────────────────
    with tab_feedback:
        feedback_rows = load_feedback()
        if not feedback_rows:
            st.info("No quiz feedback submitted yet.")
        else:
            for row in feedback_rows:
                created_at = str(row.get("created_at", ""))[:19]
                label = f"{row.get('quiz_title', 'Quiz')}  —  {row.get('rating', '—')}/5  —  {created_at}"
                with st.expander(label):
                    st.write(f"**Participant:** {row.get('candidate', '—')} · {row.get('email', '—')}")
                    st.write(f"**Rating:** {row.get('rating', '—')}/5")
                    comments = row.get("comments") or "—"
                    next_quiz = row.get("next_quiz") or "—"
                    st.write(f"**Comments:** {comments}")
                    st.write(f"**Requested next:** {next_quiz}")


def render_public_dashboard() -> None:
    auth_user = _get_auth_user() if _clerk_auth_available() else None
    published_quizzes = [quiz for quiz in st.session_state.quizzes if quiz.get("status", "published") == "published"]
    total_questions = sum(len(q.get("questions", [])) for q in published_quizzes)
    quiz_word = "quiz" if len(published_quizzes) == 1 else "quizzes"
    subtitle = f"{len(published_quizzes)} {quiz_word} · {total_questions} questions"
    if not auth_user and _clerk_auth_available():
        subtitle += " · sign in when you start a quiz to save your results"
    page_header("Browse quizzes", subtitle, eyebrow="Library")

    if not published_quizzes:
        st.markdown(
            '<div class="empty-state"><h3>No quizzes published yet</h3>'
            "<p>Check back soon — new quizzes appear here as soon as they are published.</p></div>",
            unsafe_allow_html=True,
        )
        return

    all_subjects: list[str] = []
    for quiz in published_quizzes:
        for subject in quiz.get("subjects", []) or []:
            if subject not in all_subjects:
                all_subjects.append(subject)
    search = st.text_input("Search quizzes", placeholder="Search by title or description", label_visibility="collapsed")
    subject_filter = st.pills(
        "Subject",
        ["All"] + sorted(all_subjects),
        default="All",
        label_visibility="collapsed",
        key="portal_subject_filter",
    ) if all_subjects else "All"

    visible = []
    for quiz in published_quizzes:
        haystack = f"{quiz.get('title', '')} {quiz.get('description', '')}".lower()
        if search and search.strip().lower() not in haystack:
            continue
        if subject_filter and subject_filter != "All" and subject_filter not in (quiz.get("subjects") or []):
            continue
        visible.append(quiz)

    if not visible:
        st.markdown(
            '<div class="empty-state" style="margin-top:1rem"><h3>No matching quizzes</h3>'
            "<p>Try a different search term or subject.</p></div>",
            unsafe_allow_html=True,
        )
        return

    st.markdown('<div style="height:0.5rem"></div>', unsafe_allow_html=True)
    order = ["Easy", "Medium", "Hard"]
    per_row = 3
    for start in range(0, len(visible), per_row):
        cols = st.columns(per_row, gap="medium")
        for col, quiz in zip(cols, visible[start:start + per_row]):
            subjects = quiz.get("subjects", []) or []
            eyebrow = " · ".join(subjects[:2]) + (f" +{len(subjects) - 2}" if len(subjects) > 2 else "") if subjects else "Mixed"
            questions = quiz.get("questions", [])
            diffs = sorted(
                {str(q.get("difficulty", "Medium")) for q in questions},
                key=lambda d: (order.index(d) if d in order else len(order), d),
            )
            diff_tags = "".join(f'<span class="tag">{_html.escape(d)}</span>' for d in diffs)
            with col:
                with st.container(key=f"quizcard-{quiz['id']}"):
                    st.markdown(
                        f'<div class="eyebrow">{_html.escape(eyebrow)}</div>'
                        f'<div class="qc-title">{_html.escape(quiz["title"])}</div>'
                        f'<p class="qc-desc">{_html.escape(quiz.get("description", ""))}</p>'
                        '<div class="qc-foot">'
                        f'<div class="meta-row"><span>{len(questions)} questions</span>'
                        f"<span>~{estimated_minutes(len(questions))} min</span>"
                        f"<span>{scoring_label(quiz)}</span></div>"
                        f'<div class="tag-row">{diff_tags}</div>'
                        "</div>",
                        unsafe_allow_html=True,
                    )
                    if st.button("Start quiz", key=f"attempt-{quiz['id']}", type="primary", use_container_width=True):
                        start_registration(quiz["id"])
                        st.rerun()


def _quiz_summary_panel(quiz: dict) -> None:
    questions = quiz.get("questions", [])
    correct_pts, wrong_pts = quiz_scoring(quiz)
    wrong_text = f"{wrong_pts} points" if wrong_pts else "no penalty"
    subjects = ", ".join(quiz.get("subjects", []) or []) or "Mixed"
    st.markdown(
        '<div class="panel">'
        "<h3>About this quiz</h3>"
        '<dl class="answer-grid" style="margin-bottom:1.1rem">'
        f"<dt>Questions</dt><dd>{len(questions)}</dd>"
        f"<dt>Estimated time</dt><dd>~{estimated_minutes(len(questions))} minutes</dd>"
        f"<dt>Marking</dt><dd>+{correct_pts} correct · {_html.escape(wrong_text)} for a wrong answer</dd>"
        f"<dt>Subjects</dt><dd>{_html.escape(subjects)}</dd>"
        "</dl>"
        '<ul class="muted" style="margin:0;padding-left:1.1rem;font-size:0.92rem">'
        "<li>Questions are shown one at a time and answers are final once submitted.</li>"
        "<li>There is no time limit.</li>"
        "<li>Your score and a full answer review are shown at the end.</li>"
        "</ul></div>",
        unsafe_allow_html=True,
    )


def _begin_attempt(name: str, email: str) -> None:
    st.session_state.user_details = {
        "name": name,
        "email": email,
        "started_at": datetime.now().isoformat(timespec="seconds"),
    }
    navigate("quiz_active")
    st.rerun()


def render_registration() -> None:
    quiz = get_active_quiz()
    if not quiz:
        st.error("This quiz is no longer available.")
        navigate("public_dashboard")
        return

    if _clerk_auth_available():
        auth_user = _get_auth_user()
        if auth_user:
            _begin_attempt(auth_user["name"], auth_user["email"])
            return
        page_header(quiz["title"], "Sign in to start this quiz and keep a record of your results.", eyebrow="Sign in required")
        info_col, action_col = st.columns([1.3, 1], gap="large")
        with info_col:
            _quiz_summary_panel(quiz)
        with action_col:
            auth_url = _clerk_build_auth_url()
            if auth_url:
                st.markdown(f'<a class="btn-primary" href="{_html.escape(auth_url)}">Sign in to continue</a>', unsafe_allow_html=True)
            if st.button("Back to quizzes", use_container_width=True):
                navigate("public_dashboard")
                st.rerun()
        return

    page_header(quiz["title"], quiz.get("description", ""), eyebrow="Before you start")
    info_col, form_col = st.columns([1.3, 1], gap="large")
    with info_col:
        _quiz_summary_panel(quiz)
    with form_col:
        with st.form("registration_form"):
            name = st.text_input("Full name")
            email = st.text_input("Email")
            consent = st.checkbox("I understand my answers and score will be saved.")
            submitted = st.form_submit_button("Start quiz", type="primary", use_container_width=True)
        if submitted:
            if not name.strip() or not email.strip() or "@" not in email:
                st.error("Enter your name and a valid email address.")
            elif not consent:
                st.error("Please confirm the note above to continue.")
            else:
                _begin_attempt(name.strip(), email.strip())
        if st.button("Back to quizzes", use_container_width=True):
            navigate("public_dashboard")
            st.rerun()


def submit_answer(question: dict[str, Any], selected: str) -> None:
    quiz = get_active_quiz()
    correct_pts, wrong_pts = quiz_scoring(quiz)
    is_correct = selected == question["answer"]
    delta = correct_pts if is_correct else wrong_pts
    st.session_state.score += delta
    response = {
        "question_id": question["id"],
        "question": question["question"],
        "selected": selected,
        "answer": question["answer"],
        "is_correct": is_correct,
        "rationale": question.get("rationale", ""),
        "memory_tip": question.get("memory_tip", DEFAULT_MEMORY_TIP),
        "red_flags": question.get("red_flags", []),
        "difficulty": question.get("difficulty", "Medium"),
        "specialty": question.get("specialty", DEFAULT_SUBJECT),
    }
    st.session_state.responses.append(response)
    if not is_correct:
        st.session_state.incorrect.append(response)

    st.session_state.current_question_index += 1
    st.session_state["last_answer"] = {
        "for_index": st.session_state.current_question_index,
        "correct": is_correct,
        "delta": delta,
        "answer": question["answer"],
    }
    if quiz and st.session_state.current_question_index >= len(quiz["questions"]):
        st.session_state["finished_at"] = datetime.now().isoformat(timespec="seconds")
        navigate("results")


def _points_text(delta: int) -> str:
    if delta == 0:
        return "no points"
    unit = "point" if abs(delta) == 1 else "points"
    return f"+{delta} {unit}" if delta > 0 else f"−{abs(delta)} {unit}"


def render_quiz() -> None:
    quiz = get_active_quiz()
    if not quiz:
        st.error("This quiz is no longer available.")
        navigate("public_dashboard")
        return
    if not st.session_state.user_details:
        navigate("registration")
        st.rerun()

    total = len(quiz["questions"])
    index = st.session_state.current_question_index
    if index >= total:
        navigate("results")
        st.rerun()
    question = quiz["questions"][index]

    st.markdown(
        '<div class="player-head">'
        f'<h2>{_html.escape(quiz["title"])}</h2>'
        f'<span class="counter">Question <strong>{index + 1}</strong> of {total} · Score <strong>{st.session_state.score}</strong></span>'
        "</div>"
        f'<div class="progress"><span style="width:{index / total * 100:.1f}%"></span></div>',
        unsafe_allow_html=True,
    )

    last = st.session_state.get("last_answer")
    if last and last.get("for_index") == index:
        if last["correct"]:
            note = f'<div class="answer-note"><strong>Correct</strong><span>Previous answer · {_points_text(last["delta"])}</span></div>'
        else:
            note = (
                '<div class="answer-note incorrect"><strong>Incorrect</strong>'
                f'<span>The answer was {_html.escape(str(last["answer"]))} · {_points_text(last["delta"])}</span></div>'
            )
        st.markdown(note, unsafe_allow_html=True)

    st.markdown(
        '<div class="question-card">'
        f'<div class="q-meta">{_html.escape(question.get("specialty", DEFAULT_SUBJECT))} · {_html.escape(question.get("difficulty", "Medium"))}</div>'
        f'<p class="q-text">{_html.escape(question["question"])}</p>'
        "</div>",
        unsafe_allow_html=True,
    )
    if question.get("diagram_image"):
        st.markdown(
            '<div class="diag-frame">'
            '<div class="diag-title-bar"><span class="diag-badge">Figure</span></div>'
            f'<img src="{question["diagram_image"]}" style="max-width:100%;display:block" alt="Question figure"/>'
            "</div>",
            unsafe_allow_html=True,
        )
    elif question.get("visual_type", "none") != "none" and question.get("diagram_prompt"):
        render_diagram(question["visual_type"], question["diagram_prompt"])

    letters = "ABCDEF"
    options = question["options"]
    selected = st.radio(
        "Your answer",
        options,
        index=None,
        key=f"answer-{quiz['id']}-{index}",
        label_visibility="collapsed",
        format_func=lambda opt: f"{letters[options.index(opt)]}.  {opt}" if options.index(opt) < len(letters) else opt,
    )
    st.markdown('<div style="height:0.75rem"></div>', unsafe_allow_html=True)
    exit_col, _, submit_col = st.columns([1, 2, 1])
    with exit_col:
        if st.button("Exit quiz", use_container_width=True):
            reset_attempt()
            st.session_state.user_details = {}
            navigate("public_dashboard")
            st.rerun()
    with submit_col:
        label = "Finish quiz" if index == total - 1 else "Submit answer"
        if st.button(label, type="primary", use_container_width=True, disabled=selected is None):
            submit_answer(question, selected)
            st.rerun()


def _elapsed_seconds() -> Optional[float]:
    details = st.session_state.get("user_details") or {}
    try:
        started = datetime.fromisoformat(details["started_at"])
        finished = datetime.fromisoformat(st.session_state.get("finished_at") or datetime.now().isoformat())
    except (KeyError, TypeError, ValueError):
        return None
    return max(0.0, (finished - started).total_seconds())


def render_results() -> None:
    quiz = get_active_quiz()
    if not quiz:
        st.error("This quiz is no longer available.")
        navigate("public_dashboard")
        return

    responses = st.session_state.responses
    correct_pts, wrong_pts = quiz_scoring(quiz)
    total = len(quiz["questions"])
    correct = sum(1 for response in responses if response["is_correct"])
    attempted = len(responses)
    accuracy = (correct / attempted * 100) if attempted else 0
    max_score = total * correct_pts
    possible_min = total * wrong_pts
    percentage_of_max = (st.session_state.score / max_score * 100) if max_score else 0
    subject_summary: dict[str, dict[str, int]] = {}
    difficulty_summary: dict[str, dict[str, int]] = {}
    for response in responses:
        for bucket, key in ((subject_summary, response["specialty"]), (difficulty_summary, response["difficulty"])):
            bucket.setdefault(key, {"correct": 0, "total": 0})
            bucket[key]["total"] += 1
            if response["is_correct"]:
                bucket[key]["correct"] += 1

    # Persist the attempt once so it appears in history and the admin dashboard.
    if not st.session_state.get("result_saved"):
        subj_acc = {
            subj: round(data["correct"] / data["total"] * 100)
            for subj, data in subject_summary.items()
        }
        attempt = {
            "quiz_id":        st.session_state.active_quiz_id,
            "quiz_title":     quiz["title"],
            "candidate":      st.session_state.user_details.get("name", ""),
            "email":          st.session_state.user_details.get("email", ""),
            "score":          st.session_state.score,
            "max_score":      max_score,
            "accuracy":       round(accuracy, 1),
            "correct":        correct,
            "incorrect":      len(st.session_state.incorrect),
            "total":          total,
            "subject_accuracy": subj_acc,
            "responses":      responses,
            "incorrect_items": st.session_state.incorrect,
            "completed_at":   datetime.now().isoformat(timespec="seconds"),
        }
        st.session_state["attempt_id"] = save_attempt(attempt)
        st.session_state["result_saved"] = True

    elapsed = _elapsed_seconds()
    summary = f"You answered {correct} of {total} questions correctly"
    summary += f" in {format_duration(elapsed)}." if elapsed is not None else "."
    st.markdown(
        '<div class="result-hero">'
        f'<div class="score-ring" style="--p:{accuracy:.1f}"><div><strong>{accuracy:.0f}%</strong><span>Accuracy</span></div></div>'
        "<div>"
        f'<div class="eyebrow">{_html.escape(quiz["title"])}</div>'
        f"<h1>{performance_headline(accuracy)}</h1>"
        f"<p>{_html.escape(summary)}</p>"
        "</div></div>",
        unsafe_allow_html=True,
    )

    retry_col, browse_col, _ = st.columns([1, 1, 3])
    with retry_col:
        if st.button("Retake quiz", use_container_width=True):
            details = dict(st.session_state.user_details)
            reset_attempt()
            _begin_attempt(details.get("name", ""), details.get("email", ""))
    with browse_col:
        if st.button("Browse quizzes", type="primary", use_container_width=True):
            reset_attempt()
            st.session_state.user_details = {}
            navigate("public_dashboard")
            st.rerun()

    st.markdown('<div style="height:0.75rem"></div>', unsafe_allow_html=True)
    score_col, correct_col, missed_col, time_col = st.columns(4)
    score_col.metric("Score", f"{st.session_state.score} / {max_score}", help=f"Marking {scoring_label(quiz)}. Lowest possible score: {possible_min}.")
    correct_col.metric("Correct", correct)
    missed_col.metric("Incorrect", len(st.session_state.incorrect))
    time_col.metric("Time taken", format_duration(elapsed) if elapsed is not None else "—")

    def _summary_rows(summary: dict[str, dict[str, int]]) -> str:
        level_order = {"Easy": 0, "Medium": 1, "Hard": 2}
        rows = []
        for key, data in sorted(summary.items(), key=lambda kv: (level_order.get(kv[0], 3), kv[0])):
            rows.append((key, round(data["correct"] / data["total"] * 100), f'{data["correct"]}/{data["total"]}'))
        return _bar_rows(rows)

    st.markdown('<h2 class="section-title">Breakdown</h2>', unsafe_allow_html=True)
    subject_col, difficulty_col = st.columns(2)
    subject_col.markdown(f'<div class="panel"><h3>By subject</h3>{_summary_rows(subject_summary)}</div>', unsafe_allow_html=True)
    difficulty_col.markdown(
        f'<div class="panel"><h3>By difficulty</h3>{_summary_rows(difficulty_summary)}'
        f'<p class="muted" style="margin:0.9rem 0 0;font-size:0.88rem">{percentage_of_max:.1f}% of maximum marks</p></div>',
        unsafe_allow_html=True,
    )

    st.markdown('<h2 class="section-title">Answer review</h2>', unsafe_allow_html=True)
    render_answer_review(responses)

    st.markdown('<h2 class="section-title">Feedback</h2>', unsafe_allow_html=True)
    if st.session_state.get("feedback_submitted"):
        st.success("Thanks — your feedback has been recorded.")
        return
    ratings = ["Poor", "Fair", "Good", "Very good", "Excellent"]
    with st.form("quiz_feedback_form"):
        rating_label = st.select_slider("How would you rate this quiz?", ratings, value="Very good")
        comments = st.text_area("Comments", height=90, placeholder="What worked well, and what didn't?")
        next_quiz = st.text_area("What would you like to see next?", height=90, placeholder="Topics, formats or difficulty")
        submitted = st.form_submit_button("Send feedback", type="primary")
    if submitted:
        saved = save_feedback({
            "attempt_id": st.session_state.get("attempt_id"),
            "quiz_id": st.session_state.active_quiz_id,
            "quiz_title": quiz["title"],
            "candidate": st.session_state.user_details.get("name", ""),
            "email": st.session_state.user_details.get("email", ""),
            "rating": ratings.index(rating_label) + 1,
            "comments": comments.strip(),
            "next_quiz": next_quiz.strip(),
            "created_at": datetime.now().isoformat(timespec="seconds"),
        })
        if saved:
            st.session_state["feedback_submitted"] = True
            st.rerun()
        else:
            st.error("Your feedback could not be saved. Please try again.")


def render_user_history() -> None:
    auth_user = _get_auth_user()
    if not auth_user:
        navigate("landing")
        st.rerun()

    page_header("History", f"All quiz attempts for {auth_user['email']}.")
    my_attempts = [
        a for a in load_attempts()
        if a.get("email", "").lower() == auth_user["email"].lower()
    ]
    if not my_attempts:
        st.markdown(
            '<div class="empty-state"><h3>No attempts yet</h3>'
            "<p>Completed quizzes will appear here with a full answer review.</p></div>",
            unsafe_allow_html=True,
        )
        if st.button("Browse quizzes", type="primary"):
            navigate("public_dashboard")
            st.rerun()
        return

    total_quizzes = len(my_attempts)
    avg_acc = sum(a.get("accuracy", 0) for a in my_attempts) / total_quizzes
    best_acc = max(a.get("accuracy", 0) for a in my_attempts)
    m1, m2, m3 = st.columns(3)
    m1.metric("Quizzes taken", total_quizzes)
    m2.metric("Average accuracy", f"{avg_acc:.1f}%")
    m3.metric("Best accuracy", f"{best_acc:.1f}%")

    st.markdown('<h2 class="section-title">Attempts</h2>', unsafe_allow_html=True)
    quiz_titles = {q["id"]: q["title"] for q in st.session_state.quizzes}
    for att in sorted(my_attempts, key=lambda x: x.get("completed_at", ""), reverse=True):
        title = att.get("quiz_title") or quiz_titles.get(att.get("quiz_id", ""), "Quiz")
        label = f"{title}  ·  {format_timestamp(att.get('completed_at', ''))}  ·  {att.get('accuracy', 0)}%"
        with st.expander(label):
            c1, c2, c3 = st.columns(3)
            c1.metric("Score", f"{att.get('score', 0)} / {att.get('max_score', 0)}")
            c2.metric("Accuracy", f"{att.get('accuracy', 0)}%")
            c3.metric("Correct", f"{att.get('correct', 0)} / {att.get('total', 0)}")
            render_attempt_review(att)


def main() -> None:
    st.set_page_config(page_title=APP_TITLE, page_icon=":material/quiz:", layout="wide")
    inject_css()
    initialize_state()
    _sync_auth_cookie()
    render_boot_screen()
    render_top_nav()

    # State machine routing: landing -> dashboard/login -> registration -> quiz -> results.
    routes = {
        "landing":          render_landing,
        "admin_login":      render_admin_login,
        "admin_dashboard":  render_admin_dashboard,
        "public_dashboard": render_public_dashboard,
        "registration":     render_registration,
        "quiz_active":      render_quiz,
        "results":          render_results,
        "user_history":     render_user_history,
    }
    routes.get(st.session_state.stage, render_landing)()


if __name__ == "__main__":
    main()
