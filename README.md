<div align="center">

# 🎯 QuizRepo

**A modern, any-subject quiz platform built with Streamlit.**
Build quizzes from JSON, manual entry or PDFs. Take them one question at a time. Review every attempt.

[![Live Demo](https://img.shields.io/badge/🚀_Live_Demo-quizrepo.onrender.com-E50914?style=for-the-badge)](https://quizrepo-05dh.onrender.com)

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Clerk](https://img.shields.io/badge/Auth-Clerk-6C47FF?style=flat-square&logo=clerk&logoColor=white)
![Render](https://img.shields.io/badge/Deploy-Render-46E3B7?style=flat-square&logo=render&logoColor=black)

[Features](#-features) · [Quick start](#-quick-start) · [Configuration](#%EF%B8%8F-configuration) · [Database](#%EF%B8%8F-database) · [Deploy](#%EF%B8%8F-deploy-to-streamlit-cloud)

</div>

---

## ✨ Features

| | |
|---|---|
| 📚 **Quiz library** | Searchable catalogue with subject filters, question counts, estimated time and marking scheme |
| 📊 **Results & review** | Accuracy, score, per-subject and per-difficulty breakdown, answer review with explanations |
| 🌍 **Any subject** | 25 built-in subjects, or type your own |
| 🧮 **Marking schemes** | Per quiz: Classic `+1 / 0` · Exam `+4 / −1` · Competitive `+3 / −1` · High stakes `+2 / −2` (legacy quizzes keep `+4 / −1`) |
| 🧩 **Flexible questions** | 2–6 options (true/false works), explanations, memory tips, key points, code and image attachments |
| 🛠️ **Admin workflow** | Build, save as draft or published, share public links, review attempts and feedback |
| 🔐 **Auth** | Clerk OAuth/OIDC sign-in with signed session cookies |
| 📱 **Responsive** | Navigation and quiz grid adapt to mobile widths |

### 🎨 Design & motion

- Red/black theme with the Inter typeface (`.streamlit/config.toml`), consistent on every page.
- Branded loading screen and a full-screen, single-viewport landing: parallax starfield, orbiting red satellite, shooting stars and a glowing planet horizon. **Pure CSS, no extra JavaScript or assets.**
- Subtle entrance and hover transitions elsewhere, all disabled under `prefers-reduced-motion`.

> 💡 **Try it fast:** open **Admin → Build → Load sample quiz into draft** for the 16-question mixed-subject starter pack (`sample_quiz.json`).

## 🚀 Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

| URL | View |
|---|---|
| `/?view=public` | Public quiz portal |
| `/?view=admin` | Admin login |

## ⚙️ Configuration

Credentials come from Streamlit secrets or environment variables. For local development, create `.streamlit/secrets.toml`:

```toml
ADMIN_PASSWORD = "replace-with-a-strong-admin-password"
ADMIN_EMAIL = "admin@example.com"
AUTH_COOKIE_SECRET = "replace-with-a-long-random-cookie-signing-secret"
DATABASE_URL = "postgresql://user:password@host:5432/database"

[clerk]
client_id = "your-clerk-oauth-client-id"
client_secret = "your-clerk-oauth-client-secret"
redirect_uri = "http://localhost:8501"
fapi_url = "https://your-clerk-frontend-api.clerk.accounts.dev"
```

For Clerk, use the OAuth/OIDC application credentials from Clerk Dashboard. The `client_secret` is the OAuth application client secret, not the Clerk `sk_test_...` or `sk_live_...` API secret.

Environment variables are also supported for local development:

```bash
export ADMIN_PASSWORD="replace-with-a-strong-admin-password"
export ADMIN_EMAIL="admin@example.com"
export AUTH_COOKIE_SECRET="replace-with-a-long-random-cookie-signing-secret"
export DATABASE_URL="postgresql://user:password@host:5432/database"
export CLERK_CLIENT_ID="your-clerk-oauth-client-id"
export CLERK_CLIENT_SECRET="your-clerk-oauth-client-secret"
export CLERK_REDIRECT_URI="http://localhost:8501"
export CLERK_FAPI_URL="https://your-clerk-frontend-api.clerk.accounts.dev"
```

## 🗄️ Database

Set `DATABASE_URL` to a PostgreSQL connection string to store player attempts/progress and post-quiz feedback in a database. If `DATABASE_URL` is not configured, the app falls back to local JSON files for development.

Set `AUTH_COOKIE_SECRET` to any long random string in production. It signs the app's browser session cookie so users stay signed in after refresh while Sign out still clears the session.

On Render, create a PostgreSQL database and add its URL to the app's environment variables or secrets as `DATABASE_URL`. Which URL to use depends on where the app runs:

- **App hosted on Render** (same region as the database): use the **Internal Database URL**. Its host looks like `dpg-xxxx-a`.
- **App hosted anywhere else** (Streamlit Cloud, local machine, etc.): use the **External Database URL**. Its host looks like `dpg-xxxx-a.<region>-postgres.render.com`. Append `?sslmode=require`.

```text
DATABASE_URL=postgresql://user:password@dpg-xxxx-a.oregon-postgres.render.com/dbname?sslmode=require
```

If you see `failed to resolve host 'dpg-xxxx-a'`, you are using the internal URL outside Render. Switch to the external URL.

The app creates these tables automatically on first use:

```text
quiz_library
quiz_attempts
quiz_feedback
```

## 🔑 Admin Password

Set `ADMIN_PASSWORD` in `.streamlit/secrets.toml` for local development. For Streamlit Cloud, set the same key in **App settings → Secrets** and redeploy/reboot the app.

Do not commit real passwords or Clerk secrets. Keep `.streamlit/secrets.toml` and `.env` local only.

## ☁️ Deploy To Streamlit Cloud

1. Push this repository to GitHub.
2. In Streamlit Cloud, click **New app** and choose the repository, branch, and `app.py` as the main file.
3. Open **Advanced settings → Secrets** and paste:

```toml
ADMIN_PASSWORD = "replace-with-a-strong-admin-password"
ADMIN_EMAIL = "admin@example.com"
AUTH_COOKIE_SECRET = "replace-with-a-long-random-cookie-signing-secret"
DATABASE_URL = "postgresql://user:password@host:5432/database"

[clerk]
client_id = "your-clerk-oauth-client-id"
client_secret = "your-clerk-oauth-client-secret"
redirect_uri = "https://your-streamlit-app.streamlit.app"
fapi_url = "https://your-clerk-frontend-api.clerk.accounts.dev"
```

4. In Clerk Dashboard, add the deployed Streamlit URL as an allowed redirect URI for the same OAuth/OIDC application:

```text
https://your-streamlit-app.streamlit.app
```

5. Deploy the app, then test sign-in and `?view=admin`.
