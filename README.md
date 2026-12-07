<<<<<<< HEAD
# Quiz Repo for NEET PG, live - https://quizrepo-05dh.onrender.com
=======
# QuizRepo
>>>>>>> 96f4776 (Update to all type of exams and Readme)

A quiz platform for any subject, built with Streamlit. Admins build quizzes (General Knowledge, Science, Programming, Languages, exam prep or custom subjects) from JSON, manual entry or PDF question papers. Participants take quizzes one question at a time, get a scored breakdown by subject and difficulty, and can review every attempt afterwards.

## Features

- **Quiz library**: searchable catalogue with subject filters, question counts, estimated time and marking scheme.
- **Results and review**: accuracy, score, per-subject and per-difficulty breakdown, and an answer review with explanations.
- **Consistent red/black theme** (Inter typeface, `.streamlit/config.toml`) used across every page.
- **Motion where it counts**:
  - A branded loading screen on first load.
  - A full-screen, single-viewport landing (no scrolling at any screen size) with a drifting parallax starfield, a slow orbit with a red satellite, occasional shooting stars and a glowing planet horizon. All of it is CSS only, with no extra JavaScript or assets.
  - Subtle entrance and hover transitions everywhere else.
  - Animations are disabled under `prefers-reduced-motion`.
- **Responsive layout**: the top navigation and quiz grid adapt to mobile widths.
- **Any subject**: pick from 25 built-in subjects or type your own.
- **Marking schemes per quiz**:
  - Classic `+1 / 0`
  - Exam `+4 / −1`
  - Competitive `+3 / −1`
  - High stakes `+2 / −2`

  Older quizzes without a scheme keep `+4 / −1`.
- **Flexible questions**: 2–6 options per question (so true/false works), plus explanations, memory tips, key points, and code or image attachments.
- **Admin workflow**: build quizzes, save them as draft or published, and share public quiz links. The admin can review attempts and feedback.

Load **Admin → Build → Load sample quiz into draft** to try the 16-question mixed-subject starter pack (`sample_quiz.json`).

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Configure admin and Clerk credentials through Streamlit secrets. For local development, create `.streamlit/secrets.toml`:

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

## Run

```bash
streamlit run app.py
```

Use `?view=admin` for admin login and `?view=public` for the public quiz portal.

## Database Storage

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

## Change Admin Password

Set `ADMIN_PASSWORD` in `.streamlit/secrets.toml` for local development. For Streamlit Cloud, set the same key in **App settings → Secrets** and redeploy/reboot the app.

Do not commit real passwords or Clerk secrets. Keep `.streamlit/secrets.toml` and `.env` local only.

## Deploy To Streamlit Cloud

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
