# BAIT — AI Cyber Safety & Digital Fraud Awareness Engine (Backend)

Production-oriented **Python / FastAPI / PostgreSQL / SQLAlchemy** backend for **BAIT**, powering both the native **Kotlin Android application** (`/api/v1/*`) and the bundled **web interface** (`/`).

---

## Architecture & Project Structure

```text
backend/
  app/
    main.py                        # FastAPI app, security headers, HTTPS guard, CORS, static UI mount
    database.py                    # PostgreSQL (psycopg) / SQLite engine, pooling, idempotent seeding
    models.py                      # SQLAlchemy 2.0 ORM models
    schemas.py                     # Pydantic v2 request/response contracts
    dependencies.py                # JWT verification, X-API-Key guard, sliding-window rate limiters
    routers/
      v1.py                        # /api/v1/* REST endpoints for native Kotlin Android app
      auth.py                      # Registration, login, current user, token revocation logout
      users.py                     # Profile get/update
      analyzer.py                  # Message, static URL, and OCR screenshot analyzers
      dashboard.py                 # Aggregated user dashboard
      simulations.py               # Interactive scam simulation scenarios
      learning.py                  # Cyber-safety lessons & completion tracking
      progress.py                  # Awareness score, category accuracy, and recommendations
      history.py                   # Privacy-minimized user analysis history
    services/
      message_analyzer.py          # Rule-based SMS/chat scam & URL extraction engine
      url_analyzer.py              # Zero-network static URL analyzer
      screenshot_analyzer.py       # Pillow + Pytesseract OCR pipeline with immediate file cleanup
      risk_engine.py               # Unified scoring, confidence, uncertainty warnings, explanations
      caller_intelligence.py       # Lawful authorized caller lookup (never fabricates identities/counts)
      assistant_engine.py          # Multilingual AI cyber-safety chatbot with TTS-ready responses
      scoring_engine.py            # Simulation/quiz grading and awareness score calculation
      recommendation_engine.py     # Weak-category detection and personalized lesson recommendations
    utils/
      security.py                  # Settings, bcrypt, PyJWT, SHA-256 hashing, rate limiter, log filter
      validators.py                # Strict E.164 phone, URL, password, language, image validators
    data/
      lessons.json                 # 7 core cyber-safety lessons
      simulations.json             # 24 real-world scam simulation scenarios
      quizzes.json                 # 14 quiz questions mapped to lessons and categories
  tests/                           # Pytest suite (v1 Android API + web API + security)
  schema.sql                       # PostgreSQL DDL schema reference
  docker-compose.yml               # PostgreSQL 16 + FastAPI container stack
  Dockerfile
  requirements.txt
  .env.example
```

---

## Installation & Configuration

### Option 1: Docker Compose (PostgreSQL 16 + FastAPI)

```bash
cd backend
cp .env.example .env   # Set a strong random SECRET_KEY
docker compose up --build
```

### Option 2: Local Python Environment (PostgreSQL or SQLite)

1. **Create and activate a virtual environment:**

```powershell
cd backend
python -m venv venv
venv\Scripts\activate
```

2. **Install dependencies:**

```bash
pip install -r requirements.txt
```

3. **Configure `.env`:**

Copy `.env.example` to `.env` and set:
- `SECRET_KEY`: strong 32+ character random secret.
- `DATABASE_URL`:
  - Production PostgreSQL: `postgresql+psycopg://bait_user:bait_password@localhost:5432/bait_db`
  - Local quick-start SQLite: `sqlite:///./bait.db`
- Optional security & provider variables:
  - `REQUIRE_API_KEY=true` and `CLIENT_API_KEYS=<comma-separated-keys>` for Android `X-API-Key` enforcement.
  - `ENFORCE_HTTPS=true` behind a TLS reverse proxy in production.
  - `CALLER_INTEL_PROVIDER=webhook_json`, `CALLER_INTEL_API_URL=...`, `CALLER_INTEL_API_KEY=...` for an authorized caller reputation feed.
  - `LLM_API_URL=...`, `LLM_API_KEY=...`, `LLM_MODEL=...` for an OpenAI-compatible HTTPS LLM (when unset, BAIT uses its deterministic multilingual safety assistant).
  - `TESSERACT_CMD` if `tesseract` is not on `PATH` for screenshot OCR.

4. **Initialize PostgreSQL schema (when using PostgreSQL):**

SQLAlchemy automatically creates tables and seeds lessons, simulations, and quizzes at startup, or you can apply `schema.sql` directly:

```bash
psql "$DATABASE_URL" -f schema.sql
```

5. **Run the server:**

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Web App:** `http://127.0.0.1:8000/`
- **Health Check:** `http://127.0.0.1:8000/health`

---

## Running Tests

```bash
cd backend
python -m pytest -v
```

---

## API Endpoints (`/api/v1` for Native Kotlin Android)

All `/api/v1/*` endpoints support `X-API-Key` verification (when `REQUIRE_API_KEY=true`) and Bearer JWT authentication (except `/api/v1/auth/register` and `/api/v1/auth/login`).

### Authentication & Privacy
- `POST /api/v1/auth/register` — Register user, returns JWT + user profile.
- `POST /api/v1/auth/login` — Authenticate and issue JWT.
- `GET /api/v1/auth/me` — Current authenticated user.
- `POST /api/v1/auth/logout` — Revoke active JWT `jti`.
- `GET /api/v1/user/profile`, `PUT /api/v1/user/profile` — Manage name, preferred language, literacy level.
- `GET /api/v1/user/consent`, `POST /api/v1/user/consent` — Record and audit explicit user privacy consent.
- `DELETE /api/v1/user/data?scope=history|caller_logs|assistant|all_activity` — Delete user activity data.
- `DELETE /api/v1/user/account` — Permanently delete user account, cascade all data, and revoke JWT.

### Scam Detection & Caller Intelligence
- `POST /api/v1/message/analyze` — Analyze SMS/chat text (`{ "text": "...", "sender": "...", "channel": "SMS" }`) for phishing, OTP theft, fake banking alerts, payment fraud, fake jobs, impersonation, suspicious URLs, and urgent/threatening language. Returns `risk_category`, `risk_score`, `confidence`, `confidence_score`, `suspicious_indicators`, `simple_explanation`, `recommended_action`, `recommended_actions`, `detected_categories`, `source_information`, and `uncertainty_warning`.
- `POST /api/v1/url/analyze` — Static URL inspection (zero outbound network/DNS requests) returning risk assessment + `url_info`.
- `POST /api/v1/screenshot/analyze` — Multipart image OCR (`PNG`, `JPG`, `JPEG`, `WEBP`, up to 8 MB) with immediate temporary file deletion.
- `POST /api/v1/caller/check` — Lawful caller intelligence lookup (`{ "phone_number": "+919876543210", "country_code": "+91" }`). Returns `caller_identity` (only if verified), `spam_reports` (only if reported by an authorized source), `reputation_status`, `scam_category`, `data_source`, and `last_updated`. **Never fabricates identities or report counts.**

### Multilingual AI Assistant
- `POST /api/v1/assistant/chat` — Multilingual assistant (`{ "message": "...", "language": "en|hi|ta|te|bn|mr|kn|ml", "session_id": "...", "context_message": "...", "analysis_id": 1 }`). Returns plain-language `reply`, TTS-ready `spoken_response` (no markdown/URLs), `safety_tips`, `never_share_reminder`, and `detected_context`. Redacts accidental OTP/PIN/card digits and never asks for sensitive info.

### Learning Engine
- `GET /api/v1/learning/lessons` — List lessons with completion & recommendation status.
- `GET /api/v1/learning/lessons/{lesson_id}` — Get full lesson content by slug or ID.
- `POST /api/v1/learning/lessons/{lesson_id}/complete` — Mark lesson complete and recalculate score.
- `GET /api/v1/learning/quiz` — Fetch quiz questions (without answers).
- `POST /api/v1/learning/quiz` — Grade single or batch quiz answers (`{ "question_id": 1, "selected_answer": "A" }` or `{ "answers": [...] }`).
- `GET /api/v1/learning/simulations` & `POST /api/v1/learning/simulations/{id}/answer` — Interactive scam simulations.
- `GET /api/v1/user/progress` — Awareness score, accuracy, weak categories, category breakdown, and personalized `recommended_lessons`.

---

## Security Controls

- **Authentication & Authorization:** `bcrypt` (12 rounds) password hashing, HS256 `PyJWT` with `jti` revocation on logout/deletion, and strict `user_id == current_user.id` isolation across all user data.
- **API Key Protection:** Constant-time `secrets.compare_digest` verification for `X-API-Key` when `REQUIRE_API_KEY=true`; external provider keys stay server-side in environment variables.
- **Encryption in Transit & Headers:** `ENFORCE_HTTPS=true` blocks non-TLS traffic in production; security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`) attached to API responses.
- **Rate Limiting:** Per-user/IP sliding-window limiters on analysis, caller check, and assistant endpoints returning HTTP `429` + `Retry-After`.
- **Data Minimization & Secure Logging:** SHA-256 hashes for message/URL references and phone lookups; masked phone numbers in logs; OTP/PIN/card redaction in summaries, assistant storage, and `SensitiveDataFilter` log records.

---

## Native Kotlin Android (Retrofit) Compatibility

### 1. Direct `Remote.kt` Compatibility (`BAIT-android-project`)
The unmodified Android project's `Remote.kt` calls:
- `GET /reputation/{number}` -> `{"status": "spam|verified_business|unknown", "businessName": ..., "category": ..., "source": ..., "updatedAtMillis": ...}`
- `POST /assistant` (`{"question": "...", "language": "kn-IN|hi-IN|en-IN"}`) -> `{"answer": "..."}`

Note that `Remote.kt` checks `url.startsWith("https://")`, so when connecting a physical Android device or emulator to your local server (`127.0.0.1:8000`), expose it over HTTPS (for example via a TLS reverse proxy, Cloudflare Tunnel, or ngrok) and paste that `https://...` URL in **Settings > Server URL** inside the app.

### 2. Full `/api/v1` Retrofit Integration
For authenticated Android clients using the full `/api/v1/*` engine:

```kotlin
val okHttp = OkHttpClient.Builder()
    .addInterceptor { chain ->
        val req = chain.request().newBuilder()
            .addHeader("Accept", "application/json")
            .apply {
                apiKey?.let { addHeader("X-API-Key", it) }
                jwtToken?.let { addHeader("Authorization", "Bearer $it") }
            }
            .build()
        chain.proceed(req)
    }
    .build()

val retrofit = Retrofit.Builder()
    .baseUrl("https://api.bait.example.com/api/v1/")
    .client(okHttp)
    .addConverterFactory(GsonConverterFactory.create())
    .build()
```

For `spoken_response` returned by `POST /api/v1/assistant/chat`, pass `response.spokenResponse` directly to Android `TextToSpeech.speak(...)` with the matching `Locale(response.language)`.
