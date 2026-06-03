# URL Intelligence

AI-assisted phishing and URL threat analysis with a secure Go backend proxy.

## Security architecture (P0 / P1)

| Control | Implementation |
|--------|----------------|
| **API key protection** | `COHERE_API_KEY` lives only in `backend/.env` (never in HTML) |
| **XSS hardening** | Model output rendered via `textContent` / DOM APIs in `URL_Intelligence/js/security-client.js` |
| **Schema validation** | Backend validates and sanitizes all Cohere JSON fields |
| **Rule-based checks** | HTTP, IP hosts, punycode, blocklist, shorteners, urgency/credential phrases |
| **Screenshot vision** | Upload on Message tab → Google **Gemini** reads the image (`GEMINI_API_KEY`) |
| **Score floor** | Final `risk_score` = max(model score, heuristic floor) |
| **Prompt hardening** | Untrusted input wrapped in `<untrusted_user_input>` with ignore-instructions rules |
| **Rate limiting** | 20 requests / minute / client IP |

**Important:** Keys that were previously embedded in HTML are compromised. Rotate your Cohere key in the [Cohere dashboard](https://dashboard.cohere.com/) before deploying.

## Quick start

### 1. Backend

```powershell
cd backend
copy .env.example .env
# Edit .env: COHERE_API_KEY (URL/text), GEMINI_API_KEY (screenshots)
go run .
```

Server listens on `http://localhost:8081` (`PORT` overrides).

### 2. Frontend

Open either HTML file with a local static server (required for `fetch` + CORS):

- `URL_Intelligence/Demo/url _intelligence.html` (full demo with screenshot UI)
- `URL_Intelligence/url_intelligence.html`

Example with VS Code Live Server on port `5500` (allowed by default CORS).

Optional: point at a different API host before loading scripts:

```html
<script>window.URL_INTELLIGENCE_API = 'http://localhost:8081';</script>
```

### Environment variables

| Variable | Description |
|----------|-------------|
| `COHERE_API_KEY` | Required. Cohere API key |
| `GEMINI_API_KEY` | Required for screenshot scans ([Google AI Studio](https://aistudio.google.com/apikey)) |
| `GEMINI_MODEL` | Gemini model for screenshots (default `gemini-2.0-flash`) |
| `PORT` | HTTP port (default `8081`) |
| `ALLOWED_ORIGINS` | Comma-separated browser origins for CORS |

## API

`POST /api/analyze`

```json
{
  "type": "text",
  "input": "optional caption or pasted SMS text",
  "image_data": "data:image/png;base64,..."
}
```

For URL scans, only `type` and `input` are required. For messages, provide text and/or `image_data` (PNG, JPEG, WEBP, GIF; max 5 MB).

Response:

```json
{
  "result": { "risk_score": 42 },
  "heuristic_applied": true,
  "screenshot_analyzed": true
}
```

`GET /health` — liveness check.
