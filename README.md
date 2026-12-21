
# LogShield 🛡️

**Protect sensitive information before sharing developer logs.**

LogShield is an open-source API that detects and redacts common sensitive values from text, including email addresses, API-key assignments, bearer tokens, and IP addresses.

## ✨ Features

- Simple REST API
- Automatic redaction of common sensitive patterns
- JSON responses with detection counts
- Python and FastAPI
- Open-source under the MIT License

## 🚀 API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Project information |
| GET | `/health` | Health check |
| POST | `/v1/redact` | Redact sensitive text |

## 📦 Run Locally

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the API:

```bash
uvicorn app:app --reload
```

Open `http://127.0.0.1:8000/docs` to test the API.

## 🧪 Example

Request:

```json
{
  "text": "Contact alice@example.com"
}
```

Example response:

```json
{
  "redacted_text": "Contact [REDACTED_EMAIL]",
  "findings": {
    "EMAIL": 1
  },
  "warning": "Detection is heuristic and may miss secrets. Review output before sharing."
}
```

## ⚠️ Security Notice

LogShield uses basic pattern matching. It can miss secrets and may redact ordinary text accidentally.

Do not rely on it as your only security control. Review the output before sharing sensitive logs.

## 🤝 Contributions

Contributions, bug reports, and suggestions are welcome.

Please use synthetic examples in issues. Never publish real credentials or private production logs.

## 📄 License

MIT
