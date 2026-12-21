
from fastapi import FastAPI
from pydantic import BaseModel, Field
import re

app = FastAPI(
    title="LogShield API",
    description="Redact common sensitive information from developer logs.",
    version="0.1.0",
)

PATTERNS = [
    ("EMAIL", re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )),
    ("API_KEY", re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|password)"
        r"(\s*[:=]\s*)([\"']?)[A-Za-z0-9._~+/=-]{6,}"
    )),
    ("BEARER_TOKEN", re.compile(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
    )),
    ("IP_ADDRESS", re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    )),
]


class RedactRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100000)


@app.get("/")
def home():
    return {
        "name": "LogShield",
        "description": "Developer log privacy API",
        "version": "0.1.0",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/redact")
def redact(request: RedactRequest):
    result = request.text
    findings = {}

    for category, pattern in PATTERNS:
        result, count = pattern.subn(
            lambda match: f"[REDACTED_{category}]",
            result,
        )
        if count:
            findings[category] = count

    return {
        "redacted_text": result,
        "findings": findings,
        "warning": (
            "Detection is heuristic and may miss secrets. "
            "Review output before sharing."
        ),
    }
