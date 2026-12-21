
import sys
import subprocess 
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logshield_cli import redact


def test_redacts_email():
    cleaned, findings = redact("Contact alice@example.com")

    assert "alice@example.com" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert findings["EMAIL"] == 1


def test_redacts_password():
    cleaned, findings = redact("password=abcDEF123456")

    assert "abcDEF123456" not in cleaned
    assert "[REDACTED_SECRET]" in cleaned
    assert findings["SECRET"] == 1


def test_redacts_bearer_token():
    cleaned, findings = redact(
        "Authorization: Bearer abcdefgh12345678"
    )

    assert "abcdefgh12345678" not in cleaned
    assert "[REDACTED_BEARER_TOKEN]" in cleaned
    assert findings["BEARER_TOKEN"] == 1


def test_keeps_ordinary_text():
    original = "The server started successfully."
    cleaned, findings = redact(original)

    assert cleaned == original
    assert findings == {}
def test_redacts_multiple_sensitive_values():
    text = "Email alice@example.com password=abcDEF123456"

    cleaned, findings = redact(text)

    assert "alice@example.com" not in cleaned
    assert "abcDEF123456" not in cleaned
    assert findings["EMAIL"] == 1
    assert findings["SECRET"] == 1


def test_redacts_uppercase_api_key():
    text = "API_KEY=AbCdEf123456"

    cleaned, findings = redact(text)

    assert "AbCdEf123456" not in cleaned
    assert "[REDACTED_SECRET]" in cleaned
    assert findings["SECRET"] == 1

def test_cli_reads_file_and_writes_sanitized_output(tmp_path):
    source = tmp_path / "application.log"
    output = tmp_path / "sanitized.log"

    source.write_text(
        "Contact alice@example.com password=abcDEF123456",
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve().parents[1] / "logshield_cli.py"),
            str(source),
            "-o",
            str(output),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0

    cleaned = output.read_text(encoding="utf-8")
    assert "alice@example.com" not in cleaned
    assert "abcDEF123456" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_SECRET]" in cleaned


def test_redacts_json_log_and_preserves_json_structure():
    import json

    original = {
        "level": "error",
        "email": "alice@example.com",
        "api_key": "AbCdEf123456",
    }

    text = json.dumps(original)
    cleaned, findings = redact(text)
    result = json.loads(cleaned)

    assert result["level"] == "error"
    assert result["email"] == "[REDACTED_EMAIL]"
    assert result["api_key"] == "[REDACTED_SECRET]"
    assert findings["EMAIL"] == 1
    assert findings["SECRET"] == 1


def test_redacts_database_connection_credentials():
    text = (
        "Database: "
        "postgresql://dbuser:SecretPass123@db.example.com:5432/app"
    )

    cleaned, findings = redact(text)

    assert "SecretPass123" not in cleaned
    assert "dbuser" not in cleaned
    assert "[REDACTED_DB_CREDENTIALS]" in cleaned
    assert "db.example.com:5432/app" in cleaned
    assert findings["DB_CREDENTIALS"] == 1

def test_redacts_aws_access_key():
    text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"

    cleaned, findings = redact(text)

    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "[REDACTED_AWS_ACCESS_KEY]" in cleaned
    assert findings["AWS_ACCESS_KEY"] == 1

def test_redacts_github_token():
    text = "GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"

    cleaned, findings = redact(text)

    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij" not in cleaned
    assert "[REDACTED_GITHUB_TOKEN]" in cleaned
    assert findings["GITHUB_TOKEN"] == 1

def test_redacts_private_key_material():
    text = (
        "-----BEGIN PRIVATE KEY-----\n"
        "FAKE_PRIVATE_KEY_CONTENT\n"
        "-----END PRIVATE KEY-----"
    )

    cleaned, findings = redact(text)

    assert "FAKE_PRIVATE_KEY_CONTENT" not in cleaned
    assert "[REDACTED_PRIVATE_KEY]" in cleaned
    assert findings["PRIVATE_KEY"] == 1

def test_redacts_private_key_and_email_together():
    text = (
        "Contact admin@example.com\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "FAKE_PRIVATE_KEY_CONTENT\n"
        "-----END PRIVATE KEY-----"
    )

    cleaned, findings = redact(text)

    assert "admin@example.com" not in cleaned
    assert "FAKE_PRIVATE_KEY_CONTENT" not in cleaned
    assert "[REDACTED_PRIVATE_KEY]" in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert findings["PRIVATE_KEY"] == 1
    assert findings["EMAIL"] == 1

def test_redacts_multiple_private_keys():
    text = (
        "First:\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "FAKE_KEY_ONE\n"
        "-----END PRIVATE KEY-----\n"
        "Second:\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "FAKE_KEY_TWO\n"
        "-----END PRIVATE KEY-----"
    )

    cleaned, findings = redact(text)

    assert "FAKE_KEY_ONE" not in cleaned
    assert "FAKE_KEY_TWO" not in cleaned
    assert cleaned.count("[REDACTED_PRIVATE_KEY]") == 2
    assert findings["PRIVATE_KEY"] == 2
