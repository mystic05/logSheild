🛡️ LogShield

Privacy-first developer log sanitizer to redact secrets and sensitive data before sharing.

LogShield is an open-source Python tool that helps developers sanitize application logs before sharing them in bug reports, support tickets, GitHub issues, or debugging workflows.

🌐 "Try LogShield Online" (https://logsheild.onrender.com) · "API Documentation" (https://logsheild.onrender.com/docs) · "Report a Bug" (https://github.com/mystic05/logSheild/issues)

✨ Features

- Web interface: Paste logs, redact sensitive values, and copy sanitized output.
- File upload: Upload supported ".log", ".txt", and ".json" files up to 1 MB and download sanitized results.
- Email redaction: Detects common email addresses.
- Secret detection: Recognizes common secret assignments and bearer tokens.
- Database credentials: Redacts credentials embedded in supported database connection URLs.
- Cloud and developer tokens: Includes patterns for common AWS access keys and GitHub tokens.
- Private-key detection: Supports common PEM-formatted private-key blocks.
- Command-line interface: Sanitize files or pipe input through the CLI.
- HTTP API: Integrate redaction into your own Python applications and workflows.
- Automated tests: Uses pytest and GitHub Actions.

🚀 Try It Online

Visit "logsheild.onrender.com" (https://logsheild.onrender.com) to try LogShield without installing Python.

1. Paste a sample log or upload a supported text file.
2. Run redaction.
3. Review the sanitized output.
4. Copy or download the result.

Privacy note: When using the hosted website or API, submitted content is sent to the hosting service for processing. Use synthetic or appropriately sanitized examples; do not submit confidential production logs unless you have assessed the relevant privacy and security implications.

🧪 Example

Input:

ERROR Login failed for user alice@example.com
WARN api_key=exampleSecret123456
Authorization: Bearer exampleToken123456789

Sanitized output:

ERROR Login failed for user [REDACTED_EMAIL]
WARN api_key=[REDACTED_SECRET]
Authorization: Bearer [REDACTED_BEARER_TOKEN]

These examples use fake credentials.

📋 Requirements

- Python 3.10 or newer
- pip

⚙️ Installation

Clone the repository:

git clone https://github.com/mystic05/logSheild.git

cd logSheild

Install dependencies:

pip install -r requirements.txt

💻 Command-Line Usage

Sanitize a log file:

python logshield_cli.py application.log

Save sanitized output to a separate file:

python logshield_cli.py application.log -o sanitized.log

Read logs from standard input:

cat application.log | python logshield_cli.py

The CLI reports redaction counts and a warning on standard error. Keep original logs secure and review the sanitized output.

🔌 Run the API Locally

Start the development server:

uvicorn app:app --reload

Available endpoints:

Endpoint| Purpose
"GET /"| Web interface
"GET /health"| Health check
"POST /v1/redact"| Redact text supplied as JSON
"POST /v1/redact-file"| Redact a supported uploaded file
"/docs"| Interactive API documentation

Open "http://127.0.0.1:8000/docs" to inspect request formats and try the endpoints.

🧪 Run Tests

pytest -v

GitHub Actions runs the configured test suite when the relevant workflow is triggered.

🔐 Security and Limitations

LogShield uses pattern-based detection. It cannot guarantee that all secrets will be found or that all harmless text will be preserved.

- False positives and false negatives are possible.
- New or unusual credential formats may not be detected.
- Review output before sharing or publishing it.
- Avoid sending confidential logs to untrusted services.
- Do not treat successful redaction as proof that a log is safe.
- Use established secret-management systems to protect credentials at their source.

🤝 Contributing

Contributions, bug reports, documentation improvements, and suggestions are welcome.

When proposing new detection patterns, include representative synthetic examples and tests for both successful detection and false positives.

"Open an issue" (https://github.com/mystic05/logSheild/issues) to report a bug or suggest an improvement.

📄 License

LogShield is distributed under the MIT License. See "LICENSE" (LICENSE).
