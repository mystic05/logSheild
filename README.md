LogShield 🛡️

A lightweight Python tool for redacting sensitive information from application logs.

LogShield helps developers reduce accidental exposure of common sensitive values, such as email addresses, passwords, API keys, and bearer tokens.

«Important: LogShield uses pattern-based detection. It may miss secrets or redact harmless text. Always review sanitized output before sharing it.»

Features

- Redacts common email addresses.
- Detects common secret assignments and bearer tokens.
- Provides a command-line interface (CLI).
- Includes a FastAPI-based HTTP API.
- Runs automated tests through GitHub Actions.
- Open source under the MIT License.

Requirements

- Python 3.10 or newer
- pip

Installation

Clone the repository:

git clone https://github.com/mystic05/logSheild.git
cd logSheild

Install dependencies:

pip install -r requirements.txt

Command-line usage

Sanitize a log file:

python logshield_cli.py application.log

Save sanitized output to a separate file:

python logshield_cli.py application.log -o sanitized.log

Read logs from standard input:

cat application.log | python logshield_cli.py

The tool writes redaction counts and a warning to standard error. Keep the original log secure and review the sanitized output.

Run the API

Start the development server:

uvicorn app:app --reload

Open the interactive API documentation at:

http://127.0.0.1:8000/docs

Health endpoint:

http://127.0.0.1:8000/health

Redaction endpoint:

"POST /v1/redact"

Use the interactive API documentation to inspect the request format and try the endpoint.

Run tests

pytest -v

GitHub Actions automatically runs the test suite when changes trigger the configured workflow.

Security limitations

- Pattern matching cannot detect every secret format.
- Sanitization can produce false positives and false negatives.
- Avoid sending confidential logs to untrusted services.
- Review sanitized output before publishing or sharing it.
- LogShield is not a replacement for secret-management systems or security reviews.

Contributing

Contributions, bug reports, and suggestions are welcome. Please include tests for new detection patterns and report security issues responsibly.

License

LogShield is distributed under the MIT License. See "LICENSE" (LICENSE).
