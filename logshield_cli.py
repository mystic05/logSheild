
import argparse
import re
import sys
from pathlib import Path

PATTERNS = [
                    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            r".*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
            (
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ),
        (
        "AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    
    (
        "DB_CREDENTIALS",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://"
            r"[^:/@\s]+:[^@/\s]+@"
        ),
    ),

    (
        "EMAIL",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
   
    (
        "SECRET",
        re.compile(
            r"""(?i)\b(api[_-]?key|access[_-]?token|password|client[_-]?secret)"""
            r"""(["']?\s*[:=]\s*)(["']?)[A-Za-z0-9._~+/=-]{6,}(["']?)"""
        ),
    ),


    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    ),
]



def redact(text):
    findings = {}

    for category, pattern in PATTERNS:
        def replace(match, category=category):
            if category == "PRIVATE_KEY":
                return "[REDACTED_PRIVATE_KEY]"
            if category == "GITHUB_TOKEN":
                return "[REDACTED_GITHUB_TOKEN]"
            if category == "AWS_ACCESS_KEY":
                return "[REDACTED_AWS_ACCESS_KEY]"
            
            if category == "DB_CREDENTIALS":
                return match.group(0).split("://", 1)[0] + "://[REDACTED_DB_CREDENTIALS]@"

            
            if category == "SECRET":
                return (
                    match.group(1)
                    + match.group(2)
                    + match.group(3)
                    + f"[REDACTED_{category}]"
                    + match.group(4)
                )


            if category == "BEARER_TOKEN":
                return "Bearer [REDACTED_BEARER_TOKEN]"

            return f"[REDACTED_{category}]"

        text, count = pattern.subn(replace, text)

        if count:
            findings[category] = count

    return text, findings



def main():
    parser = argparse.ArgumentParser(
        description="Redact common sensitive values from logs locally."
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Log file to sanitize. Reads standard input if omitted.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write sanitized text to this file instead of the terminal.",
    )
    args = parser.parse_args()

    try:
        if args.file:
            source = Path(args.file)
            if args.output and source.resolve() == Path(args.output).resolve():
                parser.error("Input and output files must be different.")
            text = source.read_text(encoding="utf-8")
        else:
            text = sys.stdin.read()

        cleaned, findings = redact(text)

        if args.output:
            Path(args.output).write_text(cleaned, encoding="utf-8")
        else:
            print(cleaned, end="" if cleaned.endswith("\n") else "\n")

        print(f"\nRedaction counts: {findings}", file=sys.stderr)
        print(
            "Warning: pattern matching can miss secrets. Review the output.",
            file=sys.stderr,
        )

    except (OSError, UnicodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
