
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from fastapi import UploadFile, File, HTTPException
from pathlib import Path

from logshield_cli import redact as redact_text

app = FastAPI(
    title="LogShield API",
    description="Redact sensitive information from developer logs.",
    version="0.2.0",
)


class RedactRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100000)


PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#101827">
<title>LogShield — Secure your logs</title>
<style>
:root {
  color-scheme: dark;
  font-family: system-ui, -apple-system, sans-serif;
  background: #0b1120;
  color: #e5eaf4;
}
* { box-sizing: border-box; }
body { margin: 0; }
header {
  padding: 20px max(20px, calc((100% - 1000px)/2));
  border-bottom: 1px solid #283247;
  background: #101827;
}
.brand { font-size: 22px; font-weight: 750; }
.brand span { color: #55d6a4; }
header p { color: #a6b2c7; margin: 5px 0 0; }
main { max-width: 1000px; margin: 35px auto; padding: 0 18px; }
h1 { font-size: clamp(28px, 5vw, 42px); margin-bottom: 10px; }
.intro { color: #a6b2c7; line-height: 1.7; max-width: 680px; }
.panel {
  background: #111b2c; border: 1px solid #2a3850;
  border-radius: 14px; padding: 20px; margin-top: 24px;
}
label { display: block; font-weight: 650; margin-bottom: 10px; }
textarea {
  width: 100%; min-height: 220px; resize: vertical;
  background: #080e19; color: #e5eaf4;
  border: 1px solid #35435c; border-radius: 9px;
  padding: 14px; font: 14px/1.6 ui-monospace, monospace;
}
textarea:focus { outline: 2px solid #55d6a4; }
.actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
button {
  border: 0; border-radius: 8px; padding: 11px 17px;
  font-weight: 700; cursor: pointer; font-size: 14px;
}
.primary { background: #55d6a4; color: #07150f; }
.secondary { background: #25334a; color: #e5eaf4; }
button:disabled { opacity: .55; cursor: wait; }
.status { color: #a6b2c7; font-size: 14px; margin-top: 12px; }
#result { display: none; }
#output {
  white-space: pre-wrap; overflow-wrap: anywhere;
  background: #080e19; padding: 15px; border-radius: 9px;
  border: 1px solid #35435c; min-height: 90px;
  font: 14px/1.6 ui-monospace, monospace;
}
#counts { color: #55d6a4; margin-bottom: 14px; }
.notice {
  border-left: 3px solid #e9bd65; padding: 12px 14px;
  color: #c4ccda; background: #191c27;
  font-size: 13px; line-height: 1.6; margin-top: 20px;
}
footer { color: #8593aa; font-size: 13px; padding: 25px 0; }
a { color: #55d6a4; }
</style>
</head>
<body>
<header>
  <div class="brand">🛡️ Log<span>Shield</span></div>
  <p>Redact sensitive information before sharing logs.</p>
</header>
<main>
  <h1>Your logs. Safer to share.</h1>
  <p class="intro">
    Paste application logs below. LogShield detects supported sensitive
    patterns and replaces matching values. Review the result before sharing.
  </p>

  
<section class="panel">
  <label for="logFile">Upload a log file</label>
  <input
    id="logFile"
    type="file"
    accept=".log,.txt,.json"
  >
  <div class="actions">
    <button class="primary" id="uploadBtn">
      Upload and redact
    </button>
  </div>
  <p class="status" id="uploadStatus" role="status">
    Accepted formats: .log, .txt, .json. Maximum size: 1 MB.
  </p>
  <button
    class="secondary"
    id="downloadBtn"
    hidden
  >
    Download sanitized file
  </button>
</section>

  <section class="panel">
    <label for="source">Input logs</label>
    <textarea id="source" maxlength="100000"
      placeholder="Paste logs here…&#10;Example: Login failed for alice@example.com"></textarea>
    <div class="actions">
      <button class="primary" id="redact">Redact sensitive data</button>
      <button class="secondary" id="example">Load example</button>
      <button class="secondary" id="clear">Clear</button>
    </div>
    <p class="status" id="status" role="status" aria-live="polite">
      Input is limited to 100,000 characters.
    </p>
  </section>

  <section class="panel" id="result">
    <label>Sanitized output</label>
    <div id="counts"></div>
    <pre id="output"></pre>
    <div class="actions">
      <button class="primary" id="copy">Copy sanitized output</button>
    </div>
  </section>

  <div class="notice">
    <strong>Privacy and security:</strong> When deployed, pasted logs are
    sent to the server running this application. This version does not
    intentionally save them, but hosting infrastructure may have its own
    logging. Use synthetic data until deployment security is reviewed.
    Pattern matching can miss secrets or redact ordinary text.
  </div>
  <footer>
    LogShield · Open source · <a href="/docs">API documentation</a>
  </footer>
</main>

<script>
const source = document.getElementById("source");
const status = document.getElementById("status");
const result = document.getElementById("result");
const output = document.getElementById("output");
const counts = document.getElementById("counts");
const redactButton = document.getElementById("redact");

document.getElementById("example").addEventListener("click", () => {
  source.value =
    "2026-12-21 Login failed for alice@example.com\n" +
    "api_key=exampleSecret123456\n" +
    "Authorization: Bearer exampleToken123456789\n" +
    "Database: postgresql://demo:fakepass123@db.example.com:5432/app";
  status.textContent = "Example loaded. These are demonstration values.";
});

document.getElementById("clear").addEventListener("click", () => {
  source.value = "";
  output.textContent = "";
  counts.textContent = "";
  result.style.display = "none";
  status.textContent = "Cleared.";
});

redactButton.addEventListener("click", async () => {
  const text = source.value;
  if (!text.trim()) {
    status.textContent = "Paste some logs first.";
    source.focus();
    return;
  }

  redactButton.disabled = true;
  status.textContent = "Redacting…";
  result.style.display = "none";

  try {
    const response = await fetch("/v1/redact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Request failed.");
    }

    output.textContent = data.redacted_text;
    const entries = Object.entries(data.findings || {});
    counts.textContent = entries.length
      ? "Redactions: " + entries.map(([name, count]) =>
          `${name}: ${count}`).join(" · ")
      : "No supported sensitive patterns detected.";

    result.style.display = "block";
    status.textContent = data.warning;
  } catch (error) {
    status.textContent = "Error: " + error.message;
  } finally {
    redactButton.disabled = false;
  }
});

document.getElementById("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(output.textContent);
    status.textContent = "Sanitized output copied.";
  } catch {
    status.textContent = "Copy unavailable. Select and copy the output manually.";
  }
});

const logFile = document.getElementById("logFile");
const uploadBtn = document.getElementById("uploadBtn");
const uploadStatus = document.getElementById("uploadStatus");
const downloadBtn = document.getElementById("downloadBtn");

let sanitizedFile = "";
let sanitizedFilename = "sanitized.log";

uploadBtn.addEventListener("click", async () => {
  const file = logFile.files[0];

  if (!file) {
    uploadStatus.textContent = "Choose a file first.";
    return;
  }

  const allowed = [".log", ".txt", ".json"];
  const ext = file.name.slice(file.name.lastIndexOf(".")).toLowerCase();

  if (!allowed.includes(ext)) {
    uploadStatus.textContent = "Choose a .log, .txt, or .json file.";
    return;
  }

  if (file.size > 1_000_000) {
    uploadStatus.textContent = "Maximum file size is 1 MB.";
    return;
  }

  uploadBtn.disabled = true;
  downloadBtn.hidden = true;
  uploadStatus.textContent = "Uploading and redacting…";

  try {
    const form = new FormData();
    form.append("file", file);

    const response = await fetch("/v1/redact-file", {
      method: "POST",
      body: form
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.detail || "Upload failed.");
    }

    sanitizedFile = data.redacted_text;
    sanitizedFilename =
      file.name.replace(/\.[^.]+$/, "") + ".sanitized" + ext;

    output.textContent = sanitizedFile;

    const entries = Object.entries(data.findings || {});
    counts.textContent = entries.length
      ? "Redactions: " + entries.map(
          ([name, count]) => `${name}: ${count}`
        ).join(" · ")
      : "No supported sensitive patterns detected.";

    result.style.display = "block";
    uploadStatus.textContent = data.warning;
    downloadBtn.hidden = false;
  } catch (error) {
    uploadStatus.textContent = "Error: " + error.message;
  } finally {
    uploadBtn.disabled = false;
  }
});

downloadBtn.addEventListener("click", () => {
  const blob = new Blob([sanitizedFile], {
    type: "text/plain;charset=utf-8"
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = sanitizedFilename;
  link.click();

  URL.revokeObjectURL(url);
});

</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLResponse(PAGE)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/redact")
def redact(request: RedactRequest):
    cleaned, findings = redact_text(request.text)

    return {
        "redacted_text": cleaned,
        "findings": findings,
        "warning": (
            "Detection is heuristic and may miss secrets. "
            "Review output before sharing."
        ),
    }


@app.post("/v1/redact-file")
async def redact_file(file: UploadFile = File(...)):
    allowed_extensions = {".log", ".txt", ".json"}
    filename = Path(file.filename or "").name

    if Path(filename).suffix.lower() not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail="Only .log, .txt, and .json files are supported."
        )

    content = await file.read(1_000_001)

    if len(content) > 1_000_000:
        raise HTTPException(
            status_code=413,
            detail="File exceeds the 1 MB limit."
        )

    try:
        original_text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="File must contain valid UTF-8 text."
        )

    cleaned, findings = redact_text(original_text)

    return {
        "filename": filename,
        "redacted_text": cleaned,
        "findings": findings,
        "warning": (
            "Detection is heuristic and may miss secrets. "
            "Review output before sharing."
        ),
    }

