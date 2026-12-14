from flask import Flask, render_template, request, redirect, url_for, flash
from urllib.parse import urlparse
from datetime import datetime
import json, os, re

app = Flask(__name__)
app.secret_key = "change-this-secret-key"
DATA_FILE = os.path.join(os.path.dirname(__file__), "scan_history.json")

SUSPICIOUS_WORDS = {
    "login", "verify", "secure", "account", "update", "banking", "confirm",
    "password", "wallet", "signin", "support", "recover", "bonus", "free"
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".click", ".top", ".xyz", ".work", ".country"}

def load_history():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []

def save_history(history):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(history[:100], f, indent=2)

def analyze_url(raw_url):
    """Explainable heuristic scanner. It does not visit the URL or guarantee safety."""
    value = raw_url.strip()
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value

    parsed = urlparse(value)
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        raise ValueError("Enter a valid domain or URL, such as https://example.com")

    checks = []
    score = 0

    def flag(condition, points, message):
        nonlocal score
        if condition:
            score += points
            checks.append({"label": message, "status": "warning", "points": points})
        else:
            checks.append({"label": message, "status": "safe", "points": 0})

    flag(parsed.scheme != "https", 15, "Connection does not use HTTPS")
    flag(len(value) > _redacted_length_threshold(), 10, "Unusually long URL")
    flag("@" in value, 20, "Contains an @ symbol that can disguise the destination")
    flag(host.count(".") >= 4, 10, "Contains an unusually high number of subdomains")
    flag("-" in host, 8, "Domain contains hyphens")
    flag(any(word in (host + parsed.path).lower() for word in SUSPICIOUS_WORDS),
         12, "Contains words commonly used in deceptive links")
    flag(host in SHORTENERS, 15, "Uses a known URL-shortening service")
    flag(any(host.endswith(tld) for tld in SUSPICIOUS_TLDS),
         12, "Uses a TLD sometimes associated with abusive domains")
    flag(bool(re.search(r"\d{5,}", host)), 10, "Domain contains a long numeric sequence")
    score = min(score, 100)

    if score >= 50:
        verdict, level = "High Risk", "high"
    elif score >= 25:
        verdict, level = "Suspicious", "medium"
    else:
        verdict, level = "Low Risk", "low"

    return {
        "url": value, "domain": host, "score": score, "verdict": verdict,
        "level": level, "checks": checks,
        "scanned_at": datetime.now().strftime("%d %b %Y, %I:%M %p")
    }

def _redacted_length_threshold():
    return 100

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        raw_url = request.form.get("url", "")
        try:
            result = analyze_url(raw_url)
            history = load_history()
            history.insert(0, result)
            save_history(history)
        except ValueError as exc:
            flash(str(exc), "error")
    history = load_history()
    total = len(history)
    high = sum(1 for item in history if item.get("level") == "high")
    suspicious = sum(1 for item in history if item.get("level") == "medium")
    return render_template("index.html", result=result, history=history[:8],
                           total=total, high=high, suspicious=suspicious)

@app.route("/history")
def history():
    return render_template("history.html", history=load_history())

@app.route("/clear-history", methods=["POST"])
def clear_history():
    save_history([])
    flash("Scan history cleared.", "success")
    return redirect(url_for("history"))

if __name__ == "__main__":
    app.run(debug=True)
