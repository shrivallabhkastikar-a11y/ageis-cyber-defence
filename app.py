"""
Zero-dependency Python 3 HTTP + SQLite Server for AEGIS Cyber Defence Portal.
Serves static HTML/CSS/JS/3D assets and exposes /api/health, /api/analyze, and /api/reports.
"""
import json
import os
import re
import sqlite3
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ibm_watson_nlu import analyze_with_ibm_nlu

ROOT_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(__file__).resolve().parent / "aegis.db"
PORT = int(os.environ.get("AEGIS_PORT", "8000"))

RULES = [
    ("R-URGENCY", "Urgency / Panic Trigger", r"\b(urgent|immediately|suspended|blocked|within\s+\d+\s*(hours?|hrs?|minutes?)|final\s+warning|action\s+required)\b", 26,
     "Attackers create artificial time pressure to rush victims into bypassing verification."),
    ("R-CREDENTIAL", "Credential / KYC / OTP Solicitation", r"\b(kyc|otp|pin|cvv|password|verify\s+(your\s+)?account|update\s+pan|aadhaar|ssn|login\s+now)\b", 28,
     "Legitimate institutions never ask for OTPs, PINs, or urgent credential re-entry via unsolicited links."),
    ("R-PRIZE", "Financial Bait / Refund / Lottery", r"\b(won|lottery|cashback|prize|refund\s+pending|claim\s+now|bonus|free\s+gift)\b", 22,
     "Unsolicited rewards or fake refund alerts frequently lure users into approve-to-pay traps."),
    ("R-SHORTLINK", "Shortened / Obfuscated URL", r"(https?://)?(bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|cutt\.ly|goo\.gl)/\S+", 24,
     "URL shorteners conceal the real destination domain from inspection."),
    ("R-REMOTE", "Remote Access / Screen-Share Tool", r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)\b", 32,
     "Scammers request remote access apps to steal banking sessions or OTPs live."),
]


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                category TEXT,
                content TEXT,
                automated_score INTEGER,
                automated_verdict TEXT,
                manual_verdict TEXT,
                review_reason TEXT,
                defence_zone TEXT
            )
            """
        )


def analyze_text(text: str, channel: str = "SMS / WhatsApp", engine: str = "hybrid") -> dict:
    score = 0
    indicators = []
    for rid, name, pattern, weight, explanation in RULES:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if matches:
            flat = [m[0] if isinstance(m, tuple) else m for m in matches]
            score += weight
            indicators.append({
                "id": rid,
                "title": name,
                "severity": "HIGH" if weight >= 28 else "MEDIUM",
                "weight": weight,
                "matched": ", ".join(dict.fromkeys(flat))[:120],
                "explanation": explanation,
            })

    score = min(100, score)
    risk_level = "HIGH" if score >= 55 else "MEDIUM" if score >= 25 else "LOW"
    verdict = "FLAGGED_HIGH_RISK" if score >= 55 else "FLAGGED_SUSPICIOUS" if score >= 25 else "SAFE"

    ibm = analyze_with_ibm_nlu(text, score) if engine == "hybrid" else {
        "false_positive_hint": False,
        "note": "Rules-only mode",
    }

    return {
        "score": score,
        "riskLevel": risk_level,
        "automatedVerdict": verdict,
        "channel": channel,
        "engine": engine,
        "falsePositiveHint": ibm["false_positive_hint"],
        "ibmNluNote": ibm["note"],
        "indicators": indicators,
    }


class AegisHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT_DIR), **kwargs)

    def do_GET(self):
        if self.path == "/api/health":
            self._send_json(200, {"status": "ok", "runtime": "Python 3 + SQLite + IBM NLU"})
            return
        super().do_GET()

    def do_POST(self):
        if self.path == "/api/analyze":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            body = json.loads(raw)
            result = analyze_text(body.get("text", ""), body.get("channel", "SMS / WhatsApp"), body.get("engine", "hybrid"))
            self._send_json(200, result)
            return
        self._send_json(404, {"error": "Not found"})

    def _send_json(self, code: int, payload: dict):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), AegisHandler)
    print(f"AEGIS Python 3 Server running on http://localhost:{PORT}")
    server.serve_forever()
