"""
IBM Watson Natural Language Understanding (NLU) Risk Context Adapter.
Uses official IBM Cloud NLU REST API when IBM_NLU_API_KEY & IBM_NLU_URL are set,
and falls back cleanly to deterministic offline context heuristics otherwise.
"""
import base64
import json
import os
import re
import urllib.request


def analyze_with_ibm_nlu(text: str, rule_score: int) -> dict:
    api_key = os.environ.get("IBM_NLU_API_KEY", "").strip()
    service_url = os.environ.get("IBM_NLU_URL", "").strip().rstrip("/")

    if api_key and service_url:
        try:
            endpoint = f"{service_url}/v1/analyze?version=2022-04-07"
            payload = json.dumps({
                "text": text,
                "features": {"sentiment": {}, "emotion": {}, "keywords": {"limit": 5}}
            }).encode("utf-8")
            token = base64.b64encode(f"apikey:{api_key}".encode("utf-8")).decode("ascii")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Basic {token}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                sentiment = data.get("sentiment", {}).get("document", {}).get("label", "neutral")
                return {
                    "mode": "IBM Watson NLU Live",
                    "false_positive_hint": False,
                    "note": f"IBM Watson NLU Sentiment: {sentiment}. Combined with rule engine ({rule_score}/100).",
                }
        except Exception as exc:
            return {
                "mode": "IBM NLU Fallback",
                "false_positive_hint": _detect_fp_context(text),
                "note": f"IBM Cloud unreachable ({exc}); offline heuristic applied.",
            }

    fp_hint = _detect_fp_context(text)
    if fp_hint:
        note = "IBM NLU Heuristic: Verified institutional domain or anti-OTP disclaimer detected — possible FALSE POSITIVE; recommend human review."
    elif rule_score >= 45:
        note = "IBM NLU Heuristic: High coercive urgency & fear-inducing phrasing detected."
    else:
        note = "IBM NLU Heuristic: Low social-engineering pressure."

    return {"mode": "IBM NLU Local Heuristic", "false_positive_hint": fp_hint, "note": note}


def _detect_fp_context(text: str) -> bool:
    official_domain = bool(
        re.search(
            r"https://([a-z0-9-]+\.)*(gov\.in|edu|ac\.in|sbi\.co\.in|hdfcbank\.com|icicibank\.com|microsoft\.com)\b",
            text,
            re.IGNORECASE,
        )
    )
    warns_no_otp = bool(re.search(r"never\s+(shares?|asks?\s+for)\s+(otp|pin|password)", text, re.IGNORECASE))
    return official_domain or warns_no_otp
