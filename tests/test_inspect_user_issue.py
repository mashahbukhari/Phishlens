from backend.app import create_app
import json

app = create_app()
client = app.test_client()

urls = [
    "http://www.qa1am.com/",
    "http://qa1am.com/",
    "http://www.paypa1.com/",
    "http://trusted.example@evil.test/login",
    "http://example-nonexistent-domain.test/",
    "qa1am.com",
    "www.qa1am.com"
]

for u in urls:
    res = client.post("/api/scan", json={"url": u})
    d = res.get_json()
    status = d.get("status") if d else "NO_DATA"
    risk = d.get("risk_score") if d else "NO_DATA"
    typo = d.get("heuristic_detection", {}).get("typosquatting_detected") if d else False
    reasons = d.get("reasons", []) if d else []
    print(f"{u:42s} -> {status:12s} (risk: {risk}) typo={typo}")
    if reasons:
        print(f"   First reason: {reasons[0]}")
