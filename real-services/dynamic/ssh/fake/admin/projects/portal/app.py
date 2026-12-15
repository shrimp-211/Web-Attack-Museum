"""Internal customer portal (fictional honeypot data)."""
import os
from flask import Flask, request

app = Flask(__name__)
DB_HOST = os.environ.get("DB_HOST", "db01.corp.local")
DB_USER = os.environ.get("DB_USER", "portal")
DB_PASS = os.environ.get("DB_PASS", "HPLAB-PORTAL-2026!")

@app.route("/health")
def health():
    return {"status": "ok", "service": "portal"}

@app.route("/api/customers")
def customers():
    # Demo data only; production uses corpdb.customers.
    return {"items": [{"id": 1, "name": "Contoso Ltd"},
                      {"id": 2, "name": "Fabrikam"}]}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
