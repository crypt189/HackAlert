from flask import Flask, request, jsonify
import requests
import os
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

VT_API_KEY = os.getenv("VT_API_KEY")

@app.route("/scan", methods=["POST"])
def scan_ip():
    ip = request.json.get("ip")

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "x-apikey": VT_API_KEY
    }

    response = requests.get(url, headers=headers)
    data = response.json()

    stats = data["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"] > 0

    result = {
        "spyware": "DETECTED" if malicious else "NO",
        "trojan": "DETECTED" if malicious else "NO",
        "worm": "NO",
        "virus": "DETECTED" if malicious else "NO",
        "malware": "DETECTED" if malicious else "NO",
        "status": "AT RISK" if malicious else "SAFE"
    }

    return jsonify(result)

if __name__ == "__main__":
    app.run()
