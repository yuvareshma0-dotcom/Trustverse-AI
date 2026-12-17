from flask import Flask, request, jsonify
from flask_cors import CORS
from urllib.parse import urlparse, quote
from dotenv import load_dotenv
import requests
import re
import ipaddress
import os

# ==========================================
# 1. CONFIGURATION
# ==========================================

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

VT_API_KEY = os.getenv("VT_API_KEY")

app = Flask(__name__)
CORS(app)


# ==========================================
# 2. RDAP DOMAIN REGISTRATION CHECK
# ==========================================

def get_domain_registration(domain):

    try:
        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=10,
            headers={"Accept": "application/rdap+json"}
        )

        if response.status_code == 404:
            return {
                "status": "Not Found",
                "message": "No registration record was returned."
            }

        response.raise_for_status()
        data = response.json()

        registrar = "Not publicly available"
        creation_date = None
        expiration_date = None

        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [])

                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            registrar = item[3]
                            break

        for event in data.get("events", []):
            action = event.get("eventAction")
            date = event.get("eventDate")

            if action == "registration":
                creation_date = date

            elif action == "expiration":
                expiration_date = date

        return {
            "status": "Retrieved",
            "registrar": registrar,
            "creation_date": creation_date,
            "expiration_date": expiration_date,
            "domain_status": data.get("status", [])
        }

    except requests.exceptions.Timeout:
        return {
            "status": "Unavailable",
            "message": "RDAP request timed out."
        }

    except requests.exceptions.RequestException:
        return {
            "status": "Unavailable",
            "message": "Unable to retrieve RDAP information."
        }

    except (ValueError, TypeError, KeyError, IndexError):
        return {
            "status": "Unavailable",
            "message": "RDAP response could not be interpreted."
        }


# ==========================================
# 3. VIRUSTOTAL DOMAIN REPUTATION CHECK
# ==========================================

def check_virustotal(domain):

    if not VT_API_KEY:
        return {
            "status": "Not Configured",
            "message": "VirusTotal API key is not configured."
        }

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{quote(domain, safe='')}",
            headers={
                "x-apikey": VT_API_KEY
            },
            timeout=15
        )

        if response.status_code == 404:
            return {
                "status": "No Report",
                "message": "No VirusTotal report is available for this domain."
            }

        if response.status_code == 401:
            return {
                "status": "Authentication Error",
                "message": "VirusTotal API key is invalid or unauthorized."
            }

        if response.status_code == 403:
            return {
                "status": "Access Restricted",
                "message": "VirusTotal API access is restricted."
            }

        if response.status_code == 429:
            return {
                "status": "Rate Limited",
                "message": "VirusTotal request limit reached. Try again later."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        return {
            "status": "Retrieved",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": sum(stats.values())
        }

    except requests.exceptions.Timeout:
        return {
            "status": "Unavailable",
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException:
        return {
            "status": "Unavailable",
            "message": "Unable to retrieve VirusTotal information."
        }

    except (ValueError, TypeError, KeyError):
        return {
            "status": "Unavailable",
            "message": "VirusTotal response could not be interpreted."
        }


# ==========================================
# 4. HOME ROUTE
# ==========================================

@app.route("/")
def home():
    return jsonify({
        "message": "TrustVerse AI Backend is Running!",
        "virustotal_configured": bool(VT_API_KEY)
    })


# ==========================================
# 5. WEBSITE URL ANALYSIS
# ==========================================

@app.route("/analyze-url", methods=["POST"])
def analyze_url():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str):
        return jsonify({"error": "URL must be text"}), 400

    url = url.strip()

    if not url:
        return jsonify({
            "error": "URL is required"
        }), 400

    # Add scheme if missing
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname

        if (
            parsed_url.scheme not in ["http", "https"]
            or not hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            return jsonify({
                "error": "Please enter a valid HTTP or HTTPS URL"
            }), 400

        hostname = hostname.lower()

    except ValueError:
        return jsonify({
            "error": "Please enter a valid URL"
        }), 400

    # Initialise analysis
    score = 100
    reasons = []
    checks = []

    def add_risk(points, reason):
        nonlocal score
        score -= points
        reasons.append(reason)

    # HTTPS check
    if parsed_url.scheme != "https":
        add_risk(20, "Website does not use HTTPS")
        checks.append({
            "check": "HTTPS",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "HTTPS",
            "status": "Passed"
        })

    # URL length check
    if len(url) > 75:
        add_risk(15, "URL is unusually long")
        checks.append({
            "check": "URL Length",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "URL Length",
            "status": "Passed"
        })

    # Suspicious keyword detection
    suspicious_words = [
        "login", "verify", "account", "free", "claim",
        "winner", "password", "banking", "urgent", "payment"
    ]

    found_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if found_words:
        add_risk(
            20,
            "URL contains suspicious keywords: " + ", ".join(found_words)
        )
        checks.append({
            "check": "Suspicious Keywords",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "Suspicious Keywords",
            "status": "Passed"
        })

    # IP address detection
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        add_risk(25, "URL uses an IP address instead of a domain name")
        checks.append({
            "check": "IP Address",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "IP Address",
            "status": "Passed"
        })

    # @ symbol detection
    if "@" in url:
        add_risk(
            20,
            "URL contains an @ symbol, which can hide the destination"
        )
        checks.append({
            "check": "URL Symbol",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "URL Symbol",
            "status": "Passed"
        })

    # Subdomain detection
    if not is_ip and hostname.count(".") >= 4:
        add_risk(
            15,
            "URL contains an unusually high number of subdomains"
        )
        checks.append({
            "check": "Subdomains",
            "status": "Warning"
        })
    else:
        checks.append({
            "check": "Subdomains",
            "status": "Passed"
        })

    # ==========================================
    # 6. DOMAIN REGISTRATION LOOKUP
    # ==========================================

    if is_ip:
        domain_registration = {
            "status": "Not Applicable",
            "message": "RDAP lookup is not performed for IP addresses."
        }
    else:
        domain_registration = get_domain_registration(hostname)

    # ==========================================
    # 7. VIRUSTOTAL LOOKUP
    # ==========================================

    if is_ip:
        virustotal = {
            "status": "Not Applicable",
            "message": "Domain reputation lookup is not performed for IP addresses."
        }
    else:
        virustotal = check_virustotal(hostname)

    # Apply VirusTotal reputation findings to score
    if virustotal.get("status") == "Retrieved":

        malicious = virustotal.get("malicious", 0)
        suspicious = virustotal.get("suspicious", 0)

        if malicious > 0:
            add_risk(
                40,
                f"VirusTotal detected this domain as malicious in {malicious} security engine(s)."
            )
            checks.append({
                "check": "VirusTotal Reputation",
                "status": "Warning"
            })

        elif suspicious > 0:
            add_risk(
                15,
                f"VirusTotal reported suspicious activity from {suspicious} security engine(s)."
            )
            checks.append({
                "check": "VirusTotal Reputation",
                "status": "Warning"
            })

        else:
            checks.append({
                "check": "VirusTotal Reputation",
                "status": "No detections reported"
            })

    else:
        checks.append({
            "check": "VirusTotal Reputation",
            "status": "Unavailable"
        })

    # ==========================================
    # 8. FINAL SCORE
    # ==========================================

    score = max(0, min(100, score))

    if score >= 80:
        risk = "Low Risk"
    elif score >= 50:
        risk = "Medium Risk"
    else:
        risk = "High Risk"

    if not reasons:
        reasons.append("No major suspicious URL patterns detected")

    # Recommendation
    if risk == "Low Risk":
        recommendation = (
            "No major warning signs detected. Verify the website "
            "before sharing sensitive information."
        )
    elif risk == "Medium Risk":
        recommendation = (
            "Proceed carefully. Check the website identity "
            "before entering personal information."
        )
    else:
        recommendation = (
            "Avoid entering passwords, payment details, or personal "
            "information until the website is independently verified."
        )

    # ==========================================
    # 9. FINAL API RESPONSE
    # ==========================================

    return jsonify({
        "url": url,
        "domain": hostname,
        "trust_score": score,
        "risk_level": risk,
        "reasons": reasons,
        "checks": checks,
        "recommendation": recommendation,
        "domain_registration": domain_registration,
        "virustotal": virustotal,
        "analysis_type": "Rule-Based URL Analysis + RDAP + VirusTotal",
        "disclaimer": (
            "This is a preliminary risk estimate, not a guarantee "
            "of website safety. VirusTotal results depend on available "
            "security engine reports. No detections do not prove a website "
            "is safe. Domain registration information does not independently "
            "verify website ownership."
        )
    })


# ==========================================
# 10. START SERVER
# ==========================================

if __name__ == "__main__":
    app.run(debug=True, port=5000)