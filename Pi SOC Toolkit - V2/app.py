import os
import re
import hashlib
import base64
import io
import socket
import requests
import dns.resolver
import whois
import email
from email import policy
from email.parser import BytesParser
from dotenv import load_dotenv
from urllib.parse import urlparse
import time


from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-me")

load_dotenv()

# ---------------------------
# Config & API keys
# ---------------------------
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "7f9db76fcbbac17849fd0af6dfd53178dd473cf185585d2f42b2a88bfaee3d153ba3dca884e0570d")    # AbuseIPDB key (optional)
IPGEO_API = os.environ.get("IPGEO_API", "")            # e.g. ipinfo, ipgeolocation, etc. (optional)
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "c0e98bb5e478ab006c5fdd2f2885716ba42a7bc702c562d3e52045d366555f8b")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "0198d9f9-ce0b-72f7-848e-4b210c41d872")

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# ---------------------------
# Helper functions
# ---------------------------

def extract_urls(text: str):
    if not text:
        return []
    url_regex = r"(https?://[^\s\"\'<>]+)"
    return list(set(re.findall(url_regex, text, re.IGNORECASE)))


def extract_ips(text: str):
    if not text:
        return []
    # very simple IPv4 regex
    ip_regex = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    ips = re.findall(ip_regex, text)
    # Filter out obvious invalids (>255 etc.)
    valid_ips = []
    for ip in ips:
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            valid_ips.append(ip)
    return list(set(valid_ips))


def get_redirect_chain(url: str):
    """
    Follow redirects and return a simple list of hops.
    """
    chain = []
    try:
        resp = requests.get(url, allow_redirects=True, timeout=15)
        # First request
        chain.append({
            "url": resp.url,
            "status": resp.status_code,
        })
        # History (intermediate redirects)
        for r in resp.history:
            chain.append({
                "url": r.url,
                "status": r.status_code,
            })
    except Exception as e:
        chain.append({
            "url": url,
            "status": "error",
            "error": str(e),
        })
    return chain

def run_urlscan(url: str):
    """
    Submit URL to urlscan.io, wait a bit, then pull JSON result.
    Returns a dict with screenshot + key details for the template.
    """
    if not URLSCAN_API_KEY or URLSCAN_API_KEY == "YOUR_URLSCAN_API_KEY_HERE":
        return {"error": "URLScan API key not configured on server."}

    headers = {
        "API-Key": URLSCAN_API_KEY,
        "Content-Type": "application/json",
    }
    payload = {
        "url": url,
        "visibility": "private",   # or "public" if you want
    }

    try:
        # 1) Submit scan
        submit = requests.post(
            "https://urlscan.io/api/v1/scan/",
            headers=headers,
            json=payload,
            timeout=20,
        )
        if submit.status_code != 200:
            return {
                "error": f"urlscan.io scan failed: {submit.status_code} {submit.text[:200]}"
            }

        data = submit.json()
        uuid = data.get("uuid")
        result_link = data.get("result")  # human-readable web UI link

        if not uuid:
            return {"error": "No UUID returned from urlscan.io", "raw": data}

        # 2) Poll result JSON
        result_api = f"https://urlscan.io/api/v1/result/{uuid}/"

        report = None
        for _ in range(10):  # try for ~10s
            r = requests.get(result_api, timeout=10)
            if r.status_code == 200:
                report = r.json()
                break
            time.sleep(1)

        if not report:
            return {
                "error": "Timed out waiting for urlscan.io result",
                "result_url": result_link,
            }

        # 3) Extract some useful fields
        page = report.get("page", {})
        lists = report.get("lists", {})
        verdicts = report.get("verdicts", {})
        overall = verdicts.get("overall", {})

        screenshot_url = f"https://urlscan.io/screenshots/{uuid}.png"

        info = {
            "uuid": uuid,
            "result_url": result_link,
            "screenshot_url": screenshot_url,

            "page": {
                "url": page.get("url"),
                "domain": page.get("domain"),
                "ip": page.get("ip"),
                "asn": page.get("asn"),
                "asnname": page.get("asnname"),
                "country": page.get("country"),
                "server": page.get("server"),
            },

            "overall_verdict": {
                "score": overall.get("score"),
                "malicious": overall.get("malicious"),
                "tags": overall.get("tags"),
            },

            "lists": {
                "ips": lists.get("ips", []),
                "urls": lists.get("urls", []),
                "domains": lists.get("domains", []),
            },

            "raw": report,  # keep whole report if you want to debug later
        }

        return info

    except Exception as e:
        return {"error": f"Exception contacting urlscan.io: {e}"}



def parse_raw_email(raw_data: str):
    import hashlib, re
    from email import policy
    from email.parser import BytesParser

    # Ensure bytes
    if isinstance(raw_data, str):
        raw_bytes = raw_data.encode("utf-8", errors="ignore")
    else:
        raw_bytes = raw_data

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers = dict(msg.items())
    body_text = ""
    body_html = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = part.get_content_disposition()

            # ---- Attachments ----
            if content_disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": part.get_filename(),
                    "content_type": content_type,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                })
                continue

            # ---- TEXT BODY ----
            if content_type == "text/plain" and not body_text:
                payload = part.get_payload(decode=True)
                if payload:
                    body_text = payload.decode(
                        part.get_content_charset() or "utf-8",
                        errors="replace"
                    )

            # ---- HTML BODY (IMPORTANT FIX) ----
            elif content_type == "text/html" and not body_html:
                payload = part.get_payload(decode=True)
                if payload:
                    body_html = payload.decode(
                        part.get_content_charset() or "utf-8",
                        errors="replace"
                    )

    else:
        payload = msg.get_payload(decode=True)
        if payload:
            decoded = payload.decode(
                msg.get_content_charset() or "utf-8",
                errors="replace"
            )
            if msg.get_content_type() == "text/html":
                body_html = decoded
            else:
                body_text = decoded

    # ---- Metadata ----
    meta = {
        "from": headers.get("From"),
        "to": headers.get("To"),
        "subject": headers.get("Subject"),
        "date": headers.get("Date"),
        "message_id": headers.get("Message-ID"),
        "return_path": headers.get("Return-Path"),
    }

    # ---- SPF / DKIM / DMARC ----
    auth_raw = (
        headers.get("Authentication-Results", "") + "\n" +
        headers.get("Received-SPF", "")
    )

    def extract_auth(key):
        m = re.search(fr"{key}=([a-zA-Z_]+)", auth_raw)
        return m.group(1) if m else None

    auth_summary = {
        "spf": extract_auth("spf"),
        "dkim": extract_auth("dkim"),
        "dmarc": extract_auth("dmarc"),
        "raw": auth_raw.strip(),
    }

    # ---- IOC Extraction ----
    all_text = "\n".join([str(headers), body_text, body_html])
    urls = extract_urls(all_text)
    ips = extract_ips(all_text)

    return {
        "headers": headers,
        "body": body_text.strip(),
        "body_html": body_html.strip(),
        "meta": meta,
        "auth": auth_summary,
        "attachments": attachments,
        "urls": urls,
        "ips": ips,
    }




# def parse_raw_email(raw_data: str):
#     """
#     Parse raw email text and return headers/body/attachments etc.
#     """
#     # Ensure bytes
#     if isinstance(raw_data, str):
#         raw_bytes = raw_data.encode("utf-8", errors="ignore")
#     else:
#         raw_bytes = raw_data

#     msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
#     body_html = raw_data
#     headers = dict(msg.items())
#     body_text = ""
#     attachments = []

#     if msg.is_multipart():
#         for part in msg.walk():
#             content_disposition = part.get_content_disposition()
#             content_type = part.get_content_type()
#             if content_disposition == "attachment":
#                 filename = part.get_filename()
#                 payload = part.get_payload(decode=True) or b""
#                 sha256 = hashlib.sha256(payload).hexdigest()
#                 attachments.append(
#                     {
#                         "filename": filename,
#                         "content_type": content_type,
#                         "size": len(payload),
#                         "sha256": sha256,
#                     }
#                 )
#             elif content_type == "text/plain" and content_disposition is None:
#                 body_text += part.get_content()
#     else:
#         body_text = msg.get_content()

#     # Basic metadata
#     meta = {
#         "from": headers.get("From"),
#         "to": headers.get("To"),
#         "subject": headers.get("Subject"),
#         "date": headers.get("Date"),
#         "message_id": headers.get("Message-ID"),
#         "return_path": headers.get("Return-Path"),
#     }

#     # SPF/DKIM/DMARC from Authentication-Results / Received-SPF
#     auth_results = headers.get("Authentication-Results", "") + "\n" + headers.get("Received-SPF", "")
#     spf_result = None
#     dkim_result = None
#     dmarc_result = None

#     if "spf=" in auth_results:
#         m = re.search(r"spf=([a-zA-Z_]+)", auth_results)
#         if m:
#             spf_result = m.group(1)

#     if "dkim=" in auth_results:
#         m = re.search(r"dkim=([a-zA-Z_]+)", auth_results)
#         if m:
#             dkim_result = m.group(1)

#     if "dmarc=" in auth_results:
#         m = re.search(r"dmarc=([a-zA-Z_]+)", auth_results)
#         if m:
#             dmarc_result = m.group(1)

#     auth_summary = {
#         "spf": spf_result,
#         "dkim": dkim_result,
#         "dmarc": dmarc_result,
#         "raw": auth_results.strip(),
#     }

#     all_text = "\n".join([str(headers), body_text])
#     urls = extract_urls(all_text)
#     ips = extract_ips(all_text)

#     return {
#         "headers": headers,
#         "body": body_text,
#         "meta": meta,
#         "auth": auth_summary,
#         "attachments": attachments,
#         "urls": urls,
#         "ips": ips,
#         "body_html":body_html,
#     }


def simple_phishing_score(parsed_email: dict):
    """
    Very basic scoring just for fun/display.
    Score 0–100, higher = more risky.
    """
    score = 0
    reasons = []

    meta = parsed_email.get("meta", {})
    auth = parsed_email.get("auth", {})
    urls = parsed_email.get("urls", [])
    body = parsed_email.get("body", "") or ""

    if auth.get("spf") not in (None, "pass"):
        score += 20
        reasons.append(f"SPF result: {auth.get('spf')}")

    if auth.get("dkim") not in (None, "pass"):
        score += 20
        reasons.append(f"DKIM result: {auth.get('dkim')}")

    if auth.get("dmarc") not in (None, "pass"):
        score += 20
        reasons.append(f"DMARC result: {auth.get('dmarc')}")

    if len(urls) > 3:
        score += 10
        reasons.append("Multiple URLs present in email")

    phishing_keywords = [
        "password",
        "verify your account",
        "urgent action",
        "click here",
        "update your information",
        "suspended",
        "login",
    ]

    keyword_hits = [k for k in phishing_keywords if k.lower() in body.lower()]
    if keyword_hits:
        score += 10
        reasons.append("Phishing-like keywords: " + ", ".join(keyword_hits))

    # Cap between 0 and 100
    score = max(0, min(100, score))
    return {"score": score, "reasons": reasons}


def vt_ip_reputation(ip: str):
    if not VT_API_KEY:
        return {"error": "VirusTotal API key not configured"}

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    r = requests.get(url, headers=headers)
    if r.status_code != 200:
        return {"error": f"VT error: {r.status_code}", "raw": r.text}

    data = r.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"stats": stats, "link": f"https://www.virustotal.com/gui/ip-address/{ip}"}


def vt_url_reputation(url_to_check: str):
    if not VT_API_KEY:
        return {"error": "VirusTotal API key not configured"}

    url = "https://www.virustotal.com/api/v3/urls"
    headers = {"x-apikey": VT_API_KEY}
    # VT requires URL to be base64 encoded (without '=' padding) for retrieval, but
    # here we'll just submit and show immediate stats from response.
    data = {"url": url_to_check}
    r = requests.post(url, headers=headers, data=data)
    if r.status_code not in (200, 201):
        return {"error": f"VT error: {r.status_code}", "raw": r.text}

    j = r.json()
    analysis_id = j.get("data", {}).get("id")
    return {
        "analysis_id": analysis_id,
        "link": f"https://www.virustotal.com/gui/url/{analysis_id}" if analysis_id else None,
        "raw": j,
    }


def abuseipdb_check(ip: str):
    if not ABUSEIPDB_KEY:
        return {"error": "AbuseIPDB API key not configured"}

    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
    r = requests.get(url, headers=headers, params=params)
    if r.status_code != 200:
        return {"error": f"AbuseIPDB error: {r.status_code}", "raw": r.text}
    data = r.json()
    return {
        "abuse_confidence_score": data.get("data", {}).get("abuseConfidenceScore"),
        "total_reports": data.get("data", {}).get("totalReports"),
        "isp": data.get("data", {}).get("isp"),
        "country_code": data.get("data", {}).get("countryCode"),
        "usage_type": data.get("data", {}).get("usageType"),
    }


def dns_lookup(domain: str):
    result = {"A": [], "MX": [], "TXT": []}
    try:
        answers = dns.resolver.resolve(domain, "A")
        result["A"] = [str(rdata) for rdata in answers]
    except Exception:
        pass

    try:
        answers = dns.resolver.resolve(domain, "MX")
        result["MX"] = [str(rdata.exchange).rstrip(".") for rdata in answers]
    except Exception:
        pass

    try:
        answers = dns.resolver.resolve(domain, "TXT")
        txt_records = []
        for rdata in answers:
            txt_records.append("".join([b.decode("utf-8") for b in rdata.strings]))
        result["TXT"] = txt_records
    except Exception:
        pass

    return result


def whois_lookup_target(target: str):
    """
    Works for domain or IP (depending on whois lib support).
    """
    try:
        w = whois.whois(target)
        # Convert to simple dict with stringified values
        simple = {}
        for k, v in w.__dict__.items():
            if k.startswith("_"):
                continue
            simple[k] = str(v)
        return {"raw": simple}
    except Exception as e:
        return {"error": str(e)}


def ip_geolocation(ip: str):
    """
    Very simple IP geolocation using ipinfo.io (if IPGEO_API set as token).
    """
    if not IPGEO_API:
        return {"error": "IP geo API token not configured"}

    try:
        url = f"https://ipinfo.io/{ip}"
        params = {"token": IPGEO_API}
        r = requests.get(url, params=params)
        if r.status_code != 200:
            return {"error": f"Geo API error: {r.status_code}", "raw": r.text}
        data = r.json()
        return {
            "ip": data.get("ip"),
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
            "org": data.get("org"),
            "loc": data.get("loc"),  # lat,long
        }
    except Exception as e:
        return {"error": str(e)}


def extract_domain_from_url(url: str):
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.hostname
    except Exception:
        return None


# ---------------------------
# Routes
# ---------------------------

@app.route("/")
def index():
    return render_template("index.html")


# ---- Email investigation ----

@app.route("/email", methods=["GET", "POST"])
def email_investigation():
    """
    Supports:
    - Raw email paste
    - .eml upload
    Adds: header parsing, SPF/DKIM/DMARC, URLs, IPs, attachment hashes, phishing score
    """
    result = None
    if request.method == "POST":
        mode = request.form.get("mode", "raw")

        if mode == "raw":
            raw_email = request.form.get("raw_email", "")
            if not raw_email.strip():
                flash("Please paste raw email data.", "warning")
                return redirect(url_for("email_investigation"))
            parsed = parse_raw_email(raw_email)
        elif mode == "file":
            f = request.files.get("eml_file")
            if not f or f.filename == "":
                flash("Please upload a .eml file.", "warning")
                return redirect(url_for("email_investigation"))
            filename = secure_filename(f.filename)
            path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            f.save(path)
            with open(path, "rb") as fh:
                raw_bytes = fh.read()
            parsed = parse_raw_email(raw_bytes)
        else:
            flash("Invalid mode.", "danger")
            return redirect(url_for("email_investigation"))

        # IP reputation (for all IPs we found)
        ip_reputations = {}
        abuseipdb_results = {}
        for ip in parsed.get("ips", []):
            ip_reputations[ip] = vt_ip_reputation(ip) if VT_API_KEY else {"info": "No VT key configured"}
            abuseipdb_results[ip] = abuseipdb_check(ip) if ABUSEIPDB_KEY else {"info": "No AbuseIPDB key configured"}

        phishing = simple_phishing_score(parsed)

        result = {
            "parsed": parsed,
            "ip_reputations": ip_reputations,
            "abuseipdb": abuseipdb_results,
            "phishing": phishing,
        }

    return render_template("email.html", result=result)


# ---- IP scanning ----

@app.route("/ipscan", methods=["GET", "POST"])
def ipscan():
    """
    Normal IP scan + added:
    - VT reputation
    - AbuseIPDB
    - GeoIP
    - WHOIS
    """
    result = None
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        if not ip:
            flash("Please enter an IP address.", "warning")
            return redirect(url_for("ipscan"))

        vt = vt_ip_reputation(ip) if VT_API_KEY else {"info": "No VT key configured"}
        abuse = abuseipdb_check(ip) if ABUSEIPDB_KEY else {"info": "No AbuseIPDB key configured"}
        geo = ip_geolocation(ip)
        whois_info = whois_lookup_target(ip)

        result = {
            "ip": ip,
            "vt": vt,
            "abuse": abuse,
            "geo": geo,
            "whois": whois_info,
        }

    return render_template("ipscan.html", result=result)


# ---- URL scanning ----
@app.route("/urlscan", methods=["GET", "POST"])
def urlscan_view():
    result = None
    url_error = None

    if request.method == "POST":
        target_url = request.form.get("url", "").strip()

        if not target_url:
            url_error = "Please enter a URL."
        else:
            # Normalize URL (add scheme if missing)
            if not target_url.startswith(("http://", "https://")):
                target_url = "http://" + target_url

            # 1) Get redirect chain
            redirect_info = get_redirect_chain(target_url)

            # 2) Run urlscan.io
            urlscan_info = run_urlscan(target_url)

            # 3) Build combined result for the template
            result = {
                "input_url": target_url,
                "redirects": redirect_info,
                "urlscan": urlscan_info,
            }

    return render_template("urlscan.html", result=result, error=url_error)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
