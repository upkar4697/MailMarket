"""
MailMarket — stateless Flask + IMAP bridge.
Account credentials are provided per request and are never stored server-side.
Run locally with: python server.py
"""
from __future__ import annotations
import imaplib
import re
import ssl
import uuid
import logging
import json
from pathlib import Path
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


@app.after_request
def add_privacy_headers(response):
    # Prevent browsers and intermediary caches from retaining account/API responses.
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("mailmarket")

MAX_CHUNK = 100
BASE_DIR = Path(__file__).resolve().parent


def decoded(value):
    if value is None:
        return ""
    try:
        return str(make_header(decode_header(str(value))))
    except Exception:
        return str(value)


def safe_date(value):
    if not value:
        return ""
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return str(value)


def connect_account(account, timeout=20):
    host, port = account["host"], int(account["port"])
    security = account["security"].upper()
    if security == "SSL":
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)
    else:
        conn = imaplib.IMAP4(host, port, timeout=timeout)
        if security == "STARTTLS":
            conn.starttls(ssl_context=ssl.create_default_context())
    conn.login(account["email"], account["password"])
    return conn


def account_public(a):
    return {
        "id": a["id"], "name": a["name"], "email": a["email"],
        "host": a["host"], "port": a["port"], "security": a["security"],
        "status": a.get("status", "Configured"),
        "last_sync": a.get("last_sync")
    }


def identify_source(headers):
    blob = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
    checks = [
        ("Amazon SES", ("amazonses.com", "x-ses-", "amazonses")),
        ("Brevo", ("brevo.com", "sendinblue.com")),
        ("Klaviyo", ("klaviyo.com",)),
        ("Mailgun", ("mailgun.org", "mailgun.com")),
        ("Salesforce MC", ("exacttarget.com", "salesforce.com", "marketing cloud")),
        ("SendGrid", ("sendgrid.net", "x-sg-", "sendgrid")),
    ]
    for label, needles in checks:
        if any(n in blob for n in needles):
            return label
    if "smtp" in blob:
        return "SMTP"
    return "Other"


def part_text(part):
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            return raw if isinstance(raw, str) else ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def extract_bodies(msg):
    html_parts, text_parts, mime = [], [], []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = (part.get("Content-Disposition") or "").lower()
            mime.append(ctype)
            if "attachment" in disp:
                continue
            if ctype == "text/html":
                html_parts.append(part_text(part))
            elif ctype == "text/plain":
                text_parts.append(part_text(part))
    else:
        ctype = msg.get_content_type()
        mime.append(ctype)
        if ctype == "text/html":
            html_parts.append(part_text(msg))
        elif ctype == "text/plain":
            text_parts.append(part_text(msg))
    return "\n".join(html_parts), "\n".join(text_parts), ", ".join(dict.fromkeys(mime))


def message_to_json(raw, account, uid):
    msg = message_from_bytes(raw, policy=policy.default)
    headers = {}
    for key in msg.keys():
        vals = msg.get_all(key, [])
        headers[key] = "\n".join(decoded(v) for v in vals)
    from_name, from_email = parseaddr(decoded(msg.get("From", "")))
    html, text_body, mime = extract_bodies(msg)
    msg_id = decoded(msg.get("Message-ID", ""))
    return_path = decoded(msg.get("Return-Path", ""))
    stable = msg_id.strip() or f"uid-{uid}-{safe_date(msg.get('Date'))}"
    identity = f"{account['id']}:{stable}"
    return {
        "id": identity, "uid": str(uid), "account_id": account["id"],
        "account_name": account["name"], "from_name": from_name,
        "from_email": from_email, "to": decoded(msg.get("To", "")),
        "cc": decoded(msg.get("Cc", "")), "bcc": decoded(msg.get("Bcc", "")),
        "subject": decoded(msg.get("Subject", "")), "date": safe_date(msg.get("Date", "")),
        "reply_to": decoded(msg.get("Reply-To", "")), "return_path": return_path,
        "return_path_decoded": decoded(return_path), "message_id": msg_id,
        "message_id_decoded": decoded(msg_id), "headers": headers,
        "raw_headers": "\n".join(f"{k}: {v}" for k, v in headers.items()),
        "html": html, "text": text_body, "mime": mime,
        "source": identify_source(headers)
    }


def validate_account(data, require_password=True):
    if not isinstance(data, dict):
        raise ValueError("Account details must be an object.")
    email_addr = str(data.get("email", "")).strip()
    name = str(data.get("name") or email_addr.split("@")[0]).strip()
    host = str(data.get("host") or "imap.mail.yahoo.com").strip()
    try:
        port = int(data.get("port", 993))
    except (TypeError, ValueError):
        raise ValueError("IMAP port must be a number.")
    security = str(data.get("security", "SSL")).upper()
    password = str(data.get("password", ""))
    if not name or len(name) > 100:
        raise ValueError("Enter an account name (maximum 100 characters).")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_addr):
        raise ValueError("Enter a valid email address.")
    if not host or len(host) > 253 or any(c in host for c in "/\\@ "):
        raise ValueError("Enter a valid IMAP hostname.")
    if not 1 <= port <= 65535:
        raise ValueError("IMAP port must be between 1 and 65535.")
    if security not in {"SSL", "STARTTLS", "NONE"}:
        raise ValueError("Security must be SSL, STARTTLS, or NONE.")
    if require_password and not password:
        raise ValueError("Password or app password is required.")
    return {"name": name, "email": email_addr, "host": host, "port": port,
            "security": security, "password": password}


@app.get("/")
def index():
    return send_from_directory(str(BASE_DIR), "index.html")


@app.get("/api/health")
def health():
    return jsonify(ok=True, service="MailMarket", storage="client-side", shared_accounts=False)


@app.get("/api/accounts/status")
def account_status():
    # Account data belongs to the visitor's browser; the server has no account registry.
    return jsonify(accounts=[])


@app.post("/api/test-account")
def test_account():
    try:
        data = validate_account(request.get_json(silent=True) or {})
        conn = connect_account(data)
        try:
            typ, _ = conn.select("INBOX", readonly=True)
            if typ != "OK":
                raise RuntimeError("Connected, but INBOX could not be selected.")
        finally:
            try: conn.logout()
            except Exception: pass
        return jsonify(ok=True, message="IMAP connection and INBOX selection successful.")
    except Exception as exc:
        # Do not log credentials or raw request bodies.
        return jsonify(error=f"Connection failed: {str(exc)[:300]}"), 400


@app.post("/api/accounts")
def configure_accounts():
    return jsonify(error="Accounts are stored in your browser. Please update the app and add the account again."), 410


@app.post("/api/fetch-chunk")
def fetch_chunk():
    return jsonify(error="Use the stateless streaming endpoint."), 410



@app.post("/api/fetch-stream")
def fetch_stream():
    """Stateless IMAP proxy. Credentials are supplied per request and never retained."""
    from flask import Response, stream_with_context
    data = request.get_json(silent=True) or {}
    raw_accounts = data.get("accounts")
    if not isinstance(raw_accounts, list) or not raw_accounts or len(raw_accounts) > 10:
        return jsonify(error="Provide between 1 and 10 accounts from this browser."), 400
    try:
        chunk_size = max(1, min(int(data.get("chunk_size", 100)), MAX_CHUNK))
    except (TypeError, ValueError):
        return jsonify(error="chunk_size must be an integer."), 400

    # Validate all accounts before starting the stream. Nothing is written to disk or globals.
    accounts_for_request = []
    try:
        for raw in raw_accounts:
            clean = validate_account(raw)
            clean["id"] = str(raw.get("id") or uuid.uuid4().hex)
            clean["last_uid"] = max(0, int(raw.get("last_uid", 0) or 0))
            accounts_for_request.append(clean)
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400

    date_from, date_to = data.get("date_from"), data.get("date_to")
    # Validate date strings before streaming headers are sent.
    try:
        if date_from: datetime.strptime(date_from, "%Y-%m-%d")
        if date_to: datetime.strptime(date_to, "%Y-%m-%d")
        if date_from and date_to and date_from > date_to:
            raise ValueError("Start date must not be after end date.")
    except ValueError as exc:
        return jsonify(error=f"Invalid date range: {exc}"), 400

    def generate():
        total = max(1, len(accounts_for_request))
        for account_index, account in enumerate(accounts_for_request):
            conn = None
            try:
                yield json.dumps({"type":"progress","percent":account_index/total*100,"label":"Connecting to Yahoo","detail":account["email"]}) + "\n"
                conn = connect_account(account)
                typ, _ = conn.select("INBOX", readonly=True)
                if typ != "OK": raise RuntimeError("Could not select INBOX.")
                is_date_range = bool(date_from or date_to)
                last_uid = account["last_uid"]
                if is_date_range:
                    criteria = []
                    if date_from:
                        criteria.extend(["SINCE", datetime.strptime(date_from, "%Y-%m-%d").strftime("%d-%b-%Y")])
                    if date_to:
                        from datetime import timedelta
                        end_dt = datetime.strptime(date_to, "%Y-%m-%d") + timedelta(days=1)
                        criteria.extend(["BEFORE", end_dt.strftime("%d-%b-%Y")])
                    typ, result = conn.uid("search", None, *criteria)
                    uids = (result[0] or b"").split() if typ == "OK" else []
                    uids = list(reversed(uids))
                elif last_uid:
                    typ, result = conn.uid("search", None, f"UID {last_uid + 1}:*")
                    uids = (result[0] or b"").split() if typ == "OK" else []
                    uids = [u for u in uids if int(u) > last_uid]
                else:
                    typ, result = conn.uid("search", None, "ALL")
                    uids = list(reversed((result[0] or b"").split())) if typ == "OK" else []
                uids = uids[:chunk_size]
                newest_uid = last_uid
                for idx, uid in enumerate(uids, 1):
                    typ, fetched = conn.uid("fetch", uid, "(RFC822)")
                    if typ == "OK" and fetched:
                        raw = next((item[1] for item in fetched if isinstance(item, tuple)), None)
                        if raw:
                            item = message_to_json(raw, account, uid.decode(errors="replace"))
                            if not is_date_range:
                                newest_uid = max(newest_uid, int(uid))
                            if item.get("source") != "Klaviyo":
                                percent = ((account_index + idx / max(1, len(uids))) / total) * 100
                                yield json.dumps({"type":"email","email":item,"percent":percent,"detail":account["email"]}) + "\n"
                    percent = ((account_index + idx / max(1, len(uids))) / total) * 100
                    yield json.dumps({"type":"progress","percent":percent,"label":"Fetching messages","detail":f"{account['email']} · {idx}/{len(uids)} checked"}) + "\n"
                yield json.dumps({"type":"account_done","percent":(account_index+1)/total*100,"label":"Account synced","detail":account["email"],"account_id":account["id"],"last_uid":newest_uid if not is_date_range else last_uid}) + "\n"
            except Exception as exc:
                yield json.dumps({"type":"progress","percent":(account_index+1)/total*100,"label":"Account error","detail":f"{account['email']}: {str(exc)[:200]}"}) + "\n"
            finally:
                if conn:
                    try: conn.logout()
                    except Exception: pass
    return Response(stream_with_context(generate()), mimetype="application/x-ndjson",
                    headers={"Cache-Control":"no-store, no-cache, must-revalidate","Pragma":"no-cache","X-Accel-Buffering":"no"})

@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    return jsonify(error="Request is too large."), 413


@app.errorhandler(404)
def not_found(_):
    return jsonify(error="Endpoint not found."), 404


if __name__ == "__main__":
    # Local development only. Use a production WSGI server + HTTPS in deployment.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
