
"""PhishGuard AI - AI-Powered Scam, Phishing & Digital Fraud Detection System
Team Integrity | AI-PS01
Full-stack prototype: Flask backend + responsive frontend.
Run:  pip install -r requirements.txt  &&  python app.py  ->  http://localhost:5000
"""
import os, re, json, time, sqlite3, datetime
from urllib.parse import urlparse
from flask import Flask, request, jsonify, render_template, g, send_from_directory

app = Flask(__name__)
DB = os.path.join(os.path.dirname(__file__), "data", "history.db")
os.makedirs(os.path.dirname(DB), exist_ok=True)

# ---------------- i18n ----------------
I18N_DIR = os.path.join(os.path.dirname(__file__), "static", "i18n")
def load_langs():
    langs = {}
    for f in os.listdir(I18N_DIR):
        if f.endswith(".json"):
            langs[f[:-5]] = json.load(open(os.path.join(I18N_DIR, f), encoding="utf-8"))
    return langs
LANGS = load_langs()

@app.route("/api/langs")
def api_langs():
    return jsonify({k: {"name": v.get("_name", k), "dir": v.get("_dir", "ltr")} for k, v in LANGS.items()})

@app.route("/api/i18n/<lang>")
def api_i18n(lang):
    return jsonify(LANGS.get(lang, LANGS["en"]))

# ---------------- Database ----------------
def db():
    conn = getattr(g, "_db", None)
    if conn is None:
        conn = g._db = sqlite3.connect(DB)
        conn.row_factory = sqlite3.Row
    return conn

@app.teardown_appcontext
def close_db(exc):
    conn = getattr(g, "_db", None)
    if conn: conn.close()

def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        input_type TEXT, content TEXT, verdict TEXT, score INTEGER,
        reasons TEXT, lang TEXT, created_at TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        history_id INTEGER, correct INTEGER, comment TEXT, created_at TEXT)""")
    conn.commit(); conn.close()
init_db()

# ---------------- Rule engine ----------------
SUSPICIOUS_PHRASES = [
    ("urgent action required", 25), ("verify your account", 22), ("account suspended", 22),
    ("click here immediately", 20), ("you have won", 18), ("lottery winner", 18),
    ("kyc update", 15), ("otp", 12), ("bank account blocked", 22), ("prize claim", 16),
    ("wire transfer", 12), ("bitcoin", 10), ("gift card", 14), ("limited time offer", 10),
    ("confirm your identity", 18), ("payment failed", 12), ("refund pending", 10),
    ("security alert", 14), ("login attempt", 12), ("send money", 15),
]
SHORTENERS = ["bit.ly","tinyurl.com","goo.gl","t.co","is.gd","cutt.ly","rb.gy","ow.ly","shorturl.at","tiny.cc"]
HIGH_RISK_TLDS = ["tk","ml","ga","cf","gq","xyz","top","buzz","click","work","rest","fit"]
TRUSTED_BRANDS = ["paypal","google","amazon","apple","microsoft","sbi","hdfc","icici","paytm","phonepe","facebook","instagram","whatsapp"]
HOMOGLYPHS = {"0":"o","1":"l","3":"e","5":"s","7":"t","@":"a","$":"s"}

def extract_urls(text):
    return re.findall(r"(https?://[^\s\"'<>]+|www\.[^\s\"'<>]+)", text, re.I)

def homoglyph_check(domain):
    hits = []
    for brand in TRUSTED_BRANDS:
        for ch, rep in HOMOGLYPHS.items():
            if brand.replace(rep, ch) in domain and brand not in domain:
                hits.append(f"Homoglyph lookalike of '{brand}' detected (uses '{ch}' instead of '{rep}')")
    return hits

def analyze_url(url):
    reasons, score = [], 0
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        p = urlparse(url)
        domain, tld = p.netloc.lower(), p.netloc.lower().split(".")[-1]
    except Exception:
        return {"verdict": "Suspicious", "score": 50, "reasons": ["URL could not be parsed"]}
    if url.startswith("http://"):
        score += 15; reasons.append("Connection is not encrypted (HTTP, no SSL)")
    else:
        reasons.append("Uses encrypted HTTPS connection (-5)")
        score -= 5
    if domain in SHORTENERS or any(domain.endswith(s) for s in SHORTENERS):
        score += 25; reasons.append("URL shortener hides the real destination")
    if tld in HIGH_RISK_TLDS:
        score += 20; reasons.append(f"High-risk TLD '.{tld}' commonly abused by phishers")
    if re.match(r"^\d+\.\d+\.\d+\.\d+", domain):
        score += 30; reasons.append("Raw IP address used instead of a domain name")
    if domain.count("-") >= 2:
        score += 10; reasons.append("Multiple hyphens in domain (common spoofing pattern)")
    if len(domain) > 30:
        score += 8; reasons.append("Unusually long domain name")
    for brand in TRUSTED_BRANDS:
        if brand in domain and not domain.endswith("." + brand + ".com") and domain != brand + ".com":
            score += 18; reasons.append(f"Domain imitates trusted brand '{brand}'")
            break
    reasons.extend(homoglyph_check(domain))
    score = max(0, min(100, score))
    if any("Homoglyph" in r or "imitates" in r for r in reasons):
        score = max(score, 70)
    verdict = "Fraudulent" if score >= 70 else "Suspicious" if score >= 35 else "Safe"
    if not reasons: reasons.append("No URL risk indicators found")
    return {"verdict": verdict, "score": score, "reasons": reasons}

def analyze_message(text):
    reasons, score = [], 0
    low = text.lower()
    for phrase, pts in SUSPICIOUS_PHRASES:
        if phrase in low:
            score += pts
            reasons.append(f"Suspicious phrase detected: \"{phrase}\" (+{pts})")
    if re.search(r"\b\d{4,6}\b", text) and ("otp" in low or "code" in low):
        score += 15; reasons.append("Message asks for an OTP / verification code (+15)")
    urls = extract_urls(text)
    if urls:
        score += 8; reasons.append(f"Contains {len(urls)} link(s) — verify before clicking (+8)")
    if re.search(r"(Rs\.?|₹|INR|\$|USD)\s?\d[\d,]*", text):
        score += 8; reasons.append("Mentions a money amount (+8)")
    if re.search(r"(!{2,}|[A-Z]{5,})", text):
        score += 5; reasons.append("Aggressive formatting: repeated ! or ALL-CAPS (+5)")
    if len(text) < 25:
        score += 5; reasons.append("Very short message, typical of scam SMS (+5)")
    score = max(0, min(100, score))
    verdict = "Fraudulent" if score >= 70 else "Suspicious" if score >= 35 else "Safe"
    if not reasons: reasons.append("No suspicious phrases or patterns detected")
    return {"verdict": verdict, "score": score, "reasons": reasons}

def analyze_input(content, input_type):
    if input_type == "url":
        return analyze_url(content.strip())
    return analyze_message(content)

# ---------------- Analysis API ----------------
@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(force=True)
    content = (data.get("content") or "").strip()
    input_type = data.get("input_type", "message")
    lang = data.get("lang", "en")
    if not content:
        return jsonify({"error": "empty"}), 400
    t0 = time.time()
    result = analyze_input(content, input_type)
    latency = round((time.time() - t0) * 1000, 1)
    now = datetime.datetime.utcnow().isoformat()
    cur = db().execute(
        "INSERT INTO history (input_type, content, verdict, score, reasons, lang, created_at) VALUES (?,?,?,?,?,?,?)",
        (input_type, content[:2000], result["verdict"], result["score"], json.dumps(result["reasons"]), lang, now))
    db().commit()
    result.update({"content": content, "id": cur.lastrowid, "latency_ms": latency, "created_at": now,
                   "highlight": highlight_phrases(content)})
    return jsonify(result)

def highlight_phrases(text):
    low = text.lower(); found = []
    for phrase, _ in SUSPICIOUS_PHRASES:
        if phrase in low: found.append(phrase)
    return found

@app.route("/api/history")
def api_history():
    rows = db().execute("SELECT * FROM history ORDER BY id DESC LIMIT 100").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/history/<int:hid>", methods=["DELETE"])
def api_delete(hid):
    db().execute("DELETE FROM history WHERE id=?", (hid,)); db().commit()
    return jsonify({"ok": True})

@app.route("/api/feedback", methods=["POST"])
def api_feedback():
    d = request.get_json(force=True)
    db().execute("INSERT INTO feedback (history_id, correct, comment, created_at) VALUES (?,?,?,?)",
                 (d.get("history_id"), 1 if d.get("correct") else 0, d.get("comment", ""),
                  datetime.datetime.utcnow().isoformat()))
    db().commit()
    return jsonify({"ok": True})

@app.route("/api/stats")
def api_stats():
    c = db().cursor()
    total = c.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    by_verdict = dict(c.execute("SELECT verdict, COUNT(*) FROM history GROUP BY verdict").fetchall())
    by_type = dict(c.execute("SELECT input_type, COUNT(*) FROM history GROUP BY input_type").fetchall())
    avg = c.execute("SELECT AVG(score) FROM history").fetchone()[0] or 0
    return jsonify({"total": total, "by_verdict": by_verdict, "by_type": by_type, "avg_score": round(avg, 1)})

@app.route("/api/datasets")
def api_datasets():
    return send_from_directory(os.path.join(os.path.dirname(__file__), "data"), "datasets.json")

@app.route("/api/qr", methods=["POST"])
def api_qr():
    """Decode a QR code image and analyze any URL/text found inside it."""
    try:
        from pyzbar.pyzbar import decode
        from PIL import Image
        img = Image.open(request.files["qr"].stream)
        results = decode(img)
        if not results:
            return jsonify({"error": "no_qr"}), 400
        text = results[0].data.decode("utf-8", "ignore")
        input_type = "url" if extract_urls(text) else "message"
        result = analyze_input(text, input_type)
        return jsonify({"decoded": text, "input_type": input_type, **result})
    except ImportError:
        return jsonify({"error": "missing_lib",
                        "message": "Install pyzbar + pillow to enable QR scanning: pip install pyzbar pillow"}), 500

# ---------------- Pages ----------------
@app.route("/")
def index(): return render_template("index.html")

@app.route("/dashboard")
def dashboard(): return render_template("dashboard.html")

@app.route("/datasets")
def datasets_page(): return render_template("datasets.html")

@app.route("/privacy")
def privacy(): return render_template("privacy.html")

@app.route("/history")
def history_page(): return render_template("history.html")

if __name__ == "__main__":
    app.run(debug=True, port=5000)
