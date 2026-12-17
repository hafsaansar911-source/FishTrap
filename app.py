"""PhishTrap AI - Flask application."""
import os, sys, io, csv, json, sqlite3, secrets, time, datetime as dt
from collections import defaultdict, deque
from functools import wraps
from flask import (Flask, g, request, session, redirect, url_for, render_template, flash, abort, jsonify, send_file, Response)
from werkzeug.security import generate_password_hash, check_password_hash
import detector

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
DB = os.environ.get("PHISHTRAP_DB", os.path.join(DATA, "phishtrap.db"))
REPORTS = os.path.join(DATA, "reports")
os.makedirs(DATA, exist_ok=True); os.makedirs(REPORTS, exist_ok=True)

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=2*1024*1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
_kf = os.path.join(DATA, "secret.key")
if not os.path.exists(_kf):
    with open(_kf, "w") as _f: _f.write(secrets.token_hex(32))
with open(_kf) as _f: app.secret_key = _f.read().strip()

NAV = [("dashboard","Dashboard","📊"),("email_check","Email Address Checker","✉️"),("email_analyze","Email Analyzer","📨"),
       ("url_scan","URL Scanner","🔗"),("risk","AI Risk Analysis","🧠"),("alerts","Alert Center","🚨"),
       ("simulation","Awareness Simulation","🎣"),("selftest","System Self-Test","🧪"),("live","Live Monitoring","📡"),
       ("history","Detection History","🗂️"),("reports","Security Reports","📄"),("settings","Settings","⚙️")]
PUBLIC = {"login", "sim_page", "sim_act", "healthz", "static"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin', created TEXT);
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, kind TEXT, input TEXT, score INTEGER, level TEXT, verdict TEXT, findings TEXT, source TEXT, created TEXT, user_id INTEGER);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, scan_id INTEGER, kind TEXT, score INTEGER, level TEXT, reason TEXT, created TEXT, reviewed INTEGER DEFAULT 0, reviewed_by TEXT, reviewed_at TEXT);
CREATE TABLE IF NOT EXISTS sim_links(token TEXT PRIMARY KEY, scenario TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS sim_events(id INTEGER PRIMARY KEY, token TEXT, event TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS selftests(id INTEGER PRIMARY KEY, run_id TEXT, name TEXT, kind TEXT, expected TEXT, actual TEXT, score INTEGER, passed INTEGER, note TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, title TEXT, fmt TEXT, filename TEXT, created TEXT, created_by TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS ix_scans_created ON scans(created);
"""
DEFAULTS = {"alert_threshold": "40", "online_checks": "1", "use_ai": "0"}

def now(): return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
    return g.db
@app.teardown_appcontext
def _close(_):
    d = g.pop("db", None)
    if d: d.close()
def q(sql, a=()): return db().execute(sql, a).fetchall()
def q1(sql, a=()): return db().execute(sql, a).fetchone()
def ex(sql, a=()):
    c = db().execute(sql, a); db().commit(); return c
def setting(k): 
    r = q1("SELECT v FROM settings WHERE k=?", (k,)); return r["v"] if r else DEFAULTS[k]

def init_db():
    c = sqlite3.connect(DB); c.executescript(SCHEMA)
    for k, v in DEFAULTS.items(): c.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
    if not c.execute("SELECT 1 FROM users").fetchone():
        pw = os.environ.get("PHISHTRAP_ADMIN_PASSWORD") or secrets.token_urlsafe(9)
        c.execute("INSERT INTO users(username,pw,role,created) VALUES('admin',?,'admin',?)", (generate_password_hash(pw), now()))
        if not os.environ.get("PHISHTRAP_ADMIN_PASSWORD"):
            open(os.path.join(DATA, "FIRST_RUN_PASSWORD.txt"), "w").write(f"username: admin\npassword: {pw}\n(change it in Settings, then delete this file)\n")
        print(f"\n  First run: login with  admin / {pw}\n\n")
    c.commit(); c.close()

# ---------- security: auth, CSRF, rate limit ----------
_hits = defaultdict(deque)
def rate_ok(key, n, per=60):
    d, t = _hits[key], time.time()
    while d and d[0] < t - per: d.popleft()
    if len(d) >= n: return False
    d.append(t); return True

@app.before_request
def guard():
    ep = request.endpoint
    if ep is None: return
    ip = request.remote_addr or "?"
    if not rate_ok(("g", ip), 240): abort(429)
    if ep == "login" and request.method == "POST" and not rate_ok(("login", ip), 8): abort(429)
    if ep == "sim_act" and not rate_ok(("sim", ip), 30): abort(429)
    if request.method == "POST" and ep not in ("sim_act",):
        tok = request.form.get("csrf") or request.headers.get("X-CSRF")
        if not tok or tok != session.get("csrf"): abort(400, "Invalid or missing CSRF token. Reload the page and try again.")
    if ep in PUBLIC: return
    if "uid" not in session: return redirect(url_for("login"))
    g.user = q1("SELECT * FROM users WHERE id=?", (session["uid"],))
    if not g.user: session.clear(); return redirect(url_for("login"))
    if request.method == "POST" and not rate_ok(("u", g.user["id"]), 60): abort(429)

def admin_only(f):
    @wraps(f)
    def w(*a, **k):
        if g.user["role"] != "admin": abort(403)
        return f(*a, **k)
    return w

@app.context_processor
def ctx():
    session.setdefault("csrf", secrets.token_hex(16))
    u = getattr(g, "user", None)
    n = q1("SELECT COUNT(*) c FROM alerts WHERE reviewed=0")["c"] if u else 0
    return dict(NAV=NAV, user=u, csrf=session["csrf"], open_alerts=n)

@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
def err(e):
    code = getattr(e, "code", 500)
    msg = {429: "Too many requests. Please wait a minute.", 413: "Upload too large (max 2 MB).", 403: "Administrator permission required.",
           404: "Page not found."}.get(code, getattr(e, "description", "Unexpected error."))
    return render_template("error.html", code=code, msg=msg), code

@app.after_request
def headers(r):
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"})
    return r

# ---------- auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = q1("SELECT * FROM users WHERE username=?", (request.form.get("username", "").strip(),))
        if u and check_password_hash(u["pw"], request.form.get("password", "")):
            session.clear(); session["uid"] = u["id"]; session["csrf"] = secrets.token_hex(16)
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "bad")
    return render_template("login.html")

@app.route("/logout")
def logout(): session.clear(); return redirect(url_for("login"))
@app.route("/healthz")
def healthz(): return "ok"

# ---------- core scan + alert pipeline ----------
def online(): return setting("online_checks") == "1"

def save_scan(r, source="user"):
    if setting("use_ai") == "1" and r["findings"]: r["ai"] = detector.ai_explain(r)
    c = ex("INSERT INTO scans(kind,input,score,level,verdict,findings,source,created,user_id) VALUES(?,?,?,?,?,?,?,?,?)",
           (r["kind"], r["input"][:2000], r["score"], r["level"], r["verdict"], json.dumps(r["findings"]), source, now(), session.get("uid")))
    r["scan_id"] = c.lastrowid
    if r["score"] >= int(setting("alert_threshold")):
        top = sorted(r["findings"], key=lambda x: -x["points"])[:3]
        reason = "; ".join(f"{x['rule']}" for x in top) or r["verdict"]
        ex("INSERT INTO alerts(scan_id,kind,score,level,reason,created) VALUES(?,?,?,?,?,?)",
           (r["scan_id"], r["kind"], r["score"], r["level"], f"[{source}] {r['kind']}: {reason}", now()))
        r["alerted"] = True
    return r

def read_upload():
    f = request.files.get("file")
    if not f or not f.filename: return None
    if os.path.splitext(f.filename.lower())[1] not in (".eml", ".txt"): abort(400, "Only .eml and .txt files are supported.")
    return f.read(1024*1024)   # read into memory only; never written to disk or executed

# ---------- pages ----------
@app.route("/")
def dashboard(): return render_template("dashboard.html", s=stats())

def stats():
    cnt = lambda w, a=(): q1(f"SELECT COUNT(*) c FROM scans WHERE source!='selftest' AND {w}", a)["c"]
    thr = int(setting("alert_threshold"))
    dist = {l: cnt("level=?", (l,)) for l in ("Low", "Medium", "High", "Critical")}
    t = q("SELECT * FROM selftests WHERE run_id=(SELECT run_id FROM selftests ORDER BY id DESC LIMIT 1)")
    return dict(emails=cnt("kind IN ('email','email_address')"), urls=cnt("kind='url'"),
        susp_emails=cnt("kind IN ('email','email_address') AND score>=?", (thr,)), susp_urls=cnt("kind='url' AND score>=?", (thr,)),
        critical=q1("SELECT COUNT(*) c FROM alerts WHERE level='Critical' AND reviewed=0")["c"], open_alerts=q1("SELECT COUNT(*) c FROM alerts WHERE reviewed=0")["c"],
        dist=dist, total=sum(dist.values()), st_pass=sum(x["passed"] for x in t), st_total=len(t),
        st_when=t[0]["created"] if t else None,
        recent=[dict(r) for r in q("SELECT created t,'scan' k,kind||' · '||level||' ('||score||')' d FROM scans WHERE source!='selftest' UNION ALL SELECT created,'alert',reason FROM alerts UNION ALL SELECT created,'simulation',event||' on '||token FROM sim_events ORDER BY t DESC LIMIT 12")],
        notes=[dict(r) for r in q("SELECT id,created,level,score,reason FROM alerts WHERE reviewed=0 ORDER BY id DESC LIMIT 5")])

@app.route("/api/live")
def api_live(): return jsonify(stats())

def run_tool(template, runner, key="text"):
    res = None
    if request.method == "POST":
        res = runner()
    return render_template(template, res=res)

@app.route("/email-check", methods=["GET", "POST"])
def email_check():
    def go():
        a = request.form.get("address", "")
        return save_scan(detector.check_email_address(a, online()))
    return run_tool("email_check.html", go)

@app.route("/email-analyze", methods=["GET", "POST"])
def email_analyze():
    def go():
        data = read_upload() or request.form.get("content", "").encode()[:200000]
        if not data.strip(): flash("Paste email content or choose a file.", "bad"); return None
        return save_scan(detector.analyze_email(data, online()))
    return run_tool("email_analyze.html", go)

@app.route("/url-scan", methods=["GET", "POST"])
def url_scan():
    def go():
        return save_scan(detector.analyze_url(request.form.get("url", ""), online(), trace=bool(request.form.get("trace"))))
    return run_tool("url_scan.html", go)

@app.route("/risk", methods=["GET", "POST"])
def risk():
    def go():
        t = request.form.get("text", "")[:200000]
        if not t.strip(): flash("Enter an email address, URL or email text.", "bad"); return None
        return save_scan(detector.risk_any(t, online()))
    return run_tool("risk.html", go)

# ---------- alerts ----------
@app.route("/alerts")
def alerts():
    st = request.args.get("status", "open")
    where = {"open": "reviewed=0", "reviewed": "reviewed=1", "all": "1=1"}.get(st, "1=1")
    return render_template("alerts.html", rows=q(f"SELECT * FROM alerts WHERE {where} ORDER BY id DESC LIMIT 300"), st=st)

@app.route("/alerts/<int:i>")
def alert_detail(i):
    a = q1("SELECT * FROM alerts WHERE id=?", (i,)) or abort(404)
    s = q1("SELECT * FROM scans WHERE id=?", (a["scan_id"],))
    return render_template("alert_detail.html", a=a, s=s, findings=json.loads(s["findings"]) if s else [])

@app.route("/alerts/<int:i>/review", methods=["POST"])
@admin_only
def alert_review(i):
    ex("UPDATE alerts SET reviewed=1, reviewed_by=?, reviewed_at=? WHERE id=?", (g.user["username"], now(), i))
    flash("Alert marked as reviewed. No external account was accessed or changed.", "ok")
    return redirect(request.referrer or url_for("alerts"))

# ---------- simulation ----------
SCENARIOS = {
 "storage": ("NimbusFiction Drive (fictional)", "Your storage is full: action required", "Dear customer, your NimbusFiction Drive storage is almost full. Your files will be deleted within 24 hours unless you act immediately. Verify your account here: {link}"),
 "parcel": ("ZipZapFictional Couriers (fictional)", "Parcel on hold: final notice", "Dear customer, your parcel could not be delivered. Confirm your delivery details right away or it will be returned: {link}"),
 "prize": ("Imaginaria Lottery (fictional)", "Congratulations, you have won a free gift!", "Congratulations! You have won a prize in the Imaginaria Lottery. Claim your free gift before it expires today: {link}")}
FLAGS = ["Urgent, time-pressured wording", "Generic greeting ('Dear customer')", "Unexpected request to click a link", "Link domain does not match a trusted sender", "Offer or threat designed to make you act before thinking"]

def training_email(link, sc):
    brand, subj, body = SCENARIOS[sc]
    return f"From: {brand.split(' (')[0]} Team <noreply@training.invalid>\nSubject: {subj}\n\n" + body.format(link=link) + "\n\n-- PhishTrap training exercise (educational, no real organisation involved)"

@app.route("/simulation", methods=["GET", "POST"])
def simulation():
    gen = None
    if request.method == "POST":
        sc = request.form.get("scenario");  sc in SCENARIOS or abort(400)
        tok = secrets.token_urlsafe(8)
        ex("INSERT INTO sim_links VALUES(?,?,?)", (tok, sc, now()))
        link = request.host_url + "sim/" + tok
        email = training_email(link, sc)
        # System self-detection: the generated content goes through the SAME engine as user input
        gen = dict(token=tok, link=link, email=email, scenario=SCENARIOS[sc][0],
                   email_res=save_scan(detector.analyze_email(email, False), "system"), url_res=save_scan(detector.analyze_url(link, False), "system"))
    rows = q("""SELECT l.token,l.scenario,l.created,
        SUM(e.event='click') clicks, SUM(e.event='proceed') proceeds, SUM(e.event='report') reports
        FROM sim_links l LEFT JOIN sim_events e ON e.token=l.token GROUP BY l.token ORDER BY l.created DESC LIMIT 50""")
    tot = q1("SELECT SUM(event='click') c, SUM(event='proceed') p, SUM(event='report') r, (SELECT COUNT(*) FROM sim_links) l FROM sim_events")
    return render_template("simulation.html", gen=gen, rows=rows, tot=tot, SC=SCENARIOS)

@app.route("/sim/<token>")
def sim_page(token):
    l = q1("SELECT * FROM sim_links WHERE token=?", (token,)) or abort(404)
    ex("INSERT INTO sim_events(token,event,created) VALUES(?,?,?)", (token, "click", now()))
    return render_template("sim_page.html", brand=SCENARIOS[l["scenario"]][0], token=token, flags=FLAGS)

@app.route("/sim/<token>/act", methods=["POST"])
def sim_act(token):
    q1("SELECT 1 FROM sim_links WHERE token=?", (token,)) or abort(404)
    ev = request.form.get("event")
    if ev in ("proceed", "report"):   # only these two fixed values are ever stored; no free text, no credentials
        ex("INSERT INTO sim_events(token,event,created) VALUES(?,?,?)", (token, ev, now()))
    return render_template("sim_done.html", ev=ev)

# ---------- self-test ----------
CASES = [
 ("Valid email format", "email_address", "student@gmail.com", {"Low"}, ""),
 ("Invalid email format", "email_address", "not-an-email@@", {"High", "Critical"}, ""),
 ("Disposable email domain", "email_address", "x@mailinator.com", {"Medium", "High", "Critical"}, ""),
 ("Suspicious lookalike domain", "email_address", "support@paypa1.com", {"Medium", "High", "Critical"}, ""),
 ("Harmless sample email", "email", "From: Alice <alice@example.com>\nSubject: Lunch tomorrow\n\nHi, shall we have lunch at noon tomorrow? See you at the canteen.", {"Low"}, ""),
 ("Phishing-style sample email", "email", "From: PayPal Support <help@paypa1-secure.xyz>\nSubject: URGENT: account suspended\n\nDear customer, your account has been suspended. Verify your account password immediately: http://paypa1-secure.xyz/login/verify", {"High", "Critical"}, ""),
 ("Normal URL", "url", "https://www.wikipedia.org/", {"Low"}, ""),
 ("Suspicious URL", "url", "http://secure-login.paypa1-verify.xyz/account/update?url=http://x.example", {"High", "Critical"}, ""),
 ("Brand in subdomain URL", "url", "http://paypal.account-check.example.top/signin", {"Medium", "High", "Critical"}, ""),
 ("Polite business-email-compromise text", "email", "From: Boss <boss@example.com>\nSubject: Quick favour\n\nHi, are you at your desk? I need you to handle something for me discreetly.", {"Medium", "High", "Critical"},
  "Known limitation: no keywords or links, so offline rules cannot flag it. Needs an AI/ML layer."),
]
def run_selftests():
    run, ts, out = secrets.token_hex(4), now(), []
    cases = list(CASES)
    sc = "storage"; link = request.host_url + "sim/selftest0"
    cases += [("System-generated training email", "email", training_email(link, sc), {"Medium", "High", "Critical"}, "Generated by the Simulation module"),
              ("System-generated training link", "url", link, {"Medium", "High", "Critical"}, "Generated by the Simulation module")]
    for name, kind, inp, exp, note in cases:
        r = detector.check_email_address(inp, False) if kind == "email_address" else detector.analyze_url(inp, False) if kind == "url" else detector.analyze_email(inp, False)
        ok = int(r["level"] in exp)
        ex("INSERT INTO selftests(run_id,name,kind,expected,actual,score,passed,note,created) VALUES(?,?,?,?,?,?,?,?,?)",
           (run, name, kind, "/".join(l for l in ("Low","Medium","High","Critical") if l in exp), r["level"], r["score"], ok, note, ts))
    return run

@app.route("/selftest", methods=["GET", "POST"])
def selftest():
    if request.method == "POST": run_selftests(); flash("Self-test completed.", "ok")
    rows = q("SELECT * FROM selftests WHERE run_id=(SELECT run_id FROM selftests ORDER BY id DESC LIMIT 1) ORDER BY id")
    return render_template("selftest.html", rows=rows)

@app.route("/live")
def live(): return render_template("live.html")

# ---------- history ----------
def history_rows(limit=500):
    w, a = ["1=1"], []
    for col, key in (("kind", "kind"), ("level", "level"), ("source", "source")):
        if request.args.get(key): w.append(f"{col}=?"); a.append(request.args[key])
    if request.args.get("q"): w.append("(input LIKE ? OR verdict LIKE ?)"); a += [f"%{request.args['q']}%"] * 2
    return q(f"SELECT id,created,kind,input,score,level,verdict,source FROM scans WHERE {' AND '.join(w)} ORDER BY id DESC LIMIT {int(limit)}", a)

@app.route("/history")
def history():
    sim = q("SELECT e.created,e.token,e.event FROM sim_events e ORDER BY e.id DESC LIMIT 30")
    return render_template("history.html", rows=history_rows(), sim=sim)

def csv_response(name, header, rows):
    b = io.StringIO(); w = csv.writer(b); w.writerow(header)
    for r in rows: w.writerow([("'" + str(c)) if isinstance(c, str) and c[:1] in "=+-@" else c for c in r])   # CSV-injection guard
    return Response(b.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})

@app.route("/history/export.csv")
def history_csv():
    return csv_response("phishtrap_history.csv", ["id","created_utc","kind","input","score","level","verdict","source"],
                        [tuple(r) for r in history_rows(5000)])

# ---------- reports ----------
DATASETS = {"scans": ("SELECT id,created,kind,input,score,level,verdict,source FROM scans ORDER BY id", ["id","created_utc","kind","input","score","level","verdict","source"]),
 "alerts": ("SELECT id,created,kind,score,level,reason,reviewed,reviewed_by,reviewed_at FROM alerts ORDER BY id", ["id","created_utc","kind","score","level","reason","reviewed","reviewed_by","reviewed_at"]),
 "simulation": ("SELECT id,created,token,event FROM sim_events ORDER BY id", ["id","created_utc","token","event"]),
 "selftests": ("SELECT id,created,run_id,name,expected,actual,score,passed,note FROM selftests ORDER BY id", ["id","created_utc","run_id","name","expected","actual","score","passed","note"])}

def _w(p, t):
    with open(p, "w", newline="", encoding="utf-8") as fh: fh.write(t)

def build_pdf(path):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer
    st, S = getSampleStyleSheet(), stats(); el = []
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    def tbl(data, widths=None):
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#0b2447")), ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("GRID", (0,0), (-1,-1), .3, colors.grey), ("FONTSIZE", (0,0), (-1,-1), 8), ("VALIGN", (0,0), (-1,-1), "TOP")]))
        return t
    el += [Paragraph("PhishTrap AI - Security Report", st["Title"]), Paragraph(f"Generated {now()} UTC", st["Normal"]), Spacer(1, 12), Paragraph("Summary", st["Heading2"])]
    el.append(tbl([["Metric","Value"],["Emails scanned",S["emails"]],["URLs scanned",S["urls"]],["Suspicious emails",S["susp_emails"]],["Suspicious URLs",S["susp_urls"]],
        ["Open alerts",S["open_alerts"]],["Open critical alerts",S["critical"]],["Self-test (latest)",f"{S['st_pass']}/{S['st_total']} passed"]] + [[f"Risk: {k}", v] for k, v in S["dist"].items()], [250, 150]))
    el += [Spacer(1, 12), Paragraph("Recent alerts", st["Heading2"])]
    al = q("SELECT created,level,score,reason,reviewed FROM alerts ORDER BY id DESC LIMIT 25")
    el.append(tbl([["Time (UTC)","Level","Score","Reason","Reviewed"]] + [[r["created"], r["level"], r["score"], Paragraph(esc(r["reason"][:140]), st["BodyText"]), "yes" if r["reviewed"] else "no"] for r in al], [95,50,40,250,50]))
    el += [Spacer(1, 12), Paragraph("Recent scans", st["Heading2"])]
    sc = q("SELECT created,kind,input,score,level,source FROM scans WHERE source!='selftest' ORDER BY id DESC LIMIT 30")
    el.append(tbl([["Time (UTC)","Kind","Input","Score","Level","Source"]] + [[r["created"], r["kind"], Paragraph(esc(r["input"][:80]), st["BodyText"]), r["score"], r["level"], r["source"]] for r in sc], [95,60,190,40,50,50]))
    el += [Spacer(1, 12), Paragraph("Note: scores come from rule-based checks (and optional online checks, labelled in the app). They indicate risk, not proof.", st["Italic"])]
    SimpleDocTemplate(path, pagesize=A4, leftMargin=30, rightMargin=30, topMargin=30, bottomMargin=30).build(el)

@app.route("/reports", methods=["GET", "POST"])
def reports():
    if request.method == "POST":
        kind = request.form.get("type", "pdf"); stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
        try:
            if kind == "pdf":
                fn = f"phishtrap_report_{stamp}.pdf"; build_pdf(os.path.join(REPORTS, fn)); title = "Security summary report"
            elif kind in DATASETS:
                fn = f"phishtrap_{kind}_{stamp}.csv"; sql, hdr = DATASETS[kind]
                r = csv_response(fn, hdr, [tuple(x) for x in q(sql)]); _w(os.path.join(REPORTS, fn), r.get_data(as_text=True)); title = f"{kind} export"
            else: abort(400)
            ex("INSERT INTO reports(title,fmt,filename,created,created_by) VALUES(?,?,?,?,?)", (title, fn.rsplit(".", 1)[1], fn, now(), g.user["username"]))
            flash(f"Report created: {fn}", "ok")
        except ImportError:
            flash("PDF export needs the 'reportlab' package: run  pip install -r requirements.txt", "bad")
        return redirect(url_for("reports"))
    return render_template("reports.html", rows=q("SELECT * FROM reports ORDER BY id DESC LIMIT 50"), kinds=list(DATASETS))

@app.route("/reports/<int:i>/download")
def report_dl(i):
    r = q1("SELECT * FROM reports WHERE id=?", (i,)) or abort(404)
    return send_file(os.path.join(REPORTS, os.path.basename(r["filename"])), as_attachment=True)

# ---------- settings ----------
@app.route("/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        act = request.form.get("action")
        if act == "save":
            if g.user["role"] != "admin": abort(403)
            try: thr = max(1, min(100, int(request.form.get("alert_threshold", 40))))
            except ValueError: thr = 40
            for k, v in (("alert_threshold", str(thr)), ("online_checks", "1" if request.form.get("online_checks") else "0"), ("use_ai", "1" if request.form.get("use_ai") else "0")):
                ex("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
            flash("Settings saved.", "ok")
        elif act == "password":
            p = request.form.get("new", "")
            if not check_password_hash(g.user["pw"], request.form.get("old", "")): flash("Current password is wrong.", "bad")
            elif len(p) < 8: flash("New password must be at least 8 characters.", "bad")
            else: ex("UPDATE users SET pw=? WHERE id=?", (generate_password_hash(p), g.user["id"])); flash("Password changed.", "ok")
        elif act == "adduser":
            if g.user["role"] != "admin": abort(403)
            n, p, role = request.form.get("username", "").strip(), request.form.get("password", ""), request.form.get("role", "viewer")
            if not n.isalnum() or len(n) > 32 or len(p) < 8 or role not in ("admin", "viewer"): flash("Username must be alphanumeric; password at least 8 characters.", "bad")
            elif q1("SELECT 1 FROM users WHERE username=?", (n,)): flash("User already exists.", "bad")
            else: ex("INSERT INTO users(username,pw,role,created) VALUES(?,?,?,?)", (n, generate_password_hash(p), role, now())); flash(f"User {n} created.", "ok")
        return redirect(url_for("settings"))
    cfg = {k: setting(k) for k in DEFAULTS}
    import os as _o
    ext = {"Google Safe Browsing (GSB_API_KEY)": bool(_o.environ.get("GSB_API_KEY")), "AI explanations (ANTHROPIC_API_KEY)": bool(_o.environ.get("ANTHROPIC_API_KEY"))}
    return render_template("settings.html", cfg=cfg, ext=ext, users=q("SELECT username,role,created FROM users"))

if __name__ == "__main__":
    init_db()
    lan = os.environ.get("PHISHTRAP_LAN") == "1"
    host, port = ("0.0.0.0" if lan else "127.0.0.1"), int(os.environ.get("PORT", 5000))
    print(f"\n  PhishTrap AI running at http://127.0.0.1:{port}" + ("   (LAN mode: reachable on your Wi-Fi)" if lan else "   (local only)"))
    app.run(host=host, port=port, debug=False)
