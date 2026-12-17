"""
PhishTrap AI - SINGLE FILE VERSION (sab kuch is ek file mein)

VS Code mein chalane ka tareeqa:
  1. Terminal kholain (Ctrl + `)  aur yeh chalain:   pip install flask reportlab dnspython
  2. Phir chalain:                                      python phishtrap_single.py
  3. Browser mein kholain:                              http://127.0.0.1:5000
  4. Pehli baar console mein admin ka password likha aata hai (user: admin).
Optional environment variables: GSB_API_KEY, ANTHROPIC_API_KEY, PHISHTRAP_LAN=1, PORT
"""

# ================= PART 1: DETECTION ENGINE =================
"""PhishTrap detection engine.

Offline rule-based checks always run. Online checks (DNS, MX, redirect trace,
Google Safe Browsing, optional AI explanation) run only when enabled/configured
and are labelled "online" in every result. Nothing here ever invents
threat-intelligence verdicts: if a feed is not configured, the result says so.
"""
import re, os, json, socket, ipaddress, http.client, urllib.request, urllib.parse
import concurrent.futures as cf
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

DISPOSABLE = {"mailinator.com","10minutemail.com","guerrillamail.com","guerrillamail.net","tempmail.com","temp-mail.org",
    "throwawaymail.com","yopmail.com","trashmail.com","getnada.com","sharklasers.com","maildrop.cc","dispostable.com",
    "fakeinbox.com","mintemail.com","mohmal.com","tempail.com","emailondeck.com","mailnesia.com","burnermail.io"}
POPULAR = ["google.com","gmail.com","microsoft.com","outlook.com","live.com","paypal.com","apple.com","icloud.com","amazon.com",
    "facebook.com","netflix.com","linkedin.com","instagram.com","yahoo.com","dropbox.com","github.com","whatsapp.com",
    "twitter.com","adobe.com","ebay.com","spotify.com","zoom.us"]
BRANDS = sorted({p.split(".")[0] for p in POPULAR} | {"docusign","wellsfargo","chase","hsbc","fedex","dhl","ups"})
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","shorturl.at","tiny.cc"}
SUSP_TLDS = {"zip","xyz","top","tk","ml","ga","cf","gq","click","loan","work","support","country","icu","rest","monster","buzz"}
URL_WORDS = ["login","signin","verify","secure","account","update","confirm","password","banking","wallet","billing","suspend","unlock","free","gift","prize","claim"]
URGENCY = ["urgent","immediately","act now","within 24 hours","within 48 hours","final notice","last warning","expires today","right away","asap","limited time","action required"]
CRED = ["password","one-time code","otp","verification code","pin number","social security","ssn","credit card","card number","cvv","login details","confirm your identity","verify your account","re-enter"]
OFFER = ["you have won","you won","lottery","prize","free gift","claim your","inheritance","congratulations","double your","guaranteed return","cash reward","gift card","bitcoin"]
THREAT = ["account suspended","account will be","has been locked","has been suspended","terminated","legal action","unauthorized","unusual activity","security alert","will be closed","deactivated"]
RISKY_EXT = (".exe",".scr",".js",".vbs",".bat",".cmd",".jar",".iso",".lnk",".docm",".xlsm",".html",".htm")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$")

def level_for(score):
    return "Low" if score < 25 else "Medium" if score < 50 else "High" if score < 75 else "Critical"

def F(rule, points, text, source="offline"):
    return {"rule": rule, "points": points, "text": text, "source": source}

def result(kind, inp, findings, verdict=None, notes=None, extra=None):
    score = min(100, sum(f["points"] for f in findings))
    r = {"kind": kind, "input": inp, "score": score, "level": level_for(score), "findings": findings,
         "verdict": verdict or f"{level_for(score)} risk", "notes": notes or [], "ai": None}
    if extra: r.update(extra)
    return r

# ---------- domain helpers ----------
def reg_domain(host):
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2: return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in ("co","com","org","gov","ac","net","edu"): return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def _variants(label):
    base = label.translate(str.maketrans({"0":"o","3":"e","5":"s","$":"s","@":"a"})).replace("rn","m").replace("vv","w")
    return {base.replace("1","l"), base.replace("1","i")}

def _ed1(a, b):
    if abs(len(a)-len(b)) > 1: return False
    if a == b: return True
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0]+1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(s) and s[i] == l[i]: i += 1
    return s[i:] == l[i+1:]

def lookalike(domain):
    d = reg_domain(domain)
    if d in POPULAR: return None
    label = d.split(".")[0]
    for p in POPULAR:
        pl = p.split(".")[0]
        if label == pl: return (p, "same brand name on a different domain ending", 20)
        if len(pl) >= 5 and any(v == pl for v in _variants(label)) and label != pl:
            return (p, "character substitution (e.g. 1 for l, 0 for o)", 45)
        if len(pl) >= 5 and _ed1(label, pl):
            return (p, "one-character typo / transposition", 35)
    return None

_net = {"ok": None}
def _with_timeout(fn, *a, t=4):
    with cf.ThreadPoolExecutor(1) as ex:
        try: return ex.submit(fn, *a).result(timeout=t)
        except Exception: return "ERR"

def network_ok():
    if _net["ok"] is None:
        _net["ok"] = _with_timeout(socket.getaddrinfo, "example.com", 80) != "ERR"
    return _net["ok"]

def dns_resolves(domain):
    """True / False / None (None = could not verify, e.g. no internet)."""
    if not network_ok(): return None
    try:
        return _with_timeout(socket.getaddrinfo, domain, 80) != "ERR" or (False if _with_timeout(socket.gethostbyname, domain) == "ERR" else True)
    except Exception:
        return None

def has_mx(domain):
    try:
        import dns.resolver
    except ImportError:
        return None
    try:
        return len(dns.resolver.resolve(domain, "MX", lifetime=4)) > 0
    except Exception as e:
        return False if e.__class__.__name__ in ("NXDOMAIN","NoAnswer") else None

# ---------- Email address checker ----------
def check_email_address(addr, online=True):
    addr = (addr or "").strip()
    notes = ["A valid format does NOT prove the mailbox exists or who owns it. Only the receiving mail server can confirm a mailbox, and this tool never contacts it.",
             "Offline checks: format, disposable list, lookalike domains. Online checks: DNS existence and MX records (need internet)."]
    m = EMAIL_RE.match(addr) if len(addr) <= 254 else None
    if not m:
        return result("email_address", addr, [F("Invalid format", 85, "The address does not follow standard email syntax (local@domain.tld).")], "Invalid", notes)
    domain = m.group(1).lower(); f = []
    if domain in DISPOSABLE: f.append(F("Disposable email domain", 35, f"{domain} is a known throw-away mailbox provider, often used to hide identity."))
    la = lookalike(domain)
    if la: f.append(F("Lookalike domain", la[2], f"{domain} resembles {la[0]}: {la[1]}."))
    if domain.startswith("xn--") or ".xn--" in domain: f.append(F("Punycode domain", 25, "Internationalised (xn--) domains can hide lookalike characters."))
    tld = domain.rsplit(".", 1)[-1]
    if tld in SUSP_TLDS: f.append(F("Suspicious TLD", 15, f".{tld} is frequently abused in spam and phishing campaigns."))
    dns_state = None
    if online:
        dns_state = dns_resolves(domain)
        if dns_state is False:
            f.append(F("Domain does not exist", 80, f"DNS lookup found no records for {domain}.", "online"))
        elif dns_state is None:
            notes.append("Could not verify the domain online (no internet or DNS timeout).")
        else:
            mx = has_mx(domain)
            if mx is False: f.append(F("No MX records", 20, f"{domain} resolves but publishes no mail servers (MX).", "online"))
            elif mx is None: notes.append("MX check skipped (dnspython missing or lookup inconclusive).")
    else:
        notes.append("Online checks disabled in Settings.")
    notes.append("Domain reputation: no reputation feed is queried for addresses. Only the local disposable/lookalike lists were used.")
    r = result("email_address", addr, f, None, notes)
    if any(x["rule"] == "Domain does not exist" for x in f): r["verdict"] = "Invalid"
    elif r["score"] >= 25: r["verdict"] = "Suspicious"
    elif dns_state is None: r["verdict"] = "Unable to verify"
    else: r["verdict"] = "Valid format"
    return r

# ---------- URL scanner ----------
def _public_ip(host):
    try:
        return all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(host, None))
    except Exception:
        return False

def trace_redirects(url, max_hops=4):
    """HEAD requests only, never downloads bodies, never follows into private addresses."""
    chain, cur = [url], url
    for _ in range(max_hops):
        u = urllib.parse.urlsplit(cur)
        if u.scheme not in ("http","https") or not u.hostname or not _public_ip(u.hostname): break
        try:
            C = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            c = C(u.hostname, u.port, timeout=4)
            c.request("HEAD", (u.path or "/") + (("?"+u.query) if u.query else ""), headers={"User-Agent": "PhishTrap-Scanner/1.0"})
            resp = c.getresponse(); loc = resp.getheader("Location"); c.close()
        except Exception:
            break
        if resp.status in (301,302,303,307,308) and loc:
            cur = urllib.parse.urljoin(cur, loc); chain.append(cur)
        else: break
    return chain

def safe_browsing(url):
    key = os.environ.get("GSB_API_KEY")
    if not key: return None
    body = {"client": {"clientId": "phishtrap", "clientVersion": "1.0"}, "threatInfo": {"threatTypes": ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        req = urllib.request.Request("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + key, json.dumps(body).encode(), {"Content-Type": "application/json"})
        data = json.load(urllib.request.urlopen(req, timeout=6))
        return [m["threatType"] for m in data.get("matches", [])]
    except Exception:
        return "ERR"

def analyze_url(url, online=True, trace=False):
    raw = (url or "").strip()
    notes = ["The page was never opened or downloaded. Analysis uses the URL text only."]
    if not raw or len(raw) > 2048 or re.search(r"\s", raw):
        return result("url", raw[:200], [F("Invalid URL", 70, "Empty, too long or contains spaces.")], "Invalid URL", notes)
    u = urllib.parse.urlsplit(raw if "://" in raw else "http://" + raw)
    host = (u.hostname or "").lower(); f = []
    if u.scheme not in ("http","https") or not host:
        return result("url", raw, [F("Unsupported scheme", 50, f"Scheme '{u.scheme}' is not a normal web link.")], "Suspicious", notes)
    if "://" not in raw: notes.append("No scheme given; http:// assumed.")
    if u.scheme == "http": f.append(F("No HTTPS", 15, "Traffic is unencrypted; real login pages use HTTPS."))
    is_ip = False
    try: ipaddress.ip_address(host); is_ip = True
    except ValueError: pass
    if is_ip: f.append(F("IP address host", 30, "Legitimate services rarely use raw IP addresses in links."))
    elif host == "localhost" or host.endswith(".local"): f.append(F("Local/private host", 10, "Points to a local address, not a public website."))
    if "@" in (u.netloc or ""): f.append(F("'@' in URL", 25, "Text before '@' is ignored by browsers, hiding the real destination."))
    if "xn--" in host: f.append(F("Punycode host", 25, "May display lookalike Unicode characters."))
    if host in SHORTENERS: f.append(F("URL shortener", 20, "The real destination is hidden. Not expanded unless redirect tracing is requested."))
    if not is_ip:
        labels = host.split(".")
        if len(labels) > 4: f.append(F("Many subdomains", 15, f"{len(labels)-2} subdomain levels can disguise the real domain."))
        if host.count("-") >= 3: f.append(F("Many hyphens", 10, "Long hyphenated hosts are typical of throw-away phishing domains."))
        if labels[-1] in SUSP_TLDS: f.append(F("Suspicious TLD", 15, f".{labels[-1]} is heavily abused."))
        la = lookalike(host)
        if la: f.append(F("Lookalike domain", la[2], f"{reg_domain(host)} resembles {la[0]}: {la[1]}."))
        rd = reg_domain(host)
        for b in BRANDS:
            if b in host.replace("-", "").split(rd)[0] and b not in rd.split(".")[0] and rd not in POPULAR:
                f.append(F("Brand in subdomain", 30, f"'{b}' appears in the subdomain but the real domain is {rd}.")); break
    kw = [w for w in URL_WORDS if w in (host + u.path).lower()]
    if kw: f.append(F("Sensitive keywords", min(24, 8*len(kw)), "Contains: " + ", ".join(kw) + "."))
    if len(raw) > 100: f.append(F("Very long URL", 10, f"{len(raw)} characters; long URLs can hide the destination."))
    if len(re.findall(r"%[0-9a-fA-F]{2}", raw)) >= 5: f.append(F("Heavy URL encoding", 10, "Many %xx sequences can hide malicious text."))
    if u.port and u.port not in (80, 443): f.append(F("Unusual port", 10, f"Port {u.port} is non-standard for websites."))
    if re.search(r"[?&](url|redirect|redir|next|goto|dest|return)=https?", raw, re.I): f.append(F("Redirect parameter", 15, "Query string forwards the visitor to another site."))
    if online:
        if trace:
            ch = trace_redirects(u.geturl())
            if len(ch) > 1:
                notes.append("Redirect chain (HEAD only): " + " → ".join(ch))
                f.append(F("Redirects", 10, f"{len(ch)-1} redirect(s) observed.", "online"))
                if reg_domain(urllib.parse.urlsplit(ch[-1]).hostname or "") != reg_domain(host):
                    f.append(F("Redirects to another domain", 15, "Final destination is on a different domain.", "online"))
            else: notes.append("Redirect trace: no redirects observed (or host unreachable / not public).")
        gsb = safe_browsing(u.geturl())
        if gsb is None: notes.append("Threat intelligence: Google Safe Browsing not configured (set GSB_API_KEY). No reputation feed was checked.")
        elif gsb == "ERR": notes.append("Google Safe Browsing lookup failed. No threat-intel result available.")
        elif gsb: f.append(F("Listed by Google Safe Browsing", 60, "Flagged as: " + ", ".join(gsb), "online"))
        else: notes.append("Google Safe Browsing: no match found (absence of a match is not proof of safety).")
    return result("url", raw, f, None, notes, {"host": host})

# ---------- Email analyzer ----------
class _Links(HTMLParser):
    def __init__(s): super().__init__(); s.links, s._h, s._t, s.text = [], None, [], []
    def handle_starttag(s, tag, a):
        if tag == "a": s._h, s._t = dict(a).get("href"), []
    def handle_data(s, d):
        s.text.append(d)
        if s._h is not None: s._t.append(d)
    def handle_endtag(s, tag):
        if tag == "a" and s._h is not None: s.links.append((s._h, "".join(s._t).strip())); s._h = None

def parse_email(data):
    if isinstance(data, str): data = data.encode("utf-8", "replace")
    p = {"from": "", "reply_to": "", "subject": "", "body": "", "links": [], "attachments": []}
    if re.search(rb"^(from|subject|to|date|received|return-path|mime-version):", data[:3000], re.I | re.M):
        msg = BytesParser(policy=policy.default).parsebytes(data)
        p["from"], p["reply_to"], p["subject"] = str(msg.get("From", "")), str(msg.get("Reply-To", "")), str(msg.get("Subject", ""))
        texts = []
        for part in msg.walk():
            ct, fn = part.get_content_type(), part.get_filename()
            if fn: p["attachments"].append(fn); continue
            try:
                if ct == "text/plain": texts.append(part.get_content())
                elif ct == "text/html":
                    lp = _Links(); lp.feed(part.get_content()); p["links"] += lp.links; texts.append(" ".join(lp.text))
            except Exception: pass
        p["body"] = "\n".join(texts)
    else:
        p["body"] = data.decode("utf-8", "replace")
    seen = {h for h, _ in p["links"]}
    p["links"] += [(u.rstrip(".,;"), "") for u in URL_RE.findall(p["body"]) if u.rstrip(".,;") not in seen]
    return p

def analyze_email(data, online=True):
    p = parse_email(data); f = []; notes = []
    name, addr = parseaddr(p["from"]); text = (p["subject"] + "\n" + p["body"]).lower()
    sdom = addr.split("@")[-1].lower() if "@" in addr else ""
    def hits(words): return [w for w in words if w in text]
    h = hits(URGENCY)
    if h: f.append(F("Urgency language", min(24, 8*len(h)), "Pressure phrases: " + ", ".join(h[:5]) + "."))
    h = hits(CRED)
    if h: f.append(F("Requests credentials/sensitive data", 15 + min(10, 5*(len(h)-1)), "Asks for: " + ", ".join(h[:5]) + ". Legitimate services never ask for this by email."))
    h = hits(OFFER)
    if h: f.append(F("Fake offer / prize", min(25, 12*len(h)), "Too-good-to-be-true phrases: " + ", ".join(h[:4]) + "."))
    h = hits(THREAT)
    if h: f.append(F("Threat of account action", min(20, 10*len(h)), "Fear tactics: " + ", ".join(h[:4]) + "."))
    if re.search(r"\bdear (customer|user|client|member|sir|madam)\b", text): f.append(F("Generic greeting", 5, "Genuine providers usually address you by name."))
    if sdom:
        if sdom in DISPOSABLE: f.append(F("Disposable sender", 20, f"Sender domain {sdom} is a throw-away provider."))
        la = lookalike(sdom)
        if la: f.append(F("Lookalike sender domain", la[2] + 5, f"{sdom} resembles {la[0]}: {la[1]}."))
        dn = name.lower()
        for b in BRANDS:
            if b in dn and b not in reg_domain(sdom).split(".")[0]:
                f.append(F("Brand impersonation", 30, f"Display name mentions '{b}' but the sender domain is {sdom}.")); break
        _, rt = parseaddr(p["reply_to"])
        if rt and "@" in rt and reg_domain(rt.split("@")[-1]) != reg_domain(sdom):
            f.append(F("Reply-To mismatch", 15, f"Replies go to {rt.split('@')[-1]}, not {sdom}."))
    elif p["from"] == "": notes.append("No sender header found: sender checks skipped (paste full headers or upload .eml for more checks).")
    bad = [a for a in p["attachments"] if a.lower().endswith(RISKY_EXT)]
    if bad: f.append(F("Risky attachment", 20, "Executable/script/macro attachment: " + ", ".join(bad)))
    mism = 0; worst = 0; link_rows = []
    for href, anchor in p["links"][:15]:
        if not href.lower().startswith(("http://", "https://")): continue
        r = analyze_url(href, online=False)
        row = {"url": href, "anchor": anchor, "score": r["score"], "level": r["level"], "issues": [x["rule"] for x in r["findings"]]}
        m = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)", anchor.lower())
        if m and anchor and reg_domain(m.group(1)) != reg_domain(urllib.parse.urlsplit(href).hostname or ""):
            mism += 1; row["issues"].append("anchor/destination mismatch")
        link_rows.append(row); worst = max(worst, r["score"])
    if mism: f.append(F("Link text ≠ destination", min(40, 25*mism), f"{mism} link(s) display one domain but go to another."))
    if worst >= 25:
        bad = max(link_rows, key=lambda x: x["score"])
        f.append(F("Suspicious link(s)", round(worst*0.5), f"Worst link scored {bad['score']}/100: {bad['url'][:80]} ({', '.join(bad['issues'][:4])})."))
    if online and network_ok() is False: notes.append("Offline: link reputation feeds were not consulted.")
    r = result("email", (p["subject"] or p["body"][:80]).strip()[:200], f, None, notes)
    r["parsed"] = {"from": p["from"], "reply_to": p["reply_to"], "subject": p["subject"], "body_preview": p["body"][:400], "attachments": p["attachments"], "links": link_rows}
    r["verdict"] = {"Low":"Likely safe","Medium":"Be cautious","High":"Likely phishing","Critical":"Phishing, do not interact"}[r["level"]]
    return r

# ---------- unified entry + AI explanation ----------
def risk_any(text, online=True):
    t = (text or "").strip()
    if EMAIL_RE.match(t): return check_email_address(t, online)
    if re.match(r"^(https?://)?[^\s@/]+\.[a-z]{2,}(/\S*)?$", t, re.I) or re.match(r"^https?://\S+$", t, re.I): return analyze_url(t, online)
    return analyze_email(t, online)

def ai_explain(r):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key: return None
    facts = "\n".join(f"- {x['rule']} (+{x['points']}, {x['source']}): {x['text']}" for x in r["findings"]) or "- none"
    prompt = ("You are a security analyst. Explain in 3-4 plain sentences why this item received its risk score and what the user should do. "
              "Use ONLY the findings listed. Do not invent threat intelligence, reputations or facts.\n"
              f"Type: {r['kind']}\nScore: {r['score']}/100 ({r['level']})\nFindings:\n{facts}")
    try:
        body = {"model": os.environ.get("PHISHTRAP_AI_MODEL", "claude-sonnet-4-6"), "max_tokens": 300, "messages": [{"role": "user", "content": prompt}]}
        req = urllib.request.Request("https://api.anthropic.com/v1/messages", json.dumps(body).encode(),
              {"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"})
        d = json.load(urllib.request.urlopen(req, timeout=15))
        return "".join(b.get("text", "") for b in d.get("content", []))
    except Exception:
        return None


# ================= PART 2: PAGES (HTML templates) + STYLE =================
TEMPLATES = {
'_m.html': r'''{% macro result(r) %}
<div class="card result lvl-{{ r.level|lower }}"><div class="gauge"><div class="num">{{ r.score }}</div><div class="lbl">{{ r.level }}</div></div>
<div class="rbody"><h3>{{ r.verdict }}{% if r.alerted %} <span class="tag online">alert created</span>{% endif %}</h3>
<div class="bar"><i style="width:{{ r.score }}%"></i></div>
{% if r.findings %}<ul class="findings">{% for f in r.findings %}<li><span class="pts">+{{ f.points }}</span><div><b>{{ f.rule }}</b> <span class="tag {{ f.source }}">{{ f.source }}</span><br>{{ f.text }}</div></li>{% endfor %}</ul>
{% else %}<p>No suspicious indicators found by the enabled checks.</p>{% endif %}
{% for n in r.notes %}<p class="note">ℹ️ {{ n }}</p>{% endfor %}
{% if r.ai %}<div class="ai"><b>🧠 AI explanation</b><p>{{ r.ai }}</p></div>{% endif %}</div></div>
{% endmacro %}
{% macro csrf_field() %}<input type="hidden" name="csrf" value="{{ csrf }}">{% endmacro %}
{% macro stat(label, val, cls='') %}<div class="card stat {{cls}}"><div class="v">{{ val }}</div><div class="l">{{ label }}</div></div>{% endmacro %}
{% macro dist(d, total) %}<div class="card"><h3>Risk distribution</h3>{% for k,v in d.items() %}<div class="drow"><span>{{k}}</span><div class="bar lvl-{{k|lower}}"><i style="width:{{ (v*100/total) if total else 0 }}%"></i></div><b>{{v}}</b></div>{% endfor %}</div>{% endmacro %}
''',
'alert_detail.html': r'''{% extends "base.html" %}{% from "_m.html" import csrf_field with context %}{% block title %}Alert #{{a.id}}{% endblock %}{% block body %}
<div class="card lvl-{{a.level|lower}}"><h3>{{a.level}} · score {{a.score}}</h3><p>{{a.reason}}</p><p class="muted">Created {{a.created}} UTC · {{ 'Reviewed by '~a.reviewed_by~' at '~a.reviewed_at if a.reviewed else 'Open' }}</p>
{% if s %}<h3>Scanned content</h3><pre>{{ s.input }}</pre><h3>Why it was flagged</h3><ul class="findings">{% for f in findings %}<li><span class="pts">+{{f.points}}</span><div><b>{{f.rule}}</b> <span class="tag {{f.source}}">{{f.source}}</span><br>{{f.text}}</div></li>{% endfor %}</ul>{% endif %}
<h3>Recommended actions</h3><ul><li>Do not click links, open attachments or reply.</li><li>Do not enter passwords or codes. Go to the real service by typing its address yourself.</li><li>Report the message to your IT/security team or mail provider.</li><li>If you already interacted, change that account's password and enable multi-factor authentication.</li></ul>
{% if not a.reviewed and user.role=='admin' %}<form method="post" action="{{ url_for('alert_review', i=a.id) }}">{{ csrf_field() }}<button class="btn">Mark as reviewed</button></form>{% endif %}<p class="muted small">PhishTrap never accesses or changes external accounts.</p></div>{% endblock %}
''',
'alerts.html': r'''{% extends "base.html" %}{% from "_m.html" import csrf_field with context %}{% block title %}Alert Center{% endblock %}{% block body %}
<div class="tabs">{% for k in ['open','reviewed','all'] %}<a class="{{ 'on' if st==k }}" href="?status={{k}}">{{k|capitalize}}</a>{% endfor %}</div>
<div class="card scroll"><table><tr><th>Time (UTC)</th><th>Level</th><th>Score</th><th>Reason</th><th>Status</th><th></th></tr>
{% for a in rows %}<tr><td>{{a.created}}</td><td><span class="tag lv-{{a.level|lower}}">{{a.level}}</span></td><td>{{a.score}}</td><td class="wrap"><a href="{{ url_for('alert_detail', i=a.id) }}">{{a.reason}}</a></td><td>{{ 'Reviewed by '~a.reviewed_by if a.reviewed else 'Open' }}</td>
<td>{% if not a.reviewed and user.role=='admin' %}<form method="post" action="{{ url_for('alert_review', i=a.id) }}">{{ csrf_field() }}<button class="btn sm">Mark reviewed</button></form>{% endif %}</td></tr>
{% else %}<tr><td colspan="6" class="muted">No alerts.</td></tr>{% endfor %}</table></div>{% endblock %}
''',
'base.html': r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{% block title %}{% endblock %} · PhishTrap AI</title><link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"></head>
<body><div class="shell">
<aside class="side" id="side"><div class="brand">🛡️ PhishTrap <b>AI</b></div>
<nav>{% for ep,label,icon in NAV %}<a href="{{ url_for(ep) }}" class="{{ 'on' if request.endpoint==ep }}">{{icon}} {{label}}{% if ep=='alerts' and open_alerts %}<span class="badge">{{open_alerts}}</span>{% endif %}</a>{% endfor %}</nav>
<div class="who">{{ user.username }} · {{ user.role }}<br><a href="{{ url_for('logout') }}">Sign out</a></div></aside>
<main><header class="top"><button class="burger" onclick="document.getElementById('side').classList.toggle('open')">☰</button><h1>{% block title2 %}{{ self.title() }}{% endblock %}</h1></header>
{% for c,t in get_flashed_messages(with_categories=true) %}<div class="flash {{c}}">{{t}}</div>{% endfor %}
{% block body %}{% endblock %}</main></div>{% block scripts %}{% endblock %}</body></html>
''',
'dashboard.html': r'''{% extends "base.html" %}{% from "_m.html" import stat, dist with context %}{% block title %}Security Dashboard{% endblock %}{% block body %}
<div class="grid4">{{ stat('Emails scanned', s.emails) }}{{ stat('URLs scanned', s.urls) }}{{ stat('Suspicious emails', s.susp_emails, 'warn') }}{{ stat('Suspicious URLs', s.susp_urls, 'warn') }}</div>
<div class="grid4">{{ stat('Open alerts', s.open_alerts) }}{{ stat('Open critical alerts', s.critical, 'crit') }}{{ stat('Self-test passed', (s.st_pass ~ '/' ~ s.st_total) if s.st_total else 'not run') }}<div class="card stat"><a class="btn" href="{{ url_for('selftest') }}">Run self-test</a></div></div>
<div class="grid2">{{ dist(s.dist, s.total) }}
<div class="card"><h3>Latest notifications</h3>{% for n in s.notes %}<a class="note-item lvl-{{n.level|lower}}" href="{{ url_for('alert_detail', i=n.id) }}"><b>{{n.level}} · {{n.score}}</b> {{n.reason}}<br><small>{{n.created}} UTC</small></a>{% else %}<p class="muted">No open alerts. 🎉</p>{% endfor %}</div></div>
<div class="card"><h3>Recent activity</h3><table>{% for r in s.recent %}<tr><td class="muted">{{r.t}}</td><td><span class="tag">{{r.k}}</span></td><td>{{r.d}}</td></tr>{% else %}<tr><td class="muted">Nothing yet. Try a scan.</td></tr>{% endfor %}</table></div>
{% endblock %}
''',
'email_analyze.html': r'''{% extends "base.html" %}{% from "_m.html" import result, csrf_field with context %}{% block title %}Full Email Analyzer{% endblock %}{% block body %}
<form method="post" enctype="multipart/form-data" class="card">{{ csrf_field() }}<label>Paste email (headers + body, or just the body)<textarea name="content" rows="9" placeholder="From: ...&#10;Subject: ...&#10;&#10;Body..."></textarea></label>
<label>…or upload a .eml / .txt file (max 1 MB, analysed in memory, never opened or stored)<input type="file" name="file" accept=".eml,.txt"></label><button class="btn">Analyze email</button></form>
{% if res %}{{ result(res) }}{% set p=res.parsed %}<div class="card"><h3>Extracted details</h3><table><tr><td>From</td><td>{{p.from or '—'}}</td></tr><tr><td>Reply-To</td><td>{{p.reply_to or '—'}}</td></tr><tr><td>Subject</td><td>{{p.subject or '—'}}</td></tr><tr><td>Attachments</td><td>{{ p.attachments|join(', ') or '—' }}</td></tr></table>
{% if p.links %}<h3>Links found</h3><div class="scroll"><table><tr><th>URL</th><th>Shown as</th><th>Score</th><th>Issues</th></tr>{% for l in p.links %}<tr><td class="wrap">{{l.url}}</td><td>{{l.anchor or '—'}}</td><td><span class="tag lv-{{l.level|lower}}">{{l.score}}</span></td><td>{{ l.issues|join(', ') or '—' }}</td></tr>{% endfor %}</table></div>{% endif %}</div>{% endif %}{% endblock %}
''',
'email_check.html': r'''{% extends "base.html" %}{% from "_m.html" import result, csrf_field with context %}{% block title %}Email Address Checker{% endblock %}{% block body %}
<form method="post" class="card">{{ csrf_field() }}<label>Email address<input name="address" type="text" maxlength="254" placeholder="someone@example.com" required></label><button class="btn">Check address</button>
<p class="muted small">Offline: format, disposable list, lookalike domains. Online (needs internet): DNS existence, MX records. A valid format never proves a real mailbox or genuine owner.</p></form>
{% if res %}{{ result(res) }}{% endif %}{% endblock %}
''',
'error.html': r'''{% extends "base.html" %}{% block title %}Error {{ code }}{% endblock %}{% block body %}<div class="card"><h3>{{ msg }}</h3><p><a href="{{ url_for('dashboard') }}">← Back to dashboard</a></p></div>{% endblock %}
''',
'history.html': r'''{% extends "base.html" %}{% block title %}Detection History{% endblock %}{% block body %}
<form class="card row" method="get"><input name="q" value="{{request.args.q or ''}}" placeholder="Search input / verdict"><select name="kind"><option value="">All types</option>{% for k in ['email','email_address','url'] %}<option {{ 'selected' if request.args.kind==k }}>{{k}}</option>{% endfor %}</select>
<select name="level"><option value="">All levels</option>{% for k in ['Low','Medium','High','Critical'] %}<option {{ 'selected' if request.args.level==k }}>{{k}}</option>{% endfor %}</select><select name="source"><option value="">All sources</option>{% for k in ['user','system','selftest'] %}<option {{ 'selected' if request.args.source==k }}>{{k}}</option>{% endfor %}</select>
<button class="btn">Filter</button><a class="btn ghost" href="{{ url_for('history_csv', **request.args) }}">⬇ CSV</a></form>
<div class="card scroll"><table><tr><th>Time (UTC)</th><th>Type</th><th>Input</th><th>Score</th><th>Level</th><th>Verdict</th><th>Source</th></tr>
{% for r in rows %}<tr><td>{{r.created}}</td><td>{{r.kind}}</td><td class="wrap">{{ r.input[:90] }}</td><td>{{r.score}}</td><td><span class="tag lv-{{r.level|lower}}">{{r.level}}</span></td><td>{{r.verdict}}</td><td>{{r.source}}</td></tr>{% else %}<tr><td class="muted">No matching scans.</td></tr>{% endfor %}</table></div>
<div class="card scroll"><h3>Simulation events (latest 30)</h3><table>{% for e in sim %}<tr><td>{{e.created}}</td><td><code>{{e.token}}</code></td><td>{{e.event}}</td></tr>{% else %}<tr><td class="muted">None yet.</td></tr>{% endfor %}</table></div>{% endblock %}
''',
'live.html': r'''{% extends "base.html" %}{% block title %}Live Monitoring{% endblock %}{% block body %}
<div class="card"><span class="dot"></span> <b>Live</b> <span class="muted" id="ts">connecting…</span></div>
<div class="grid4" id="cards"></div><div class="grid2"><div class="card"><h3>Risk distribution</h3><div id="dist"></div></div><div class="card"><h3>Open alerts</h3><div id="notes"></div></div></div>
<div class="card"><h3>Activity feed</h3><table id="feed"></table></div>
{% endblock %}{% block scripts %}<script>
const $=id=>document.getElementById(id);
function card(l,v,c){const d=document.createElement('div');d.className='card stat '+(c||'');d.innerHTML='<div class="v"></div><div class="l"></div>';d.firstChild.textContent=v;d.lastChild.textContent=l;return d}
async function tick(){try{const s=await (await fetch('/api/live')).json();
const c=$('cards');c.replaceChildren(card('Emails scanned',s.emails),card('URLs scanned',s.urls),card('Open alerts',s.open_alerts,'warn'),card('Open critical',s.critical,'crit'));
const d=$('dist');d.replaceChildren();for(const [k,v] of Object.entries(s.dist)){const r=document.createElement('div');r.className='drow';r.innerHTML='<span></span><div class="bar lvl-'+k.toLowerCase()+'"><i></i></div><b></b>';r.children[0].textContent=k;r.querySelector('i').style.width=(s.total?v*100/s.total:0)+'%';r.children[2].textContent=v;d.append(r)}
const n=$('notes');n.replaceChildren();if(!s.notes.length)n.textContent='No open alerts.';s.notes.forEach(x=>{const a=document.createElement('a');a.className='note-item lvl-'+x.level.toLowerCase();a.href='/alerts/'+x.id;a.textContent=x.level+' · '+x.score+' · '+x.reason;n.append(a)});
const f=$('feed');f.replaceChildren();s.recent.forEach(x=>{const t=f.insertRow();t.insertCell().textContent=x.t;t.insertCell().textContent=x.k;t.insertCell().textContent=x.d});
$('ts').textContent='updated '+new Date().toLocaleTimeString()+' (every 4s)'}catch(e){$('ts').textContent='connection lost, retrying…'}}
tick();setInterval(tick,4000);</script>{% endblock %}
''',
'login.html': r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · PhishTrap AI</title><link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"></head>
<body class="loginbg"><form method="post" class="card login"><div class="brand big">🛡️ PhishTrap <b>AI</b></div><p class="muted">Intelligent phishing detection &amp; monitoring</p>
{% for c,t in get_flashed_messages(with_categories=true) %}<div class="flash {{c}}">{{t}}</div>{% endfor %}
<input type="hidden" name="csrf" value="{{ csrf }}"><label>Username<input name="username" autofocus required></label><label>Password<input name="password" type="password" required></label>
<button class="btn">Sign in</button><p class="muted small">First run password is printed in the console and saved in data/FIRST_RUN_PASSWORD.txt</p></form></body></html>
''',
'reports.html': r'''{% extends "base.html" %}{% from "_m.html" import csrf_field with context %}{% block title %}Security Reports{% endblock %}{% block body %}
<form method="post" class="card row">{{ csrf_field() }}<select name="type"><option value="pdf">PDF security summary</option>{% for k in kinds %}<option value="{{k}}">CSV · {{k}}</option>{% endfor %}</select><button class="btn">Generate report</button></form>
<div class="card scroll"><h3>Report history</h3><table><tr><th>Created (UTC)</th><th>Title</th><th>Format</th><th>By</th><th></th></tr>{% for r in rows %}<tr><td>{{r.created}}</td><td>{{r.title}}</td><td>{{r.fmt}}</td><td>{{r.created_by}}</td><td><a class="btn sm" href="{{ url_for('report_dl', i=r.id) }}">Download</a></td></tr>{% else %}<tr><td class="muted">No reports yet.</td></tr>{% endfor %}</table></div>{% endblock %}
''',
'risk.html': r'''{% extends "base.html" %}{% from "_m.html" import result, csrf_field with context %}{% block title %}AI Risk Analysis{% endblock %}{% block body %}
<form method="post" class="card">{{ csrf_field() }}<label>Paste anything: an email address, a URL, or full email text<textarea name="text" rows="6" required></textarea></label><button class="btn">Calculate risk score</button>
<p class="muted small">Score 0-100 = sum of weighted rule findings (capped at 100). Low &lt;25 · Medium 25-49 · High 50-74 · Critical ≥75. Optional AI explanation (ANTHROPIC_API_KEY + Settings) only explains the findings; it never changes the score.</p></form>
{% if res %}{{ result(res) }}{% if res.findings %}<div class="card"><h3>Score breakdown</h3>{% for f in res.findings|sort(attribute='points', reverse=true) %}<div class="drow"><span class="wide">{{f.rule}}</span><div class="bar"><i style="width:{{f.points}}%"></i></div><b>+{{f.points}}</b></div>{% endfor %}</div>{% endif %}{% endif %}{% endblock %}
''',
'selftest.html': r'''{% extends "base.html" %}{% from "_m.html" import csrf_field with context %}{% block title %}System Self-Test{% endblock %}{% block body %}
<form method="post" class="card row">{{ csrf_field() }}<button class="btn">▶ Run self-test now</button><span class="muted">Runs harmless samples and system-generated content through the detection engine (offline rules only) and compares expected vs actual.</span></form>
{% if rows %}<div class="card"><h3>Latest run · {{ rows|selectattr('passed')|list|length }}/{{ rows|length }} passed · {{rows[0].created}} UTC</h3><div class="scroll"><table><tr><th>Test</th><th>Expected</th><th>Actual</th><th>Score</th><th>Result</th><th>Note</th></tr>
{% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.expected}}</td><td><span class="tag lv-{{r.actual|lower}}">{{r.actual}}</span></td><td>{{r.score}}</td><td>{{ '✅ PASS' if r.passed else '❌ FAIL' }}</td><td class="wrap muted">{{r.note}}</td></tr>{% endfor %}</table></div></div>{% else %}<div class="card muted">No self-test has been run yet.</div>{% endif %}{% endblock %}
''',
'settings.html': r'''{% extends "base.html" %}{% from "_m.html" import csrf_field with context %}{% block title %}Settings{% endblock %}{% block body %}
<form method="post" class="card">{{ csrf_field() }}<input type="hidden" name="action" value="save"><h3>Detection</h3>
<label>Alert threshold (score at which an alert is created)<input type="number" name="alert_threshold" min="1" max="100" value="{{cfg.alert_threshold}}"></label>
<label class="chk"><input type="checkbox" name="online_checks" {{ 'checked' if cfg.online_checks=='1' }}> Allow online checks (DNS/MX, redirect trace, threat intel)</label>
<label class="chk"><input type="checkbox" name="use_ai" {{ 'checked' if cfg.use_ai=='1' }}> Add AI explanation when a key is configured</label><button class="btn" {{ 'disabled' if user.role!='admin' }}>Save</button></form>
<div class="card"><h3>External services</h3><table>{% for k,v in ext.items() %}<tr><td>{{k}}</td><td>{{ '✅ configured' if v else '— not configured (offline fallback in use)' }}</td></tr>{% endfor %}</table><p class="muted small">Set keys as environment variables before starting (see README). Keys are never stored in the database.</p></div>
<form method="post" class="card">{{ csrf_field() }}<input type="hidden" name="action" value="password"><h3>Change password</h3><label>Current<input type="password" name="old" required></label><label>New (8+ chars)<input type="password" name="new" required minlength="8"></label><button class="btn">Change</button></form>
{% if user.role=='admin' %}<form method="post" class="card">{{ csrf_field() }}<input type="hidden" name="action" value="adduser"><h3>Users</h3><table>{% for u in users %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td class="muted">{{u.created}}</td></tr>{% endfor %}</table>
<div class="row"><input name="username" placeholder="username" required><input name="password" type="password" placeholder="password (8+)" required><select name="role"><option>viewer</option><option>admin</option></select><button class="btn">Add user</button></div></form>{% endif %}{% endblock %}
''',
'sim_done.html': r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Thank you</title><link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"></head>
<body class="loginbg"><div class="card login wide"><h2>{{ '✅ Well done!' if ev=='report' else '📘 Learning moment' }}</h2>
<p>{{ 'Reporting suspicious messages is exactly right.' if ev=='report' else 'In a real attack, continuing could have exposed your account.' }}</p>
<ul><li>Check the sender address and the real link destination before clicking.</li><li>Be suspicious of urgency, threats and prizes.</li><li>Open services by typing the address yourself, never via an unexpected message.</li><li>Use multi-factor authentication.</li></ul></div></body></html>
''',
'sim_page.html': r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Training exercise</title><link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}"></head>
<body class="loginbg"><div class="card login wide"><div class="tag online">TRAINING EXERCISE</div><h2>{{ brand }}</h2><p>This is a <b>fictional</b> page created by PhishTrap AI for security-awareness training. No real company is involved.</p>
<div class="flash warn">You clicked a simulated phishing link. In a real attack the next screen would ask for your password. <b>This page has no form and collects nothing.</b></div>
<h3>Red flags in the message</h3><ul>{% for f in flags %}<li>{{f}}</li>{% endfor %}</ul><p>What would you do?</p>
<form method="post" action="{{ url_for('sim_act', token=token) }}" class="row"><button class="btn" name="event" value="report">🚩 Report it as phishing</button><button class="btn ghost" name="event" value="proceed">➡️ I would have continued</button></form>
<p class="muted small">Only an anonymous event name is recorded. No IP address, name or text.</p></div></body></html>
''',
'simulation.html': r'''{% extends "base.html" %}{% from "_m.html" import result, csrf_field with context %}{% block title %}Phishing Awareness Simulation{% endblock %}{% block body %}
<div class="card"><p>Create a unique <b>educational</b> training link with a <b>fictional</b> company. The training page has no input fields: it never collects passwords, codes or personal data, and only anonymous events (click / continued / reported) are stored.</p>
<form method="post" class="row">{{ csrf_field() }}<select name="scenario">{% for k,v in SC.items() %}<option value="{{k}}">{{v[0]}}</option>{% endfor %}</select><button class="btn">Generate training link</button></form></div>
{% if gen %}<div class="card"><h3>Generated: {{gen.scenario}}</h3><p>Training link: <code>{{gen.link}}</code> <small class="muted">(open it from any device that can reach this server)</small></p><pre>{{gen.email}}</pre>
<h3>System self-detection (same engine as user scans)</h3></div>{{ result(gen.email_res) }}{{ result(gen.url_res) }}{% endif %}
<div class="grid4"><div class="card stat"><div class="v">{{tot.l or 0}}</div><div class="l">Links generated</div></div><div class="card stat"><div class="v">{{tot.c or 0}}</div><div class="l">Clicks</div></div><div class="card stat warn"><div class="v">{{tot.p or 0}}</div><div class="l">Would have continued</div></div><div class="card stat"><div class="v">{{tot.r or 0}}</div><div class="l">Reported as phishing</div></div></div>
<div class="card scroll"><h3>Awareness results</h3><table><tr><th>Created</th><th>Scenario</th><th>Token</th><th>Clicks</th><th>Continued</th><th>Reported</th></tr>{% for r in rows %}<tr><td>{{r.created}}</td><td>{{ SC[r.scenario][0] }}</td><td><code>{{r.token}}</code></td><td>{{r.clicks or 0}}</td><td>{{r.proceeds or 0}}</td><td>{{r.reports or 0}}</td></tr>{% else %}<tr><td class="muted">No training links yet.</td></tr>{% endfor %}</table></div>{% endblock %}
''',
'url_scan.html': r'''{% extends "base.html" %}{% from "_m.html" import result, csrf_field with context %}{% block title %}URL Scanner{% endblock %}{% block body %}
<form method="post" class="card">{{ csrf_field() }}<label>URL<input name="url" type="text" maxlength="2048" placeholder="https://example.com/login" required></label>
<label class="chk"><input type="checkbox" name="trace"> Trace redirects (online: sends harmless HEAD requests only, never downloads the page)</label><button class="btn">Scan URL</button>
<p class="muted small">The page is never opened. Threat intelligence is used only if GSB_API_KEY is configured; otherwise the result says so.</p></form>
{% if res %}{{ result(res) }}{% endif %}{% endblock %}
''',
}

STYLE_CSS = r''':root{--bg:#050b18;--bg2:#0a1630;--card:#0e1b3a;--line:#1d3160;--tx:#dbe7ff;--mut:#7f93bd;--c:#22d3ee;--b:#3b82f6;--ok:#22c55e;--med:#eab308;--hi:#f97316;--crit:#ef4444}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,Segoe UI,sans-serif;background:radial-gradient(1200px 600px at 80% -10%,#0b2a5b55,transparent),var(--bg);color:var(--tx)}
a{color:var(--c)}.shell{display:flex;min-height:100vh}.side{width:240px;background:linear-gradient(#07122a,#040914);border-right:1px solid var(--line);padding:16px 10px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column}
.brand{font-size:20px;font-weight:700;padding:6px 10px 16px}.brand b{color:var(--c)}.brand.big{font-size:28px;text-align:center}
.side nav{flex:1;overflow:auto}.side nav a{display:flex;align-items:center;gap:8px;padding:9px 12px;border-radius:8px;color:var(--tx);text-decoration:none;margin:2px 0}
.side nav a:hover{background:#12234a}.side nav a.on{background:linear-gradient(90deg,#1d4ed855,#22d3ee22);border-left:3px solid var(--c)}
.badge{margin-left:auto;background:var(--crit);border-radius:10px;padding:0 7px;font-size:12px}.who{font-size:13px;color:var(--mut);padding:10px;border-top:1px solid var(--line)}
main{flex:1;padding:18px 24px;min-width:0}.top{display:flex;align-items:center;gap:12px}.top h1{font-size:22px;margin:0 0 12px}.burger{display:none;background:var(--card);color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:6px 10px;font-size:18px}
.card{background:linear-gradient(180deg,var(--card),#0a1530);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px;box-shadow:0 4px 18px #0006}.card h3{margin:0 0 10px;font-size:16px}
.grid4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.stat{text-align:center}.stat .v{font-size:32px;font-weight:700;color:var(--c)}.stat.warn .v{color:var(--hi)}.stat.crit .v{color:var(--crit)}.stat .l{color:var(--mut);font-size:13px}
label{display:block;margin-bottom:12px;color:var(--mut);font-size:13px}input,textarea,select{width:100%;margin-top:5px;background:#060f24;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:10px;font:inherit}
input[type=checkbox]{width:auto;margin-right:6px}.chk{color:var(--tx)}input:focus,textarea:focus,select:focus{outline:2px solid var(--b)}
.btn{display:inline-block;background:linear-gradient(90deg,var(--b),var(--c));color:#021;border:0;border-radius:8px;padding:10px 18px;font-weight:700;cursor:pointer;text-decoration:none}.btn.ghost{background:transparent;color:var(--c);border:1px solid var(--c)}.btn.sm{padding:4px 10px;font-size:13px}.btn:disabled{opacity:.4}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row>*{width:auto;flex:1;min-width:140px;margin:0}.row .btn{flex:0}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:600}.wrap{word-break:break-word}.scroll{overflow-x:auto}
.muted{color:var(--mut)}.small{font-size:12px}pre{background:#060f24;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-word}code{background:#060f24;padding:2px 6px;border-radius:5px}
.tag{display:inline-block;font-size:11px;padding:1px 8px;border-radius:10px;background:#16295a;color:var(--c)}.tag.online{background:#0e4b3a;color:#6ee7b7}.tag.offline{background:#1d2b55;color:#93c5fd}
.lv-low{background:#14532d;color:#86efac}.lv-medium{background:#713f12;color:#fde047}.lv-high{background:#7c2d12;color:#fdba74}.lv-critical{background:#7f1d1d;color:#fca5a5}
.result{display:flex;gap:18px;border-left:5px solid var(--ok)}.result.lvl-medium{border-left-color:var(--med)}.result.lvl-high{border-left-color:var(--hi)}.result.lvl-critical{border-left-color:var(--crit)}
.gauge{width:96px;height:96px;border-radius:50%;flex:none;display:flex;flex-direction:column;align-items:center;justify-content:center;border:6px solid var(--ok);background:#060f24}
.lvl-medium .gauge{border-color:var(--med)}.lvl-high .gauge{border-color:var(--hi)}.lvl-critical .gauge{border-color:var(--crit)}.gauge .num{font-size:28px;font-weight:800;line-height:1}.gauge .lbl{font-size:12px;color:var(--mut)}.rbody{flex:1;min-width:0}
.bar{height:8px;background:#060f24;border-radius:6px;overflow:hidden;flex:1}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--b),var(--c))}.bar.lvl-low i{background:var(--ok)}.bar.lvl-medium i{background:var(--med)}.bar.lvl-high i{background:var(--hi)}.bar.lvl-critical i{background:var(--crit)}
.drow{display:flex;align-items:center;gap:10px;margin:8px 0}.drow span{width:70px;color:var(--mut)}.drow span.wide{width:210px}
.findings{list-style:none;padding:0;margin:12px 0}.findings li{display:flex;gap:10px;padding:8px 0;border-top:1px solid var(--line)}.pts{background:#16295a;color:var(--c);border-radius:6px;padding:0 7px;height:fit-content;font-weight:700}
.note{color:var(--mut);font-size:13px;margin:4px 0}.ai{background:#0a2a3a;border:1px solid #155e75;border-radius:8px;padding:8px 12px;margin-top:10px}
.flash{padding:10px 14px;border-radius:8px;margin-bottom:12px;background:#16295a}.flash.ok{background:#0e4b3a}.flash.bad{background:#7f1d1d}.flash.warn{background:#713f12}
.note-item{display:block;padding:8px 10px;border-radius:8px;margin-bottom:6px;background:#0a1530;border-left:4px solid var(--b);color:var(--tx);text-decoration:none}.note-item.lvl-critical{border-color:var(--crit)}.note-item.lvl-high{border-color:var(--hi)}.note-item.lvl-medium{border-color:var(--med)}
.tabs{display:flex;gap:8px;margin-bottom:12px}.tabs a{padding:6px 14px;border-radius:20px;border:1px solid var(--line);text-decoration:none}.tabs a.on{background:var(--b);color:#fff}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok);animation:p 1.5s infinite}@keyframes p{50%{opacity:.3}}
.loginbg{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:14px}.login{width:100%;max-width:380px}.login.wide{max-width:560px}
@media(max-width:900px){.side{position:fixed;left:-260px;z-index:9;transition:left .2s}.side.open{left:0}.burger{display:block}.grid4{grid-template-columns:1fr 1fr}.grid2{grid-template-columns:1fr}main{padding:12px}.result{flex-direction:column}.drow span.wide{width:110px}}
'''

# ================= PART 3: WEB APP =================
"""PhishTrap AI - Flask application."""
import os, sys, io, csv, json, sqlite3, secrets, time, datetime as dt
from collections import defaultdict, deque
from functools import wraps
from jinja2 import DictLoader
from flask import (Flask, g, request, session, redirect, url_for, render_template, flash, abort, jsonify, send_file, Response)
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
DB = os.environ.get("PHISHTRAP_DB", os.path.join(DATA, "phishtrap.db"))
REPORTS = os.path.join(DATA, "reports")
os.makedirs(DATA, exist_ok=True); os.makedirs(REPORTS, exist_ok=True)

app = Flask(__name__, static_folder=None)
app.jinja_env.loader = DictLoader(TEMPLATES)

@app.route("/static/<path:filename>", endpoint="static")
def _static(filename):
    return Response(STYLE_CSS, mimetype="text/css")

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
    if setting("use_ai") == "1" and r["findings"]: r["ai"] = ai_explain(r)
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
        return save_scan(check_email_address(a, online()))
    return run_tool("email_check.html", go)

@app.route("/email-analyze", methods=["GET", "POST"])
def email_analyze():
    def go():
        data = read_upload() or request.form.get("content", "").encode()[:200000]
        if not data.strip(): flash("Paste email content or choose a file.", "bad"); return None
        return save_scan(analyze_email(data, online()))
    return run_tool("email_analyze.html", go)

@app.route("/url-scan", methods=["GET", "POST"])
def url_scan():
    def go():
        return save_scan(analyze_url(request.form.get("url", ""), online(), trace=bool(request.form.get("trace"))))
    return run_tool("url_scan.html", go)

@app.route("/risk", methods=["GET", "POST"])
def risk():
    def go():
        t = request.form.get("text", "")[:200000]
        if not t.strip(): flash("Enter an email address, URL or email text.", "bad"); return None
        return save_scan(risk_any(t, online()))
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
                   email_res=save_scan(analyze_email(email, False), "system"), url_res=save_scan(analyze_url(link, False), "system"))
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
        r = check_email_address(inp, False) if kind == "email_address" else analyze_url(inp, False) if kind == "url" else analyze_email(inp, False)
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
