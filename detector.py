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
