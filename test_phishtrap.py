import os, re, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["PHISHTRAP_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["PHISHTRAP_ADMIN_PASSWORD"] = "TestPass123"
os.environ.pop("ANTHROPIC_API_KEY", None); os.environ.pop("GSB_API_KEY", None)
import app as A, detector as D

PHISH = "From: PayPal Support <help@paypa1-secure.xyz>\nSubject: URGENT: account suspended\n\nDear customer, verify your account password immediately: http://paypa1-secure.xyz/login/verify"
HARMLESS = "From: Alice <alice@example.com>\nSubject: Lunch\n\nHi, shall we have lunch at noon tomorrow?"

class Engine(unittest.TestCase):
    def test_email_valid_format(self): self.assertIn(D.check_email_address("student@gmail.com", False)["verdict"], ("Valid format", "Unable to verify"))
    def test_email_invalid(self): self.assertEqual(D.check_email_address("bad@@x", False)["verdict"], "Invalid")
    def test_disposable(self): self.assertEqual(D.check_email_address("a@mailinator.com", False)["verdict"], "Suspicious")
    def test_lookalike(self): self.assertEqual(D.check_email_address("a@paypa1.com", False)["verdict"], "Suspicious")
    def test_url_normal(self): self.assertEqual(D.analyze_url("https://www.wikipedia.org", False)["level"], "Low")
    def test_url_suspicious(self): self.assertIn(D.analyze_url("http://secure-login.paypa1-verify.xyz/account/update", False)["level"], ("High", "Critical"))
    def test_email_phish(self): self.assertIn(D.analyze_email(PHISH, False)["level"], ("High", "Critical"))
    def test_email_harmless(self): self.assertEqual(D.analyze_email(HARMLESS, False)["level"], "Low")
    def test_link_mismatch(self):
        r = D.analyze_email('From: a@b.com\nContent-Type: text/html\n\n<a href="http://evil.example.top/x">www.mybank.com</a>', False)
        self.assertTrue(any(f["rule"].startswith("Link text") for f in r["findings"]))
    def test_no_fake_threat_intel(self):
        r = D.analyze_url("https://example.com", True)
        self.assertFalse(any(f["source"] == "online" and "Safe Browsing" in f["rule"] for f in r["findings"]))

class App(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        A.init_db(); cls.c = A.app.test_client()
        cls.c.get("/login"); cls.tok = cls.csrf(cls.c.get("/login").text)
        r = cls.c.post("/login", data={"username": "admin", "password": "TestPass123", "csrf": cls.tok}); assert r.status_code == 302
    @staticmethod
    def csrf(html): return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)
    def post(self, path, **d):
        d["csrf"] = self.csrf(self.c.get(path if "/" in path else "/").text) if "csrf" not in d else d["csrf"]
        return self.c.post(path, data=d, follow_redirects=True)

    def test_01_requires_login(self): self.assertEqual(A.app.test_client().get("/").status_code, 302)
    def test_02_csrf_enforced(self): self.assertEqual(self.c.post("/url-scan", data={"url": "x"}).status_code, 400)
    def test_03_pages_load(self):
        for p in ["/", "/email-check", "/email-analyze", "/url-scan", "/risk", "/alerts", "/simulation", "/selftest", "/live", "/history", "/reports", "/settings"]:
            self.assertEqual(self.c.get(p).status_code, 200, p)
    def test_04_scans_saved_and_alerts(self):
        self.post("/email-check", address="student@gmail.com")
        self.post("/email-check", address="x@mailinator.com")
        self.post("/email-analyze", content=PHISH)
        self.post("/email-analyze", content=HARMLESS)
        self.post("/url-scan", url="https://www.wikipedia.org")
        r = self.post("/url-scan", url="http://secure-login.paypa1-verify.xyz/account/update")
        self.assertIn("alert created", r.text)
        s = A.stats() if False else self.c.get("/api/live").get_json()
        self.assertGreaterEqual(s["emails"], 4); self.assertGreaterEqual(s["urls"], 2); self.assertGreaterEqual(s["susp_urls"], 1); self.assertGreaterEqual(s["open_alerts"], 2)
    def test_05_upload_eml(self):
        import io
        d = {"csrf": self.csrf(self.c.get("/email-analyze").text), "file": (io.BytesIO(PHISH.encode()), "m.eml")}
        r = self.c.post("/email-analyze", data=d, content_type="multipart/form-data"); self.assertIn("do not interact", r.text)
        d["file"] = (io.BytesIO(b"MZ"), "evil.exe"); self.assertEqual(self.c.post("/email-analyze", data=d, content_type="multipart/form-data").status_code, 400)
    def test_06_simulation_and_self_detection(self):
        r = self.post("/simulation", scenario="storage")
        self.assertIn("System self-detection", r.text)
        tok = re.search(r"/sim/([\w-]+)</code>", r.text).group(1)
        anon = A.app.test_client()
        page = anon.get(f"/sim/{tok}"); self.assertEqual(page.status_code, 200)
        self.assertNotIn("<input", page.text.replace('type="hidden"', ""))   # no input fields at all
        self.assertEqual(anon.post(f"/sim/{tok}/act", data={"event": "report"}).status_code, 200)
        self.assertEqual(anon.get("/sim/nonexistent").status_code, 404)
        rows = self.c.get("/simulation").text; self.assertIn(tok, rows)
        self.assertGreaterEqual(len(A.sqlite3.connect(A.DB).execute("SELECT * FROM scans WHERE source='system'").fetchall()), 2)
    def test_07_selftest(self):
        r = self.post("/selftest"); self.assertIn("PASS", r.text); self.assertIn("System-generated training link", r.text)
        n = A.sqlite3.connect(A.DB).execute("SELECT COUNT(*) FROM selftests").fetchone()[0]; self.assertGreaterEqual(n, 11)
    def test_08_review_alert(self):
        con = A.sqlite3.connect(A.DB); i = con.execute("SELECT id FROM alerts WHERE reviewed=0 LIMIT 1").fetchone()[0]
        self.post(f"/alerts/{i}/review", csrf=self.csrf(self.c.get(f"/alerts/{i}").text))
        self.assertEqual(A.sqlite3.connect(A.DB).execute("SELECT reviewed FROM alerts WHERE id=?", (i,)).fetchone()[0], 1)
    def test_09_history_filter_and_csv(self):
        self.assertIn("mailinator", self.c.get("/history?q=mailinator").text)
        r = self.c.get("/history/export.csv?level=Critical"); self.assertEqual(r.mimetype, "text/csv"); self.assertIn("created_utc", r.text)
    def test_10_reports(self):
        self.post("/reports", type="pdf"); self.post("/reports", type="scans")
        rows = A.sqlite3.connect(A.DB).execute("SELECT fmt,filename FROM reports").fetchall(); self.assertEqual({r[0] for r in rows}, {"pdf", "csv"})
        for fmt, fn in rows:
            p = os.path.join(A.REPORTS, fn); self.assertTrue(os.path.getsize(p) > 200)
            if fmt == "pdf": self.assertEqual(open(p, "rb").read(4), b"%PDF")
        self.assertEqual(self.c.get("/reports/1/download").status_code, 200)
    def test_11_rate_limit(self):
        c = A.app.test_client(); c.get("/login"); codes = [c.post("/login", data={"username": "a", "password": "b", "csrf": "x"}).status_code for _ in range(10)]
        self.assertIn(429, codes)
    def test_12_password_hashed(self):
        h = A.sqlite3.connect(A.DB).execute("SELECT pw FROM users").fetchone()[0]; self.assertTrue(h.startswith(("scrypt:", "pbkdf2:")))

if __name__ == "__main__": unittest.main(verbosity=2)
