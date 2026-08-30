#!/usr/bin/env python3
"""
subdomain_pattern_analyzer.py — discover subdomains of a root domain, screenshot
the live ones, find patterns (naming + visual), and highlight outliers.

Outcome: a ranked outlier report (terminal + HTML) showing subdomains that
deviate from the norm — an unusual name, an unexpected page, or a liveness
silhouette that stands out from peers.

Pipelines
  discover -> subfinder (primary) + crt.sh CT-json (fallback/merge) + optional
              DNS wordlist brute force
  probe    -> httpx (or socket fallback) to filter live hosts, capture title/
              status/tech where possible
  shoot    -> playwright headless chromium -> PNG screenshot per live host
  analyze  -> (A) naming-token pattern + entropy outlier score
              (B) image dHash (perceptual hash) -> visual cluster + mean-diff
              outlier score
  report   -> merge scores -> ranked outliers + HTML report with thumbnails

Outlier score  = 0.45*name_outlier + 0.35*visual_outlier + 0.20*liveness_silhouette
Higher = more anomalous vs the peer group.

Targeting is the user's responsibility; this is a recon/analysis utility aimed
at assets the operator is authorized to assess.

Usage:
  python3 subdomain_pattern_analyzer.py example.com [--out DIR] [--only-report]
  --subfinder-path  override subfinder binary (default subfinder on PATH)
  --dns-wordlist    optional path to a wordlist for DNS brute force
  --max-shots       cap screenshots (default all live)
  --name-only       skip screenshots (naming/entropy only, much faster)
  --interactive     keep the report HTML open logic in-process (no external browser)
"""
import argparse, base64, csv, datetime as dt, hashlib, io, json, os, re, socket
import statistics, subprocess, sys, tempfile, threading, time as _time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

import numpy as np
from PIL import Image

BANNER = r"""
 .--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--. 
/ .. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \
\ \/\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ \/ /
 \/ /`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'\/ / 
 / /\                                                                        / /\ 
/ /\ \  ____  ___  _________ _________     __________    ________________   / /\ \
\ \/ /  \   \/  / /   _____//   _____/     \______   \  /  _  \__    ___/   \ \/ /
 \/ /    \     /  \_____  \ \_____  \       |       _/ /  /_\  \|    |       \/ / 
 / /\    /     \  /        \/        \      |    |   \/    |    \    |       / /\ 
/ /\ \  /___/\  \/_______  /_______  /      |____|_  /\____|__  /____|      / /\ \
\ \/ /        \_/        \/        \/              \/         \/            \ \/ /
 \/ /                                                                        \/ / 
 / /\.--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--..--./ /\ 
/ /\ \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \.. \/\ \
\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `'\ `' /
 `--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--'`--' 
"""

# Realistic browser fingerprint so HTTP probes look like a normal
# Chromium/Chrome tab (reduces bot-blocking on the probed endpoints).
UA_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
BROWSER_HEADERS = {
    "User-Agent": UA_CHROME,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
              "image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Connection": "keep-alive",
    "Cache-Control": "max-age=0",
}
def browser_headers(extra_host=None):
    h = dict(BROWSER_HEADERS)
    if extra_host: h["Host"] = extra_host
    return h


class RateLimiter:
    """Thread-safe token bucket that paces outbound requests.

    - `rate`: max requests allowed per second (0 = unlimited).
    - Auto-throttle: when an error burst is signalled via `note_error()`, the
      effective rate backs off exponentially (×0.5 every backoff step, floor
      `min_interval_s`) and recovers (×1.5, cap `rate`) on a clear stretch.
      This lets the operator set an aggressive rate and trust the tool to slow
      down when the target starts throttling/erroring, then speed back up.

    Uses a lock (not just clock-check) so parallel workers don't stampede.
    """
    def __init__(self, rate=0.0, backoff_factor=0.5, recovery_factor=1.5,
                 floor_rate=0.2):   # floor: at most ~1 req / 5s under heavy errors
        self.rate = float(rate)
        self._lock = threading.Lock()
        self._ok_to_go = 0.0          # next allowed timestamp
        self._consec_errors = 0
        self._consec_ok = 0
        self._backoff = backoff_factor
        self._recovery = recovery_factor
        self._floor = floor_rate
        self._last_sent = 0.0
        # stats for the final report
        self.errors = 0
        self.throttled_regions = 0

    def _effective_rate(self):
        if self.rate <= 0: return 0.0
        r = self.rate
        for _ in range(min(self._consec_errors, 6)):
            r *= self._backoff
        return max(r, self._floor)

    def wait(self):
        """Block until a request slot is available, then burn one token."""
        if self.rate <= 0: return
        with self._lock:
            interval = 1.0 / self._effective_rate() if self._effective_rate() else 0.0
            now = _time.time()
            self._ok_to_go = max(self._ok_to_go, now) + interval
            wait = self._ok_to_go - now
        if wait > 0:
            _time.sleep(wait)

    def note_error(self):
        with self._lock:
            self.errors += 1
            self._consec_errors += 1
            self._consec_ok = 0
            if self._consec_errors in (1, 4, 8):   # count distinct backoff regions
                self.throttled_regions += 1

    def note_ok(self):
        with self._lock:
            if self._consec_errors:
                self._consec_ok += 1
                if self._consec_ok >= 20:    # a clean stretch -> recover toward full rate
                    self._consec_errors = max(0, self._consec_errors - 1)
                    self._consec_ok = 0

# ----------------------------------------------------------------------------
# 1. DISCOVERY
# ----------------------------------------------------------------------------
def host_valid(h, domain):
    """A discovered entry is a usable host: ends in domain (not the bare apex),
    no '@'/'*'/' '/'xn--' artifacts, alphanumeric+dash+dots only."""
    h = h.lower()
    if "@" in h or "*" in h or " " in h: return False
    if not h.endswith(domain): return False
    if h == domain: return False            # bare apex -> not a subdomain
    # label part before domain must be non-empty non-artifact
    lbl = h[:-(len(domain))]
    if not lbl or lbl.count(".") > 5: return False
    if re.search(r"[^a-z0-9.\-_:]", lbl): return False   # allow :port / _spf etc. but drop junk
    return True

def load_hostlist(path):
    """Load a host accept/deny list file (one host or pattern per line; blank/# ignored).
    Patterns may contain a leading '*' wildcard, e.g. '*.staging', 'api.*'."""
    out = set()
    if not path or not os.path.isfile(path): return out
    with open(path) as f:
        for ln in f:
            ln = ln.strip().lower()
            if not ln or ln.startswith("#"): continue
            out.add(ln)
    return out

def host_matches_pattern(host, pats):
    """True if host matches any pattern (glob style). Supports exact, '*.sub',
    'sub.*', and '*sub*' (contains) via `*`-to-`.*` glob semantics.
    - '*.dev.example.com' -> any subdomain under dev.example.com
    - '*.dev*'            -> any host whose label contains 'dev'
    - 'www.example.com'   -> exact
    """
    if not pats: return False
    if host in pats: return True
    for p in pats:
        try:
            # escape everything except '*', then turn '*' into '.*'
            rx = re.escape(p).replace(r"\*", ".*")
            if re.fullmatch(rx, host):
                return True
        except Exception:
            continue
    return False

def apply_host_filters(hosts, domain, include=None, exclude=None):
    """Apply accept (include) and deny (exclude) lists. include=(exact list|patterns,
    domains allowed); exclude = hosts to drop. If include is non-empty, ONLY hosts
    matching it survive. Returns (kept, dropped_inc, dropped_exc)."""
    inc = load_hostlist(include) if include else set()
    exc = load_hostlist(exclude) if exclude else set()
    kept, d_inc, d_exc = set(), 0, 0
    for h in hosts:
        if exc and host_matches_pattern(h, exc):
            d_exc += 1; continue
        if inc and not host_matches_pattern(h, inc):
            d_inc += 1; continue
        kept.add(h)
    return kept, len(inc), len(exc)

def discover_subdomain_source(subfinder_path="subfinder", domain=None):
    """Run subfinder; return set of subdomains (deduped, lowercased, valid)."""
    out = set()
    if not (os_access_ok(subfinder_path) or subfinder_on_path()):
        return out
    try:
        r = subprocess.run([subfinder_path, "-silent", "-d", domain],
                           capture_output=True, text=True, timeout=120)
        for line in r.stdout.splitlines():
            s = line.strip().lower()
            if host_valid(s, domain):
                out.add(s)
    except Exception as e:
        print(f"  [subfinder] warn: {e}")
    return out

def os_access_ok(p):
    if os.access(p, os.X_OK): return True
    try:
        return os.system(f"command -v {p} >/dev/null 2>&1") == 0
    except Exception:
        return False

def subfinder_on_path():
    try:
        return subprocess.run(["command", "-v", "subfinder"], capture_output=True).returncode == 0
    except Exception:
        return False

def discover_crtsh(domain, ssl_ok_crtsh=True):
    """Query crt.sh CT json. Returns set of subdomains. Robust to 502/block."""
    import urllib.request, urllib.parse
    out = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=25) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        for row in data:
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower()
                if host_valid(name, domain):
                    out.add(name)
        return out
    except Exception as e:
        print(f"  [crt.sh] warn (skipping): {str(e)[:80]}")
        return out

def dns_resolves(host, timeout=2.0):
    try:
        socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return True
    except Exception:
        return False

def dns_bruteforce(domain, wordlist_path=None):
    """Optional: brute-force subdomains from a wordlist + check DNS resolution."""
    out = set()
    if not wordlist_path or not os.path.isfile(wordlist_path):
        return out
    words = []
    with open(wordlist_path) as f:
        for ln in f:
            w = ln.strip().lower()
            if w and w.isalnum() and "-" not in w and len(w) > 0:
                words.append(w)
    words = list(dict.fromkeys(words))  # dedupe, keep order
    print(f"  [dns] brute-force over {len(words)} words")
    def check(w):
        host = f"{w}.{domain}"
        return host if host_valid(host, domain) and dns_resolves(host) else None
    with ThreadPoolExecutor(max_workers=24) as ex:
        for done in as_completed([ex.submit(check, w) for w in words]):
            h = done.result()
            if h: out.add(h)
    return out

def discover_all(domain, subfinder_path="subfinder", dns_wordlist=None):
    print(f"== discovery: {domain} ==")
    sets = {}
    sub = discover_subdomain_source(subfinder_path, domain)
    sets["subfinder"] = sub
    sets["crtsh"] = discover_crtsh(domain)
    sets["dns"] = dns_bruteforce(domain, dns_wordlist) if dns_wordlist else set()
    merged = set()
    for k, v in sets.items():
        merged |= v
        print(f"  [{k}] {len(v)}")
    print(f"  [total deduped] {len(merged)}")
    return merged, sets


def discover_all_bounded(domain, subfinder_path="subfinder", dns_wordlist=None, max_hosts=0):
    """Discover then cap the probe set to max_hosts (0 = unlimited). Returns (merged, sets)."""
    merged, sets = discover_all(domain, subfinder_path, dns_wordlist)
    if max_hosts and len(merged) > max_hosts:
        # prefer canonical/important hosts first (shorter labels = apex/www/api/…),
        # then fill the rest.
        ranked = sorted(merged, key=lambda h: (-1 if h in (domain,"www."+domain) else len(h)))
        merged = set(ranked[:max_hosts])
        print(f"  [capped] probing {len(merged)} hosts (--max-hosts {max_hosts})")
    return merged, sets

# ----------------------------------------------------------------------------
# 2. PROBING (liveness + basic metadata)
#    Routes the GET through a real headless Chromium context so the request
#    carries a genuine browser fingerprint (real TLS handshake, HTTP/2, complete
#    Chrome header set + cookie/Locale/TZ) — not a hand-crafted header string.
#    Falls back to a plain socket/http.client probe when Chromium is unavailable.
# ----------------------------------------------------------------------------
def http_probe_browser(host, timeout=14.0):
    """Probe via real Chromium. Returns dict(url,status,title,redirect,html?) else None."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True,
                                  args=["--no-sandbox","--disable-setuid-sandbox","--disable-gpu"])
            ctx = b.new_context(user_agent=UA_CHROME,
                                locale="en-US", timezone_id="America/New_York",
                                extra_http_headers={"Accept-Language":"en-US,en;q=0.9"},
                                ignore_https_errors=True)
            ok = False
            try:
                resp = ctx.request.get("https://" + host + "/", timeout=int(timeout*1000))  # playwright wants ms
                ok = True
            except Exception:
                pass
            if not ok:
                b.close(); return None
            status = resp.status
            url = resp.url
            txt = resp.text()[:12000] if resp.text() else ""
            m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.I|re.S)
            title = re.sub(r"\s+"," ",m.group(1)).strip()[:120] if m else ""
            redir = resp.headers.get("location","")
            b.close()
            return {"url": f"https://{host}/", "status": status, "title": title,
                    "redirect": redir}
    except Exception:
        try: b.close()
        except Exception: pass
        return None

def http_probe_plain(host, timeout=6.0):
    """Fallback via http.client (no browser). HTTPS only."""
    import http.client, ssl
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, timeout=timeout, context=ctx)
        hdrs = browser_headers(host); hdrs["Accept-Encoding"]="identity"
        conn.request("GET", "/", headers=hdrs)
        resp = conn.getresponse(); status=resp.status
        body = resp.read(6000).decode("utf-8","replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I|re.S)
        title = re.sub(r"\s+"," ",m.group(1)).strip()[:120] if m else ""
        return {"url": f"https://{host}/", "status": status, "title": title,
                "redirect": resp.getheader("Location","")}
    except Exception:
        return None

def http_probe(host, timeout=6.0):
    r = http_probe_browser(host, timeout=timeout)   # genuine browser fingerprint
    if r is None:
        r = http_probe_plain(host, timeout=timeout) # graceful fallback
    return r

def probe_all(hosts, max_workers=24, browser=False):
    """Probe a set of hosts in parallel. Default = fast plain (http.client) probe;
    browser=True routes each GET through real headless Chromium (real TLS/HTTP2
    fingerprint) — slower but more realistic and less likely to be bot-blocked.
    Returns {host: result_meta} for live hosts."""
    live = {}
    fn = http_probe_browser if browser else http_probe_plain
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(fn, h): h for h in hosts}
        for fu in as_completed(futs):
            h = futs[fu]
            r = fu.result()
            if r: live[h] = r
    return live


# ----------------------------------------------------------------------------
# 2B. SCRAPE — per-live-host content surface (XSS/attack-surface aid)
# ----------------------------------------------------------------------------
TECH_MARKERS = {
    "wordpress": re.compile(r"wp-content|wp-includes|wordpress", re.I),
    "drupal": re.compile(r"drupal|sites/default/files", re.I),
    "joomla": re.compile(r"joomla", re.I),
    "react": re.compile(r"(^|[^a-z])react([^a-z]|$)", re.I),
    "vue": re.compile(r"vue\.(min\.)?js|id=\"app\"|v-app", re.I),
    "angular": re.compile(r"ng-version|ng-app|angular", re.I),
    "next.js": re.compile(r"__NEXT_DATA__|_next/static", re.I),
    "gatsby": re.compile(r"gatsby|___gatsby", re.I),
    "laravel": re.compile(r"laravel|csrfmiddlewaretoken|x-csrf-token.*laravel", re.I),
    "django": re.compile(r"csrfmiddlewaretoken|django", re.I),
    "rails": re.compile(r"rails|csrf-token|data-turbolinks", re.I),
    "asp.net": re.compile(r"__VIEWSTATE|aspnet", re.I),
    "php": re.compile(r"\.php[?/]|php", re.I),
    "nginx": re.compile(r"nginx", re.I),
    "apache": re.compile(r"apache", re.I),
    "cloudflare": re.compile(r"cloudflare|__cf_|cf-ray", re.I),
    "google-analytics": re.compile(r"google-analytics|gtag\(", re.I),
    "jquery": re.compile(r"jquery", re.I),
    "bootstrap": re.compile(r"bootstrap", re.I),
    "font-awesome": re.compile(r"font-awesome|fa[srb]?\s", re.I),
}

def scrape_host(host, timeout=12.0):
    """Fetch the root HTML of a live host and extract a bug-bounty-relevant
    surface: internal+external links, forms (params/actions), scripts, and a
    tech-stack fingerprint (from HEADERS + HTML markers). Returns dict or None.

    Purely passive GET of the root page; does NOT submit forms or follow links.
    """
    import http.client, ssl
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, timeout=timeout, context=ctx)
        hdrs = browser_headers(host); hdrs["Accept-Encoding"] = "identity"
        conn.request("GET", "/", headers=hdrs)
        resp = conn.getresponse()
        status = resp.status
        body = resp.read(400000).decode("utf-8", "replace")
        headers = dict((k.lower(), v) for k, v in resp.getheaders())
        ctype = headers.get("content-type", "")
        if "html" not in ctype and "htm" not in ctype:
            # Not HTML — record as non-HTML endpoint with its content-type
            return {"host": host, "status": status, "content_type": ctype,
                    "size": len(body), "html": False, "links": 0, "forms": 0,
                    "scripts": 0, "params": [], "tech": {"content-type": ctype}, "note": "non-HTML"}
        # --- links ---
        links = re.findall(r"(?:href|src)=[\"']([^\"']+)[\"']", body)
        ext = set(); internal = set()
        for u in links[:2000]:
            low = u.lower()
            if low.startswith(("http://", "https://")):
                ext.add(u)
            elif low.startswith("//"):
                ext.add(u)                 # protocol-relative external reference
            elif low.startswith(("/", "#", "?")):
                internal.add(u)            # same-host paths/anchors
            else:
                internal.add(u)            # relative path -> same host
        # --- forms + params ---
        forms = re.findall(r"<form\b[^>]*action=[\"']([^\"']*)[\"'][^>]*>|<form\b[^>]*>", body, re.I)
        # Extract name= values but EXCLUDE <meta name=...> tags (viewport/description/
        # keywords/etc are tag names, not form parameters) — those would be false positives
        # that inflate the attack-surface param count.
        body_no_meta = re.sub(r"<meta\b[^>]*>", " ", body, flags=re.I)
        param_names = re.findall(r'name=[\"\']([^\"\']{2,60})[\"\']', body_no_meta)
        params = list(dict.fromkeys(p for p in param_names
                                    if p.lower() not in {"submit","button","viewstate"}))[:40]
        # --- scripts ---
        scripts = re.findall(r"<script\b[^>]*src=[\"']([^\"']+)[\"']", body)
        # --- tech fingerprint from headers + html ---
        tech = {}
        for name, rx in TECH_MARKERS.items():
            if rx.search(headers.get("server","") + " " + headers.get("x-powered-by","") + " " + body):
                tech[name] = True
        if headers.get("x-powered-by"): tech["x-powered-by"] = headers["x-powered-by"]
        if headers.get("server"): tech["server"] = headers["server"]
        return {"host": host, "status": status, "content_type": ctype, "size": len(body),
                "html": True, "links": len(ext)+len(internal), "ext_links": len(ext),
                "internal_links": len(internal), "forms": len(forms),
                "scripts": len(scripts), "params": params, "tech": tech,
                "redirect": headers.get("location","")}
    except Exception:
        return None

# ----------------------------------------------------------------------------
# 3. SCREENSHOTS via playwright headless chromium
# ----------------------------------------------------------------------------
def shoot(host, out_dir, timeout=20, width=1280, height=800, quality=None,
          grab_html=False, js_wait=8.0):
    """Screenshot a host with playwright. Returns path if saved.
    - quality: screenshot dir quality 1-100 for JPEG, or None for PNG (lossless).
    - grab_html: also return the post-load DOM/html along with the path.
    - js_wait: how long to allow the page JS/SPA to settle before shooting
      (default 8s). The capture uses `networkidle` with a fixed settle wait as
      fallback so SPAs that keep polling are still captured after the *rendered*
      DOM (not the static first paint).
    Returns path (str) by default; (path, html) if grab_html=True.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return (None, None) if grab_html else None
    path = os.path.join(out_dir, re.sub(r"[^a-z0-9.-]", "_", host) + ".png")
    html = None
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True,
                                  args=["--no-sandbox", "--disable-setuid-sandbox", "--disable-gpu"])
            ctx = b.new_context(viewport={"width": width, "height": height},
                                user_agent=UA_CHROME, ignore_https_errors=True,
                                locale="en-US", timezone_id="America/New_York")
            pg = ctx.new_page()
            url = f"https://{host}/"
            # --- JS-render settle: prefer networkidle (wait for SPA to finish
            # async loads), fall back to domcontentloaded + fixed settle wait
            # for pages that never go network-idle (polllers/long-lived sockets).
            settled = False
            try:
                pg.goto(url, timeout=12000, wait_until="networkidle")
                settled = True
            except Exception:
                try:
                    pg.goto(url, timeout=12000, wait_until="domcontentloaded")
                except Exception:
                    pass
            # give already-loaded JS a final settle window AFTER nav completes
            try:
                wait_ms = 2500 if settled else int(js_wait * 1000)
                pg.wait_for_timeout(wait_ms)
            except Exception:
                pass
            if quality and quality < 100:
                pg.screenshot(path=path, type="jpeg", quality=max(10, min(100, quality)))
            else:
                pg.screenshot(path=path, type="png")
            if grab_html:
                try: html = pg.content()[:300000]
                except Exception: pass
            b.close()
        saved = path if os.path.isfile(path) else None
        return (saved, html) if grab_html else saved
    except Exception:
        return (None, None) if grab_html else None

# ----------------------------------------------------------------------------
# 4A. NAMING PATTERN + ENTROPY
# ----------------------------------------------------------------------------
TOKEN_STOP = {"www","com","org","net","co","io","app"}
ENV_TOKENS = {"dev","staging","stage","prod","production","test","testing","qa","pre","beta",
              "alpha","demo","sandbox","uat","uat2","dev1","dev2","canary","rc","review","temp",
              "internal","int","external","ext","public","pub","auth","login","login2","vpn","remote"}
# Common role tokens are EXPECTED subdomain names — their singleness is not an outlier signal.
ROLE_TOKENS = {"api","admin","app","apps","mail","mailserver","imap","smtp","pop","webmail",
               "blog","docs","wiki","support","help","status","graphql","cdn","static","assets",
               "img","images","media","shop","store","portal","dashboard","console","panel",
               "database","db","dbadmin","backup","ftp","git","svn","vpn","remote","office",
               "cms","sso","id","identity","auth2","oauth","account","accounts","user","users",
               "members","client","clients","partner","partners","internal","intranet","extranet",
               "web","www2","mobile","m","wifi","ns","ns1","ns2","mx","smtp2","pop3"}
ROLE_TEST = lambda t: t in TOKEN_STOP or t in ENV_TOKENS or t in ROLE_TOKENS

def label(host, domain):
    """Strip the root domain -> sub label. e.g. 'api.dev.example.com'-> 'api.dev'."""
    if host == domain:
        return "www"   # apex == root; treat as canonical 'www' role (expected, normal)
    lbl = host[:-(len(domain)+1)] if host.endswith(domain) and len(host)>len(domain) else host
    return lbl

def split_tokens(lbl):
    """Flatten subdomain label into meaningful tokens (split on '.' and '-')."""
    toks=[]
    for part in lbl.split("."):
        for t in re.split(r"[-_]", part):
            if t: toks.append(t.lower())
    return toks

def host_entropy(host):
    """Shannon entropy over the labels; high entropy = likely random/automated."""
    from math import log2
    lbl = host
    counts = Counter(lbl)
    n = len(lbl) or 1
    return -sum((c/n)*log2(c/n if c else 1) for c in counts.values())

def naming_features(lbl):
    """Return (num_parts, tokens, env_markers, has_random_suffix, digit_runs, entropy)."""
    toks = split_tokens(lbl)
    parts = lbl.split(".")
    env = [t for t in toks if t in ENV_TOKENS]
    random_suffix = any(re.search(r"\d{4,}", t) or len(t)>=8 and t not in ENV_TOKENS
                        for t in toks)
    digit_runs = [len(m) for t in toks for m in re.findall(r"\d+", t)]
    ent = host_entropy(lbl)
    return {"parts": len(parts), "tokens": toks, "env": env,
            "random_suffix": random_suffix, "max_digit_run": max(digit_runs) if digit_runs else 0,
            "entropy": ent}

# ----------------------------------------------------------------------------
# 4B. IMAGE dHash + CLUSTERING
# ----------------------------------------------------------------------------
def dhash(im, size=(16,8)):
    """Perceptual-ish hash via row-gradient difference (dHash). Returns int."""
    gray = im.convert("L").resize((size[0]+1, size[1]))
    arr = np.asarray(gray, dtype=np.int32)
    # rows differing between adjacent cols; pack bits
    bits=[]
    for y in range(size[1]):
        for x in range(size[0]):
            bits.append(1 if arr[y,x] > arr[y,x+1] else 0)
    val=0
    for b in bits:  val=(val<<1)|b
    return val

def hamming(a,b):
    x=a^b; c=0
    while x: c+=x&1; x>>=1
    return c

def load_image(path):
    try:
        with Image.open(path) as im:
            return im.convert("RGB")
    except Exception:
        return None

# ----------------------------------------------------------------------------
# 5. OUTLIER SCORES
# ----------------------------------------------------------------------------
def score_name_outlier(lbl, all_labels):
    """Score 0..1 how anomalous a subdomain name is vs the *convention* of the
    peer set (not raw token singleness — on a real domain most names are unique).

    Anomalous = structural deviation from the dominant pattern:
      - deeper than the typical label depth (many parts)
      - uses '-'/'_' joins that the convention doesn't
      - numeric/heavy tokens, random-looking high-entropy suffixes
      - env markers (dev/staging/api-v2) — HIGH value to a bug-hunter
    A unique-but-simple single-token name (ahoy.docker.com) stays NORMAL.
    """
    feats = naming_features(lbl)
    toks = feats["tokens"]
    ent = feats.get("entropy", host_entropy(lbl))
    # ---- the peer "convention" ----
    depths = [1 + L.count(".") for L in all_labels]           # label-depth of each host
    median_depth = statistics.median(depths) if depths else 1
    # how often hyphens appear across the set (if rare, a hyphthenated host stands out)
    hyphen_frac = statistics.mean(1 if "-" in L else 0 for L in all_labels)
    # ---- anomaly signals ----
    depth = feats["parts"]
    depth_dev = max(0.0, (depth - median_depth)) / max(1.0, median_depth)   # deeper than normal
    hyphen_dev = (1.0 if ("-" in lbl and hyphen_frac < 0.5) else
                  0.0 if ("-" not in lbl) else 0.15)
    # random / non-word tokens
    has_random = feats.get("random_suffix", False) or bool(re.search(r"\d{3,}", lbl))
    random_sig = 1.0 if has_random else 0.0
    # env markers (hunters value these: staging/dev/test = likely more attack surface)
    env_sig = 0.7 if feats.get("env") else 0.0
    # entropy: high-entropy string (random/bloat) is a stronger anomaly than low
    ent_norm = min(1.0, max(0.0, (ent - 0.9) / 1.4))          # typical 0.5-1.0; random >2
    # numeric-heavy label
    num_parts = sum(1 for t in toks if re.fullmatch(r"\d+", t))
    num_sig = min(1.0, num_parts / 2.0)
    # combined (weighted; env+depth+random are the strongest hunter signals)
    score = (0.30*depth_dev + 0.20*hyphen_dev + 0.25*random_sig +
             0.35*ent_norm + 0.35*num_sig)
    # env markers are a BONUS (pull interesting-but-not-anomalous subdomains up)
    if env_sig: score = 0.7*score + 0.3*env_sig
    return min(1.0, score)

def score_visual_outlier(path):
    im = load_image(path)
    if im is None: return None
    h = dhash(im)
    return h, im.size

def visual_mean_distance(h, hashes):
    """mean Hamming distance of this hash to all others (0..128); normalized.
    Retained for backward-compat / debugging; main() now uses cluster-based
    scoring (visual_cluster_scores) which is more discriminating.
    """
    if not hashes: return 0.0
    ds = [hamming(h, o)/128.0 for o in hashes]
    return statistics.mean(ds)


def cluster_hashes(hashes, thresh=22):
    """Bottom-up cluster a list of dHash ints by Hamming distance.

    Two hashes join the same cluster if their pairwise hamming distance (of 128)
    is <= thresh. Greedy: each hash joins the first cluster it is within-thresh
    of, else starts a new one. A cluster may end up with 1 member (an isolated
    visual identity).
    Returns list of clusters, each a set of input indices.
    """
    clusters = []                      # each cluster = set of indices
    for idx, h in enumerate(hashes):
        placed = None
        for ci, c in enumerate(clusters):
            # join if close to ANY member (typical for near-duplicate pages)
            if any(hamming(h, hashes[mi]) <= thresh for mi in c):
                placed = ci
                break
        if placed is None:
            clusters.append({idx})
        else:
            clusters[placed].add(idx)
    return clusters


def visual_cluster_scores(host_hashes):
    """Map host->hashes to (cluster_id, outlier_score 0..1).

    For each host compute:
      - membership in a dHash cluster (near-duplicate pages group together)
      - visual outlier = 1 - (mean normalized similarity to its own cluster's
        centroid). A host is a visual OUTLIER when it looks different even from
        the pages it most resembles (high intra-cluster distance), or when it is
        isolated (singleton cluster -> no visual peers at all).
    Returns {host: {"cluster": idx, "size": n, "score": 0..1}}.
    """
    idxs = list(host_hashes.keys())
    hs = [host_hashes[i] for i in idxs]
    clusters = cluster_hashes(hs)

    # assign each host index -> cluster id
    cluster_of = {}
    for cid, members in enumerate(clusters):
        for idx in members:
            cluster_of[idx] = cid

    out = {}
    for j, idx in enumerate(idxs):
        c = cluster_of[j]
        members = [k for k in range(len(idxs)) if cluster_of[k] == c]
        peers = [k for k in members if k != j]
        if peers:
            # distance of this host to the centroid (mean hash of its peers)
            centroid = int(round(statistics.mean([hs[k] for k in peers])))
            sim = 1.0 - hamming(hs[j], centroid) / 128.0
            score = 1.0 - sim               # 1 = completely unlike its own peers
            # small-cluster bump: 1- or 2-member clusters are a weaker "peer
            # set", so moderate a host that is at all different from its few
            # peers. Never overrides a genuine near-duplicate (score~0).
            if len(members) <= 2 and score > 0.25:
                score = max(score, 0.60)
        else:
            # singleton cluster: no visual peers at all -> clearly a distinct look
            score = 0.90
        out[idx] = {"cluster": c, "size": len(members), "score": min(1.0, score)}
    return out

# ----------------------------------------------------------------------------
# REPORT (HTML + terminal)
# ----------------------------------------------------------------------------
def render_html(domain, rows, out_file):
    from PIL import Image as _I
    cards=[]
    for r in rows:
        thumb = ""
        if r.get("shot"):
            try:
                with _I.open(r["shot"]) as im: im.thumbnail((320,200)); im.save(r["thumb"]); thumb=r["thumb"]
            except Exception: pass
        score = r.get("score",0.0)
        cls = "out" if score>=0.55 else ("warn" if score>=0.35 else "norm")
        cards.append(f"""
        <div class="card {cls}">
          <div class="bar">score {score:.2f}</div>
          <div class="host">{r['host']}</div>
          <div class="meta">[{r.get('status','-')}] {r.get('title','')}</div>
          {f"<img src='{os.path.basename(thumb)}'>" if thumb else "<div class='noshot'>no shot</div>"}
          <div class="sub">{r.get('reason','')}</div>
        </div>""")
    html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Subdomain Pattern Report — {domain}</title>
<style>
 body{{background:#0b0e14;color:#d8dee9;font:13px/1.4 'JetBrains Mono',monospace;margin:24px}}
 h1{{color:#88c0d0;font-size:18px}} h2{{color:#81a1c1;font-size:15px;margin-top:26px}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px}}
 .card{{background:#10131b;border:1px solid #2a3040;border-radius:8px;padding:12px}}
 .card.out{{border:2px solid #bf616a}} .card.warn{{border:2px solid #d08770}} .card.norm{{border:1px solid #2a3040}}
 .bar{{color:#88c0d0;font-size:11px;margin-bottom:4px}}
 .host{{color:#eceff4;font-weight:bold;font-size:14px}}
 .meta{{color:#6b7280;font-size:11px;margin:3px 0}}
 img{{max-width:100%;border:1px solid #333;margin-top:6px}}
 .sub{{color:#a3be8c;font-size:11px;margin-top:6px}}
 .noshot{{color:#4c566a;border:1px dashed #333;padding:24px;text-align:center}}
</style></head><body>
<h1>Subdomain Pattern Analyzer — {domain} <span style="font-size:11px;color:#6b7280">{len(rows)} live hosts, {dt.datetime.now():%Y-%m-%d %H:%M}</span></h1>
<div class="grid">{''.join(cards)}</div>
</body></html>"""
    open(out_file,"w").write(html)

# ----------------------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Subdomain pattern analyzer — discover subdomains, "
                                  "screenshot live hosts, find naming/visual patterns, highlight outliers.")
    ap.add_argument("domain", help="root domain, e.g. example.com")
    ap.add_argument("--out", default=None, help="output dir (default ./subout-{domain})")
    ap.add_argument("--subfinder-path", default="subfinder")
    ap.add_argument("--dns-wordlist", default=None)
    # ---- scope control ----
    ap.add_argument("--max-shots", type=int, default=0, help="cap screenshots (0=all)")
    ap.add_argument("--max-hosts", type=int, default=0, help="cap discovered hosts to probe (0=all)")
    ap.add_argument("--include", default=None, metavar="FILE", help="accept-list: only probe/analyze hosts/patterns in FILE (one per line; '*' wildcards)")
    ap.add_argument("--exclude", default=None, metavar="FILE", help="deny-list: skip hosts/patterns in FILE")
    ap.add_argument("--min-size", type=int, default=0, metavar="BYTES", help="drop live hosts from screenshots/scrape whose HTML body is smaller than this")
    ap.add_argument("--max-size", type=int, default=0, metavar="BYTES", help="drop live hosts whose HTML body is larger than this (0=unlimited)")
    # ---- rate control / politeness ----
    ap.add_argument("--rate-limit", type=float, default=0.0, metavar="RPS", help="max requests/second across probes+screenshots (0=unlimited). Auto-backoff on errors.")
    # ---- behavior ----
    ap.add_argument("--name-only", action="store_true", help="skip screenshots (naming/entropy only)")
    ap.add_argument("--probe-only", action="store_true", help="discover+probe, no screenshots, print live hosts")
    ap.add_argument("--browser-probe", action="store_true", help="probe via real headless Chromium (real TLS/HTTP2 fingerprint, slower); default is fast http.client")
    ap.add_argument("--scrape", action="store_true", help="fetch each live host's HTML and extract links/forms/params/tech fingerprint (XSS attack-surface aid)")
    ap.add_argument("--scrape-file", default=None, metavar="PATH", help="write the scrape surface data (all hosts) to this JSON file")
    # ---- screenshot options ----
    ap.add_argument("--shot-width", type=int, default=1280, help="screenshot viewport width")
    ap.add_argument("--shot-height", type=int, default=800, help="screenshot viewport height")
    ap.add_argument("--shot-quality", type=int, default=None, metavar="1-100", help="JPEG screenshot quality (default PNG lossless)")
    ap.add_argument("--js-wait", type=float, default=8.0, metavar="SEC", help="JS/SPA settle window for screenshots (default 8s; networkidle preferred, this is the fallback)")
    ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args()
    domain = a.domain.lower().lstrip("*.").strip()
    out = a.out or f"subout-{domain}"
    os.makedirs(out, exist_ok=True)
    t0=_time.time()

    print(BANNER)
    print(f"[The XSS Rat] target={domain} dir={out} "
          f"name_only={a.name_only} max_hosts={a.max_hosts} "
          f"rate_limit={a.rate_limit or 'off'} scrape={a.scrape}")

    # 1. discovery
    merged, sets = discover_all_bounded(domain, a.subfinder_path, a.dns_wordlist, a.max_hosts)
    # Always include the apex (root) host — often the most important endpoint.
    merged.add(domain)
    # Apply accept/deny lists (scope control)
    merged, n_inc, n_exc = apply_host_filters(merged, domain, a.include, a.exclude)
    if a.include or a.exclude:
        print(f"  [scope] include={n_inc or 'off'} exclude={n_exc or 'off'} -> {len(merged)} hosts kept")

    # rate limiter (shared across probe + screenshots + scrape)
    limiter = RateLimiter(rate=a.rate_limit)

    # 2. probe
    def _probe_bounded(host):
        limiter.wait()
        r = (http_probe_browser(host, timeout=12.0) if a.browser_probe
             else http_probe_plain(host, timeout=8.0))
        if r is None:
            limiter.note_error()
        else:
            limiter.note_ok()
        return r

    print(f"== probing {len(merged)} hosts ({'browser-fingerprint' if a.browser_probe else 'fast plain'} mode) ==")
    live = {}
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(_probe_bounded, h): h for h in merged}
        for fu in as_completed(futs):
            h = futs[fu]; r = fu.result()
            if r: live[h] = r
    print(f"  live: {len(live)} (rate-limit errors: {limiter.errors})")
    live_hosts = sorted(live)

    if a.probe_only:
        for h in sorted(live):
            m=live[h]; print(f"  {h}\t[{m['status']}]\t{m['title']}")
        # save raw hosts list
        with open(os.path.join(out,"live_hosts.txt"),"w") as f:
            for h in live_hosts: f.write(f"https://{h}/\t[{live[h]['status']}]\t{live[h]['title']}\n")
        print(f"wrote {os.path.join(out,'live_hosts.txt')}")
        return

    # size filter: which live hosts qualify for screenshots/scrape
    def _in_size_budget(host):
        """Check --min-size/--max-size against the probe body size (probe already
        fetched; approximate via stored size if available, else assume pass)."""
        if not (a.min_size or a.max_size):
            return True
        size = live[host].get("size", 0)
        if a.min_size and size and size < a.min_size: return False
        if a.max_size and size and size > a.max_size: return False
        return True

    # 3. screenshots (unless name-only or probe-only)
    shots={}
    if not a.name_only:
        eligible = [h for h in live_hosts if _in_size_budget(h)]
        cap = a.max_shots if a.max_shots>0 else len(eligible)
        todo = eligible[:cap]
        if a.min_size or a.max_size:
            print(f"  [size-filter] {len(live_hosts)-len(eligible)} dropped outside {a.min_size or 0}..{a.max_size or '∞'} bytes")
        print(f"== screenshots ({len(todo)}) ==")
        def _shot_bounded(h):
            limiter.wait()
            p = shoot(h, out, timeout=20, width=a.shot_width, height=a.shot_height,
                      quality=a.shot_quality, js_wait=a.js_wait)
            if p is None: limiter.note_error()
            else: limiter.note_ok()
            return p
        with ThreadPoolExecutor(max_workers=max(1, a.workers//2)) as ex:
            futs={ex.submit(_shot_bounded,h):h for h in todo}
            for i,fu in enumerate(as_completed(futs),1):
                h=futs[fu]; p=fu.result()
                shots[h]=p
                print(f"   [{i}/{len(todo)}] {h} {'shot ok' if p else 'shot failed'}")
    else:
        print("== name-only: skipping screenshots ==")

    # 3B. scrape mode (optional): passive HTML surface per live host
    scrapes = {}
    if a.scrape:
        scr_eligible = [h for h in live_hosts if _in_size_budget(h)]
        print(f"== scrape ({len(scr_eligible)} hosts) ==")
        def _scrape_bounded(h):
            limiter.wait()
            s = scrape_host(h, timeout=12.0)
            if s is None: limiter.note_error()
            else: limiter.note_ok()
            return s
        with ThreadPoolExecutor(max_workers=max(1,a.workers//2)) as ex:
            futs={ex.submit(_scrape_bounded,h):h for h in scr_eligible}
            for fu in as_completed(futs):
                s = fu.result()
                if s: scrapes[s["host"]] = s
        # summary of the richest surfaces
        tabs = {h:s for h,s in scrapes.items() if s and s.get("html")}
        interesting = sorted(tabs.items(), key=lambda kv: -(len(kv[1].get("params",[])) + kv[1].get("forms",0)*3 + len(kv[1].get("tech",{}))))
        print(f"  scraped {len(scrapes)} hosts; most interesting (params+forms+tech):")
        for h, s in interesting[:8]:
            tech = ",".join(sorted(s.get("tech",{}).keys()))[:40]
            print(f"    {h:<40s} forms={s.get('forms',0)} params={len(s.get('params',[]))} links={s.get('links',0)} [{tech}]")
        if a.scrape_file:
            with open(a.scrape_file,"w") as f:
                json.dump({"domain":domain,"hosts":scrapes}, f, indent=2, default=str)
            print(f"  scrape data -> {a.scrape_file}")

    # 4. naming features / outliers
    labels={h:label(h,domain) for h in live_hosts}
    name_scores={h:score_name_outlier(labels[h], list(labels.values())) for h in live_hosts}

    # 5. visual hashes + cluster-based outlier scoring (post-JS-render shots)
    vis={}
    for h in live_hosts:
        if h in shots and shots[h]:
            res=score_visual_outlier(shots[h])
            if res: vis[h]=res[0]
    if vis:
        clusters = visual_cluster_scores(vis)   # -> {host: {cluster,size,score}}
    else:
        clusters = {}

    # 6. combined report
    rows=[]
    for h in live_hosts:
        name_score = name_scores[h]
        clo = clusters.get(h, {})
        vis_score = clo.get("score", 0.35 if h in vis else 0.0)  # no-shot gets neutral-ish
        # liveness silhouette: if it probed live but shot failed -> slightly anomalous
        live_sil = 0.0
        if h in shots and shots[h] is None: live_sil=0.6
        elif h not in vis: live_sil=0.2
        score = 0.45*name_score + 0.35*vis_score + 0.20*live_sil
        reasons=[]
        if name_score>=0.6: reasons.append("anomalous name (deep/env/random-vs-convention)")
        elif name_score>=0.45: reasons.append("unusual name structure")
        if vis_score>=0.5: reasons.append("visually dissimilar to peers")
        if clo and clo.get("size", 1) <= 2 and vis_score >= 0.5:
            reasons.append(f"no visual peers (cluster size {clo['size']})")
        if live_sil>=0.5: reasons.append("live but no screenshot")
        if not reasons: reasons.append("typical")
        rows.append({"host":h,"score":round(score,3),"name_score":round(name_score,3),
                     "vis_score":round(vis_score,3),
                     "vis_cluster":clo.get("cluster"),"vis_cluster_size":clo.get("size"),
                     "status":live[h].get("status"),
                     "title":live[h].get("title",""),"shot":shots.get(h),
                     "reason":"; ".join(reasons),
                     "thumb": os.path.join(out, "thumb-"+os.path.basename(shots[h])) if shots.get(h) else None})
    rows.sort(key=lambda r:-r["score"])

    # save JSON
    with open(os.path.join(out,"report.json"),"w") as f:
        json.dump({ "domain":domain, "generated":dt.datetime.now().isoformat(),
                    "hosts": rows }, f, indent=2, default=str)

    # HTML (thumbnails dir)
    thumbs_dir=os.path.join(out,"thumbs"); os.makedirs(thumbs_dir,exist_ok=True)
    for r in rows:
        if r["shot"]:
            try:
                with Image.open(r["shot"]) as im: im.thumbnail((320,200)); im.save(os.path.join(thumbs_dir,"thumb-"+os.path.basename(r["shot"])))
                r["thumb"]=os.path.join(thumbs_dir,"thumb-"+os.path.basename(r["shot"]))
            except Exception: r["thumb"]=None
    render_html(domain, rows, os.path.join(out,"report.html"))

    # terminal summary
    n_out=sum(1 for r in rows if r["score"]>=0.55); n_warn=sum(1 for r in rows if 0.35<=r["score"]<0.55)
    print("\n"+"="*66)
    print(f"REPORT for {domain} — {len(rows)} live hosts | {n_out} OUTLIERS, {n_warn} borderline")
    print("="*66)
    for r in rows[:14]:
        flag = "!!" if r["score"]>=0.55 else ("?" if r["score"]>=0.35 else "  ")
        print(f" {flag} {r['score']:.2f} (n={r['name_score']:.2f}) {r['host']:<44s} [{r['status']}] {r['reason']}")
    print("\nfull JSON:", os.path.join(out,"report.json"))
    print("full HTML:", os.path.join(out,"report.html"))
    print(f"done in {_time.time()-t0:.1f}s")

if __name__=="__main__":
    main()
