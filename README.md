# subdomain-pattern-analyzer

Discover subdomains of a root domain, detect the live ones, screenshot them with a
headless browser (after JS/SPA render), and find the **patterns** — then highlight the
**outliers** that deviate from the norm: unusual names, visually distinct pages,
unexpected liveness silhouettes.

Built for authorized reconnaissance / attack-surface mapping. Target only assets you
are permitted to assess. The tool is passive on discovery and light-touch on probing.

## Pipeline

```
discover ──► subfinder (primary) + crt.sh CT-json (merge/fallback)
            + optional DNS wordlist brute force
probe    ──► fast http.client OR real headless-Chromium fingerprint → capture
            status / title / redirect of each live host
shoot    ──► playwright headless chromium → post-JS-render screenshot (networkidle
            with a settle fallback; --js-wait) per live host
analyze  ──► (A) naming-token pattern + entropy outlier score
             (B) visual dHash → cluster-based outlier score (page deviates from
                 its own visual peer-cluster / has no visual peers)
report   ──► merge scores → ranked outliers + HTML report with thumbnails + JSON
```

**Outlier score** = `0.45·name + 0.35·visual + 0.20·liveness`. Higher = more anomalous
vs the peer group.

## Install

```bash
# python deps (numpy + Pillow for hashing/thumbnails)
python -m pip install numpy pillow        # scipy optional (component analysis)

# screenshot engine: a Chromium/Chrome + playwright
npm i -D puppeteer-core                    # or use system Chrome
# subdomains: subfinder (recommended), httpx optional
```

## Usage

```bash
# full run: discover → probe → screenshot → analyze → report
python3 subdomain_pattern_analyzer.py example.com

# naming/entropy only (fast, no screenshots)
python3 subdomain_pattern_analyzer.py example.com --name-only

# scope control with accept/deny hostlists (glob: *.sub, sub.*, *x1*)
python3 subdomain_pattern_analyzer.py example.com --include allow.txt --exclude deny.txt

# polite / rate-limited (auto-backoff on errors)
python3 subdomain_pattern_analyzer.py example.com --rate-limit 2

# scrape each live host for an attack-surface fingerprint (links/forms/params/tech)
python3 subdomain_pattern_analyzer.py example.com --scrape --scrape-file surface.json

# post-JS-render screenshots with a settle window
python3 subdomain_pattern_analyzer.py example.com --js-wait 8
```

**Output:** `subout-<domain>/report.html` (ranked outlier cards + thumbnails),
`report.json`, and `live_hosts.txt` (with `--probe-only`).

## Key CLI flags

| flag | what it does |
|------|--------------|
| `--name-only` | skip screenshots (naming/entropy only) |
| `--probe-only` | discover+probe, print live hosts, no shots |
| `--scrape` / `--scrape-file` | passive HTML surface per live host (links/forms/params/tech) |
| `--include` / `--exclude` | accept-/deny-list hostlists (glob wildcards) |
| `--rate-limit RPS` | max requests/second across probe+shots+scrape; auto-backoff on errors |
| `--browser-probe` | probe via real headless Chromium (real TLS/HTTP2 fingerprint) |
| `--js-wait SEC` | JS/SPA settle window for screenshots (networkidle preferred) |
| `--shot-width/height/quality` | screenshot viewport / JPEG quality |
| `--max-hosts` / `--max-shots` | caps |
| `--min-size` / `--max-size` | body-size filter for screenshot/scrape eligibility |

## Visual outlier (cluster-based)

Screenshots are captured **after** JS renders (SPAs included). Each page's perceptual
dHash is grouped bottom-up into visual peer-clusters (Hamming threshold 22/128). A host
is a visual outlier when it scores far from **its own cluster's centroid**, or when it is
an isolated singleton (no visual peers at all). Near-duplicate pages (same template /
login / splash) cluster tight — so a lone distinct page stands out.

## Target responsibly

This is a reconnaissance/analysis utility. Do not use it against assets you are not
authorized to assess. Keep probes light-touch; use `--rate-limit` on real targets.
