<div align="center">

```
 ██████╗ ██╗     ██╗  ██╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
██╔════╝ ██║     ╚██╗██╔╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
██║  ███╗██║      ╚███╔╝ ███████╗██║     ██║   ██║██║   ██║   ██║
██║   ██║██║      ██╔██╗ ╚════██║██║     ██║   ██║██║   ██║   ██║
╚██████╔╝███████╗██╔╝ ██╗███████║╚██████╗╚██████╔╝╚██████╔╝   ██║
 ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝   ╚═╝
```

**Passive Reconnaissance & Cybersecurity Lead Generation Platform**

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![OpenAI](https://img.shields.io/badge/AI-OpenAI%20GPT--4o-412991?logo=openai)](https://openai.com)
[![Claude](https://img.shields.io/badge/AI-Anthropic%20Claude-orange)](https://anthropic.com)

</div>

---

## What is GlxScout?

GlxScout is an **AI-powered passive reconnaissance tool** that discovers small-to-medium businesses in a given location, automatically scans their public-facing infrastructure for security issues, and produces **professional PDF reports** with a cold-outreach email draft — all without ever touching a target system intrusively.

It is designed for **security consulting firms** to efficiently identify prospective clients who have measurable cybersecurity gaps, prioritise outreach by risk severity, and deliver a polished first impression.

> **100% passive.** GlxScout only reads publicly available information: DNS records, WHOIS data, HTTP headers, SSL certificates, and Certificate Transparency logs. It never probes for open ports against targets, never attempts authentication, and never sends more than one request per second to any domain.

---

## Features

| Category | What GlxScout checks |
|---|---|
| **Business Discovery** | Uses OpenAI to find real businesses by category and location; filters out domains that don't resolve |
| **SSL / HTTPS** | Certificate validity, expiry countdown, issuer, HTTPS redirect detection (301/302/307/308) |
| **Email Security** | SPF record presence & policy, DMARC presence, policy strength & `p=none` weakness, DKIM detection across 15 common selectors |
| **DNS** | MX records, DNSSEC, domain age, registrar, expiry date & "expiring soon" flag via WHOIS |
| **HTTP Security Headers** | Checks for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; flags dangerous HTTP methods (PUT, DELETE, TRACE) |
| **WAF / CDN Detection** | Header-based and server-value detection for Cloudflare, AWS CloudFront, Akamai, Sucuri, Fastly, Imperva, Azure CDN, Google Frontend/GFE, Vercel, Netlify, Fly.io |
| **CMS Fingerprinting** | Detects WordPress, Joomla, Drupal, Wix, Squarespace, Shopify, Webflow, Ghost, HubSpot, GoDaddy; identifies tech stack (React, Vue, Angular, jQuery, GA, Stripe, etc.) |
| **WordPress Deep Scan** | Version disclosure, readme.html exposure, user enumeration via REST API, xmlrpc.php enabled, debug.log exposed |
| **Sensitive File Exposure** | Checks for exposed `.env`, `backup.zip`, `.git/config`, `phpinfo.php`, `wp-config.php.bak`, server config files, and more — with soft 404 detection to eliminate false positives |
| **Subdomain Enumeration** | DNS brute-force against a curated wordlist + Certificate Transparency log query; wildcard DNS detection prevents false positives |
| **Cookie Security** | Flags cookies missing `HttpOnly`, `Secure`, or `SameSite` attributes |
| **AI Risk Scoring** | GPT-4o or Claude Sonnet analyses all findings, assigns a 1–10 risk score with calibrated severity labels, and writes a plain-English summary |
| **Outreach Email Generation** | AI drafts a complete professional cold-outreach email per business, referencing specific findings |
| **PDF Reports** | Per-business branded PDF with every finding, risk score, issue table, and the AI-generated email |
| **CSV Summary** | One-row-per-business export for CRM import or spreadsheet analysis |
| **SQLite Database** | All scan results, findings, and AI analyses persisted locally |
| **Dead Site Detection** | Offline domains are detected early and skipped — no wasted AI calls or blank PDFs |

---

## Architecture

```
main.py              ← CLI entry point, orchestrates the pipeline
├── discovery.py     ← OpenAI-powered business discovery with DNS pre-validation
├── scanner.py       ← Async passive recon (DNS, SSL, headers, CMS, files, subdomains)
├── analyzer.py      ← AI risk scoring via OpenAI or Claude
├── reporter.py      ← PDF generation (ReportLab) + CSV summary
├── database.py      ← SQLite persistence layer
└── config.py        ← All configuration, constants, and signatures
```

The pipeline runs in four sequential steps:

```
Step 1 — Discovery   → Find N businesses via OpenAI web search
Step 2 — Scanning    → Passive recon checks (async, concurrent per business)
Step 3 — Analysis    → AI risk scoring and email drafting
Step 4 — Reporting   → Per-business PDF + summary CSV
```

---

## Requirements

- Python **3.11 or higher**
- An **OpenAI API key** — always required (used for business discovery regardless of analysis provider)
- One of the following for **AI risk analysis** (your choice at runtime):
  - OpenAI key (already covered above)
  - Anthropic Claude key
  - Google Gemini key
  - Mistral AI key
  - xAI Grok key
  - Ollama running locally (no API key needed)

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/your-username/glxscout.git
cd glxscout

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate        # macOS / Linux
.venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure your environment
cp .env.example .env
# Edit .env and add your API keys
```

---

## Configuration

Copy `.env.example` to `.env` and fill in your keys.

### API keys

| Variable | When required |
|---|---|
| `OPENAI_API_KEY` | **Always** — used for business discovery |
| `CLAUDE_API_KEY` | When `AI_PROVIDER=claude` |
| `GEMINI_API_KEY` | When `AI_PROVIDER=gemini` |
| `MISTRAL_API_KEY` | When `AI_PROVIDER=mistral` |
| `GROK_API_KEY` | When `AI_PROVIDER=grok` |
| *(none)* | When `AI_PROVIDER=ollama` — just have Ollama running |

### AI providers

GlxScout supports **6 providers** for risk analysis. You are prompted to choose at runtime, or set `AI_PROVIDER` in `.env` to skip the prompt:

| Provider | `.env` value | Default model | Notes |
|---|---|---|---|
| OpenAI | `openai` | `gpt-4o` | Default. Also used for discovery. |
| Anthropic Claude | `claude` | `claude-sonnet-4-6` | Strong reasoning, structured output |
| Google Gemini | `gemini` | `gemini-2.0-flash` | Fast and cost-effective |
| Mistral AI | `mistral` | `mistral-large-latest` | European-hosted, GDPR-friendly |
| xAI Grok | `grok` | `grok-3-mini` | Real-time web knowledge |
| Ollama (local) | `ollama` | `llama3.1` | Fully offline, no data sent externally |

To override the model used by any provider, set the corresponding variable in `.env`:

```env
OPENAI_ANALYSIS_MODEL=gpt-4o-mini
CLAUDE_ANALYSIS_MODEL=claude-opus-4-7
GEMINI_ANALYSIS_MODEL=gemini-1.5-pro
MISTRAL_ANALYSIS_MODEL=mistral-medium
GROK_ANALYSIS_MODEL=grok-3
OLLAMA_ANALYSIS_MODEL=mistral
OLLAMA_BASE_URL=http://localhost:11434/v1
```

### Other settings

| Setting | Default | Description |
|---|---|---|
| `MAX_BUSINESSES` | `50` | Max businesses per scan run |
| `SCAN_DELAY` | `1.5s` | Pause between businesses (rate limiting) |
| `REQUEST_TIMEOUT` | `15s` | HTTP request timeout |
| `CATEGORY_BATCH_SIZE` | `8` | Business categories queried per OpenAI call |
| `FIRM_NAME` | `"Your Security Firm"` | Appears in PDF headers and AI email drafts |
| `FIRM_LOCATION` | `"Your City, Country"` | Used in AI system prompt |
| `TARGET_LOCATION` | `"Your City, Country"` | Default scan location |

You can also edit `BUSINESS_CATEGORIES` in `config.py` to add, remove, or replace the categories GlxScout searches for.

---

## Usage

### Sweep all business categories (recommended)

```bash
python main.py
```

This automatically queries all 44 business categories in your configured location, deduplicates results, and scans up to `MAX_BUSINESSES` (default: 50).

### Scan a specific category

```bash
python main.py --category "dental clinics" --limit 20
```

### Different location

```bash
python main.py --location "Austin, Texas" --limit 30
```

### All options

```
usage: main.py [-h] [--location LOCATION] [--category CATEGORY] [--limit LIMIT]

options:
  -h, --help            Show this help message and exit
  --location, -l        Target city/region (default: value of TARGET_LOCATION in .env)
  --category, -c        Business category to scan. Omit to sweep all categories.
  --limit, -n           Max businesses to scan (default: 50)
```

At startup you will be prompted to choose your AI analysis provider:

```
[1] OpenAI    (GPT-4o — default, also used for discovery)
[2] Claude    (Anthropic — requires CLAUDE_API_KEY)
[3] Gemini    (Google — requires GEMINI_API_KEY)
[4] Mistral   (Mistral AI — requires MISTRAL_API_KEY)
[5] Grok      (xAI — requires GROK_API_KEY)
[6] Ollama    (local — requires Ollama running locally)
```

To skip the prompt, set `AI_PROVIDER=<value>` in your `.env` file.

---

## Output

All output is saved to `reports/YYYY-MM-DD/`:

```
reports/
└── 2026-05-14/
    ├── Acme_Dental_report.pdf
    ├── Smith_Law_Firm_report.pdf
    ├── ...
    └── summary.csv
```

### PDF report contents

Each PDF contains:

- **Cover section** — Business name, domain, address, scan date
- **Risk score badge** — 1–10 score with LOW / MEDIUM / HIGH / CRITICAL label
- **Executive summary** — 2–3 sentence plain-English overview written by the AI
- **Top issues table** — 3–5 prioritised findings with severity and business-impact explanation
- **DNS & Email Security** — SPF, DMARC, DKIM, DNSSEC status
- **Domain Registration** — Registrar, domain age, expiry date
- **SSL / HTTPS** — Certificate validity, issuer, expiry, redirect behaviour
- **HTTP Security Headers** — Present vs. missing headers, server version disclosure, dangerous methods
- **WAF / CDN Protection** — Detected provider or "none detected"
- **Cookie Security** — Flags missing HttpOnly / Secure / SameSite
- **Website Technology** — CMS, tech stack, social profiles, contact emails
- **WordPress Analysis** — (when applicable) version, user enumeration, xmlrpc, debug log
- **Subdomain Exposure** — DNS and CT log subdomains, risky ones highlighted
- **Sensitive File Exposure** — Any publicly accessible sensitive files
- **Outreach email** — Ready-to-send cold email referencing specific findings

### CSV summary

The `summary.csv` includes one row per business with: name, domain, address, risk score, risk label, priority, HTTPS status, SPF/DMARC/DKIM status, WAF detection, exposed file counts, subdomain counts, and AI summary.

---

## Risk Score Calibration

The AI is instructed to score based on confirmed passive findings only:

| Finding | Points |
|---|---|
| No HTTPS (unencrypted site) | +2 |
| SSL cert expired or expiring < 14 days | +2 |
| No SPF record | +1 |
| No DMARC record | +1 |
| Exposed critical-severity files *(reliable only)* | +4 |
| WordPress user enumeration *(reliable only)* | +3 |
| WordPress debug.log exposed | +2 |
| WordPress xmlrpc.php enabled | +1 |
| Domain expiring < 30 days *(WHOIS required)* | +2 |
| Risky/sensitive subdomains *(reliable only)* | +1 |
| Admin panels exposed *(reliable only)* | +1 |

**Calibration rules:**
- A typical small business (no HTTPS, no email security, no WordPress issues) scores **4–5 MEDIUM**
- **CRITICAL (8–10)** is reserved for active data exposure, confirmed exploitation vectors, or imminent domain expiry
- Missing security headers, absent WAF, and unavailable WHOIS do **not** affect the score

---

## False Positive Prevention

GlxScout includes several mechanisms to avoid noisy or misleading results:

| Mechanism | What it prevents |
|---|---|
| **DNS pre-validation** | Domains that don't resolve are filtered before scanning begins |
| **Wildcard DNS detection** | If a domain resolves all subdomains (wildcard), subdomain brute-force is skipped entirely |
| **Soft 404 detection** | If a server returns HTTP 200 for random nonexistent paths, sensitive file and admin panel probing is marked unreliable and excluded from scoring |
| **DKIM uncertainty** | If DKIM is not found on any of 15 common selectors, it is reported as "not detected (may exist with custom selector)" rather than a hard FAIL — and does not affect the score |
| **WHOIS gating** | Domain registration data is only factored into scoring when `whois_available=True`; WHOIS timeouts/blocks are shown explicitly |
| **CT log first-label only** | Risky subdomain matching in Certificate Transparency logs checks only the leftmost label, preventing false positives from internal labels |

---

## Supported Business Categories

GlxScout sweeps 44 built-in categories by default:

<details>
<summary>View all categories</summary>

- Dental clinics
- Medical clinics and family doctors
- Optometrists and eye care
- Physiotherapy and rehabilitation
- Chiropractors
- Pharmacies
- Veterinarians and pet clinics
- Mental health therapists and counsellors
- Law firms and lawyers
- Accounting and bookkeeping firms
- Financial advisors and wealth management
- Insurance brokers
- Real estate agents and brokerages
- Mortgage brokers
- Plumbers and plumbing companies
- Electricians and electrical contractors
- HVAC and heating companies
- Landscaping and lawn care
- General contractors and renovation companies
- Roofing companies
- Cleaning services
- Clothing and fashion boutiques
- Furniture and home decor stores
- Jewelry stores
- Electronics and computer stores
- Sporting goods stores
- Restaurants
- Cafes and coffee shops
- Bakeries
- Catering companies
- Hair salons and barbershops
- Spas and nail salons
- Gyms and fitness centres
- Yoga and pilates studios
- Tutoring centres
- Daycares and childcare centres
- Driving schools
- Car dealerships
- Auto repair and mechanic shops
- Hotels and bed and breakfasts
- IT support and managed services
- Marketing and advertising agencies
- Photography studios
- Printing and sign shops

</details>

You can freely edit `BUSINESS_CATEGORIES` in `config.py` to add, remove, or replace categories.

---

## Legal & Ethical Use

**GlxScout is a passive reconnaissance tool.** It:

- Only reads **publicly available** information (DNS records, public HTTP responses, WHOIS data, CT logs)
- Makes at most **one concurrent request per domain** with a 1.5-second delay between businesses
- Does **not** attempt to log in, exploit vulnerabilities, or access any protected resources
- Does **not** perform port scanning against targets
- Logs all activity with timestamps to `logs/` for your own audit trail

**You are responsible for ensuring your use of this tool complies with applicable laws and regulations in your jurisdiction.** In many jurisdictions, even passive scanning without explicit authorisation may have legal implications. Always obtain appropriate permissions before scanning businesses you do not own or operate.

This tool is intended for:
- Authorised security assessments
- Internal infrastructure review
- Security research on domains you own or control
- Lead generation by licensed security consulting firms operating within the law

---

## Customising for Your Firm

To rebrand GlxScout for your own firm, edit these values in `config.py`:

```env
FIRM_NAME=Your Security Firm
FIRM_TAGLINE=Cybersecurity You Can Trust
FIRM_LOCATION=Your City, Country
TARGET_LOCATION=Your City, Country
```

The AI will automatically use these values when writing risk analysis summaries and cold-outreach emails.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
<sub>Built with Python · OpenAI · Anthropic · Google Gemini · Mistral · xAI · Ollama · ReportLab · Rich</sub>
</div>
