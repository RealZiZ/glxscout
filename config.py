import os
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

AI_PROVIDER: str = os.getenv("AI_PROVIDER", "openai")

OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
CLAUDE_API_KEY: str = os.getenv("CLAUDE_API_KEY", "")
GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
MISTRAL_API_KEY: str = os.getenv("MISTRAL_API_KEY", "")
GROK_API_KEY: str = os.getenv("GROK_API_KEY", "")
OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")

FIRM_NAME: str = os.getenv("FIRM_NAME", "Your Security Firm")
FIRM_TAGLINE: str = os.getenv("FIRM_TAGLINE", "Cybersecurity You Can Trust")
FIRM_LOCATION: str = os.getenv("FIRM_LOCATION", "Your City, Country")

TARGET_LOCATION: str = os.getenv("TARGET_LOCATION", "Your City, Country")
SCAN_DELAY: float = 1.5
MAX_BUSINESSES: int = 50
CATEGORY_BATCH_SIZE: int = 8
REQUEST_TIMEOUT: int = 15

BUSINESS_CATEGORIES: list[str] = [
    "dental clinics",
    "medical clinics and family doctors",
    "optometrists and eye care",
    "physiotherapy and rehabilitation",
    "chiropractors",
    "pharmacies",
    "veterinarians and pet clinics",
    "mental health therapists and counsellors",
    "law firms and lawyers",
    "accounting and bookkeeping firms",
    "financial advisors and wealth management",
    "insurance brokers",
    "real estate agents and brokerages",
    "mortgage brokers",
    "plumbers and plumbing companies",
    "electricians and electrical contractors",
    "HVAC and heating companies",
    "landscaping and lawn care",
    "general contractors and renovation companies",
    "roofing companies",
    "cleaning services",
    "clothing and fashion boutiques",
    "furniture and home decor stores",
    "jewelry stores",
    "electronics and computer stores",
    "sporting goods stores",
    "restaurants",
    "cafes and coffee shops",
    "bakeries",
    "catering companies",
    "hair salons and barbershops",
    "spas and nail salons",
    "gyms and fitness centres",
    "yoga and pilates studios",
    "tutoring centres",
    "daycares and childcare centres",
    "driving schools",
    "car dealerships",
    "auto repair and mechanic shops",
    "hotels and bed and breakfasts",
    "IT support and managed services",
    "marketing and advertising agencies",
    "photography studios",
    "printing and sign shops",
]

BASE_DIR = Path(__file__).parent
OUTPUT_DIR = BASE_DIR / "reports"
DB_PATH = BASE_DIR / "glxscout.db"
LOG_DIR = BASE_DIR / "logs"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

OPENAI_MODEL = "gpt-4o"
OPENAI_ANALYSIS_MODEL: str = os.getenv("OPENAI_ANALYSIS_MODEL", "gpt-4o")

CLAUDE_ANALYSIS_MODEL: str = os.getenv("CLAUDE_ANALYSIS_MODEL", "claude-sonnet-4-6")

GEMINI_ANALYSIS_MODEL: str = os.getenv("GEMINI_ANALYSIS_MODEL", "gemini-2.0-flash")
GEMINI_BASE_URL: str = "https://generativelanguage.googleapis.com/v1beta/openai/"

MISTRAL_ANALYSIS_MODEL: str = os.getenv("MISTRAL_ANALYSIS_MODEL", "mistral-large-latest")
MISTRAL_BASE_URL: str = "https://api.mistral.ai/v1"

GROK_ANALYSIS_MODEL: str = os.getenv("GROK_ANALYSIS_MODEL", "grok-3-mini")
GROK_BASE_URL: str = "https://api.x.ai/v1"

OLLAMA_ANALYSIS_MODEL: str = os.getenv("OLLAMA_ANALYSIS_MODEL", "llama3.1")

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

WAF_CDN_SIGNATURES = {
    "Cloudflare":     ["cf-ray", "cf-cache-status"],
    "AWS CloudFront": ["x-amz-cf-id", "x-amz-cf-pop"],
    "Akamai":         ["x-akamai-transformed", "x-check-cacheable"],
    "Sucuri":         ["x-sucuri-id", "x-sucuri-cache"],
    "Fastly":         ["x-fastly-request-id"],
    "Imperva":        ["x-iinfo"],
    "Azure CDN":      ["x-azure-ref"],
    "Google Cloud":   ["x-goog-generation", "x-google-backends", "x-goog-request-id"],
    "Vercel":         ["x-vercel-id", "x-vercel-cache"],
    "Netlify":        ["x-nf-request-id"],
    "Fly.io":         ["fly-request-id"],
}

ADMIN_PATHS = [
    "/wp-admin",
    "/wp-login.php",
    "/admin",
    "/administrator",
    "/login",
    "/panel",
    "/cpanel",
    "/webmail",
]

PORTS_TO_CHECK = {
    21:    ("FTP",        "HIGH"),
    22:    ("SSH",        "MEDIUM"),
    23:    ("Telnet",     "CRITICAL"),
    25:    ("SMTP",       "MEDIUM"),
    3306:  ("MySQL",      "CRITICAL"),
    5432:  ("PostgreSQL", "CRITICAL"),
    6379:  ("Redis",      "CRITICAL"),
    27017: ("MongoDB",    "CRITICAL"),
    8080:  ("HTTP-Alt",   "MEDIUM"),
    8443:  ("HTTPS-Alt",  "LOW"),
}

CMS_SIGNATURES = {
    "WordPress":   ["/wp-content/", "/wp-includes/", "wp-json", "wordpress"],
    "Joomla":      ["/components/com_", "joomla", "/media/jui/"],
    "Drupal":      ["/sites/default/", "drupal", "X-Generator: Drupal"],
    "Wix":         ["wix.com", "wixstatic.com", "X-Wix-"],
    "Squarespace": ["squarespace.com", "squarespace-cdn.com"],
    "Shopify":     ["myshopify.com", "cdn.shopify.com", "Shopify.theme"],
    "Webflow":     ["webflow.io", "webflow.com/css"],
    "Ghost":       ["ghost.io", "content/themes/casper"],
    "HubSpot":     ["hs-scripts.com", "hubspot.com/hs-fs"],
    "GoDaddy":     ["godaddysites.com", "secureserver.net"],
}

TECH_SIGNATURES = {
    "React":            ["react.development.js", "react.production.min.js", "__NEXT_DATA__", "data-reactroot"],
    "Vue.js":           ["vue.runtime", "vue.min.js", "data-v-"],
    "Angular":          ["ng-version", "angular.min.js", "angular/core"],
    "jQuery":           ["jquery.min.js", "jquery-", "/jquery/"],
    "Bootstrap":        ["bootstrap.min.js", "bootstrap.min.css", "bootstrap/dist"],
    "Google Analytics": ["google-analytics.com/analytics.js", "gtag/js", "gtag("],
    "Facebook Pixel":   ["connect.facebook.net", "fbq('init'", "fbevents.js"],
    "Hotjar":           ["hotjar.com", "hjid:", "_hjSettings"],
    "Stripe":           ["js.stripe.com", "stripe.js"],
    "PayPal":           ["paypal.com/sdk/js", "paypalobjects.com"],
    "Mailchimp":        ["list-manage.com", "mailchimp", "mc.us"],
    "Intercom":         ["intercom.io", "widget.intercom.io"],
    "Zendesk":          ["zendesk.com/embeddable", "zdassets.com"],
}

RISK_LEVELS = {
    (1, 3):  ("LOW",      "green"),
    (4, 5):  ("MEDIUM",   "yellow"),
    (6, 7):  ("HIGH",     "dark_orange"),
    (8, 10): ("CRITICAL", "red"),
}

def get_risk_label(score: int) -> tuple[str, str]:
    score = max(1, min(int(score), 10))
    for (low, high), (label, colour) in RISK_LEVELS.items():
        if low <= score <= high:
            return label, colour
    return "LOW", "green"

def today_report_dir() -> Path:
    d = OUTPUT_DIR / datetime.now().strftime("%Y-%m-%d")
    d.mkdir(parents=True, exist_ok=True)
    return d
