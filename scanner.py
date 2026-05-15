import asyncio
import ssl
import socket
import re
import time
import random
import string
from datetime import datetime, timezone
from typing import Optional

import aiohttp
import dns.resolver
import dns.exception
import whois

from config import (
    SCAN_DELAY, REQUEST_TIMEOUT, SECURITY_HEADERS,
    ADMIN_PATHS, CMS_SIGNATURES, WAF_CDN_SIGNATURES,
    PORTS_TO_CHECK, TECH_SIGNATURES,
)

SENSITIVE_PATHS = [
    ("/.env",                  "CRITICAL"),
    ("/.git/HEAD",             "CRITICAL"),
    ("/.git/config",           "CRITICAL"),
    ("/.aws/credentials",      "CRITICAL"),
    ("/.bash_history",         "CRITICAL"),
    ("/wp-config.php.bak",     "CRITICAL"),
    ("/config.php.bak",        "CRITICAL"),
    ("/backup.zip",            "CRITICAL"),
    ("/backup.sql",            "CRITICAL"),
    ("/db.sql",                "CRITICAL"),
    ("/database.sql",          "CRITICAL"),
    ("/dump.sql",              "CRITICAL"),
    ("/phpinfo.php",           "HIGH"),
    ("/info.php",              "HIGH"),
    ("/web.config",            "HIGH"),
    ("/server-status",         "HIGH"),
    ("/server-info",           "HIGH"),
    ("/xmlrpc.php",            "HIGH"),
    ("/wp-content/debug.log",  "HIGH"),
    ("/error_log",             "HIGH"),
    ("/debug.log",             "HIGH"),
    ("/config.yml",            "HIGH"),
    ("/config.yaml",           "HIGH"),
    ("/.htaccess",             "MEDIUM"),
    ("/composer.json",         "MEDIUM"),
    ("/package.json",          "MEDIUM"),
    ("/crossdomain.xml",       "MEDIUM"),
    ("/readme.html",           "LOW"),
    ("/license.txt",           "LOW"),
    ("/.DS_Store",             "LOW"),
]

COMMON_SUBDOMAINS = [
    "www", "mail", "webmail", "ftp", "smtp", "pop", "imap",
    "dev", "development", "staging", "stage", "test", "testing", "qa",
    "api", "api2", "rest", "graphql",
    "admin", "administrator", "panel", "dashboard", "control",
    "portal", "intranet", "internal",
    "vpn", "remote", "rdp",
    "app", "beta", "demo",
    "shop", "store", "checkout", "payment",
    "old", "legacy", "backup",
    "cdn", "static", "img", "media", "assets",
    "secure", "login", "auth",
    "git", "gitlab", "jenkins", "ci", "build",
    "jira", "wiki", "docs", "support", "help",
    "crm", "erp", "db", "database",
    "ns1", "ns2", "mx1", "mx2",
    "status", "monitor", "health",
]

RISKY_SUBDOMAINS = {
    "dev", "development", "staging", "stage", "test", "testing", "qa",
    "admin", "administrator", "panel", "dashboard", "control",
    "intranet", "internal", "vpn", "remote", "rdp",
    "old", "legacy", "backup", "db", "database",
    "git", "gitlab", "jenkins", "ci", "crm", "erp",
    "cpanel", "whm", "phpmyadmin", "mysql", "plesk", "directadmin",
}

SOCIAL_PLATFORMS = {
    "Facebook":        ["facebook.com/", "fb.com/"],
    "Instagram":       ["instagram.com/"],
    "LinkedIn":        ["linkedin.com/"],
    "Twitter/X":       ["twitter.com/", "x.com/"],
    "YouTube":         ["youtube.com/"],
    "TikTok":          ["tiktok.com/"],
    "Google Business": ["g.page/", "maps.google.com", "maps.app.goo.gl"],
    "Pinterest":       ["pinterest.com/"],
    "Yelp":            ["yelp.com/biz/"],
}


async def _safe_get(
    session: aiohttp.ClientSession,
    url: str,
    timeout: int = REQUEST_TIMEOUT,
    allow_redirects: bool = True,
) -> Optional[aiohttp.ClientResponse]:
    try:
        resp = await session.get(
            url, timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=allow_redirects, ssl=False,
        )
        return resp
    except Exception:
        return None


async def check_dns(domain: str) -> dict:
    results = {
        "mx_present": False,
        "spf_present": False,
        "spf_policy": "",
        "dmarc_present": False,
        "dmarc_policy": "",
        "dmarc_weak": False,
        "dkim_detectable": False,
        "dkim_selector": "",
        "dnssec_enabled": False,
        "mx_records": [],
        "spf_record": "",
        "dmarc_record": "",
        "errors": [],
    }
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    try:
        mx = resolver.resolve(domain, "MX")
        results["mx_present"] = True
        results["mx_records"] = [str(r.exchange) for r in mx]
    except Exception as e:
        results["errors"].append(f"MX: {e}")

    try:
        txt = resolver.resolve(domain, "TXT")
        for r in txt:
            txt_str = str(r).strip('"')
            if txt_str.startswith("v=spf1"):
                results["spf_present"] = True
                results["spf_record"] = txt_str
                if "+all" in txt_str:
                    results["spf_policy"] = "pass (+all) — DANGEROUS: allows any sender"
                elif "~all" in txt_str:
                    results["spf_policy"] = "softfail (~all) — weak, not enforced"
                elif "-all" in txt_str:
                    results["spf_policy"] = "fail (-all) — strong enforcement"
                elif "?all" in txt_str:
                    results["spf_policy"] = "neutral (?all) — no protection"
                else:
                    results["spf_policy"] = "unspecified"
    except Exception as e:
        results["errors"].append(f"TXT/SPF: {e}")

    try:
        dmarc = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for r in dmarc:
            txt_str = str(r).strip('"')
            if "v=DMARC1" in txt_str:
                results["dmarc_present"] = True
                results["dmarc_record"] = txt_str
                m = re.search(r"p=(\w+)", txt_str)
                if m:
                    policy = m.group(1).lower()
                    results["dmarc_policy"] = policy
                    results["dmarc_weak"] = policy == "none"
    except Exception:
        pass

    _dkim_selectors = (
        "default", "google", "mail", "dkim", "k1", "k2",
        "s1", "s2", "smtp", "email", "mimecast",
        "selector1", "selector2", "mailjet", "sendgrid",
    )
    for selector in _dkim_selectors:
        try:
            resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            results["dkim_detectable"] = True
            results["dkim_selector"] = selector
            break
        except Exception:
            pass

    try:
        resolver.resolve(domain, "DNSKEY")
        results["dnssec_enabled"] = True
    except Exception:
        pass

    return results


async def check_whois(domain: str) -> dict:
    result = {
        "registrar": "",
        "creation_date": "",
        "expiry_date": "",
        "days_until_expiry": None,
        "expiring_soon": False,
        "domain_age_days": None,
        "whois_available": False,
        "error": "",
    }
    try:
        loop = asyncio.get_running_loop()
        w = await loop.run_in_executor(None, whois.whois, domain)

        def _first_date(val):
            if val is None:
                return None
            if isinstance(val, list):
                val = val[0]
            if isinstance(val, datetime):
                return val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val
            return None

        created = _first_date(w.creation_date)
        expiry = _first_date(w.expiration_date)
        now = datetime.now(tz=timezone.utc)

        if w.registrar:
            result["registrar"] = str(w.registrar)
            result["whois_available"] = True
        if created:
            result["creation_date"] = created.strftime("%Y-%m-%d")
            result["domain_age_days"] = (now - created).days
            result["whois_available"] = True
        if expiry:
            result["expiry_date"] = expiry.strftime("%Y-%m-%d")
            days_left = (expiry - now).days
            result["days_until_expiry"] = days_left
            result["expiring_soon"] = days_left < 30
            result["whois_available"] = True
    except Exception as e:
        result["error"] = str(e)
    return result


async def check_ssl(domain: str) -> dict:
    result = {
        "https_enabled": False,
        "cert_valid": False,
        "cert_expiry": "",
        "days_until_cert_expiry": None,
        "cert_expiring_soon": False,
        "issuer": "",
        "subject_alt_names": [],
        "error": "",
    }
    try:
        ctx = ssl.create_default_context()
        loop = asyncio.get_running_loop()

        def _fetch_cert():
            with ctx.wrap_socket(
                socket.create_connection((domain, 443), timeout=REQUEST_TIMEOUT),
                server_hostname=domain,
            ) as ssock:
                return ssock.getpeercert()

        cert = await loop.run_in_executor(None, _fetch_cert)
        result["https_enabled"] = True
        result["cert_valid"] = True

        expiry_str = cert.get("notAfter", "")
        if expiry_str:
            try:
                expiry_dt = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                result["cert_expiry"] = expiry_dt.strftime("%Y-%m-%d")
                days_left = (expiry_dt - datetime.now(tz=timezone.utc)).days
                result["days_until_cert_expiry"] = days_left
                result["cert_expiring_soon"] = days_left < 14
            except ValueError:
                result["cert_expiry"] = expiry_str

        issuer = dict(x[0] for x in cert.get("issuer", []))
        result["issuer"] = issuer.get("organizationName", "")

        sans = []
        for typ, val in cert.get("subjectAltName", []):
            if typ == "DNS":
                sans.append(val)
        result["subject_alt_names"] = sans[:20]

    except ssl.SSLCertVerificationError as e:
        result["https_enabled"] = True
        result["cert_valid"] = False
        result["error"] = f"SSL verification error: {e}"
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        result["error"] = str(e)
    return result


async def check_https_redirect(domain: str, session: aiohttp.ClientSession) -> bool:
    resp = await _safe_get(session, f"http://{domain}", allow_redirects=False)
    if resp is None:
        https_resp = await _safe_get(session, f"https://{domain}")
        return https_resp is not None
    return resp.status in (301, 302, 307, 308) and resp.headers.get("Location", "").startswith("https")


async def check_headers(domain: str, session: aiohttp.ClientSession) -> dict:
    result = {
        "missing_headers": [],
        "present_headers": [],
        "server_disclosed": False,
        "server_value": "",
        "x_powered_by": "",
        "https_redirect": False,
        "raw_headers": {},
        "waf_cdn": None,
        "waf_cdn_detected": False,
        "cookie_issues": [],
        "cookie_count": 0,
        "response_time_ms": None,
        "allowed_methods": [],
        "dangerous_methods": [],
        "error": "",
    }
    url = f"https://{domain}"
    t0 = time.monotonic()
    resp = await _safe_get(session, url)
    if resp is None:
        resp = await _safe_get(session, f"http://{domain}")
    if resp is None:
        result["error"] = "Could not connect"
        return result

    result["response_time_ms"] = int((time.monotonic() - t0) * 1000)
    headers = dict(resp.headers)
    headers_lower = {k.lower(): v for k, v in headers.items()}
    result["raw_headers"] = headers

    for h in SECURITY_HEADERS:
        if any(k.lower() == h.lower() for k in headers):
            result["present_headers"].append(h)
        else:
            result["missing_headers"].append(h)

    server = headers.get("Server", "")
    _generic_servers = {"", "cloudflare", "nginx", "apache", "vercel", "netlify", "google frontend", "fly/2"}
    if server and server.lower() not in _generic_servers:
        result["server_disclosed"] = True
    result["server_value"] = server
    result["x_powered_by"] = headers.get("X-Powered-By", "")

    for provider, sigs in WAF_CDN_SIGNATURES.items():
        if any(sig in headers_lower for sig in sigs):
            result["waf_cdn"] = provider
            result["waf_cdn_detected"] = True
            break
    if not result["waf_cdn_detected"]:
        server_lower = server.lower()
        via = headers_lower.get("via", "").lower()
        if "cloudflare" in server_lower:
            result["waf_cdn"] = "Cloudflare"
            result["waf_cdn_detected"] = True
        elif "vercel" in server_lower:
            result["waf_cdn"] = "Vercel"
            result["waf_cdn_detected"] = True
        elif ("google frontend" in server_lower or "gfe" in server_lower
              or "esf" in server_lower or "1.1 google" in via):
            result["waf_cdn"] = "Google Frontend"
            result["waf_cdn_detected"] = True
        elif "netlify" in server_lower:
            result["waf_cdn"] = "Netlify"
            result["waf_cdn_detected"] = True

    raw_cookies = resp.headers.getall("Set-Cookie", []) if hasattr(resp.headers, "getall") else []
    if not raw_cookies:
        raw_cookie = headers.get("Set-Cookie", "")
        if raw_cookie:
            raw_cookies = [raw_cookie]
    result["cookie_count"] = len(raw_cookies)
    issues = set()
    for cookie in raw_cookies:
        cl = cookie.lower()
        if "secure" not in cl:
            issues.add("Missing Secure flag")
        if "httponly" not in cl:
            issues.add("Missing HttpOnly flag")
        if "samesite" not in cl:
            issues.add("Missing SameSite attribute")
        elif "samesite=none" in cl and "secure" not in cl:
            issues.add("SameSite=None without Secure flag")
    result["cookie_issues"] = list(issues)

    try:
        opts_resp = await session.options(
            url, timeout=aiohttp.ClientTimeout(total=8), ssl=False
        )
        allow_hdr = opts_resp.headers.get("Allow", "") or opts_resp.headers.get("Access-Control-Allow-Methods", "")
        if allow_hdr:
            methods = [m.strip().upper() for m in allow_hdr.split(",")]
            result["allowed_methods"] = methods
            result["dangerous_methods"] = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
    except Exception:
        pass

    return result


async def _has_wildcard_dns(domain: str) -> bool:
    rand = "glxscout-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, lambda: resolver.resolve(f"{rand}.{domain}", "A"))
        return True
    except Exception:
        return False


async def check_subdomains(domain: str) -> dict:
    result = {
        "found": [],
        "risky": [],
        "count": 0,
        "risky_count": 0,
        "wildcard_dns": False,
        "skipped": False,
    }

    if await _has_wildcard_dns(domain):
        result["wildcard_dns"] = True
        result["skipped"] = True
        return result

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 4

    async def _probe(sub: str):
        fqdn = f"{sub}.{domain}"
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, lambda: resolver.resolve(fqdn, "A"))
            result["found"].append(fqdn)
            if sub.lower() in RISKY_SUBDOMAINS:
                result["risky"].append(fqdn)
        except Exception:
            pass

    await asyncio.gather(*[_probe(sub) for sub in COMMON_SUBDOMAINS])
    result["count"] = len(result["found"])
    result["risky_count"] = len(result["risky"])
    return result


async def check_certificate_transparency(domain: str) -> dict:
    result = {
        "subdomains_found": [],
        "unique_count": 0,
        "error": "",
    }
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        conn = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=conn) as session:
            resp = await session.get(url, timeout=aiohttp.ClientTimeout(total=15))
            if resp.status == 200:
                data = await resp.json(content_type=None)
                seen = set()
                for entry in data:
                    names = entry.get("name_value", "") or entry.get("common_name", "")
                    for name in names.split("\n"):
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith(domain) and name != domain and name not in seen:
                            seen.add(name)
                            result["subdomains_found"].append(name)
                result["subdomains_found"] = sorted(result["subdomains_found"])[:30]
                result["unique_count"] = len(result["subdomains_found"])
    except Exception as e:
        result["error"] = str(e)
    return result


async def _has_soft_404(domain: str, session: aiohttp.ClientSession) -> bool:
    rand_path = f"/glxscout-probe-{random.randint(100000, 999999)}.txt"
    for scheme in ("https", "http"):
        resp = await _safe_get(session, f"{scheme}://{domain}{rand_path}", allow_redirects=False)
        if resp is not None and resp.status == 200:
            return True
    return False


async def check_exposed_files(domain: str, session: aiohttp.ClientSession, soft_404: bool = False) -> dict:
    result = {
        "exposed": [],
        "count": 0,
        "critical_count": 0,
        "soft_404": False,
        "skipped": False,
    }

    if soft_404:
        result["soft_404"] = True
        result["skipped"] = True
        return result

    base_url = f"https://{domain}"
    sem = asyncio.Semaphore(6)

    async def _check(path: str, severity: str):
        async with sem:
            resp = await _safe_get(session, base_url + path, allow_redirects=False)
            if resp and resp.status == 200:
                result["exposed"].append({
                    "path": path,
                    "status": resp.status,
                    "severity": severity,
                })
                if severity == "CRITICAL":
                    result["critical_count"] += 1

    await asyncio.gather(*[_check(p, s) for p, s in SENSITIVE_PATHS])
    result["count"] = len(result["exposed"])
    return result


async def check_wordpress_details(domain: str, session: aiohttp.ClientSession) -> dict:
    result = {
        "version": "",
        "user_enumeration": False,
        "users_found": [],
        "xmlrpc_enabled": False,
        "debug_log_exposed": False,
        "readme_exposed": False,
    }
    base = f"https://{domain}"

    resp = await _safe_get(session, f"{base}/readme.html")
    if resp and resp.status == 200:
        result["readme_exposed"] = True
        try:
            text = await resp.text(errors="replace")
            m = re.search(r"Version\s+([3-9]\d*\.\d+(?:\.\d+)?)", text, re.IGNORECASE)
            if m:
                result["version"] = m.group(1)
        except Exception:
            pass

    resp = await _safe_get(session, f"{base}/wp-json/wp/v2/users/")
    if resp and resp.status == 200:
        try:
            data = await resp.json(content_type=None)
            if isinstance(data, list) and data:
                result["user_enumeration"] = True
                result["users_found"] = [
                    u.get("slug", u.get("name", "")) for u in data[:5]
                ]
        except Exception:
            pass

    resp = await _safe_get(session, f"{base}/xmlrpc.php", allow_redirects=False)
    if resp and resp.status == 405:
        result["xmlrpc_enabled"] = True
    elif resp and resp.status == 200:
        try:
            text = await resp.text(errors="replace")
            if "xmlrpc" in text.lower():
                result["xmlrpc_enabled"] = True
        except Exception:
            pass

    resp = await _safe_get(session, f"{base}/wp-content/debug.log", allow_redirects=False)
    if resp and resp.status == 200:
        result["debug_log_exposed"] = True

    return result


async def detect_cms(domain: str, session: aiohttp.ClientSession, soft_404: bool = False) -> dict:
    result = {
        "cms": None,
        "cms_confidence": "low",
        "detected_signals": [],
        "admin_panels_found": [],
        "admin_panels_reliable": True,
        "robots_sensitive_paths": [],
        "tech_stack": [],
        "social_profiles": {},
        "emails_found": [],
        "error": "",
    }

    base_url = f"https://{domain}"
    resp = await _safe_get(session, base_url)
    if resp is None:
        resp = await _safe_get(session, f"http://{domain}")
    if resp is None:
        result["error"] = "Could not fetch homepage"
        return result

    try:
        body = await resp.text(errors="replace")
    except Exception:
        body = ""

    headers_str = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
    full_text = (body + " " + headers_str).lower()

    for cms_name, sigs in CMS_SIGNATURES.items():
        matched = [s for s in sigs if s.lower() in full_text]
        if matched:
            result["cms"] = cms_name
            result["detected_signals"] = matched
            result["cms_confidence"] = "high" if len(matched) >= 2 else "medium"
            break

    for tech_name, sigs in TECH_SIGNATURES.items():
        if any(s.lower() in full_text for s in sigs):
            result["tech_stack"].append(tech_name)

    for platform, patterns in SOCIAL_PLATFORMS.items():
        if any(p.lower() in full_text for p in patterns):
            result["social_profiles"][platform] = True

    emails = re.findall(
        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        body,
    )
    real_emails = [
        e for e in set(emails)
        if not any(x in e.lower() for x in ("example", "youremail", "email@", "name@", ".png", ".jpg"))
        and len(e) < 80
    ]
    result["emails_found"] = sorted(real_emails)[:10]

    await asyncio.sleep(SCAN_DELAY)

    if soft_404:
        result["admin_panels_reliable"] = False
    else:
        for path in ADMIN_PATHS:
            await asyncio.sleep(0.4)
            check_resp = await _safe_get(session, base_url + path, allow_redirects=False)
            if check_resp and check_resp.status in (200, 403):
                result["admin_panels_found"].append(path)

    await asyncio.sleep(SCAN_DELAY)
    robots_resp = await _safe_get(session, f"{base_url}/robots.txt")
    if robots_resp and robots_resp.status == 200:
        try:
            robots_text = await robots_resp.text(errors="replace")
            sensitive = re.findall(r"Disallow:\s*(/[^\s]+)", robots_text)
            result["robots_sensitive_paths"] = sensitive[:20]
        except Exception:
            pass

    return result


async def _probe_port(host: str, port: int, timeout: float = 1.5) -> str:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except (asyncio.TimeoutError, OSError):
        return "filtered"


async def check_open_ports(domain: str) -> dict:
    result = {"open_ports": [], "risky_ports": []}
    semaphore = asyncio.Semaphore(8)

    async def _is_confirmed_open(port: int) -> bool:
        async with semaphore:
            for _ in range(2):
                if await _probe_port(domain, port) != "open":
                    return False
            return True

    port_list = list(PORTS_TO_CHECK.keys())
    outcomes = await asyncio.gather(
        *[_is_confirmed_open(p) for p in port_list],
        return_exceptions=True,
    )

    for port, outcome in zip(port_list, outcomes):
        if outcome is True:
            service, severity = PORTS_TO_CHECK[port]
            result["open_ports"].append({"port": port, "service": service, "severity": severity})
            if severity in ("HIGH", "CRITICAL"):
                result["risky_ports"].append(f"{port}/{service}")

    return result


async def scan_business(business: dict, progress_callback=None) -> dict:
    domain = business.get("domain", "")
    if not domain:
        return {**business, "scan_error": "No domain available", "findings": {}}

    async def _cb(msg: str):
        if progress_callback:
            await progress_callback(msg)

    connector = aiohttp.TCPConnector(ssl=False, limit=10)
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
    ua_headers = {"User-Agent": "Mozilla/5.0 (compatible; GlxScout/1.0)"}

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=ua_headers) as session:

        await _cb("DNS, WHOIS, SSL, subdomains & CT logs")
        dns_results, whois_results, ssl_results, subdomain_results, ct_results = await asyncio.gather(
            check_dns(domain),
            check_whois(domain),
            check_ssl(domain),
            check_subdomains(domain),
            check_certificate_transparency(domain),
        )

        await _cb("Soft 404 detection")
        soft_404 = await _has_soft_404(domain, session)

        await _cb("Headers, WAF, cookies, CMS & exposed files")
        headers_results, cms_results, exposed_results = await asyncio.gather(
            check_headers(domain, session),
            detect_cms(domain, session, soft_404=soft_404),
            check_exposed_files(domain, session, soft_404=soft_404),
        )

        https_redirect = await check_https_redirect(domain, session)
        headers_results["https_redirect"] = https_redirect

        wp_results = {}
        if cms_results.get("cms") == "WordPress":
            await _cb("WordPress deep scan")
            wp_results = await check_wordpress_details(domain, session)
            cms_results["wordpress"] = wp_results

        await _cb("Open port exposure scan")
        ports_results = await check_open_ports(domain)

    return {
        **business,
        "findings": {
            "dns":        dns_results,
            "whois":      whois_results,
            "ssl":        ssl_results,
            "headers":    headers_results,
            "cms":        cms_results,
            "ports":      ports_results,
            "subdomains": subdomain_results,
            "ct_logs":    ct_results,
            "exposed":    exposed_results,
        },
    }
