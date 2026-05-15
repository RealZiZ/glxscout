import json
import re
from config import (
    AI_PROVIDER,
    OPENAI_API_KEY, OPENAI_ANALYSIS_MODEL,
    CLAUDE_API_KEY, CLAUDE_ANALYSIS_MODEL,
    GEMINI_API_KEY, GEMINI_ANALYSIS_MODEL, GEMINI_BASE_URL,
    MISTRAL_API_KEY, MISTRAL_ANALYSIS_MODEL, MISTRAL_BASE_URL,
    GROK_API_KEY, GROK_ANALYSIS_MODEL, GROK_BASE_URL,
    OLLAMA_BASE_URL, OLLAMA_ANALYSIS_MODEL,
    FIRM_NAME, FIRM_LOCATION, get_risk_label,
)


SYSTEM_PROMPT = f"""You are a senior cybersecurity analyst at {FIRM_NAME}, a security consulting firm
based in {FIRM_LOCATION}. Your job is to analyse passive reconnaissance data about small-to-medium
businesses and assess their cybersecurity posture to help the sales team prioritise outreach.

You communicate clearly and professionally. When describing vulnerabilities, use plain business language
that a non-technical business owner can understand — avoid jargon. Focus on real-world impact:
what could go wrong, what it costs them, and how {FIRM_NAME} can fix it.

Always respond with valid JSON only. No markdown, no code fences."""


def _build_analysis_prompt(business: dict) -> str:
    f = business.get("findings", {})
    dns      = f.get("dns", {})
    whois    = f.get("whois", {})
    ssl      = f.get("ssl", {})
    hdrs     = f.get("headers", {})
    cms      = f.get("cms", {})
    subs     = f.get("subdomains", {})
    ct       = f.get("ct_logs", {})
    exposed  = f.get("exposed", {})

    wp = cms.get("wordpress", {})

    if exposed.get("soft_404"):
        exposed_files_str = "UNRELIABLE — server returns 200 for all paths (soft 404 detected)"
        exposed_reliable = False
    else:
        exposed_files_str = ", ".join(
            e["path"] + (f" [{e['severity']}]" if e.get("status") == 200 else " [exists/forbidden]")
            for e in exposed.get("exposed", [])
        ) or "none"
        exposed_reliable = True

    if subs.get("wildcard_dns"):
        risky_subs_str = "SKIPPED — wildcard DNS detected (all subdomains resolve)"
        subs_reliable = False
    else:
        risky_subs = subs.get("risky", []) + ct.get("subdomains_found", [])
        risky_subs_str = ", ".join(risky_subs[:10]) or "none"
        subs_reliable = True

    social_str = ", ".join(cms.get("social_profiles", {}).keys()) or "none detected"
    emails_str = ", ".join(cms.get("emails_found", [])[:5]) or "none found"

    wp_section = ""
    if wp:
        wp_section = f"""
=== WordPress Specifics ===
- Version disclosed: {wp.get('version', 'unknown')}
- Readme.html exposed: {wp.get('readme_exposed', False)}
- User enumeration possible: {wp.get('user_enumeration', False)} | Users: {', '.join(wp.get('users_found', [])) or 'none'}
- xmlrpc.php enabled: {wp.get('xmlrpc_enabled', False)}
- debug.log exposed: {wp.get('debug_log_exposed', False)}
"""

    return f"""
Analyse the following passive security findings for "{business.get('name', 'Unknown Business')}"
({business.get('website', 'no website')}), located at {business.get('address', 'unknown')}.

=== DNS & Email Security ===
- MX records present: {dns.get('mx_present', False)}
- SPF record: {dns.get('spf_present', False)} | Policy: {dns.get('spf_policy', 'unknown')}
- DMARC present: {dns.get('dmarc_present', False)} | Policy: {dns.get('dmarc_policy', 'none')} | Weak (p=none): {dns.get('dmarc_weak', False)}
- DKIM detectable: {dns.get('dkim_detectable', False)} {'— confirmed, selector: ' + dns.get('dkim_selector', '') if dns.get('dkim_detectable') else '(not found on common selectors — may exist with a custom selector, treat as uncertain not confirmed absent)'}
- DNSSEC enabled: {dns.get('dnssec_enabled', False)}

=== Domain Registration ===
- WHOIS data available: {whois.get('whois_available', False)} {'— data below is reliable' if whois.get('whois_available') else '— WHOIS blocked or timed out, do NOT factor registration data into the score'}
- Registrar: {whois.get('registrar') or 'unknown'}
- Domain age: {f"{whois.get('domain_age_days')} days" if whois.get('domain_age_days') is not None else 'unknown'}
- Expiry date: {whois.get('expiry_date') or 'unknown'}
- Days until expiry: {whois.get('days_until_expiry') if whois.get('days_until_expiry') is not None else 'unknown'}
- Expiring soon (<30 days): {whois.get('expiring_soon', False)}

=== SSL/TLS ===
- HTTPS enabled: {ssl.get('https_enabled', False)}
- Certificate valid: {ssl.get('cert_valid', False)}
- Certificate expiry: {ssl.get('cert_expiry', 'unknown')}
- Days until cert expiry: {ssl.get('days_until_cert_expiry', 'unknown')}
- Cert issuer: {ssl.get('issuer', 'unknown')}
- HTTPS redirect: {hdrs.get('https_redirect', False)}

=== HTTP Security Headers ===
- Missing headers: {', '.join(hdrs.get('missing_headers', [])) or 'none'}
- Present headers: {', '.join(hdrs.get('present_headers', [])) or 'none'}
- Server version disclosed: {hdrs.get('server_disclosed', False)} ({hdrs.get('server_value', '')})
- X-Powered-By exposed: {hdrs.get('x_powered_by', '') or 'no'}
- Response time: {hdrs.get('response_time_ms', 'unknown')} ms
- Dangerous HTTP methods enabled: {', '.join(hdrs.get('dangerous_methods', [])) or 'none'}

=== WAF / CDN Protection ===
- WAF/CDN detected: {hdrs.get('waf_cdn_detected', False)}
- Provider: {hdrs.get('waf_cdn', 'none')}

=== Cookie Security ===
- Cookies set: {hdrs.get('cookie_count', 0)}
- Cookie issues: {', '.join(hdrs.get('cookie_issues', [])) or 'none'}

=== Website Technology ===
- CMS detected: {cms.get('cms') or 'unknown'} (confidence: {cms.get('cms_confidence', 'n/a')})
- Tech stack: {', '.join(cms.get('tech_stack', [])) or 'not detected'}
- Admin panel results reliable: {cms.get('admin_panels_reliable', True)}
- Admin panels found: {'UNRELIABLE — soft 404 detected, skip this finding' if not cms.get('admin_panels_reliable', True) else (', '.join(cms.get('admin_panels_found', [])) or 'none')}
- Robots.txt sensitive paths: {len(cms.get('robots_sensitive_paths', []))}
- Social media presence: {social_str}
- Contact emails found on site: {emails_str}
{wp_section}
=== Subdomain & Attack Surface ===
- Subdomain results reliable: {subs_reliable}
- Subdomains found via DNS: {subs.get('count', 0)} total, {subs.get('risky_count', 0)} risky
- Certificate Transparency subdomains: {ct.get('unique_count', 0)} unique
- Risky/sensitive subdomains: {risky_subs_str}

=== Sensitive File Exposure ===
- File check results reliable: {exposed_reliable}
- Exposed files found: {exposed.get('count', 0)} ({exposed.get('critical_count', 0)} CRITICAL)
- Files: {exposed_files_str}

=== Scoring Guidance ===
Start at 1 and add points only for confirmed passive findings:
- No HTTPS (site unencrypted): +2
- SSL cert expired or expiring <14 days: +2
- No SPF record: +1
- No DMARC record: +1
- Exposed sensitive files CRITICAL severity (only if reliable=True): +4
- WordPress user enumeration (only if reliable=True): +3
- WordPress debug.log exposed: +2
- WordPress xmlrpc enabled: +1
- Domain expiring <30 days (only if whois_available=True): +2
- Risky subdomains confirmed (only if reliable=True): +1
- Admin panels found (only if reliable=True): +1
- DKIM not detected: +0 — uncertain, do not penalise

Calibration — follow strictly:
- A typical small business (no HTTPS, no email security, no WP issues) should score 4–5 MEDIUM, NOT CRITICAL
- Reserve CRITICAL (8–10) for active data exposure, confirmed exploitation vectors, or imminent expiry
- Do NOT penalise for missing headers, absent WAF, or unavailable WHOIS — too common to be meaningful
- Do NOT factor in port scan data or unreliable checks

=== Task ===
Return a JSON object with EXACTLY these keys:

{{
  "risk_score": <integer 1-10>,
  "risk_label": <"LOW" | "MEDIUM" | "HIGH" | "CRITICAL">,
  "summary": "<2-3 sentence plain-English summary of the overall security posture, mentioning the most important issues>",
  "top_issues": [
    {{
      "title": "<short issue title>",
      "explanation": "<1-2 sentences explaining the real-world risk in plain business language>",
      "severity": "<LOW|MEDIUM|HIGH|CRITICAL>"
    }}
  ],
  "outreach_email": "<a complete professional cold-outreach email from {FIRM_NAME} to this business. Reference 2-3 specific findings by name. Offer a free security assessment. Do NOT include a sender name placeholder like [Your Name] — sign off ONLY as 'The {FIRM_NAME} Team'. Write the FULL email — no placeholders of any kind.>",
  "priority": <"HIGH" | "MEDIUM" | "LOW">
}}

Include 3-5 items in top_issues. Only include subdomain and file exposure issues if their results are marked reliable above.
""".strip()


async def _analyse_with_openai(prompt: str) -> dict:
    from openai import AsyncOpenAI
    client = AsyncOpenAI(api_key=OPENAI_API_KEY)
    response = await client.chat.completions.create(
        model=OPENAI_ANALYSIS_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.3,
        response_format={"type": "json_object"},
    )
    return json.loads(response.choices[0].message.content)


async def _analyse_with_claude(prompt: str) -> dict:
    try:
        from anthropic import AsyncAnthropic
    except ImportError:
        raise RuntimeError("anthropic package not installed — run: pip install anthropic")
    client = AsyncAnthropic(api_key=CLAUDE_API_KEY)
    response = await client.messages.create(
        model=CLAUDE_ANALYSIS_MODEL,
        max_tokens=2048,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.3,
    )
    return _parse_json_response(response.content[0].text)


def _parse_json_response(raw: str) -> dict:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw.strip())
    return json.loads(raw.strip())


async def _analyse_with_compat(
    prompt: str, api_key: str, base_url: str, model: str
) -> dict:
    """Generic handler for any OpenAI-compatible provider (Gemini, Mistral, Grok, Ollama)."""
    from openai import AsyncOpenAI
    client = AsyncOpenAI(api_key=api_key or "no-key", base_url=base_url)
    response = await client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.3,
    )
    return _parse_json_response(response.choices[0].message.content)


async def analyse_business(business: dict, progress_callback=None) -> dict:
    if progress_callback:
        await progress_callback(f"AI analysis for {business.get('name', '...')} [{AI_PROVIDER}]")

    prompt = _build_analysis_prompt(business)

    try:
        if AI_PROVIDER == "claude":
            result = await _analyse_with_claude(prompt)
        elif AI_PROVIDER == "gemini":
            result = await _analyse_with_compat(prompt, GEMINI_API_KEY, GEMINI_BASE_URL, GEMINI_ANALYSIS_MODEL)
        elif AI_PROVIDER == "mistral":
            result = await _analyse_with_compat(prompt, MISTRAL_API_KEY, MISTRAL_BASE_URL, MISTRAL_ANALYSIS_MODEL)
        elif AI_PROVIDER == "grok":
            result = await _analyse_with_compat(prompt, GROK_API_KEY, GROK_BASE_URL, GROK_ANALYSIS_MODEL)
        elif AI_PROVIDER == "ollama":
            result = await _analyse_with_compat(prompt, "ollama", OLLAMA_BASE_URL, OLLAMA_ANALYSIS_MODEL)
        else:
            result = await _analyse_with_openai(prompt)
    except Exception as e:
        score = _fallback_score(business)
        label, _ = get_risk_label(score)
        result = {
            "risk_score": score,
            "risk_label": label,
            "summary": f"Automated analysis failed ({e}). Manual review recommended.",
            "top_issues": [],
            "outreach_email": "",
            "priority": "MEDIUM",
        }

    result.setdefault("risk_score", 5)
    result.setdefault("risk_label", "MEDIUM")
    result.setdefault("top_issues", [])
    result.setdefault("outreach_email", "")
    result.setdefault("summary", "")
    result.setdefault("priority", "MEDIUM")

    try:
        score = int(float(str(result.get("risk_score", 5))))
    except (ValueError, TypeError):
        score = 5
    label, _ = get_risk_label(score)
    result["risk_score"] = score
    result["risk_label"] = label

    email = result.get("outreach_email", "")
    email = re.sub(r"\[Your\s+Name\]|\[Name\]|\[your\s+name\]", "", email).strip()
    result["outreach_email"] = email

    return result


def _fallback_score(business: dict) -> int:
    score = 1
    f = business.get("findings", {})
    ssl_r     = f.get("ssl", {})
    dns_r     = f.get("dns", {})
    cms_r     = f.get("cms", {})
    subs_r    = f.get("subdomains", {})
    exposed_r = f.get("exposed", {})
    whois_r   = f.get("whois", {})
    wp        = cms_r.get("wordpress", {})

    if not ssl_r.get("https_enabled"):
        score += 2
    if ssl_r.get("cert_expiring_soon") or 0 < (ssl_r.get("days_until_cert_expiry") or 999) < 14:
        score += 2
    if not dns_r.get("spf_present"):
        score += 1
    if not dns_r.get("dmarc_present"):
        score += 1
    if not exposed_r.get("soft_404") and exposed_r.get("critical_count", 0) > 0:
        score += 4
    if wp.get("user_enumeration"):
        score += 3
    if wp.get("debug_log_exposed"):
        score += 2
    if wp.get("xmlrpc_enabled"):
        score += 1
    if whois_r.get("whois_available") and whois_r.get("expiring_soon"):
        score += 2
    if not subs_r.get("wildcard_dns") and subs_r.get("risky_count", 0) > 0:
        score += 1
    return min(score, 10)
