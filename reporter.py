import csv
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle,
)

from config import FIRM_NAME, get_risk_label
from scanner import RISKY_SUBDOMAINS

BRAND_DARK   = colors.HexColor("#0D1B2A")
BRAND_ACCENT = colors.HexColor("#00B4D8")
BRAND_LIGHT  = colors.HexColor("#F0F4F8")
RISK_COLORS = {
    "LOW":      colors.HexColor("#2ECC71"),
    "MEDIUM":   colors.HexColor("#F39C12"),
    "HIGH":     colors.HexColor("#E67E22"),
    "CRITICAL": colors.HexColor("#E74C3C"),
}


def _styles() -> dict:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"],
            fontSize=18, textColor=BRAND_DARK, alignment=TA_CENTER, spaceAfter=4),
        "h1": ParagraphStyle("h1", parent=base["Heading1"],
            fontSize=14, textColor=BRAND_DARK, spaceBefore=14, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=base["Heading2"],
            fontSize=11, textColor=BRAND_ACCENT, spaceBefore=10, spaceAfter=3),
        "body": ParagraphStyle("body", parent=base["Normal"],
            fontSize=9, leading=14, textColor=colors.HexColor("#222222")),
        "small": ParagraphStyle("small", parent=base["Normal"],
            fontSize=8, leading=12, textColor=colors.HexColor("#555555")),
        "bullet": ParagraphStyle("bullet", parent=base["Normal"],
            fontSize=8.5, leading=13, leftIndent=10, textColor=colors.HexColor("#333333")),
    }


def _status_color(val: bool) -> colors.Color:
    return colors.HexColor("#2ECC71") if val else colors.HexColor("#E74C3C")


def _warn_table_row(label: str, note: str = "") -> list:
    c = colors.HexColor("#F39C12")
    return [label, Paragraph(f'<font color="#{c.hexval()[2:]}"><b>UNKNOWN</b></font>',
                              ParagraphStyle("s", fontSize=8)), note]


def _bool_table_row(label: str, value: bool, note: str = "") -> list:
    status = "PASS" if value else "FAIL"
    c = _status_color(value)
    return [label, Paragraph(f'<font color="#{c.hexval()[2:]}"><b>{status}</b></font>',
                              ParagraphStyle("s", fontSize=8)), note]


def _append_table(story: list, rows: list) -> None:
    table_rows = []
    for row in rows:
        table_rows.append([
            Paragraph(str(row[0]), ParagraphStyle("tr0", fontSize=8.5,
                      fontName="Helvetica-Bold", textColor=BRAND_DARK)),
            row[1] if not isinstance(row[1], str) else Paragraph(str(row[1]),
                ParagraphStyle("tr1", fontSize=8.5)),
            Paragraph(str(row[2]) if len(row) > 2 else "",
                      ParagraphStyle("tr2", fontSize=7.5, textColor=colors.HexColor("#888888"))),
        ])
    t = Table(table_rows, colWidths=[2.2 * inch, 2.5 * inch, 2.5 * inch])
    t.setStyle(TableStyle([
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, BRAND_LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#DDDDDD")),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 6))


def generate_business_pdf(business: dict, ai: dict, output_path: Path) -> Path:
    doc = SimpleDocTemplate(
        str(output_path), pagesize=letter,
        rightMargin=0.65 * inch, leftMargin=0.65 * inch,
        topMargin=0.65 * inch, bottomMargin=0.65 * inch,
        title=f"Security Report – {business.get('name', '')}",
    )
    S = _styles()
    story = []

    story.append(Paragraph("Security Assessment Report", S["title"]))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%B %d, %Y at %H:%M')} | {FIRM_NAME} — Internal Use",
        ParagraphStyle("meta", parent=S["small"], alignment=TA_CENTER, spaceAfter=12),
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Target Business", S["h2"]))
    findings = business.get("findings", {})
    cms = findings.get("cms", {})
    emails_on_site = ", ".join(cms.get("emails_found", [])[:3]) or "—"
    biz_rows = [
        ["Business Name", business.get("name", "—")],
        ["Website",       business.get("website", "—")],
        ["Domain",        business.get("domain", "—")],
        ["Phone",         business.get("phone", "—")],
        ["Email (discovery)", business.get("email", "—")],
        ["Emails (on-site)", emails_on_site],
        ["Address",       business.get("address", "—")],
        ["Social Media",  ", ".join(cms.get("social_profiles", {}).keys()) or "—"],
    ]
    bt = Table(biz_rows, colWidths=[1.8 * inch, 5.4 * inch])
    bt.setStyle(TableStyle([
        ("FONTNAME",    (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 8.5),
        ("TEXTCOLOR",   (0, 0), (0, -1), BRAND_DARK),
        ("BACKGROUND",  (0, 0), (0, -1), BRAND_LIGHT),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, BRAND_LIGHT]),
        ("GRID",        (0, 0), (-1, -1), 0.4, colors.HexColor("#CCCCCC")),
        ("TOPPADDING",  (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(bt)
    story.append(Spacer(1, 12))

    score = ai.get("risk_score", 0)
    label, _ = get_risk_label(score)
    risk_color = RISK_COLORS.get(label, colors.grey)
    rt = Table([[
        Paragraph("<b>RISK SCORE</b>", ParagraphStyle("rl", fontSize=10, textColor=colors.white, alignment=TA_CENTER)),
        Paragraph(f"<b>{score}/10 — {label}</b>", ParagraphStyle("rv", fontSize=16, textColor=colors.white, alignment=TA_CENTER)),
    ]], colWidths=[1.5 * inch, 5.7 * inch])
    rt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), BRAND_DARK),
        ("BACKGROUND", (1, 0), (1, -1), risk_color),
        ("TOPPADDING",    (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("ROUNDEDCORNERS", [4]),
    ]))
    story.append(rt)
    story.append(Spacer(1, 6))
    story.append(Paragraph(ai.get("summary", ""), S["body"]))
    story.append(Spacer(1, 12))

    top_issues = ai.get("top_issues", [])
    if top_issues:
        story.append(Paragraph("Key Findings", S["h1"]))
        for i, issue in enumerate(top_issues[:5], 1):
            sev = issue.get("severity", "MEDIUM")
            sev_color = RISK_COLORS.get(sev, colors.grey)
            it = Table([[
                Paragraph(f"<b>#{i} {issue.get('title', '')}</b>",
                          ParagraphStyle("it", fontSize=9, textColor=colors.white)),
                Paragraph(sev, ParagraphStyle("is", fontSize=8, textColor=colors.white, alignment=TA_RIGHT)),
            ]], colWidths=[5.5 * inch, 1.7 * inch])
            it.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), sev_color),
                ("TOPPADDING",    (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ]))
            story.append(it)
            story.append(Paragraph(issue.get("explanation", ""), S["body"]))
            story.append(Spacer(1, 6))

    story.append(Paragraph("Detailed Technical Findings", S["h1"]))

    story.append(Paragraph("DNS & Email Security", S["h2"]))
    dns = findings.get("dns", {})
    _append_table(story, [
        _bool_table_row("MX Records",      dns.get("mx_present", False)),
        _bool_table_row("SPF Record",      dns.get("spf_present", False),
                        dns.get("spf_policy", "")),
        _bool_table_row("DMARC Record",    dns.get("dmarc_present", False),
                        (f"p={dns.get('dmarc_policy', 'n/a')}" + (" ⚠ WEAK" if dns.get("dmarc_weak") else ""))
                        if dns.get("dmarc_present") else "Not configured"),
        (_bool_table_row("DKIM Detectable", True,
                         f"Selector: {dns['dkim_selector']}" if dns.get("dkim_selector") else "")
         if dns.get("dkim_detectable")
         else _warn_table_row("DKIM Detectable", "Not detected — may exist with custom selector")),
        _bool_table_row("DNSSEC",          dns.get("dnssec_enabled", False)),
    ])

    story.append(Paragraph("Domain Registration", S["h2"]))
    w = findings.get("whois", {})
    if not w.get("whois_available"):
        _append_table(story, [["Registration Data", "Unable to retrieve — WHOIS blocked or timed out", ""]])
    else:
        _append_table(story, [
            ["Registrar",         w.get("registrar") or "—", ""],
            ["Domain Age",        f"{w.get('domain_age_days')} days" if w.get("domain_age_days") is not None else "—", ""],
            ["Expiry Date",       w.get("expiry_date") or "—",
             "⚠ EXPIRING SOON!" if w.get("expiring_soon") else ""],
            ["Days Until Expiry", str(w.get("days_until_expiry")) if w.get("days_until_expiry") is not None else "—", ""],
        ])

    story.append(Paragraph("SSL/TLS Certificate", S["h2"]))
    ssl = findings.get("ssl", {})
    _append_table(story, [
        _bool_table_row("HTTPS Enabled",     ssl.get("https_enabled", False)),
        _bool_table_row("Certificate Valid", ssl.get("cert_valid", False)),
        _bool_table_row("HTTPS Redirect",    findings.get("headers", {}).get("https_redirect", False)),
        ["Certificate Expiry", ssl.get("cert_expiry", "—"),
         "⚠ EXPIRING SOON!" if ssl.get("cert_expiring_soon") else ""],
        ["Issuer", ssl.get("issuer", "—"), ""],
    ])

    story.append(Paragraph("HTTP Security Headers", S["h2"]))
    hdrs = findings.get("headers", {})
    hdr_rows = []
    for h in hdrs.get("missing_headers", []):
        hdr_rows.append(_bool_table_row(h, False, "Header missing"))
    for h in hdrs.get("present_headers", []):
        hdr_rows.append(_bool_table_row(h, True, "Header present"))
    if hdrs.get("server_disclosed"):
        hdr_rows.append(_bool_table_row("Server Version", False, hdrs.get("server_value", "")))
    if hdrs.get("x_powered_by"):
        hdr_rows.append(_bool_table_row("X-Powered-By", False, hdrs.get("x_powered_by", "")))
    if hdrs.get("dangerous_methods"):
        hdr_rows.append(_bool_table_row("HTTP Methods", False,
                        "Dangerous: " + ", ".join(hdrs["dangerous_methods"])))
    if hdrs.get("response_time_ms") is not None:
        hdr_rows.append(["Response Time", f"{hdrs['response_time_ms']} ms", ""])
    if hdr_rows:
        _append_table(story, hdr_rows)

    story.append(Paragraph("WAF / CDN Protection", S["h2"]))
    _append_table(story, [
        _bool_table_row("WAF/CDN Detected", hdrs.get("waf_cdn_detected", False),
                        hdrs.get("waf_cdn", "") or "No protection layer detected"),
    ])

    story.append(Paragraph("Cookie Security", S["h2"]))
    cookie_issues = hdrs.get("cookie_issues", [])
    _append_table(story, [
        ["Cookies Set", str(hdrs.get("cookie_count", 0)), ""],
        _bool_table_row("Cookie Security", len(cookie_issues) == 0,
                        "; ".join(cookie_issues) if cookie_issues else "All flags present"),
    ])

    story.append(Paragraph("Subdomain & Attack Surface", S["h2"]))
    subs = findings.get("subdomains", {})
    ct = findings.get("ct_logs", {})
    if subs.get("wildcard_dns"):
        _append_table(story, [
            ["DNS Subdomains", "Wildcard DNS detected — enumeration skipped", ""],
            ["CT Log Subdomains", str(ct.get("unique_count", 0)), "Discovered via certificate transparency"],
        ])
    else:
        ct_subs = ct.get("subdomains_found", [])
        risky_ct = [s for s in ct_subs if s.split(".")[0] in RISKY_SUBDOMAINS]
        all_risky = list(set(subs.get("risky", []) + risky_ct))
        _append_table(story, [
            ["DNS Subdomains Found",  str(subs.get("count", 0)),
             f"{subs.get('risky_count', 0)} risky/sensitive"],
            ["CT Log Subdomains",     str(ct.get("unique_count", 0)),
             "Discovered via certificate transparency"],
        ])
        if all_risky:
            story.append(Paragraph("Risky/sensitive subdomains:", S["small"]))
            for s in all_risky[:15]:
                story.append(Paragraph(f"  • {s}", S["bullet"]))
            story.append(Spacer(1, 6))

    story.append(Paragraph("Sensitive File Exposure", S["h2"]))
    exposed = findings.get("exposed", {})
    if exposed.get("soft_404"):
        _append_table(story, [["File Checks", "Unreliable — server returns 200 for all paths (soft 404)", ""]])
    else:
        exp_files = exposed.get("exposed", [])
        if exp_files:
            exp_rows = []
            for ef in exp_files:
                sev = ef.get("severity", "MEDIUM")
                note = ef.get("note", f"HTTP {ef.get('status', '?')}")
                exp_rows.append(_bool_table_row(ef["path"], False, f"{sev} — {note}"))
            _append_table(story, exp_rows)
        else:
            _append_table(story, [_bool_table_row("Sensitive Files", True, "No exposed files detected")])

    story.append(Paragraph("Website Technology", S["h2"]))
    tech_str = ", ".join(cms.get("tech_stack", [])) or "Not detected"
    if not cms.get("admin_panels_reliable", True):
        admin_str = "Unreliable — soft 404 detected"
    else:
        admin_str = ", ".join(cms.get("admin_panels_found", [])) or "None"
    cms_rows = [
        ["CMS Detected",     cms.get("cms") or "Not detected",
         f"Confidence: {cms.get('cms_confidence', 'n/a')}"],
        ["Tech Stack",       tech_str, ""],
        ["Admin Panels",     admin_str, ""],
        ["Robots.txt Paths", str(len(cms.get("robots_sensitive_paths", []))), "paths disclosed"],
    ]
    _append_table(story, cms_rows)

    wp = cms.get("wordpress", {})
    if wp:
        story.append(Paragraph("WordPress Deep Scan", S["h2"]))
        wp_rows = [
            ["Version",             wp.get("version", "unknown"), ""],
            _bool_table_row("Readme.html",        not wp.get("readme_exposed", False),
                            "Version info exposed" if wp.get("readme_exposed") else ""),
            _bool_table_row("User Enumeration",   not wp.get("user_enumeration", False),
                            "Users: " + ", ".join(wp.get("users_found", [])) if wp.get("user_enumeration") else ""),
            _bool_table_row("xmlrpc.php Disabled", not wp.get("xmlrpc_enabled", False),
                            "Brute force vector if enabled"),
            _bool_table_row("Debug Log Hidden",   not wp.get("debug_log_exposed", False),
                            "Credentials may be in log" if wp.get("debug_log_exposed") else ""),
        ]
        _append_table(story, wp_rows)

    doc.build(story)
    return output_path


def generate_summary_csv(results: list[dict], output_path: Path) -> Path:
    fieldnames = [
        "name", "website", "phone", "email", "address", "domain",
        "risk_score", "risk_label", "priority",
        "https_enabled", "cert_valid", "https_redirect",
        "spf_present", "spf_policy",
        "dmarc_present", "dmarc_policy", "dmarc_weak",
        "dkim_detectable", "dnssec_enabled",
        "waf_cdn_detected", "waf_cdn_provider",
        "missing_headers_count", "dangerous_methods",
        "cookie_issues",
        "cms_detected", "tech_stack",
        "admin_panels_found",
        "subdomains_found", "risky_subdomains",
        "ct_subdomains_found",
        "exposed_files", "exposed_critical_count",
        "wp_user_enumeration", "wp_xmlrpc", "wp_version",
        "open_ports", "risky_ports",
        "social_profiles",
        "emails_found",
        "domain_expiry", "days_until_expiry",
        "response_time_ms",
        "outreach_email_preview",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in results:
            fi      = r.get("findings", {})
            ai      = r.get("ai", {})
            dns     = fi.get("dns", {})
            ssl     = fi.get("ssl", {})
            hdrs    = fi.get("headers", {})
            cms     = fi.get("cms", {})
            ports   = fi.get("ports", {})
            subs    = fi.get("subdomains", {})
            ct      = fi.get("ct_logs", {})
            exposed = fi.get("exposed", {})
            whois   = fi.get("whois", {})
            wp      = cms.get("wordpress", {})
            outreach = ai.get("outreach_email", "")

            writer.writerow({
                "name":                  r.get("name", ""),
                "website":               r.get("website", ""),
                "phone":                 r.get("phone", ""),
                "email":                 r.get("email", ""),
                "address":               r.get("address", ""),
                "domain":                r.get("domain", ""),
                "risk_score":            ai.get("risk_score", ""),
                "risk_label":            ai.get("risk_label", ""),
                "priority":              ai.get("priority", ""),
                "https_enabled":         ssl.get("https_enabled", ""),
                "cert_valid":            ssl.get("cert_valid", ""),
                "https_redirect":        hdrs.get("https_redirect", ""),
                "spf_present":           dns.get("spf_present", ""),
                "spf_policy":            dns.get("spf_policy", ""),
                "dmarc_present":         dns.get("dmarc_present", ""),
                "dmarc_policy":          dns.get("dmarc_policy", ""),
                "dmarc_weak":            dns.get("dmarc_weak", ""),
                "dkim_detectable":       dns.get("dkim_detectable", ""),
                "dnssec_enabled":        dns.get("dnssec_enabled", ""),
                "waf_cdn_detected":      hdrs.get("waf_cdn_detected", ""),
                "waf_cdn_provider":      hdrs.get("waf_cdn", ""),
                "missing_headers_count": len(hdrs.get("missing_headers", [])),
                "dangerous_methods":     "; ".join(hdrs.get("dangerous_methods", [])),
                "cookie_issues":         "; ".join(hdrs.get("cookie_issues", [])),
                "cms_detected":          cms.get("cms") or "",
                "tech_stack":            ", ".join(cms.get("tech_stack", [])),
                "admin_panels_found":    "; ".join(cms.get("admin_panels_found", [])),
                "subdomains_found":      subs.get("count", 0),
                "risky_subdomains":      "; ".join(subs.get("risky", [])),
                "ct_subdomains_found":   ct.get("unique_count", 0),
                "exposed_files":         "; ".join(e["path"] for e in exposed.get("exposed", [])),
                "exposed_critical_count": exposed.get("critical_count", 0),
                "wp_user_enumeration":   wp.get("user_enumeration", ""),
                "wp_xmlrpc":             wp.get("xmlrpc_enabled", ""),
                "wp_version":            wp.get("version", ""),
                "open_ports":            "; ".join(f"{p['port']}/{p['service']}" for p in ports.get("open_ports", [])),
                "risky_ports":           "; ".join(ports.get("risky_ports", [])),
                "social_profiles":       ", ".join(cms.get("social_profiles", {}).keys()),
                "emails_found":          "; ".join(cms.get("emails_found", [])),
                "domain_expiry":         whois.get("expiry_date", ""),
                "days_until_expiry":     whois.get("days_until_expiry", ""),
                "response_time_ms":      hdrs.get("response_time_ms", ""),
                "outreach_email_preview": (outreach[:120] + "...") if len(outreach) > 120 else outreach,
            })
    return output_path
