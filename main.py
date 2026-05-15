import asyncio
import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    Progress, SpinnerColumn, BarColumn, TextColumn,
    TimeElapsedColumn, MofNCompleteColumn,
)
from rich.table import Table
from rich.text import Text
from rich import box
from rich.rule import Rule
from rich.align import Align

import config
from config import FIRM_NAME, FIRM_TAGLINE, get_risk_label, today_report_dir
from database import init_db, create_scan, finish_scan, save_business, save_finding, save_ai_analysis, get_all_results
from discovery import discover_businesses, discover_all_businesses
from scanner import scan_business
from analyzer import analyse_business
from reporter import generate_business_pdf, generate_summary_csv

console = Console()


def _is_dead_site(scanned: dict) -> bool:
    f = scanned.get("findings", {})
    return (
        not f.get("ssl", {}).get("https_enabled")
        and bool(f.get("headers", {}).get("error"))
    )


def setup_logging(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("glxscout")
    logger.setLevel(logging.DEBUG)
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)
    return logger


def prompt_ai_provider() -> str:
    console.print(Panel(
        "[bold white]Select the AI provider for risk analysis:[/bold white]\n\n"
        "  [bold cyan][1][/bold cyan]  OpenAI    [dim](GPT-4o — default, also used for discovery)[/dim]\n"
        "  [bold magenta][2][/bold magenta]  Claude    [dim](Anthropic — requires CLAUDE_API_KEY)[/dim]\n"
        "  [bold yellow][3][/bold yellow]  Gemini    [dim](Google — requires GEMINI_API_KEY)[/dim]\n"
        "  [bold green][4][/bold green]  Mistral   [dim](Mistral AI — requires MISTRAL_API_KEY)[/dim]\n"
        "  [bold red][5][/bold red]  Grok      [dim](xAI — requires GROK_API_KEY)[/dim]\n"
        "  [bold blue][6][/bold blue]  Ollama    [dim](local — requires Ollama running locally)[/dim]\n",
        title="[bold cyan]AI Provider[/bold cyan]",
        border_style="cyan",
        padding=(1, 4),
    ))

    mapping = {
        "": "openai", "1": "openai", "openai": "openai",
        "2": "claude", "claude": "claude",
        "3": "gemini", "gemini": "gemini",
        "4": "mistral", "mistral": "mistral",
        "5": "grok", "grok": "grok",
        "6": "ollama", "ollama": "ollama",
    }
    display = {
        "openai":  "[cyan]Using OpenAI (GPT-4o)[/cyan]",
        "claude":  "[magenta]Using Claude (Anthropic)[/magenta]",
        "gemini":  "[yellow]Using Google Gemini[/yellow]",
        "mistral": "[green]Using Mistral AI[/green]",
        "grok":    "[red]Using xAI Grok[/red]",
        "ollama":  "[blue]Using Ollama (local)[/blue]",
    }

    while True:
        choice = console.input("[bold]Enter choice [1-6] (default 1):[/bold] ").strip().lower()
        if choice in mapping:
            provider = mapping[choice]
            console.print(display[provider] + "\n")
            return provider
        console.print("[yellow]Please enter a number from 1 to 6.[/yellow]")


def print_disclaimer():
    console.print()
    console.print(Panel(
        "[bold yellow]IMPORTANT DISCLAIMER[/bold yellow]\n\n"
        "This tool performs [bold]PASSIVE reconnaissance only[/bold] using publicly available information.\n"
        "It does NOT attempt to:\n"
        "  • Gain unauthorised access to any systems\n"
        "  • Exploit any vulnerabilities\n"
        "  • Send more than 1 request/sec to any domain\n"
        "  • Store or exfiltrate any private data\n\n"
        "All activity is logged with timestamps for audit purposes.\n"
        "Use responsibly and only against targets you have permission to assess.",
        title=f"[bold cyan]{FIRM_NAME}[/bold cyan]",
        subtitle=f"[italic]{FIRM_TAGLINE}[/italic]",
        border_style="cyan",
        padding=(1, 4),
    ))
    console.print()


def print_banner():
    banner = """
 ██████╗ ██╗     ██╗  ██╗███████╗ ██████╗ ██████╗ ██╗   ██╗████████╗
██╔════╝ ██║     ╚██╗██╔╝██╔════╝██╔════╝██╔═══██╗██║   ██║╚══██╔══╝
██║  ███╗██║      ╚███╔╝ ███████╗██║     ██║   ██║██║   ██║   ██║
██║   ██║██║      ██╔██╗ ╚════██║██║     ██║   ██║██║   ██║   ██║
╚██████╔╝███████╗██╔╝ ██╗███████║╚██████╗╚██████╔╝╚██████╔╝   ██║
 ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝   ╚═╝
"""
    console.print(Align.center(f"[bold cyan]{banner}[/bold cyan]"))
    console.print(Align.center(
        f"[bold white]{FIRM_NAME}[/bold white]  [dim]|[/dim]  "
        f"[italic cyan]{FIRM_TAGLINE}[/italic cyan]"
    ))
    console.print(Align.center("[dim]Passive Reconnaissance & Lead Generation Platform[/dim]"))
    console.print()


def build_results_table(results: list[dict]) -> Table:
    table = Table(
        title="[bold]Scan Results Summary[/bold]",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold white on #0D1B2A",
        show_lines=True,
        min_width=140,
    )
    table.add_column("#",          width=3,  justify="right")
    table.add_column("Business",             style="bold")
    table.add_column("Domain",               style="cyan")
    table.add_column("Risk",       width=9,  justify="center")
    table.add_column("Score",      width=6,  justify="center")
    table.add_column("HTTPS",      width=6,  justify="center")
    table.add_column("SPF",        width=5,  justify="center")
    table.add_column("DMARC",      width=6,  justify="center")
    table.add_column("WAF/CDN",    width=10, justify="center")
    table.add_column("Exposed",    width=8,  justify="center")
    table.add_column("Subdomains", width=10, justify="center")
    table.add_column("Priority",   width=9,  justify="center")

    for i, r in enumerate(results, 1):
        ai = r.get("ai", {})
        f  = r.get("findings", {})
        score = ai.get("risk_score", 0)
        label, colour = get_risk_label(score)

        https      = "✓" if f.get("ssl", {}).get("https_enabled") else "✗"
        spf        = "✓" if f.get("dns", {}).get("spf_present") else "✗"
        dmarc      = "✓" if f.get("dns", {}).get("dmarc_present") else "✗"
        waf_det    = f.get("headers", {}).get("waf_cdn_detected")
        waf_name   = f.get("headers", {}).get("waf_cdn", "")
        exp_crit   = f.get("exposed", {}).get("critical_count", 0)
        exp_total  = f.get("exposed", {}).get("count", 0)
        risky_subs = f.get("subdomains", {}).get("risky_count", 0)
        ct_subs    = f.get("ct_logs", {}).get("unique_count", 0)
        priority   = ai.get("priority", "—")

        https_s  = f"[green]{https}[/green]"  if https == "✓" else f"[red]{https}[/red]"
        spf_s    = f"[green]{spf}[/green]"    if spf   == "✓" else f"[red]{spf}[/red]"
        dmarc_s  = f"[green]{dmarc}[/green]"  if dmarc == "✓" else f"[red]{dmarc}[/red]"
        waf_s    = (f"[green]✓ {waf_name[:7]}[/green]" if waf_det else "[red]✗ none[/red]")
        exp_s    = (f"[red]{exp_crit} crit[/red]" if exp_crit > 0
                    else (f"[yellow]{exp_total}[/yellow]" if exp_total > 0 else "[green]clean[/green]"))
        subs_s   = (f"[red]{risky_subs} risky[/red]" if risky_subs > 0
                    else (f"[dim]{ct_subs} CT[/dim]" if ct_subs > 0 else "[green]—[/green]"))
        pri_s    = {"HIGH": "[red]HIGH[/red]", "MEDIUM": "[yellow]MEDIUM[/yellow]",
                    "LOW": "[green]LOW[/green]"}.get(priority, priority)

        table.add_row(
            str(i),
            r.get("name", "—"),
            r.get("domain", "—"),
            f"[{colour}]{label}[/{colour}]",
            f"[{colour}]{score}[/{colour}]",
            https_s, spf_s, dmarc_s, waf_s, exp_s, subs_s, pri_s,
        )
    return table


def print_summary_stats(results: list[dict], report_dir: Path):
    total        = len(results)
    high_risk    = sum(1 for r in results if r.get("ai", {}).get("risk_score", 0) >= 6)
    no_https     = sum(1 for r in results if not r.get("findings", {}).get("ssl", {}).get("https_enabled"))
    no_spf       = sum(1 for r in results if not r.get("findings", {}).get("dns", {}).get("spf_present"))
    no_waf       = sum(1 for r in results if not r.get("findings", {}).get("headers", {}).get("waf_cdn_detected"))
    weak_dmarc   = sum(1 for r in results if r.get("findings", {}).get("dns", {}).get("dmarc_weak"))
    has_exposed  = sum(1 for r in results if r.get("findings", {}).get("exposed", {}).get("count", 0) > 0)
    crit_exposed = sum(1 for r in results if r.get("findings", {}).get("exposed", {}).get("critical_count", 0) > 0)
    risky_subs   = sum(1 for r in results if r.get("findings", {}).get("subdomains", {}).get("risky_count", 0) > 0)
    wp_enum      = sum(1 for r in results
                       if r.get("findings", {}).get("cms", {}).get("wordpress", {}).get("user_enumeration"))

    console.print(Rule("[bold cyan]Scan Complete[/bold cyan]"))
    stats = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    stats.add_column(style="dim")
    stats.add_column(style="bold")
    stats.add_row("Businesses scanned:",        str(total))
    stats.add_row("High/Critical risk:",        f"[red]{high_risk}[/red]")
    stats.add_row("No HTTPS:",                  f"[red]{no_https}[/red]")
    stats.add_row("Missing SPF:",               f"[yellow]{no_spf}[/yellow]")
    stats.add_row("Weak/missing DMARC:",        f"[yellow]{weak_dmarc}[/yellow]")
    stats.add_row("No WAF/CDN protection:",     f"[red]{no_waf}[/red]")
    stats.add_row("Exposed sensitive files:",   f"[red]{has_exposed}[/red] sites ({crit_exposed} CRITICAL)")
    stats.add_row("Risky subdomains found:",    f"[red]{risky_subs}[/red]")
    if wp_enum:
        stats.add_row("WordPress user enum:",   f"[red]{wp_enum}[/red]")
    stats.add_row("Reports saved to:",          f"[cyan]{report_dir}[/cyan]")
    console.print(stats)


async def run(location: str, category: str | None, limit: int, logger: logging.Logger):
    report_dir = today_report_dir()

    logger.info(f"Scan started | location={location} | category={category} | limit={limit}")

    # OpenAI is always required for business discovery (Step 1)
    if not config.OPENAI_API_KEY:
        console.print("[bold red]Error:[/bold red] OPENAI_API_KEY is required for business discovery. "
                      "Set it in .env or via environment variable.")
        sys.exit(1)

    # Validate the selected analysis provider's key
    provider_key_checks = {
        "claude":  (config.CLAUDE_API_KEY,   "CLAUDE_API_KEY"),
        "gemini":  (config.GEMINI_API_KEY,   "GEMINI_API_KEY"),
        "mistral": (config.MISTRAL_API_KEY,  "MISTRAL_API_KEY"),
        "grok":    (config.GROK_API_KEY,     "GROK_API_KEY"),
    }
    if config.AI_PROVIDER in provider_key_checks:
        key_value, key_name = provider_key_checks[config.AI_PROVIDER]
        if not key_value:
            console.print(f"[bold red]Error:[/bold red] {key_name} not set. "
                          f"Add it to .env or set the {key_name} environment variable.")
            sys.exit(1)

    init_db()
    scan_id = create_scan(location, category or "all")

    sweep_mode = not category
    if sweep_mode:
        console.print(
            f"\n[bold cyan]Step 1:[/bold cyan] Sweeping [yellow]all business categories[/yellow] "
            f"in [yellow]{location}[/yellow] (cap: {limit} unique businesses)...\n"
        )
    else:
        console.print(
            f"\n[bold cyan]Step 1:[/bold cyan] Discovering {limit} [yellow]{category}[/yellow] "
            f"businesses in [yellow]{location}[/yellow]...\n"
        )

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  TimeElapsedColumn(), console=console) as prog:
        task = prog.add_task("Querying OpenAI...", total=None)

        async def disc_cb(msg):
            prog.update(task, description=msg)

        if sweep_mode:
            businesses = await discover_all_businesses(location, limit, disc_cb)
        else:
            businesses = await discover_businesses(location, category, limit, disc_cb)

    if not businesses:
        console.print("[bold red]No businesses found. Try a different location or category.[/bold red]")
        sys.exit(1)

    console.print(f"[green]Found {len(businesses)} businesses.[/green]\n")
    logger.info(f"Discovered {len(businesses)} businesses")

    console.print(f"[bold cyan]Step 2:[/bold cyan] Running passive security checks...\n")

    all_scanned = []
    with Progress(
        SpinnerColumn(),
        MofNCompleteColumn(),
        BarColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as prog:
        overall = prog.add_task("Scanning businesses", total=len(businesses))

        for biz in businesses:
            biz_task = prog.add_task(f"[cyan]{biz['name'][:40]}[/cyan]", total=None)

            async def scan_cb(msg, name=biz["name"]):
                prog.update(biz_task, description=f"[dim]{name[:30]}[/dim] – {msg}")

            scanned = await scan_business(biz, scan_cb)
            all_scanned.append(scanned)

            biz_id = save_business(scan_id, scanned)
            scanned["_db_id"] = biz_id

            fi      = scanned.get("findings", {})
            dns     = fi.get("dns", {})
            ssl     = fi.get("ssl", {})
            hdrs    = fi.get("headers", {})
            cms     = fi.get("cms", {})
            ports   = fi.get("ports", {})
            subs    = fi.get("subdomains", {})
            exposed = fi.get("exposed", {})
            whois_d = fi.get("whois", {})
            wp      = cms.get("wordpress", {})

            if not dns.get("spf_present"):
                save_finding(biz_id, "email", "missing_spf", "HIGH", "No SPF record found")
            if not dns.get("dmarc_present"):
                save_finding(biz_id, "email", "missing_dmarc", "HIGH", "No DMARC record found")
            if dns.get("dmarc_weak"):
                save_finding(biz_id, "email", "weak_dmarc_policy", "MEDIUM",
                             "DMARC p=none — domain can be spoofed for phishing")
            if not ssl.get("https_enabled"):
                save_finding(biz_id, "ssl", "no_https", "CRITICAL", "HTTPS not enabled")
            if ssl.get("cert_expiring_soon"):
                save_finding(biz_id, "ssl", "cert_expiring", "HIGH",
                             f"Cert expires in {ssl.get('days_until_cert_expiry')} days")
            for h in hdrs.get("missing_headers", []):
                save_finding(biz_id, "headers", f"missing_{h.lower().replace(' ', '_')}", "MEDIUM",
                             f"Missing {h} header")
            for m in hdrs.get("dangerous_methods", []):
                save_finding(biz_id, "headers", f"http_method_{m.lower()}", "HIGH",
                             f"Dangerous HTTP method enabled: {m}")
            if not hdrs.get("waf_cdn_detected"):
                save_finding(biz_id, "infrastructure", "no_waf_cdn", "MEDIUM",
                             "No WAF or CDN protection detected")
            for issue in hdrs.get("cookie_issues", []):
                save_finding(biz_id, "cookies", "cookie_security", "MEDIUM", issue)
            for path in cms.get("admin_panels_found", []):
                save_finding(biz_id, "cms", "admin_panel_exposed", "HIGH",
                             f"Admin panel accessible: {path}")
            for sub in subs.get("risky", []):
                save_finding(biz_id, "subdomains", "risky_subdomain", "HIGH",
                             f"Risky subdomain exposed: {sub}")
            for ef in exposed.get("exposed", []):
                if ef.get("status") == 200:
                    save_finding(biz_id, "exposed_files", f"file_{ef['path'].replace('/', '_')[:40]}",
                                 ef.get("severity", "HIGH"), f"Exposed: {ef['path']}")
            if wp.get("user_enumeration"):
                save_finding(biz_id, "cms", "wp_user_enum", "HIGH",
                             "WordPress user enumeration possible via REST API")
            if wp.get("xmlrpc_enabled"):
                save_finding(biz_id, "cms", "wp_xmlrpc", "HIGH",
                             "WordPress xmlrpc.php enabled — brute force vector")
            if wp.get("debug_log_exposed"):
                save_finding(biz_id, "cms", "wp_debug_log", "HIGH",
                             "WordPress debug.log is publicly accessible")
            for p in ports.get("open_ports", []):
                if p.get("severity") in ("HIGH", "CRITICAL"):
                    save_finding(biz_id, "ports", f"open_port_{p['port']}", p["severity"],
                                 f"Port {p['port']} ({p['service']}) is open to the internet")
            if whois_d.get("expiring_soon"):
                save_finding(biz_id, "domain", "domain_expiring", "HIGH",
                             f"Domain expires in {whois_d.get('days_until_expiry')} days")

            prog.update(biz_task, description=f"[green]✓ {biz['name'][:40]}[/green]")
            prog.update(overall, advance=1)
            logger.info(f"Scanned: {biz['name']} ({biz.get('domain', 'no domain')})")

    console.print(f"\n[bold cyan]Step 3:[/bold cyan] AI risk analysis...\n")

    with Progress(SpinnerColumn(), MofNCompleteColumn(), BarColumn(),
                  TextColumn("[progress.description]{task.description}"),
                  TimeElapsedColumn(), console=console) as prog:
        ai_task = prog.add_task("Analysing", total=len(all_scanned))

        for biz in all_scanned:
            prog.update(ai_task, description=f"[dim]{biz['name'][:40]}[/dim]")
            if _is_dead_site(biz):
                ai_result = {
                    "risk_score": 0, "risk_label": "OFFLINE",
                    "summary": "Site appears to be offline or unreachable. No risk assessment performed.",
                    "top_issues": [], "outreach_email": "", "priority": "LOW",
                }
            else:
                ai_result = await analyse_business(biz)
            biz["ai"] = ai_result
            save_ai_analysis(biz["_db_id"], ai_result)
            prog.update(ai_task, advance=1)
            logger.info(f"AI analysis: {biz['name']} | score={ai_result.get('risk_score')} | "
                        f"priority={ai_result.get('priority')}")

    console.print(f"\n[bold cyan]Step 4:[/bold cyan] Generating reports...\n")

    with Progress(SpinnerColumn(), MofNCompleteColumn(), BarColumn(),
                  TextColumn("[progress.description]{task.description}"),
                  TimeElapsedColumn(), console=console) as prog:
        rep_task = prog.add_task("Generating PDFs", total=len(all_scanned))

        for biz in all_scanned:
            if biz.get("ai", {}).get("risk_label") == "OFFLINE":
                prog.update(rep_task, description=f"[dim]{biz['name'][:40]} — skipped (offline)[/dim]", advance=1)
                logger.info(f"PDF skipped (offline): {biz['name']}")
                continue
            safe_name = "".join(c if c.isalnum() or c in " -_" else "_" for c in biz["name"])
            safe_name = safe_name.replace(" ", "_")[:50]
            pdf_path = report_dir / f"{safe_name}_report.pdf"
            generate_business_pdf(biz, biz.get("ai", {}), pdf_path)
            prog.update(rep_task, description=f"[dim]{biz['name'][:40]}[/dim]", advance=1)
            logger.info(f"PDF generated: {pdf_path}")

    csv_path = report_dir / "summary.csv"
    generate_summary_csv(all_scanned, csv_path)
    logger.info(f"CSV summary: {csv_path}")

    finish_scan(scan_id, len(all_scanned))

    console.print()
    console.print(build_results_table(all_scanned))
    console.print()
    print_summary_stats(all_scanned, report_dir)
    console.print()


def main():
    parser = argparse.ArgumentParser(
        description=f"{FIRM_NAME} – Passive Recon & Lead Generation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Sweep ALL business types in the configured location (recommended)
  python main.py

  # Sweep all categories, cap at 100 businesses
  python main.py --limit 100

  # Scan a specific category only
  python main.py --category "dental offices" --limit 10

  # Different city
  python main.py --location "Chicago, Illinois" --limit 50
        """,
    )
    parser.add_argument(
        "--location", "-l",
        default=config.TARGET_LOCATION,
        help=f"Target location (default: {config.TARGET_LOCATION})",
    )
    parser.add_argument(
        "--category", "-c",
        default=None,
        help=(
            'Business category to scan (e.g. "dental offices", "law firms"). '
            'Omit to sweep ALL business categories in the location automatically.'
        ),
    )
    parser.add_argument(
        "--limit", "-n",
        type=int,
        default=config.MAX_BUSINESSES,
        help=f"Maximum number of businesses to scan (default: {config.MAX_BUSINESSES})",
    )
    args = parser.parse_args()

    log_dir = config.LOG_DIR
    log_path = log_dir / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    logger = setup_logging(log_path)

    print_banner()
    print_disclaimer()

    config.AI_PROVIDER = prompt_ai_provider()

    try:
        asyncio.run(run(args.location, args.category, args.limit, logger))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        logger.warning("Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[bold red]Fatal error:[/bold red] {e}")
        logger.exception("Fatal error")
        sys.exit(1)


if __name__ == "__main__":
    main()
