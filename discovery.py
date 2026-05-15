import asyncio
import json
import re
import dns.resolver
import dns.exception
from openai import AsyncOpenAI
from config import OPENAI_API_KEY, OPENAI_MODEL, BUSINESS_CATEGORIES, CATEGORY_BATCH_SIZE


def _extract_domain(url: str) -> str:
    if not url:
        return ""
    url = re.sub(r"https?://", "", url.strip().rstrip("/"))
    domain = url.split("/")[0].lower()
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def _parse_response(raw_text: str, limit: int) -> list[dict]:
    raw_text = raw_text.strip()
    if raw_text.startswith("```"):
        raw_text = re.sub(r"^```[a-z]*\n?", "", raw_text)
        raw_text = re.sub(r"\n?```$", "", raw_text)

    businesses: list[dict] = []
    try:
        data = json.loads(raw_text)
        if isinstance(data, list):
            businesses = data[:limit]
        elif isinstance(data, dict) and "businesses" in data:
            businesses = data["businesses"][:limit]
    except json.JSONDecodeError:
        match = re.search(r"\[.*?\]", raw_text, re.DOTALL)
        if match:
            try:
                businesses = json.loads(match.group())[:limit]
            except json.JSONDecodeError:
                pass

    cleaned = []
    for biz in businesses:
        if not isinstance(biz, dict) or not biz.get("name"):
            continue
        biz["domain"] = _extract_domain(biz.get("website", ""))
        biz.setdefault("phone", "")
        biz.setdefault("email", "")
        biz.setdefault("address", "")
        biz.setdefault("maps_url", "")
        cleaned.append(biz)
    return cleaned


async def _fetch_category(
    client: AsyncOpenAI,
    location: str,
    category: str,
    limit: int,
    progress_callback=None,
) -> list[dict]:
    prompt = f"""
You are a business research assistant. Find {limit} real {category} businesses
located in or near {location}.

For each business return ONLY a valid JSON array with objects containing:
- name: string (official business name)
- website: string (full URL with https://, empty string if none)
- phone: string (formatted phone number, empty if unknown)
- email: string (public contact email, empty if unknown)
- address: string (full street address)
- maps_url: string (Google Maps URL if known, else empty string)

Rules:
- Only include real, verifiable businesses that have a website
- Do not invent or hallucinate contact details
- Use empty string "" for unknown fields
- Return raw JSON array only, no markdown fences, no commentary
""".strip()

    if progress_callback:
        await progress_callback(f"Searching: {category}")

    try:
        response = await client.responses.create(
            model=OPENAI_MODEL,
            tools=[{"type": "web_search_preview"}],
            input=prompt,
        )
        raw_text = ""
        for block in response.output:
            if hasattr(block, "content"):
                for c in block.content:
                    if hasattr(c, "text"):
                        raw_text += c.text

        return _parse_response(raw_text, limit)
    except Exception:
        return []


async def _domain_resolves(domain: str) -> bool:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    loop = asyncio.get_running_loop()
    for rtype in ("A", "AAAA"):
        try:
            await loop.run_in_executor(None, lambda r=rtype: resolver.resolve(domain, r))
            return True
        except Exception:
            pass
    return False


async def discover_businesses(
    location: str,
    category: str,
    limit: int = 10,
    progress_callback=None,
) -> list[dict]:
    client = AsyncOpenAI(api_key=OPENAI_API_KEY)
    if progress_callback:
        await progress_callback("Querying OpenAI for business list...")
    return await _fetch_category(client, location, category, limit, progress_callback)


async def discover_all_businesses(
    location: str,
    limit: int = 50,
    progress_callback=None,
) -> list[dict]:
    client = AsyncOpenAI(api_key=OPENAI_API_KEY)
    seen_domains: set[str] = set()
    all_businesses: list[dict] = []

    for category in BUSINESS_CATEGORIES:
        if len(all_businesses) >= limit:
            break

        results = await _fetch_category(
            client, location, category, CATEGORY_BATCH_SIZE, progress_callback
        )

        for biz in results:
            domain = biz.get("domain", "")
            if not domain or domain in seen_domains:
                continue
            if not await _domain_resolves(domain):
                continue
            seen_domains.add(domain)
            all_businesses.append(biz)
            if len(all_businesses) >= limit:
                break

        await asyncio.sleep(1.0)

    return all_businesses
