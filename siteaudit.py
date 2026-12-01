#!/usr/bin/env python3
"""siteaudit, a dependency-free audit of one web page.

Checks the things that actually break a page for real visitors: response and
redirects, titles and descriptions, headings, images without alt text, Open
Graph tags, mixed content, and the security headers a host should send.

Usage:
    python3 siteaudit.py https://example.com
    python3 siteaudit.py https://example.com --json
    python3 siteaudit.py https://example.com --check-links 10
    python3 siteaudit.py ./index.html          # audit a local file

Exit codes: 0 all clear, 1 warnings only, 2 at least one failure.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser

USER_AGENT = "siteaudit/1.0 (+https://github.com/ahmedelghazaly819/siteaudit)"

PASS, WARN, FAIL = "pass", "warn", "fail"
ICONS = {PASS: "ok  ", WARN: "warn", FAIL: "FAIL"}


@dataclass
class Check:
    name: str
    status: str
    detail: str
    weight: int = 1


@dataclass
class Page:
    url: str
    status: int = 0
    final_url: str = ""
    redirects: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    bytes: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    html: str = ""
    error: str = ""


class Extractor(HTMLParser):
    """Collects just enough of the document to audit it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.meta: dict[str, str] = {}
        self.property_meta: dict[str, str] = {}
        self.links: list[dict[str, str]] = []
        self.images: list[dict[str, str]] = []
        self.headings: list[tuple[str, str]] = []
        self._heading_tag: str | None = None
        self._heading_text: list[str] = []
        self.scripts: list[dict[str, str]] = []
        self.html_attrs: dict[str, str] = {}
        self.jsonld: list[str] = []
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self.anchors: list[tuple[str, bool]] = []
        self.anchor_hrefs: list[str] = []
        self._anchor_text: list[str] | None = None

    # -- element handlers -------------------------------------------------
    def handle_starttag(self, tag, attrs):
        attributes = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.html_attrs = attributes
        elif tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = attributes.get("name") or attributes.get("property") or attributes.get("http-equiv")
            content = attributes.get("content", "")
            if key:
                key = key.lower()
                if attributes.get("property"):
                    self.property_meta[key] = content
                else:
                    self.meta[key] = content
        elif tag == "link":
            self.links.append(attributes)
        elif tag == "img":
            self.images.append(attributes)
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._heading_tag = tag
            self._heading_text = []
        elif tag == "script":
            if attributes.get("type", "").lower() == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_buf = []
            self.scripts.append(attributes)
        elif tag == "a":
            self._anchor_text = []
            self.anchors.append(("", False))
            self.anchor_hrefs.append(attributes.get("href", ""))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6") and self._heading_tag == tag:
            text = " ".join("".join(self._heading_text).split())
            self.headings.append((tag, text))
            self._heading_tag = None
            self._heading_text = []
        elif tag == "script" and self._in_jsonld:
            self.jsonld.append("".join(self._jsonld_buf).strip())
            self._in_jsonld = False
        elif tag == "a" and self._anchor_text is not None:
            text = " ".join("".join(self._anchor_text).split())
            self.anchors[-1] = (text, True)
            self._anchor_text = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._heading_tag:
            self._heading_text.append(data)
        if self._in_jsonld:
            self._jsonld_buf.append(data)
        if self._anchor_text is not None:
            self._anchor_text.append(data)


def fetch(url: str, timeout: float = 15.0) -> Page:
    """Fetch a URL (or read a local file) and time it."""
    page = Page(url=url)
    if not re.match(r"^https?://", url, re.I):
        path = url[7:] if url.startswith("file://") else url
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            page.html = handle.read()
        page.status = 200
        page.final_url = os.path.abspath(path)
        page.bytes = len(page.html.encode("utf-8"))
        return page

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            page.status = response.status
            page.final_url = response.geturl()
            page.headers = {k.lower(): v for k, v in response.headers.items()}
            body = response.read()
    except urllib.error.HTTPError as err:
        page.status = err.code
        page.final_url = err.geturl() if hasattr(err, "geturl") else url
        page.headers = {k.lower(): v for k, v in (err.headers or {}).items()}
        body = err.read() if hasattr(err, "read") else b""
        page.error = f"HTTP {err.code} {err.reason}"
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        page.error = str(getattr(err, "reason", err))
        page.elapsed_ms = (time.perf_counter() - started) * 1000
        return page
    page.elapsed_ms = (time.perf_counter() - started) * 1000
    page.bytes = len(body)
    charset = "utf-8"
    match = re.search(r"charset=([\w-]+)", page.headers.get("content-type", ""), re.I)
    if match:
        charset = match.group(1)
    page.html = body.decode(charset, errors="replace")
    if page.final_url != url:
        page.redirects = [url, page.final_url]
    return page


def check_page(page: Page, base_url: str) -> list[Check]:
    checks: list[Check] = []

    # -- transport --------------------------------------------------------
    if page.error and page.status == 0:
        return [Check("reachable", FAIL, page.error, weight=3)]
    checks.append(Check("status", PASS if page.status == 200 else FAIL, f"HTTP {page.status}", weight=3))
    if page.redirects:
        checks.append(Check("redirects", WARN, f"{len(page.redirects) - 1} redirect to {page.final_url}"))
    checks.append(
        Check(
            "response time",
            PASS if page.elapsed_ms < 800 else WARN if page.elapsed_ms < 2000 else FAIL,
            f"{page.elapsed_ms:.0f} ms",
            weight=2,
        )
    )
    checks.append(
        Check(
            "html size",
            PASS if page.bytes < 120_000 else WARN if page.bytes < 400_000 else FAIL,
            f"{page.bytes / 1024:.0f} KB",
        )
    )

    encoding = page.headers.get("content-encoding", "")
    if page.headers:
        checks.append(
            Check(
                "compression",
                PASS if encoding in ("gzip", "br", "deflate", "zstd") else WARN,
                encoding or "no content-encoding",
            )
        )
        checks.append(
            Check(
                "cache headers",
                PASS if "cache-control" in page.headers else WARN,
                page.headers.get("cache-control", "no cache-control header"),
            )
        )
        for header, label in (
            ("x-content-type-options", "x-content-type-options"),
            ("referrer-policy", "referrer-policy"),
            ("strict-transport-security", "HSTS"),
        ):
            checks.append(Check(label, PASS if header in page.headers else WARN, page.headers.get(header, "missing")))

    # -- parse ------------------------------------------------------------
    extractor = Extractor()
    try:
        extractor.feed(page.html)
    except Exception as err:  # noqa: BLE001 - a broken document should not crash the audit
        checks.append(Check("html parses", FAIL, f"parser error: {err}"))
        return checks

    title = " ".join(extractor.title.split())
    if not title:
        checks.append(Check("title", FAIL, "missing", weight=3))
    else:
        status = PASS if 15 <= len(title) <= 65 else WARN
        checks.append(Check("title", status, f"{len(title)} chars, {title[:70]!r}", weight=2))

    description = extractor.meta.get("description", "").strip()
    if not description:
        checks.append(Check("meta description", WARN, "missing", weight=2))
    else:
        status = PASS if 50 <= len(description) <= 165 else WARN
        checks.append(Check("meta description", status, f"{len(description)} chars", weight=2))

    checks.append(
        Check(
            "viewport",
            PASS if "viewport" in extractor.meta else FAIL,
            extractor.meta.get("viewport", "missing, mobile browsers will zoom out"),
            weight=2,
        )
    )
    lang = extractor.html_attrs.get("lang", "")
    checks.append(Check("language", PASS if lang else WARN, lang or "no lang attribute"))

    h1s = [text for tag, text in extractor.headings if tag == "h1"]
    if len(h1s) == 0:
        checks.append(Check("h1", FAIL, "no h1 on the page", weight=2))
    elif len(h1s) > 1:
        checks.append(Check("h1", WARN, f"{len(h1s)} h1 elements: {h1s}", weight=2))
    else:
        checks.append(Check("h1", PASS, h1s[0][:70], weight=2))

    if extractor.headings:
        order = [int(tag[1]) for tag, _ in extractor.headings]
        skips = [f"h{prev}→h{cur}" for prev, cur in zip(order, order[1:]) if cur - prev > 1]
        checks.append(Check("heading order", WARN if skips else PASS, ", ".join(skips) or f"{len(order)} headings in order"))

    missing_alt = [img.get("src", "?") for img in extractor.images if "alt" not in img]
    if not extractor.images:
        checks.append(Check("image alt text", PASS, "no images"))
    else:
        status = PASS if not missing_alt else FAIL if len(missing_alt) == len(extractor.images) else WARN
        checks.append(
            Check(
                "image alt text",
                status,
                "all images have alt" if not missing_alt else f"{len(missing_alt)} of {len(extractor.images)} without alt",
                weight=2,
            )
        )

    empty_links = [anchor for anchor, closed in extractor.anchors if closed and not anchor]
    checks.append(
        Check(
            "link text",
            WARN if empty_links else PASS,
            f"{len(empty_links)} links with no text" if empty_links else "every link has text",
        )
    )

    canonical = [link.get("href", "") for link in extractor.links if link.get("rel", "").lower() == "canonical"]
    checks.append(Check("canonical", PASS if canonical else WARN, canonical[0] if canonical else "no canonical link"))
    robots = extractor.meta.get("robots", "")
    checks.append(Check("robots meta", WARN if "noindex" in robots.lower() else PASS, robots or "indexable"))

    og = {key: value for key, value in extractor.property_meta.items() if key.startswith("og:")}
    if not og:
        checks.append(Check("open graph", WARN, "no og: tags", weight=2))
    else:
        missing = [key for key in ("og:title", "og:description", "og:image") if key not in og]
        checks.append(
            Check("open graph", PASS if not missing else WARN, f"missing {', '.join(missing)}" if missing else f"{len(og)} tags", weight=2)
        )

    if page.final_url.startswith("https://"):
        insecure = []
        for link in extractor.links:
            href = link.get("href", "")
            if href.startswith("http://"):
                insecure.append(href)
        for img in extractor.images:
            src = img.get("src", "")
            if src.startswith("http://"):
                insecure.append(src)
        checks.append(
            Check("mixed content", FAIL if insecure else PASS, f"{len(insecure)} http:// resources" if insecure else "none")
        )

    checks.append(Check("structured data", PASS if extractor.jsonld else WARN, f"{len(extractor.jsonld)} JSON-LD block(s)"))
    inline_scripts = [s for s in extractor.scripts if not s.get("src")]
    checks.append(
        Check(
            "scripts",
            PASS if len(inline_scripts) <= 5 else WARN,
            f"{len(extractor.scripts)} total, {len(inline_scripts)} inline",
        )
    )
    return checks


def check_links(page: Page, limit: int, timeout: float) -> list[Check]:
    """Fetch up to `limit` internal links and report the ones that break."""
    extractor = Extractor()
    extractor.feed(page.html)
    base = page.final_url or page.url
    seen: set[str] = set()
    internal: list[str] = []
    for href in extractor.anchor_hrefs:
        href = href.strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        absolute = urllib.parse.urljoin(base, href)
        if urllib.parse.urlparse(absolute).netloc != urllib.parse.urlparse(base).netloc:
            continue
        if absolute in seen:
            continue
        seen.add(absolute)
        internal.append(absolute)
        if len(internal) >= limit:
            break

    broken: list[str] = []
    for target in internal:
        result = fetch(target, timeout=timeout)
        if result.error or result.status >= 400:
            broken.append(f"{target} ({result.status or result.error})")
    if not internal:
        return [Check("internal links", PASS, "no internal links to check")]
    return [
        Check(
            "internal links",
            PASS if not broken else FAIL,
            f"{len(internal) - len(broken)}/{len(internal)} reachable" + (f"; broken: {', '.join(broken[:5])}" if broken else ""),
            weight=2,
        )
    ]


def score(checks: list[Check]) -> int:
    total = sum(c.weight for c in checks) or 1
    earned = sum(c.weight for c in checks if c.status == PASS) + sum(0.5 * c.weight for c in checks if c.status == WARN)
    return round(100 * earned / total)


def render_text(url: str, checks: list[Check], points: int) -> str:
    lines = [f"siteaudit · {url}", "=" * min(72, max(30, len(url) + 11)), ""]
    width = max(len(c.name) for c in checks) if checks else 10
    for check in checks:
        lines.append(f"  {ICONS[check.status]}  {check.name.ljust(width)}  {check.detail}")
    failures = sum(1 for c in checks if c.status == FAIL)
    warnings = sum(1 for c in checks if c.status == WARN)
    lines += ["", f"score {points}/100 · {failures} failure(s), {warnings} warning(s)"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit one web page for the things that break it for visitors.")
    parser.add_argument("url", help="page URL, or a path to a local .html file")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--timeout", type=float, default=15.0, help="request timeout in seconds (default 15)")
    parser.add_argument("--check-links", type=int, metavar="N", default=0, help="also fetch up to N internal links")
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures in the exit code")
    args = parser.parse_args(argv)

    page = fetch(args.url, timeout=args.timeout)
    checks = check_page(page, args.url)
    if args.check_links and page.html:
        checks += check_links(page, args.check_links, args.timeout)
    points = score(checks)

    if args.json:
        print(
            json.dumps(
                {
                    "url": page.final_url or page.url,
                    "score": points,
                    "status": page.status,
                    "checks": [{"name": c.name, "status": c.status, "detail": c.detail, "weight": c.weight} for c in checks],
                },
                indent=2,
            )
        )
    else:
        print(render_text(page.final_url or page.url, checks, points))

    failures = any(c.status == FAIL for c in checks)
    warnings = any(c.status == WARN for c in checks)
    if failures or (args.strict and warnings):
        return 2 if failures else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
