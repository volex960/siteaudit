# siteaudit: one page, twenty checks, no dependencies

[![ci](https://github.com/volex960/siteaudit/actions/workflows/tests.yml/badge.svg)](https://github.com/volex960/siteaudit/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-MIT-blue.svg)](#licence)

A single-file Python tool that audits a web page for the things that actually break it for visitors: a missing title, images without alt text, a viewport that makes phones zoom out, mixed content, missing security headers. Standard library only, so it runs anywhere Python does.

```
$ python3 siteaudit.py https://example.com

siteaudit · https://example.com
==============================

  ok    status                  HTTP 200
  ok    response time           52 ms
  ok    html size               1 KB
  warn  compression             no content-encoding
  warn  cache headers           no cache-control header
  warn  title                   14 chars, 'Example Domain'
  warn  meta description        missing
  ok    viewport                width=device-width,initial-scale=1
  ok    language                en
  FAIL  h1                      no h1 on the page
  ok    image alt text          no images
  ok    mixed content           none
  ok    structured data         0 JSON-LD block(s)

score 71/100 · 1 failure(s), 10 warning(s)
```

## What it checks

**Transport**: status code, redirects, response time, HTML weight, compression, cache headers, `X-Content-Type-Options`, `Referrer-Policy`, HSTS.

**Document**: title (presence and length), meta description, viewport, `lang`, one `h1`, heading order (it flags `h2` → `h4` skips), image alt text, link text, canonical, robots meta.

**Sharing and structure**: Open Graph tags, JSON-LD presence, mixed content on HTTPS pages, inline script count.

**Optional**: `--check-links N` fetches up to N internal links and names the broken ones.

## Usage

```bash
python3 siteaudit.py https://example.com              # human output
python3 siteaudit.py https://example.com --json        # for CI or a dashboard
python3 siteaudit.py https://example.com --check-links 20
python3 siteaudit.py https://example.com --strict      # warnings fail the run too
python3 siteaudit.py ./index.html                      # audit a local file
```

Exit codes: `0` all clear, `1` warnings only, `2` at least one failure. That makes it usable as a pre-deploy gate:

```yaml
- run: python3 siteaudit.py https://staging.example.com --strict
```

## How the score works

Each check carries a weight (status and `h1` are worth 3, most are 1). A pass earns its weight, a warning half, a failure nothing. The score is the percentage earned, useful for tracking a page over time, not for comparing two different sites.

## Tests

```bash
python3 -m unittest discover -s tests -v
# Ran 9 tests ... OK
```

The suite starts a real HTTP server on a free port and serves two fixtures: a clean page and a deliberately broken one. It asserts the exact findings for both, the exit codes, the JSON shape, the score ordering, the local-file mode, the 404 path, and that an unreachable host is reported rather than raised. CI runs it on Python 3.10, 3.11 and 3.12.

## Why not Lighthouse

Lighthouse is excellent and does much more. This is for the case where you want a fast, scriptable answer on a server with no Chrome, no Node, and no network access beyond the page itself.

## Licence

MIT © 2026 Ahmed El Ghazaly. See [LICENSE](LICENSE).
