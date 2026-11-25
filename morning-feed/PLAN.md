# Cyber Morning Feed — Plan

A personal, high-signal cybersecurity news feed, checked every morning, with a drill-down per vendor.

**Vendors:** TrendAI (Trend Micro), CrowdStrike, Darktrace, Check Point, Tenable, Splunk, F5

---

## 1. What "super relevant" means

Every item gets a score and a tier. Only Tier 1–2 show on the front page; Tier 3 lives in the vendor tabs.

| Tier | Shows on front page | Examples |
|------|--------------------|----------|
| **1 — Act now** | Always, pinned on top | Vendor PSIRT advisory (Critical/High); vendor product added to CISA KEV; exploited zero-day in a vendor product; vendor breach/outage (e.g. a bad CrowdStrike sensor update) |
| **2 — Know today** | Yes, max ~10 items | Any KEV addition; Medium vendor advisories; vendor M&A/major product changes; **important industry news regardless of vendor** (see below) |
| **3 — Background** | No (vendor tab only) | Vendor blog posts, threat research, product releases, marketing news |

**Important industry news (no vendor needed)** reaches Tier 2 when it's one of these:
- A large breach or ransomware attack (big company, critical infrastructure or government), or a supply-chain compromise
- A new major threat-actor campaign or a widely exploited vulnerability in common software (Microsoft, Cisco, Fortinet, Palo Alto, Ivanti, etc.)
- A big M&A or funding deal in the security market
- Major regulation or enforcement (NIS2, SEC disclosure rules, EU AI Act)
- Signal used: the story is covered by **3 or more outlets within 24h**, or it hits a high-severity keyword (zero-day, actively exploited, critical infrastructure, supply chain)

Everything else is dropped. Duplicates (same story from 6 outlets) are merged into one item with a "covered by N sources" count — multi-source coverage also raises the score.

## 2. Sources

**Structured / authoritative (highest weight)**
- CISA KEV catalog (JSON) — filter `vendorProject` against vendor list
- NVD CVE API 2.0 — query by vendor CPE, keep CVSS ≥ 7.0
- Vendor security advisories:
  - TrendAI / Trend Micro — success.trendmicro.com security bulletins
  - CrowdStrike — Tech Alerts / trust center + blog RSS
  - Darktrace — security advisories + blog
  - Check Point — support.checkpoint.com advisories (sk articles) + Check Point Research blog
  - Tenable — tenable.com/security (product advisories) + Tenable Research
  - Splunk — advisory.splunk.com (has RSS)
  - F5 — my.f5.com security advisories (K-articles, RSS available)

**News (filtered by vendor names + keywords)**
- BleepingComputer, The Record, SecurityWeek, The Hacker News, Dark Reading, Krebs on Security, CISA alerts

**AI (for the AI tab)**
- AI security: OWASP GenAI/LLM news, MITRE ATLAS updates, AI-related CVEs (LangChain, Ollama, MCP servers, model hubs), prompt-injection and jailbreak research, AI-powered attacks
- AI industry: Anthropic/OpenAI/Google/Meta/Microsoft releases, policy and regulation (EU AI Act), big funding/M&A
- Feeds: Simon Willison's blog, The Decoder, Hugging Face blog, vendor AI security research (all 7 vendors publish some), plus keyword filtering on the news feeds above

**Markets (for the Signals tab)**
- Price data and earnings calendar: Finnhub free API (needs a free key) or Alpha Vantage, with yfinance as a fallback
- Watchlist:
  - Your vendors: CRWD, CHKP, TENB, FFIV, Trend Micro (4704.T), CSCO (owns Splunk). Darktrace has been private since 2024 (Thoma Bravo), so there's no ticker.
  - Peers: PANW, FTNT, ZS, S, NET, OKTA
  - AI: NVDA, MSFT, GOOGL, AMD, plus ETFs
  - ETFs: CIBR / HACK / BUG (cyber), AIQ / BOTZ (AI)

**Vendor matching** uses aliases: e.g. `TrendAI | Trend Micro | Apex One | Vision One | Deep Security`, `F5 | BIG-IP | NGINX`, `Check Point | Quantum | Harmony | CloudGuard`, `Tenable | Nessus | Tenable.io`, `CrowdStrike | Falcon`, `Splunk | Splunk Enterprise | SOAR`, `Darktrace | ActiveAI`.

## 3. Architecture

```
GitHub Actions (cron, ~07:30 Europe/Oslo)
   │
   ├─ fetch/      pull all sources (RSS, KEV JSON, NVD API, advisory pages)
   ├─ normalize   → common Item {title, url, source, date, vendors[], cves[], text}
   ├─ dedupe      cluster by CVE IDs + title similarity
   ├─ score       rules first; optional Claude pass for summary + relevance
   ├─ store       data/items.json (state + 30-day archive, committed to repo)
   └─ render      static HTML → Cloudflare Pages
```

- **Language:** Python (feedparser, httpx, jinja2)
- **Hosting:** Cloudflare Pages (free, private repo)
- **Cost:** $0 without LLM; with Claude summaries ~a few cents/day using a small model
- **No servers, no DB** — the repo is the database

## 4. The page

- **Today** — three sections:
  1. **Act now:** Tier 1, red and pinned
  2. **Your vendors:** Tier 2 vendor items
  3. **Industry:** the top ~5 industry stories regardless of vendor
  - Plus a one-line market strip (watchlist % moves and any earnings today)
  - Each item has a 1–2 line summary, source count and CVE/KEV badges
- **Vendor tabs** (7) — everything for that vendor, last 30 days, filterable by type: Advisory / KEV / News / Research
- **AI tab** — two columns: *AI Security* (threats, vulns, research) and *AI Industry* (releases, policy, deals)
- **Signals tab** — news-to-market view for your risk money:
  - Watchlist table: price, 1-day / 1-week / 1-month change, distance from 52-week high/low, next earnings date
  - **Event flags:** links news to a ticker, e.g. "CRWD: major outage reported, stock −6%", "TENB: earnings in 3 days", "FTNT: critical exploited CVE", "M&A rumor: S"
  - Unusual moves: anything moving more than 2× its normal daily range
  - Optional Claude-written "bull / bear take" per flagged ticker
  - *Caveat:* this is information, not advice. By the time news reaches a morning page it's usually already priced in. The tab works best for spotting **upcoming catalysts** (earnings, product events, post-breach drawdowns) to research further, not as buy/sell calls.
- **"Since last visit"** highlight (localStorage)
- Optional: morning email or push with just the Tier 1 items

## 5. Repo layout

```
feed/
  sources.yaml      # all feeds + URLs
  vendors.yaml      # vendors, aliases, CPEs, products you actually run
  topics.yaml       # industry + AI keywords, severity terms
  watchlist.yaml    # tickers, groups
  fetch.py  score.py  dedupe.py  markets.py  render.py
  templates/index.html.j2
data/items.json
.github/workflows/daily.yml
```

## 6. Phases

1. **MVP (day 1–2):**
   - Sources: KEV, vendor advisories, ~6 news RSS feeds and the AI feeds
   - Keyword scoring
   - Static page: Today (incl. Industry section), vendor tabs, AI tab
   - Daily scheduled run
2. **Signals tab (day 3):**
   - Watchlist prices and earnings calendar
   - Event flags linking news to tickers
3. **Signal tuning (week 1):** dedupe/clustering, source weighting, tune thresholds after a few mornings of real use.
4. **Smart layer:** Claude summaries + relevance scoring, "why this matters to you" line, bull/bear take on flagged tickers.
5. **Extras:** email/push digest for Tier 1, 👍/👎 feedback to tune scoring.

## 7. Decisions

| Topic | Decision |
|-------|----------|
| Delivery | Web page only |
| Hosting | Cloudflare Pages, private repo; GitHub Actions builds and deploys via wrangler (needs a Cloudflare API token as a repo secret). Optional login via Cloudflare Access |
| Schedule | Build ~07:30 Europe/Oslo (cron in UTC, adjusted for daylight saving time), read 08:00–09:00 |
| Claude summaries | Decide later; the first version uses keyword rules only, with scoring built so an LLM pass can be added later |
| Vendor products | All products for now; narrow later in `vendors.yaml` |
| Industry topics | Ransomware & breaches, regulation (NIS2, EU AI Act, SEC), security market deals, **Nordic/EU weighting** |
| Signals | Vendor + peer stocks, AI stocks, cyber/AI ETFs, crypto (BTC/ETH + exchange hacks) |

**Sources added by these decisions**
- Nordic/EU: NSM / NCSC-NO, CERT-SE, CFCS (DK), NCSC-FI, ENISA, digi.no, Computer Sweden, The Record's EU coverage
- Crypto prices: CoinGecko free API; crypto security news from news feeds (keywords: exchange hack, drainer, bridge exploit)
