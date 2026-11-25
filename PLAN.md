# Cyber Morning Feed — Plan

A personal, high-signal cybersecurity news feed, checked every morning, with a drill-down per vendor.

**Vendors:** TrendAI (Trend Micro), CrowdStrike, Darktrace, Check Point, Tenable, Splunk, F5

---

## 1. What "super relevant" means

Every item gets a score and a tier. Only Tier 1–2 show on the front page; Tier 3 lives in the vendor tabs.

| Tier | Shows on front page | Examples |
|------|--------------------|----------|
| **1 — Act now** | Always, pinned on top | Vendor PSIRT advisory (Critical/High); vendor product added to CISA KEV; exploited zero-day in a vendor product; vendor breach/outage (e.g. a bad CrowdStrike sensor update) |
| **2 — Know today** | Yes, max ~10 items | Any KEV addition; major incident or campaign widely covered by several outlets; Medium vendor advisories; vendor M&A/major product changes |
| **3 — Background** | No (vendor tab only) | Vendor blog posts, threat research, product releases, marketing news |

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

**Vendor matching** uses aliases: e.g. `TrendAI | Trend Micro | Apex One | Vision One | Deep Security`, `F5 | BIG-IP | NGINX`, `Check Point | Quantum | Harmony | CloudGuard`, `Tenable | Nessus | Tenable.io`, `CrowdStrike | Falcon`, `Splunk | Splunk Enterprise | SOAR`, `Darktrace | ActiveAI`.

## 3. Architecture

```
GitHub Actions (cron, ~05:30 local)
   │
   ├─ fetch/      pull all sources (RSS, KEV JSON, NVD API, advisory pages)
   ├─ normalize   → common Item {title, url, source, date, vendors[], cves[], text}
   ├─ dedupe      cluster by CVE IDs + title similarity
   ├─ score       rules first; optional Claude pass for summary + relevance
   ├─ store       data/items.json (state + 30-day archive, committed to repo)
   └─ render      static HTML → GitHub Pages
```

- **Language:** Python (feedparser, httpx, jinja2)
- **Hosting:** GitHub Pages (free; needs a public repo or paid plan for private Pages)
- **Cost:** $0 without LLM; with Claude summaries ~a few cents/day using a small model
- **No servers, no DB** — the repo is the database

## 4. The page

- **Today** — Tier 1 (red, pinned) then Tier 2, each with a 1–2 line summary, source count, CVE/KEV badges
- **Vendor tabs** (7) — everything for that vendor, last 30 days, filterable by type: Advisory / KEV / News / Research
- **"Since last visit"** highlight (localStorage)
- Optional: morning email or push with just the Tier 1 items

## 5. Repo layout

```
feed/
  sources.yaml      # all feeds + URLs
  vendors.yaml      # vendors, aliases, CPEs, products you actually run
  fetch.py  score.py  dedupe.py  render.py
  templates/index.html.j2
data/items.json
.github/workflows/daily.yml
```

## 6. Phases

1. **MVP (day 1–2):** KEV + vendor advisories + 5 news RSS feeds → keyword scoring → static page with Today + vendor tabs, daily cron.
2. **Signal tuning (week 1):** dedupe/clustering, source weighting, tune thresholds after a few mornings of real use.
3. **Smart layer:** Claude summaries + relevance scoring, "why this matters to you" line.
4. **Extras:** email/push digest for Tier 1, 👍/👎 feedback to tune scoring.

## 7. Open questions

1. **Which products do you actually run per vendor?** (e.g. F5 BIG-IP vs NGINX, Check Point Quantum gateways vs Harmony). This is the biggest lever for relevance — CVEs for products you don't run can drop a tier.
2. **Where do you want to read it?** Web page (default), email, Slack/Teams, or phone push?
3. **LLM summaries yes/no?** Needs an Anthropic API key as a GitHub secret.
4. **Public or private repo?** Affects GitHub Pages (private Pages needs a paid plan; alternative: Cloudflare Pages).
5. **Time zone / when do you read it?**
6. **Any non-vendor topics you care about?** (e.g. ransomware in your sector, region-specific news, regulation like NIS2).
