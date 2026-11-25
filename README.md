# CyberNews: Morning Feed

A personal cybersecurity news feed, rebuilt every morning and published to Cloudflare Pages.

- **Today:** *Act now* (urgent items for your vendors), *Your vendors*, *Industry* (big stories regardless of vendor) and new CISA KEV entries
- **AI:** AI security and AI industry, last 7 days
- **Signals:** watchlist prices, unusual moves, and news linked to tickers. For information only, not advice.
- **Vendor tabs:** TrendAI, CrowdStrike, Darktrace, Check Point, Tenable, Splunk, F5, with 30 days of history

See [PLAN.md](PLAN.md) for the design.

## How it runs

`.github/workflows/daily.yml` runs at 05:25 UTC, on every push to `main` (except data/docs changes), and on demand from the Actions tab. It:
1. Fetches RSS feeds, the CISA KEV catalog, NVD CVEs and market prices
2. Tags, merges and scores stories (`feed/`)
3. Commits history to `data/items.json`
4. Deploys `site/` to Cloudflare Pages project `blaude`

Repository secrets:

| Secret | Required | Purpose |
|--------|----------|---------|
| `CLOUDFLARE_API_TOKEN` | yes | Pages deploy (Account → Cloudflare Pages → Edit) |
| `CLOUDFLARE_ACCOUNT_ID` | yes | Pages deploy |
| `NVD_API_KEY` | no | Faster NVD lookups (free at nvd.nist.gov) |
| `FINNHUB_API_KEY` | no | Earnings dates on the Signals tab (free at finnhub.io) |
| `GH_DISPATCH_TOKEN` | no | Enables the page's Refresh button. A fine-grained GitHub token for this repo with **Actions: Read and write**; the workflow copies it to Cloudflare as a Pages secret |

## Tuning

Everything that decides relevance lives in `config/`:
- `vendors.yaml`: aliases, and `products` to narrow CVEs to what you run
- `sources.yaml`: feeds and their weights. The page footer shows which feeds failed.
- `topics.yaml`: severity/topic keywords and thresholds
- `watchlist.yaml`: tickers

## Run locally

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q
.venv/bin/python -m feed                              # live build -> site/index.html
.venv/bin/python -m feed --offline tests/fixtures     # sample data, no network
```
