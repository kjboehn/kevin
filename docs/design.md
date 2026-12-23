# Design notes

## Why APIs instead of scraping
Structured data is more reliable than parsing HTML, and scraping can
violate terms of service.

## Why GitHub Actions instead of an on-phone app
iOS doesn't let apps run custom code in the background on a schedule.
Running in the cloud and pushing to the phone solves this.

## Scoring tiers

Every record comes from CISA KEV, so all are confirmed exploited. Tiers
are based on damage (CVSS), likelihood (EPSS), and ransomware use.
The first matching rule wins.

| Tier | Rule |
|---|---|
| CRITICAL | CVSS >= 9.0 AND (known ransomware OR EPSS >= 0.5) |
| HIGH | CVSS >= 9.0, OR known ransomware, OR (CVSS >= 7.0 AND EPSS >= 0.5) |
| MEDIUM | CVSS >= 4.0, OR EPSS >= 0.2, OR CVSS unknown |
| LOW | everything else |

Decisions:
- Unknown CVSS counts as MEDIUM, not LOW. It's confirmed exploited, so
  burying it would be worse than over-alerting.
- A severe new CVE with low EPSS is still HIGH, because EPSS lags for new CVEs.
- Within a tier, sort by CVSS, then EPSS, highest first.
- Thresholds are constants in score.py so they're easy to tune.

## Tracking seen CVEs

State lives in data/seen.json, a sorted list of CVE IDs (sorted so git
diffs stay readable). On the first run (no file), KEVin records every
current KEV entry as seen and sends no alerts. Later runs treat only
unseen CVEs as new, which also limits NVD lookups to new entries.

## Dashboard

A static page (site/index.html) shows the 10 most recently added KEV
entries, ranked by tier. It is regenerated on every run and deployed to
GitHub Pages through Actions, so generated files never enter git history.
Text from external data is HTML-escaped before it goes into the page.
There is no records cache: 10 NVD lookups per run is well inside the rate limit.