# KEVin

Your friendly neighborhood vulnerability watcher. KEVin checks public
vulnerability sources every few hours, ranks newly exploited CVEs by how
much damage they can do and how likely they are to be attacked, and sends
a push notification to my phone.

The name is a nod to CISA's KEV (Known Exploited Vulnerabilities) catalog.

**Live dashboard:** https://kjboehn.github.io/kevin/

![Dashboard on iPhone](docs/images/dashboard.png)
![Alert on iPhone](docs/images/notification.png)

## How it works

```
GitHub Actions (every 3 hours)
   -> fetch CISA KEV
   -> find CVEs not seen before          (data/seen.json)
   -> enrich with EPSS and NVD data
   -> score and rank into tiers
   -> push alert via ntfy
   -> rebuild dashboard, deploy to GitHub Pages
```

## Data sources

| Source | What it provides |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities confirmed exploited in the wild |
| [NVD](https://nvd.nist.gov/) | CVSS severity score (potential damage) |
| [EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days |

This product uses data from the NVD API but is not endorsed or certified
by the NVD.

## Scoring

Every record is already confirmed exploited, so tiers are based on damage
(CVSS), likelihood (EPSS), and ransomware use. The first matching rule wins.

| Tier | Rule |
|---|---|
| CRITICAL | CVSS >= 9.0 and (known ransomware or EPSS >= 0.5) |
| HIGH | CVSS >= 9.0, or known ransomware, or (CVSS >= 7.0 and EPSS >= 0.5) |
| MEDIUM | CVSS >= 4.0, or EPSS >= 0.2, or CVSS unknown |
| LOW | everything else |

Reasoning for each rule is in [docs/design.md](docs/design.md). This is a
prioritization aid, not a replacement for vendor advisories.

## Run it locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m kevin.run
pytest
```

Optional environment variables:

- `NTFY_TOPIC`: ntfy topic to alert (skipped if unset)
- `NVD_API_KEY`: raises the NVD rate limit

## Deploy your own

1. Fork the repo.
2. Add `NTFY_TOPIC` (and optionally `NVD_API_KEY`) under
   Settings -> Secrets and variables -> Actions.
3. Set Settings -> Pages -> Source to GitHub Actions.
4. Run the "KEVin check" workflow once to seed the state file.

## Project layout

```
src/kevin/   kev.py epss.py nvd.py merge.py score.py seen.py
             notify.py dashboard.py run.py
tests/       one test file per module
docs/        design notes
.github/workflows/check.yml
```

## What I learned

Designing small testable functions, working with REST APIs and rate limits,
separating pure logic from I/O, and automating with GitHub Actions.