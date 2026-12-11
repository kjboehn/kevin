# KEVin

Your friendly neighborhood vulnerability watcher. KEVin monitors public
vulnerability sources, ranks new CVEs by exploitation status and potential
damage, and sends push notifications to my phone.

The name is a nod to CISA's KEV (Known Exploited Vulnerabilities) catalog.

## Status
In development. This is also a learning project. 

## Data sources
- CISA KEV: vulnerabilities confirmed exploited in the wild
- NVD: CVE details and CVSS severity scores
- EPSS: probability that a CVE will be exploited

## How it works (planned)
GitHub Actions runs on a schedule, fetches and merges data, scores each
CVE, sends alerts via ntfy, and publishes a ranked dashboard.

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/kevin/kev.py
```
