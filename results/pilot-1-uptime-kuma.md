# Pilot 1 - Uptime Kuma

Date: 2026-12-14
Commit: 43ee942d84296e34a64399821987b7abe77d9356
Docker target: release
Image ID: 988e6f75ad1a

## Docker Build
Status: SUCCESS
Steps: 19/19
Duration: 142 seconds

## Trivy
Exit code: 0
Duration: 441.3067 seconds
Total findings: 2919
Critical: 23
High: 1299
Medium: 993
Low: 554
Unknown: 50
Unique CVEs: 1341

## Grype
Exit code: 0
Duration: 374.9824 seconds
Total findings: 2864
Critical: 244
High: 1095
Medium: 948
Low: 121
Negligible: 215
Unknown: 241
Unique CVEs: 1226

## CVE Overlap
Common CVEs: 1226
Only Trivy: 115
Only Grype: 0
Jaccard Index: 0.9142
Overlap: 91.42%

## Limitations
Preliminary local experiment.
Trivy initially failed due to timeout.
Retry succeeded with a 20-minute timeout.
Scanner versions are not pinned.
Database cache conditions differ.
Only primary CVE identifiers were compared.
Findings are not manually validated.
GitHub Actions validation remains pending.
