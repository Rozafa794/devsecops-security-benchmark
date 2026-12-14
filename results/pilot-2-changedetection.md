# Pilot 2 - Changedetection.io

Date: 2026-12-14
Commit: 51353b066014ac27e7c05bbc5abdba88c27cde66
Image ID: d59586a05d27
Language: Python

## Docker Build
Status: SUCCESS
Steps: 28/28
Duration: 460.6 seconds

## Trivy
Exit code: 0
Duration: 578.1935 seconds
Total findings: 527
Critical: 1
High: 82
Medium: 185
Low: 238
Unknown: 21
Unique CVEs: 284

## Grype
Exit code: 0
Duration: 252.3058 seconds
Total findings: 741
Critical: 14
High: 206
Medium: 278
Low: 73
Negligible: 157
Unknown: 13
Unique CVEs: 505

## CVE Overlap
Common CVEs: 274
Only Trivy: 10
Only Grype: 231
Total unique CVEs: 515
Jaccard Index: 0.5320
Overlap: 53.20%

## Limitations
Preliminary local experiment.
Both scanners used cached databases.
Trivy reported a third-party SBOM warning.
Scanner versions are not pinned.
Only primary CVE identifiers were compared.
Findings are not manually validated.
GitHub Actions validation remains pending.
