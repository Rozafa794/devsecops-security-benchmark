# DevSecOps benchmark — consultation starter
Prepared 14 December 2026; no historical work or remote runs are asserted.

- docs/proposal.md: draft proposal and methodology for supervisor review.
- docs/literature.md: 7 preliminary literature references (abstract-level selection).
- data/repositories.csv: 15 provisional candidates, 2 proposed pilots. Eligibility is not finalized; blank cells must be verified. No frozen SHA or successful build yet.
- .github/workflows/security-benchmark.yml: configurable draft for GitHub Actions; no live execution. Baseline, Trivy, Grype, Semgrep, optional CodeQL and ZAP jobs.
- scripts/collect.py: Python timing and report normalization; local synthetic tests are in scripts/test_collect.py and docs/local-test-log.txt.
- data/triage.csv: empty manual-review schema, not empirical observations.

## Pilot setup
1. Verify eligibility, select upstream SHA, fork project, disable unrelated workflows on the experimental branch, and copy template. Create project-specific .benchmark/build-test.sh and record commands; adapt Docker build context and arguments as necessary. Save upstream SHA and instrumented commit SHA separately.
2. Set repository variables BENCHMARK_DOCKERFILE, TRIVY_IMAGE, GRYPE_IMAGE, SEMGREP_IMAGE, ZAP_IMAGE (verified immutable image digest references), CODEQL_LANGUAGE, CODEQL_BUILD_MODE, APP_PORT; enable CodeQL and ZAP only after validating prerequisites. Add a reviewed fixed Semgrep ruleset in .benchmark/semgrep-rules. Pin all GitHub Actions references to verified full commit SHAs; tags in template are placeholders. Record tool and database metadata; implement frozen DB snapshots and cache handling before actual experiment. Cached runs are not implemented; do not select cached mode yet. Configure CodeQL for the selected language and ZAP only for local apps that need no extra services; otherwise adapt startup. Review upstream build code; do not supply secrets to untrusted projects. For ZAP distinguish alert exit status from actual execution errors by validating the report and log.
3. Dispatch baseline and security once per pilot; inspect logs and download reports. Name files trivy.json, grype.json, semgrep.sarif, codeql.sarif (single-language pilot), zap.json. Run additional repetitions only once protocol is approved. Artifact retention and storage limits should be reviewed.
4. Use Python 3.10+ and optionally GH_TOKEN with read-only Actions permission for private forks. Example command (replace values):

```
python scripts/collect.py --repo OWNER/FORK --run-id 123 --attempt 1 --commit FULL_SHA --condition cold --reports reports --out data/run-123
```

Collector writes timings.csv, findings.csv, report_status.csv. Missing/invalid reports are explicitly marked rather than zero. A parsed report is not automatically a successful scan: cross-check job conclusion and tool logs. SARIF rule levels are not comparable to CVSS severity; ZAP rows are alert types, not instances. Deduplication/alias mapping, statistical analysis and database pinning remain to implement.

## Local verification
`cd scripts` then `python -m unittest -v test_collect` (8 synthetic unit tests passed in preparation environment; no scanner or remote workflow was executed).

## Consultation gate
Pending: supervisor approval; frozen list and successful build; two end-to-end pilot runs producing actual artifacts and API timing. Do not present the template or local synthetic test as a completed remote experiment.
