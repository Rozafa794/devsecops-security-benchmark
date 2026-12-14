# Research proposal — DevSecOps
Rozafa Hajrizi & Butrint Hajrizi | Draft prepared 14 December 2026

Working title: Measuring the Effectiveness and Cost of Automated Security Scanning in CI/CD Pipelines: An Empirical Study of Trivy, Grype, SAST and DAST on Open-Source GitHub Actions Projects.

## Background and gap
Integrating automated security scanning early in CI/CD can expose risks before deployment, but findings require interpretation and scans consume time. Existing literature describes adoption challenges, SAST warning quality, container scanner disagreement and CI duration. Our proposed contribution is to measure these dimensions together under a common protocol on public GitHub Actions projects.

## Research questions
RQ1: How many findings does each scanner report by severity? H1: SCA scanners report more findings than SAST/DAST.
RQ2: How much do Trivy and Grype agree on identical images? H2: overlap is high but incomplete.
RQ3: How much time does each scanner add? H3: SCA takes less than one minute; SAST/DAST take more. These are hypotheses, not observations.
RQ4: How actionable are reported findings? H4: SAST has higher false-positive proportion; most SCA findings have a fix available.
Optional RQ5: which combination yields the most findings per added minute? Do not sum incomparable categories as equivalent vulnerabilities.

## Experiment protocol
Target 10–12 eligible repos, with 15 candidates initially. Record query/date, license, stars, last commit, primary language, size, Dockerfile, Actions, build outcome, upstream SHA and experiment SHA. Select 2 pilots; DAST only for 3–5 locally runnable web apps. No live targets.
Search query example: is:public archived:false stars:>=100 pushed:>=2025-12-14 language:Python; repeat for JavaScript, TypeScript, Java and Go. Verify license, Dockerfile and Actions in a second screening step. Record actual execution date and sort order when run. Freeze upstream SHA, dependencies/base image digest where feasible; record changes in instrumentation commits.
Build and test once per run. Export the exact same image to separate scanner jobs. Collect raw JSON/SARIF and job/step timings via API. Pin actions to immutable SHAs, scanners and rules to versions/digests, and archive database snapshots when feasible. Record DB timestamp and hash. For cold/cache comparison distinguish DB download from scan and use fixed snapshots for comparable detection. For five repetitions per condition on each project, report median and IQR. Use the same runner class, avoid concurrent resource competition within a runner, and log failed runs rather than count them as zero findings.
Time: baseline is checkout/build/test/image build; exclude export/upload from baseline or report these separately. For parallel scans, overall critical-path duration is not the sum of individual scanner durations. Measure paired baseline-only and security-enabled workflows for observed end-to-end overhead; record per-scanner time separately. Percentage overhead = 100*(security duration - baseline duration)/baseline duration.
Overlap: unique normalized CVE sets; Jaccard = intersection/union, undefined if both sets empty. Report unique findings for each scanner. Keep package-level counts and CVE-level counts distinct. Map aliases only with documented provenance. SAST rule IDs and DAST alert IDs are not CVEs. Retain native severity, document cross-tool mapping.
Actionability: random triage sample (up to ~300), distinguish true positive, false positive, not exploitable, uncertain; record available fix. Exclude uncertain from binary rate and report separately; do not label scanner findings as confirmed vulnerabilities without validation.
Analysis: descriptive stats, Friedman/Wilcoxon for paired data, Spearman correlations, cost–benefit per tool with caveats. Report limitations (runner noise, DB differences, sample size, different scanner targets).

## Consultation decisions requested
Confirm whether 10 or 12 repositories are sufficient; whether five repetitions are required per cache condition; how to archive DBs; whether CodeQL and Semgrep both mandatory; approve timing definition and manual triage sample. No real scans or approvals are claimed by this draft.
