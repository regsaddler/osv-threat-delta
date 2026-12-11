# Changelog

All notable changes will be documented here.

## 0.2.0 - 2026-12-10

- Hydrate production `querybatch` stubs from bounded `/v1/vulns/{id}` requests.
- Bind hydrated advisory evidence into reports for offline verification.
- Replay version 2 predecessor evidence across lock changes and reject
  unverifiable legacy version downgrades.
- Bound the complete advisory-hydration fanout by aggregate elapsed time.
- Reject unconsumed OSV pagination and path-confusable advisory identifiers.
- Read lockfiles with bounded, symlink-safe file access.
- Accept hash-pinned PEP 508 extras and one-character versions.
- Add package-aware lock deltas, actionable summaries, and Markdown output.
- Keep Git commit events out of package fix-version recommendations.
- Add a SHA-pinned GitHub Actions example for external state and step summaries.

## 0.1.0 - 2026-10-23

- Initial public release.
- Hash-pinned Python lockfile parsing with multi-hash support.
- Bounded OSV batch queries with redirect, proxy, and non-public DNS refusal.
- Content-addressed raw responses and tamper-evident report verification.
- New, changed, and resolved advisory deltas.
- Explicit all-false mutation and security-assurance authority contract.
