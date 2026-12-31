# ADR 0029: The software supply chain and "are we affected?" (TRM-06 to TRM-09, UI-10)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Dependency lists are read from `requirements.txt`, npm lock files and CycloneDX | |
| 2 | Advisories are JSON files in the format of osv.dev, shipped with the product or put in a folder. Nothing is ever fetched | Offline is the default |
| 3 | Findings are worked out on every read and not stored | A new advisory applies at once |
| 4 | Three answers: affected, may be affected, not found. A package that is not pinned, or a version nobody can compare, is "may be", never "no" | A wrong "no" is the dangerous one |
| 5 | An advisory or a list that could not be read in full is said beside the answer | |
| 6 | Versions are compared by the rules of pip (PEP 440) and npm (semantic versioning) | |
| 7 | "Are we affected?" also looks at vendors and integrations, not only at packages | The report's cases came in through both |
| 8 | In the review only a look-alike name is high. An install script or a new package is a reason to look | Most of them are fine |

## Known limits

- Only a small set of advisories ships with the product. For real use, put current osv.dev records in the advisories folder.
- An ordinary word such as `left-pad` is asked as a vendor when it is not a known package.
