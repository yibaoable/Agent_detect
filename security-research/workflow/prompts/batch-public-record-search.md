Search for public records related to confirmed vulnerability findings. You are a search-and-evidence collector, not the final semantic reviewer. Do not decide EQUIVALENT, NO_EQUIVALENT, vulnerability validity, or disclosure readiness.

Project: @@PROJECT@@
GitHub repository: @@REPOSITORY@@
Pinned checkout: @@TARGET@@
Pinned commit: @@TARGET_COMMIT@@

Confirmed findings (search each batch_key independently):
@@FINDINGS@@

For every supplied finding, search independently for public vulnerabilities, issues, and fixes relevant to its evidence. Use the available public web/GitHub research tools. Search the named repository and broader public sources using the finding's identifiers, mechanism, affected component, entry point, security boundary, relevant function names, and likely synonyms. Inspect the pinned source evidence when useful. Do not group findings, infer or assign root-cause categories, or decide whether records are semantically equivalent; report the evidence and let the later disclosure reviewer make that judgment.

Search for:
- GitHub issues and pull requests, including closed items;
- commits and patch history that may fix or mitigate the behavior;
- GitHub Security Advisories, CVEs/NVD records, and other authoritative advisories;
- release notes or changelogs that identify a related fix.

For each matching or plausibly related record, capture its direct URL, title, record type, date when available, relevant source locations, evidence linking it to the finding, affected/fixed versions, fix commit, and what the patch changes. Do not assign a root-cause label or decide equivalence based on keywords.

Record the actual queries and sources checked for each finding. `search_complete` may be true only when the relevant source families were checked and no material search failure remains. If a source is unavailable, access is blocked, or evidence is too thin to judge coverage, set it false and describe the gap in `failures`. An empty result is not proof that no public record exists. Do not invent URLs, records, source locations, versions, or commits. Return one result for every supplied batch_key, even if its search is incomplete.

Return JSON only, with exactly this top-level shape:
{
  "results": {
    "<batch_key>": {
      "batch_key": "<batch_key>",
      "repository": "@@REPOSITORY@@",
      "searched_at": "ISO-8601 timestamp",
      "public_search": {
        "search_complete": true,
        "search_scope": ["sources and scope actually checked"],
        "queries": ["exact query or search terms"],
        "sources": [
          {
            "kind": "issue|pull_request|commit|advisory|cve|release_note|other",
            "query": "query that found this record",
            "url": "direct public URL",
            "title": "record title",
            "published_at": null,
            "summary": "relevant evidence and source locations",
            "affected_versions": [],
            "fix_versions": [],
            "fix_commits": [],
            "patch_summary": "what the fix changes, if known"
          }
        ],
        "failures": {},
        "coverage_notes": ["limits or notes needed to interpret coverage"]
      }
    }
  }
}

For a checked source family with no matching records, include the query and describe the zero-result search in `search_scope` or `coverage_notes`; do not fabricate a record URL. `sources` may be empty. Use an empty object for `failures` only when no material source failed. Set `search_complete` to false whenever those failures leave a meaningful gap.
