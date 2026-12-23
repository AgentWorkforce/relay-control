# Generate a Relay Control API changelog

Run the offline CLI from a Control checkout with dependencies installed.
It writes a report to stdout. It never edits the curated [changelog](../CHANGELOG.md),
commits files, starts CI or queries a hosted service.

Use the exact source commits recorded by the image publication workflow.
`--before` is exclusive and `--after` inclusive. Either may be a local branch,
tag or unambiguous commit ID. Prefer full SHAs for repeatable reports.

```sh
node scripts/control-changelog.mjs \
  --before a18c201bd5447c6301ed55adbb3e7010cd2a13d7 \
  --after cefcf4a2903eb5d098fbe0256e070b99531088f3 \
  --before-release 0.5.76 --after-release 0.5.77
```

The optional release labels describe the source range. They do not resolve
OCI tags or prove publication. To inspect changes still pending on a locally
updated main, use the last release SHA and `--after origin/main` without a
new release label. Both endpoints and the intervening first-parent history
must be available locally. If the checkout is shallow or the endpoints are
on different lines of development, obtain the missing history or correct
the endpoints before retrying.

## Records and API coverage

Use `--format json` for a versioned report. Like Relay's `changelog.d`,
entries have a stable dated ID, a summary and the exact landed commit.
The CLI reconstructs them from Git in first-parent order. A GitHub merge
or squash title supplies a PR number when recognizable. Other commits use
the commit SHA. This convention can miss custom or rebased PR titles and
can misclassify a manually entered PR suffix. The commit and first parent
identify each actual change. A merged branch contributes one entry.

The report compares the two committed `openapi.yaml` documents. It lists
added, removed and changed method/path pairs and shared components separately.
Path-level parameters, servers and references are included in operation
comparisons. A standalone Path Item reference resolves one JSON Pointer in
the same commit, within the root or a repository-local YAML file. Missing,
remote, chained and mixed references stop the report. Component changes
are compared in the root document only. Inspect external schema files separately.
Review shared settings, documentation-only edits and compatibility manually.
Implementation areas, MCP and migration numbers are hints from changed
paths. They do not establish a breaking change or runtime behavior.

The renderer omits author addresses, raw diffs, file contents, configuration
values and commit descriptions beyond a GitHub merge title. It suppresses
some sensitive-looking titles. Treat source titles and contract names as
untrusted and review them before sharing a report.

## Separate staging observations

Omit `--staging-evidence` if there is no direct staging evidence. To attach
a previously verified observation, supply a local JSON file with a
`before`, an `after` or both. Each observation must match its corresponding
source SHA. For example, the following illustrates the format with a
synthetic digest and run ID.

```json
{
  "after": {
    "sourceSha": "cefcf4a2903eb5d098fbe0256e070b99531088f3",
    "imageDigest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "observedAt": "2026-12-23T00:00:00Z",
    "deploymentRun": "1234"
  }
}
```

The report labels these observations as operator-supplied. It does not
verify the running cluster, deployment success, publication or attestation.
Unknown keys and mismatched SHAs fail the command. Do not supply credentials,
logs, message payloads or private URLs.

The existing Node test suite includes the CLI integration test. To run it
alone, use `node --import tsx --test test/control-changelog.test.ts`.
