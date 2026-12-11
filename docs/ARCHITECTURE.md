# Architecture

OSV Threat Delta is intentionally small and one-directional:

```text
hash-pinned lockfile
        |
        v
 bounded parser -> exact PyPI package/version batch -> OSV.dev querybatch
        |                                            |
        |                                            v
        |                              bounded per-ID advisory hydration
        |                                            |
        +------------------------- batch + advisory content hashes
                                                     |
                                                     v
                                      normalized findings + delta
                                                     |
                                                     v
                         content-bound report + offline verifier replay
```

The scanner has no remediation path. Its output is evidence for a later human
or policy decision, not permission to modify an environment.

## Trust boundaries

- **Lockfile:** must use the supported exact-pin and SHA-256 grammar.
- **Network:** the OSV hostname is fixed; proxies and redirects are disabled;
  every resolved address must be public; TLS still validates the hostname.
- **Response:** media type, encoding, size, result cardinality, identifiers,
  timestamps, pagination, and nested collection sizes are bounded. Production
  batch stubs are hydrated once per unique ID through the same hardened opener,
  under an aggregate wall-clock deadline as well as count and byte limits.
- **State:** runtime evidence must live outside every Git worktree, uses private
  permissions, rejects symlink traversal, and is written atomically.
- **Verification:** normalized findings are regenerated offline from the retained
  batch plus every content-bound hydrated advisory, then compared with the
  current lock and bound predecessor. A version 2 predecessor is replayed from
  its own retained package inventory even when the lock changed.

## Supported lock grammar

The public release accepts a deliberately narrow subset commonly emitted by
`pip-compile --generate-hashes`:

```text
package-name[optional-extra]==1.2.3 \
    --hash=sha256:<64 lowercase hex> \
    --hash=sha256:<64 lowercase hex>
```

Extras are normalized to the base package name. Comments and blank lines are
allowed. Editable requirements, URLs, ranges, environment markers, includes,
options, and unhashed pins are rejected rather than interpreted loosely.

## Lock-change semantics

A changed lock always produces `baseline=LOCK_CHANGED` and `notify=true` so a
new inventory cannot pass silently. Version 2 also records package additions,
upgrades, and removals. Advisory identity is still compared with the bound
predecessor, so unchanged findings on untouched packages are not mislabeled as
new. A version 1 predecessor remains readable; its package delta is explicitly
marked incomplete because version 1 did not retain the package list. It can be
migrated only while the lock is unchanged; a simultaneous lock change fails
closed because version 1 lacks the ordered package inventory needed to replay
its evidence.
