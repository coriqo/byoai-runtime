# Proposing a catalog entry (analyst submissions)

A domain Shield sees but does not know stays **Unknown / unclassified** in the
Applications view. Nothing promotes it automatically: not the loader, the proxy, the
extension, the scanner or Coriqo ([loader rule 10](shield-signatures.md)). It becomes
known only through a reviewed change to the base list, or a signed bundle.

## How to submit

1. Copy [`shield-catalog-submission-template.json`](shield-catalog-submission-template.json).
2. Fill every field. The rules in [shield-signatures.md](shield-signatures.md) apply:
   exact host or one leftmost wildcard label, no regex, no public-suffix wildcard.
3. **Source**: the vendor's own documentation page that names the host. If you cannot
   cite one, do not submit an entry; add the host to
   [shield-catalog-candidates.md](shield-catalog-candidates.md) with what you saw.
4. Say in `false_positive_notes` what else lives on that host (docs, marketing,
   account pages). A shared or generic host does not belong in the list.
5. Open a pull request. Review checks each wildcard parent against the public suffix
   list, decodes any `xn--` host, and runs the catalog tests (schema, duplicate ids and
   hosts, ordinary non-AI hosts must not match).

New entries start at `possible` or `probable`, never `confirmed`, and are never
`approved`; approval is an admin decision in the local policy.
