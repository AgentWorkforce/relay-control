`published-030-identities.json` records the outputs of the actual published
`@relayfile/mcp-events` 0.3.0 runtime, catalogue
`705d51c5e1e3ebf7a101ca84efcf8a4946702ea26668a801d8d3a0374ed84109`.
Each input is the corresponding fixture from
`test/support/published-mcp-events.ts` with text `Body`.

The acceptance tests compare source IDs, canonical arguments and each filter's
matching fields against these fixed values. Presentation summaries are recorded
for provenance but are not filter fields: comment summaries legitimately depend
on the changed body. The previous runtime is not imported by tests and no sibling
repository source or optional package is used. Changing these values requires a
compatibility review, rather than regenerating them from the new package.
