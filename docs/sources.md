# Sources

Read 2026-12-12. No specification text is held in this repository.

## RFCs

Through the `primarysource` RFC tools; [rfc-map.md](rfc-map.md) lists what was read of each.

## Internet-Drafts

None used.

## IANA

No registry was read. The mail parameter registries (service extensions, enhanced status codes, `with` types) should
be checked before an extension is added.

## Sibling projects

| Project | Read | Use here |
|---|---|---|
| `mailkit-core` | its sources | lines, dot-stuffing, base64 |
| `tlskit` | `README.md`, `PLAN.md`, `ROADMAP.md` in part | the server roles are documented as test peers (its D3): see this roadmap's D1 |
| `mailkit-sasl` | nothing (being written) | `AUTH` mechanisms, later |

## Wanted from `mailkit-core`

- A recoverable over-long line: `LineBuffer` is poisoned by `TooLong`, so this server closes the connection where
  RFC 5321 would let it answer 500 and go on. Discarding up to the next CRLF, while still refusing a bare CR or LF,
  would be enough.
- `dot::stuff` checks bare CR and LF; a line-length limit there would save the second pass in `write_data`.
