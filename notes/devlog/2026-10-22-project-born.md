# 2026-10-22 — Repo comes alive for Live-115.02

Result: TERASim stopped being an empty README. Goal locked in — an open server for client **115.02 / protocol 387463**, no foreign dumps in git. First dive was into the thing without which the network is dead: how the client spins encryption keys.

Under the hood:
- Repo init, license, public skeleton.
- Reverse around handshake and `tera_crypt` — without that, you only get pretty opcodes in a vacuum.

Known bugs / next:
- No login server yet. This is digging, not «enter the game».

Commit: `init` (`35e8bec`), `update readme and license` (`25b13a2`)
