# 2026-10-26 — Arbiter lets you into the lobby

Result: stood up our own login. Client hits the local arbiter, passes check version / login arbiter, gets a ticket, and lands on the character list (empty for now, but already «ours»).

Under the hood:
- `tera-arbiter` on `:7801`, ticket handout on `:17802`.
- Key handshake, stream cipher, replies `S_CHECK_VERSION` / `S_LOGIN_ARBITER` / account info.
- Makefile (`make arbiter` / `serve` / `stop`) — so we are not hunting processes by hand.

Known bugs / next:
- No characters yet: lobby greets you with silence instead of an avatar showcase.
- Old arbiter loved to linger as a zombie on the port — later we bolted on killing the previous instance.

Commit: `add arbiter login server` (`d7d62a0`), later `stop the previous arbiter before starting it` (`a233cbe`)
