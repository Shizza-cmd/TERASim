# 2026-10-29 — Characters finally exist on the server

Result: arbiter can list and create. `S_GET_USER_LIST` returns live rows, `C_CREATE_USER` writes the roster to disk, name/gender/race/class/appearance survive restarts.

Under the hood:
- Mapped create and list opcodes, built packet encoders.
- Roster in JSON, slot limit, name check matching how the client reads `S_CHECK_USERNAME`.
- Gender in the list wired to what 115.02 expects (not what seemed «logical»).

Known bugs / next:
- On screen the «New Character» button still misbehaved: server said «ok», RaceScene never showed. That is a war with panels, not with JSON.

Commit: `add character creation opcodes` → `create and list characters in the arbiter` (`647ab0e`…`4b88772`)
