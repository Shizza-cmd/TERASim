# 2026-11-20 — SelectScene finally lets go

Result: smoke `lobby-enter` is green. Client sends `C_SELECT_USER`, arbiter replies `S_SELECT_USER` + stub `S_LOAD_TOPO`, character-select panel drops. This is not the world yet — but it already kicks you out of the lobby.

Under the hood:
- Parse of `C_SELECT_USER` / `S_SELECT_USER`, minimal `S_LOAD_TOPO`.
- In smoke, bypass dead StartGame: direct send of `C_SELECT_USER` for the character id.

Known bugs / next:
- Without a full `S_LOGIN` the client leaves the lobby and spins loading into nowhere. Real world breakthrough is the next chapter.

Commit: `enter world from smoke via C_SELECT_USER` (`4acbba5`)
