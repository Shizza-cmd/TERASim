# 2026-12-09 — First entry into the game world (115.02 / 387463)

Result: successful transition from lobby into GameScene. Loading hit 100%, HUD and chat are there, a level-1 character is already in the world. Logs cleanly pass the chain `C_LOAD_TOPO_FIN` → `S_SPAWN_ME`.

Under the hood:
- Dumped the handler table (`protocol/handlers-387463.txt`).
- Dug into `S_LOGIN` via handler `0xe14cc0` (base from `S_LOGIN.14` + 115.02 tail).
- Wired the basic enter flow: `S_SELECT_USER` → `S_LOGIN` → `S_LOAD_TOPO`, and when the client is ready (`C_LOAD_TOPO_FIN`) we hand out `S_SPAWN_ME`.

Known bugs (plan for the next sprint):
- Fell through the floor under the textures: spawn at `0, 0, 0` under zone `7001` mesh — need live start coordinates.
- Broken HUD: HP/MP show `NaN%` — need `S_PLAYER_STAT_UPDATE`.

Commit: `enter the world via S_LOGIN and S_SPAWN_ME` (`b024883`)
