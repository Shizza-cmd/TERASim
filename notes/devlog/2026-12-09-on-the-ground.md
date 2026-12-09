# 2026-12-09 — Feet on Arcadia, bars alive, buttons hit

Result: character stands on zone 7001 ground, HP/MP/RE bars show numbers, clicking a skill button plays a swing.

Under the hood:
- Start point — recall `SER_POS` from the 115.02 datacenter: `88029.71, -5677.01, 1072.84`. Both `S_LOAD_TOPO` and `S_SPAWN_ME` get it.
- `S_PLAYER_STAT_UPDATE` fills `hp/maxHp`, `mp/maxMp`, and `stamina/staminaMax`. Zero in the max drew `NaN` and rejected the swing for lack of HP and RE.
- `S_SKILL_LIST` returns first-rank skills from the character template in the datacenter, all with `active=1`.
- Click leaves as `C_START_SKILL` or `C_START_INSTANCE_SKILL`. Server replies `S_ACTION_STAGE` and after 700 ms releases the character with `S_ACTION_END`.

Known bugs / next:
- Spacebar jump still will not take off. That is client movement, not a skill from the list.

Commit: `stand on Arcadia and play a hotbar swing`
