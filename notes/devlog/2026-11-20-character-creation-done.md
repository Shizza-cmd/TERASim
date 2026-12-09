# 2026-11-20 — Character creation on 115.02 closed

Result: the chain «New Character → race/class/name → create → back to list» is alive. Character persists, model after return does not stick in eternal loading, gender and name in the showcase look right.

Under the hood:
- Finished replies after `C_CREATE_USER`, name/gender bytes in the list, return from RaceScene.
- Hold `hold_list` so the server's «can create» does not shoot the player back into SelectScene mid-click.

Known bugs / next:
- Entering the world is not punched through yet — next front is `C_SELECT_USER`, not another lap around RaceScene.

Commit: `finish character creation on the 115.02 client` (`123130c`)
