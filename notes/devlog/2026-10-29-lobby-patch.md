# 2026-10-29 — Launcher forces RaceScene open

Result: punched through the wall we had been beating on for days. The «New Character» button by itself does not open the race screen — it sends `C_CAN_CREATE_USER`, and with SelectScene active the client asks for the list again. After start the launcher patches the process and itself queues RaceScene into the panel queue. Race buttons finally show up.

Under the hood:
- Patch from `tera-launcher`: tick/button stubs, code cave under live `TERA.exe`.
- Dug into the lobby: SelectScene / RaceScene / CustomizeScene — three different beasts, not one «create panel».
- Note `notes/character-creation.md` — graveyard of false trails (hooks that crashed the client, `+0x74` traces that only zeroed the slot).

Known bugs / next:
- Patch does not attach to an already-open process — only a fresh launch through the launcher.
- After create we still had to get the model back into the list without an eternal «loading».

Commit: `patch the client from the launcher` (`8f53980`), `note character creation panels` (`0bfd172`), `build the launcher into the project root` (`ba0b319`)
