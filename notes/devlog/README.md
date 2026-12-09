# Devlog

A journal of wins, steps, and honest dead ends on TERASim. One entry — one move forward.

## File format

`notes/devlog/YYYY-MM-DD-slug.md`

```md
# YYYY-MM-DD — living headline (client / protocol)

Result: what the player or protocol actually got. Facts, not a status report.

Under the hood:
- …

Known bugs / next:
- …

Commit: subject or hash
```

## Voice

1. No «Proof» or «How we verified» sections. State the result in plain text.
2. Do not chew the same idea twice in different words.
3. Active verbs: dug into, wired up, punched through, fixed — not bureaucratic fluff.
4. Play bugs honest and funny when you can («fell through the floor under the textures», not «incorrect coordinates»).

No mentioning IDEs or agents.

## Entries

| Date | File | Result |
|------|------|--------|
| 2026-10-22 | [project-born](2026-10-22-project-born.md) | Repo and target 115.02 |
| 2026-10-26 | [arbiter-login](2026-10-26-arbiter-login.md) | Local login through to lobby |
| 2026-10-29 | [hydra](2026-10-29-hydra.md) | Live client scanner |
| 2026-10-29 | [characters](2026-10-29-characters.md) | List and create on the server |
| 2026-10-29 | [lobby-patch](2026-10-29-lobby-patch.md) | RaceScene via launcher patch |
| 2026-11-20 | [character-creation-done](2026-11-20-character-creation-done.md) | Character creation closed |
| 2026-11-20 | [smoke](2026-11-20-smoke.md) | Live smoke scenarios |
| 2026-11-20 | [select-user](2026-11-20-select-user.md) | Exit from SelectScene |
| 2026-12-09 | [enter-world](2026-12-09-enter-world.md) | First entry into GameScene |
| 2026-12-09 | [on-the-ground](2026-12-09-on-the-ground.md) | Ground, bars, and a hotbar swing |
| 2026-12-09 | [walk-jump](2026-12-09-walk-jump.md) | `C_PLAYER_LOCATION` parse + `S_USER_LOCATION` echo |
| 2026-12-09 | [walk-echo](2026-12-09-walk-echo.md) | Echo only jump kinds; WASD predicted again |
| 2026-12-09 | [land-camera](2026-12-09-land-camera.md) | No local `S_USER_LOCATION` echo; landing camera |
