# C_PLAYER_LOCATION / S_USER_LOCATION, client 115.02

Protocol 387463. Layouts recovered with hydra against the live unpacked `TERA.exe`.

Disasm excerpts: `notes/c-player-location-disasm.txt`.

## C_PLAYER_LOCATION

Opcode `50765`. Client → server. No receive handler (dash in `handlers-387463.txt`).

Builder helper RVA `0xeeb4a7`. Six header-store sites write length/opcode as dword `0xC64D002B` (length `0x2B` = 43) into the scratch buffer at image `+0x31BEF90`, then call the send path through `[connection+0x18]`.

| off | field |
|-----|-------|
| +0x04 | `float x` |
| +0x08 | `float y` |
| +0x0c | `float z` |
| +0x10 | `int16 w` |
| +0x12 | `int16 look` |
| +0x14 | `float destX` |
| +0x18 | `float destY` |
| +0x1c | `float destZ` |
| +0x20 | `uint32 type` (live fills often `7`; one path writes `0x12`) |
| +0x24 | `uint16 speed` |
| +0x26 | `uint8 flag` |
| +0x27 | `uint32 time` |

## S_USER_LOCATION

Opcode `42667`. Server → client. Handler RVA `0xe94550`.

Looks up the entity by `gameId` at `+4`, then feeds xyz / facing words / destination / type into the apply routine at `0xe78de0`.

Client-side builder RVA `0xef7f5c` writes length `0x31` (49) when broadcasting a non-local body. Local player (flag bit 28 set) takes a different short packet instead of this builder — so the living client expects the **server** to produce `S_USER_LOCATION` for its own `gameId`.

| off | field |
|-----|-------|
| +0x04 | `uint64 gameId` |
| +0x0c | `float x` |
| +0x10 | `float y` |
| +0x14 | `float z` |
| +0x18 | `uint16 w` |
| +0x1a | `uint16 look` |
| +0x1c | `uint16 speed` (echoed from `C_PLAYER_LOCATION`) |
| +0x1e | `float destX` |
| +0x22 | `float destY` |
| +0x26 | `float destZ` |
| +0x2a | `uint32 type` |
| +0x2e | `uint8 flag` |
| +0x2f | `uint16` (zero in the client builder) |

## Apply kinds (handler `0xe78de0`)

Live switch on the type dword: `2`, `5` (jump → `0xedb1880`), `0x0E`, else the ground path. Reports we see on Arcadia: `0` / `7` for WASD ground motion, `5` for Space.

## Arbiter behaviour

On `C_PLAYER_LOCATION`: always update the session body pose. Do **not** echo `S_USER_LOCATION` to the local client: ground `0` / `7` are client-predicted (echo cancels WASD), and kind `5` arrives already mid-air (echo restarts jump apply and bucks the camera on landing). `s_user_location` stays for tests / future peer broadcast. Spawn still seeds from `SER_POS` via `S_LOAD_TOPO` / `S_SPAWN_ME`.
