# Character creation, client 115.02 (protocol 387463)

Note from 28 October 2026. No screen with race buttons yet. Below is what already got checked, so we do not repeat the same steps.

Client: `D:\Games\TERA-115.02\Tera`. Addresses below are RVAs from the `TERA.exe` base. The base at runtime is different.

## What you see on screen

The «New Character» button reaches the server: the client sends `C_CAN_CREATE_USER` (opcode `41834`). The server replies `S_CAN_CREATE_USER` (`21098`) with a single «ok» byte.

If the client's panel check passes, the 3D backdrop changes, music does not cut, there is no loading. No race, class, or name buttons. If you then answer the repeat `C_GET_USER_LIST`, the screen snaps straight back to character select.

## Two different panels

Lobby object: `[[TERA.exe+0x3122040] + 0x1E0]`.

The active panel lives at `lobby+0x74`. While the character list is open, that is a pointer from `lobby+0x10`.

Panel names are read by function `0x12F0B00`: it compares `lobby+0x74` to the slots and returns a UTF-16 string. Strings and slots:

| Slot | Name | String RVA | Panel vtable |
|---|---|---|---|
| `+0x08` | ServerScene | `0x25BC518` | `0x26CF2F0` |
| `+0x10` | SelectScene | `0x25BC530` | `0x26C1720` |
| `+0x18` | RaceScene | `0x25BC548` | `0x26C1398` |
| `+0x20` | CustomizeScene | `0x25BC5B0` | `0x26C1788` |
| `+0x28` | LogoScene | `0x25BC4A8` | `0x26C1A70` |
| `+0x60` | GameScene | `0x25BC408` | `0x26876C0` |
| `+0x68` | TeleportScene | `0x25BC620` | `0x2820028` |

Fallback name when there is no lobby yet: `Unknown`, string `0x25BC508`.

`RaceScene` (`+0x18`) — the race-button panel. `CustomizeScene` (`+0x20`) — the 3D create backdrop. Not the same panel. Earlier people called `+0x20` the whole create panel. That is wrong: the server reply only moves the backdrop.

The `RaceScene` object constructor plants the vtable at `0x165C792` (`lea` onto `0x26C1398`).

## What the server reply does

Handler for `S_CAN_CREATE_USER` — `0xEAD7B0`. Handler table: `TERA.exe+0x3122060`, slot per opcode, 8 bytes.

Order inside the handler:

1. `lobby = [singleton+0x1E0]`.
2. Takes panel `lobby+0x20` (`CustomizeScene`).
3. `call 0x1588880` — check that the panel is alive. The window opens only if the active slot `lobby+0x74` equals the panel passed in. While the list (`+0x10`) is active, the check is false.
4. Packet byte at offset `+4`. Our `S_CAN_CREATE_USER.1.def` is exactly that byte.
5. If the check passed and the byte is non-zero: `call 0x1673450` with `rcx = panel +0x20`, `edx = 1`.
6. The success path around `0x16735F3` opens window `0x3F2`. That is a backdrop swap. That path never calls the button page.

While `+0x74` points at `SelectScene`, the «ok» byte means «ask for the list again» to the client (`C_GET_USER_LIST`, opcode `49866`). Repeating the same `21098` does not switch the panel.

In `arbiter/src/session.rs`, after a successful `S_CAN_CREATE_USER`, the next `C_GET_USER_LIST` is swallowed once (`hold_list`). That stops the scene from bouncing back. Buttons still do not appear. On enter into character select the client itself sends `C_CAN_CREATE_USER`, the server answers «ok» and swallows the next list. You get a loop of three «ok / held character list» pairs, then empty frames.

## UI pages

Page-switch function: `0x1A9E080`. Exactly four references to it:

| Site | Page | String RVA | Window before that |
|---|---|---|---|
| `0x167C978`, function `0x167C890` | EnterLobby | `0x26BA708` | `0x3EC` |
| `0x1589DBF` | EnterWorld | `0x267E0E0` | `0x3F4` |
| `0x13CB507` | TeraCubeVisible | `0x25F6700` | none, `edx` 0 or 1 |
| `0x1674495`, function `0x1674430` | StartLogo | `0x26B5E98` | none |

Call that opens the character list: `xor r8d, r8d; lea rcx, EnterLobby; xor edx, edx; call 0x1A9E080`. Who calls function `0x167C890` itself: `call 0x1667D16`, `jmp 0x167BB98`.

`RaceScene` is never passed into that switcher. The only code reference to string `0x25BC548` is a `lea` at `0x12F0BC2`, inside the active-panel name resolver. Calling `0x1A9E080` with the `RaceScene` string is not a client path. That hook already crashed the process.

There is no method in the `RaceScene` table that looks like showing `EnterLobby`. Vtable slots checked: `[4] = 0x16744A0`, `[9] = 0x167C4B0`. Neither calls `0x1A9E080`.

## Packets around the click

Numbers for this client, map `protocol/387463.map`:

- `C_CHECK_VERSION` `19900`
- `C_LOGIN_ARBITER` `40075`
- `C_SET_VISIBLE_RANGE` `38644`
- `C_GET_USER_LIST` `49866`, reply `S_GET_USER_LIST` `39197`
- `C_CAN_CREATE_USER` `41834`, reply `S_CAN_CREATE_USER` `21098`
- `C_SELECT_USER` `42040`, reply `S_SELECT_USER` `58624`

`43849` (`0xAB49`), 151 bytes. Builder `0x165A930`: number, a few integers, two UTF-16 strings. Leaves once right after the first character list, before the create click. Not a command that opens buttons. There is no honest `mov edx, 43849` left in the code; the second «hit» is a random `ret 0xAB49` in non-code.

`38386`, `47769`, `54395` — 4-byte frames, empty fields. Nowhere in executable code builds a packet from them. They arrive in a burst after the «can create / ask for list» loop. Same composition showed up on the empty backdrop. Nothing to answer them with that would bring buttons up.

Names and create, defs already live in `protocol/defs/`:

- `S_CAN_CREATE_USER.1.def` — `bool ok`
- `S_CHECK_USERNAME.1.def` — byte: 0 free, 1 taken, 2 invalid
- `S_CREATE_USER.1.def` — `bool success`
- `C_CREATE_USER.2.def` — name, details, shape, gender, race, class, appearance

The client never reaches the name check: that is typed on the button screen.

## What we tried

Packets:

- One `21098` with byte 1. Client asks for the list again.
- Same reply a second time after the repeat `C_GET_USER_LIST`. Panel does not switch, list is requested again.
- Brute-force unknown server replies. Window never opened. Only the settings-menu hint disappeared.
- `S_CHECK_USERNAME` and `S_CREATE_USER`. The queue never gets that far.
- Swallow the repeat `C_GET_USER_LIST`. Scene does not bounce, still no buttons.

Memory, all only in the live process and gone on restart:

- Find who writes a create-panel pointer into `lobby+0x74`. Statically you see slot zeroing, not setting `RaceScene`. The lobby pointer is already in a register at that moment; it is not re-read from `singleton+0x1E0`. Lobby constructor `0x1884FA0` creates the panels and zeros `+0x74`; the list takes the slot later.
- Disable the «panel `+0x20` is active» check. Two sites patched to `mov eax, 1` (`B8 01 00 00 00`): `0xEAD7CB` (was `E8 B0 B0 9E 00`) and `0x1673478` (was `E8 03 54 22 00`). Backdrop changes, no buttons.
- Along with the backdrop open window `0x3F2` and make `+0x20` active. Again only backdrop, or a flash and return to select.
- Hook at `0x16735F3`: after window `0x3F2` call `0x1A9E080` with the `RaceScene` string (`0x25BC548`), without touching `+0x74`. Client crashed. Function `show_race_page` in `hydra/src/main.rs` still has that hook and is wired nowhere.
- Write panel `+0x20` into `lobby+0x74` while the snow scene is already on screen. Client treated that as a map change and started loading. Putting the panel back does not cancel the load.

Debugger. The client sees x64dbg and quits. An 8-byte hardware breakpoint on `lobby+0x74` cannot fire: the address is 4-aligned. A 4-byte breakpoint, a log, and a fast start never gave the instruction address. Hangs came from a TLS callback and from a breakpoint on the previous process's address. By the time of the break, the slot write had already finished.

Trace without a debugger, 28 October. `hydra trace` plants a code cave on 12 `mov [reg+0x74]` sites in RVA range `0x1600000..0x1700000`, in functions that nearby mention `+0x10`, `+0x18`, or `+0x20`. All twelve writes zero the slot; none set `RaceScene`. While the client lived, none of them fired. Addresses: `0x1631B32`, `0x1631DA8`, `0x163205C`, `0x1632A6D`, `0x1649B99`, `0x1654FA5`, `0x165C3BE`, `0x165EE76`, `0x16CD170`, `0x16CDD6A`, `0x16D0925`, `0x16F855D`. Process closed, caves are gone. File `target/trace74.txt` belongs to that run.

Scanner commands added for this dig: `hydra pages`, `hydra ops`, `hydra trace`.

## How others do it

No public write-up on how to open race buttons separately from the backdrop on 115.02. None of them patch process memory.

Old servers on clients 1725, 2117, and 2903 open create with packets: list, name check, create result. The window there is part of that client's lobby; there are no separate `RaceScene` and `CustomizeScene`. P5yl0 write-up: https://forum.ragezone.com/threads/tera-emu-2903-togo.1051306/ . Opcodes from that era: https://forum.ragezone.com/threads/tera-client-server-opcodes.965120/ .

`tera-data` and opcode maps are not servers. `S_CAN_CREATE_USER` there is also one byte. Mods sit on a live client where the button itself switches the panel.

Fresh private servers pad `S_GET_USER_LIST` fields (name, zone, section, gear) and call create done when the client draws the lobby itself. Example discussion: https://forum.ragezone.com/threads/dev-tera-server-development.1261749/ . The «client 115.02 vs server 100.02» pairing dies on different opcodes, not on this panel slot.

Their working chain matches what the arbiter already answers: `S_CAN_CREATE_USER`, then `S_CHECK_USERNAME`, then `S_CREATE_USER`. On their clients the buttons after that are drawn by the client itself. On 115.02 the reply only reaches `CustomizeScene`.

## What not to do on the next pass

- Do not write `lobby+0x74` by hand. Writing `+0x20` starts a map load.
- Do not call `0x1A9E080` with the `RaceScene` string.
- Do not brute opcodes or change the `S_CAN_CREATE_USER` byte: the handler reads exactly that.
- Do not attach x64dbg: the client quits.
- Do not treat `+0x20` as the button screen. Buttons are panel `+0x18`, vtable `0x26C1398`.

Next step: find the `RaceScene` object method that makes that panel active. Method `0x1673450` on `CustomizeScene` only draws the backdrop.

## Second pass, 28 October

The «panel already active» check is `0x1898880`, not `0x1588880`. Body: `cmp [lobby+0x74], rcx; sete al; ret`. Both `call`s recorded in the note as `0x1588880` land here by their `E8` bytes. On the live client, while the list is open, `lobby+0x74` equals `lobby+0x10` (`SelectScene`, vtable `0x26C1720`).

«New Character» is Scaleform command `ToGame_SelectCharacter_Create`, handler `0x1667CC0`. It closes `PopupTutorial` and sends a four-byte packet `0xA36A0004` (`C_CAN_CREATE_USER`). It does not touch panels. Reply `S_CAN_CREATE_USER` works as in the note: if `lobby+0x20` is active, it calls `0x1673450`, otherwise the client itself sends `C_GET_USER_LIST` (`0xC2CA0004`).

`ToGame_CreateCharacter_Init` — `0x1666960`. That is already the create screen; a cutscene calls it, not a packet. The function looks at who is active now: `lobby+0x58`, then `+0x50`, then `CustomizeScene` (`+0x20`, call `0x167C240`), else slot 9 on `RaceScene` (`0x167C4B0`). Slot 9 exits immediately if that panel is not active. While the list is on screen, calling Init shows nothing.

The lobby has more slots than the first table. On the live process:

| Slot | Vtable |
|---|---|
| `+0x50` | `0x254ABC8` |
| `+0x58` | `0x2890800` |

There are no «take a panel pointer and put it in `+0x74`» writes in the module. `hydra copies` found two copies, neither about the lobby. Retry with a zero-register filter — zero hits. Through singleton `+0x3122040` into `lobby+0x74` they only write zero: `0x142325A` in function `0x14231A0` and `0x142E449`. The list is on screen at that point, so the pointer landed in the slot via another instruction. `lea reg, [reg+0x74]` appears 295 times in the code; you cannot statically pick the list writer among them.

The list is opened by `0x1667D00`: takes `lobby+0x10` and calls `0x167C890`. That function also first compares the slot to itself and exits on mismatch.

## Who writes the active panel

The writer is not next to the singleton, so earlier scanners missed it. Queue and write are split.

`0x188A750` gets the lobby in `rcx` and the next panel in `r8`:

```
movss [rcx+88h], xmm1
mov dword [rcx+7Ch], 1
mov [rcx+80h], r8
```

`+0x80` — panel that will become active. `+0x7C` — «queue pending» flag. `+0x88` — delay in seconds.

Lobby tick `0x18B1740` (only call site: `0x1434253`, `rcx = [rbx+1E0h]`). When the flag is non-zero it subtracts a frame from `+0x88`. Once the value goes below zero:

1. Old panel gets vtable slot `+0x28` (leave).
2. `mov [lobby+74h], new` — that is the active-slot write, address `0x18B17E6`.
3. New panel gets vtable slot `+0x20` (enter). For `RaceScene` that is `0x16744A0`.

`RaceScene` (`lobby+0x18`) is queued by `0x1679BF0`. It needs an already-active panel, list `+8 == 0`, and a non-zero `SelectScene+0xD8`. Direct callers: `0x1667B30` (`ToGame_SelectCharacter_ClickRollingBanner`), `0x167255C` and `0x1672600` (`S1LobbyBanner` methods), `0xEACE79`. The «New Character» button (`0x1667CC0`) and the `S_CAN_CREATE_USER` reply do not land here.

Live-client check, list was active. One-shot code in the tick once wrote `lobby+0x18` into the queue with delay −1. The tick itself moved the pointer into `+0x74`. After that `+0x74` equals `+0x18`, flag and queue are zero again, process still alive. The slot was not written by hand.
