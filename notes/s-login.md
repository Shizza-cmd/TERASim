# S_LOGIN, client 115.02 (protocol 387463)

Handler: RVA `0xe14cc0` (table `+0x3122060`, opcode `37454`).
Disasm: `notes/s-login-disasm.txt`.

## Where the layout comes from

Matches `tera-data` `S_LOGIN.14` (patches 86–113). Difference on 115.02: after `guildLogoId` one more `int32` (`unk`), fixed part through `+0x141`.

Verified by reads of `[rdi+N]` while `rdi` is still the packet:
`+0x08` name ref, `+0x0a`/`+0x0c` details, `+0x0e`/`+0x10` shape,
`+0x12` templateId, `+0x16` gameId, `+0x1e` serverId, `+0x22` playerId,
`+0x2a` alive, `+0x2b` status, `+0x2f`/`+0x33` walk/run, `+0x37` appearance,
`+0x41` level, models/dye/`showStyle`/`appearance2`/`scale`/`guildLogoId`, then `+0x13d` unk.

## Refs (from packet start, including header)

| off | field |
|-----|-------|
| +0x04 | servants count / offset |
| +0x08 | name offset |
| +0x0a | details offset / length |
| +0x0e | shape offset / length |

Tail: `string name`, `bytes details`, `bytes shape`, `array servants` (empty).

## templateId

`1XXYY`: `XX = 1 + race*2 + gender`, `YY = 1 + class` → `10000 + XX*100 + YY`.
