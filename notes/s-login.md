# S_LOGIN, клиент 115.02 (протокол 387463)

Хендлер: RVA `0xe14cc0` (таблица `+0x3122060`, опкод `37454`).
Дизасм: `notes/s-login-disasm.txt`.

## Откуда layout

Совпадает с `tera-data` `S_LOGIN.14` (патчи 86–113). Отличие 115.02: после `guildLogoId` ещё один `int32` (`unk`), фиксированная часть до `+0x141`.

Проверено чтениями `[rdi+N]` пока `rdi` ещё пакет:
`+0x08` name ref, `+0x0a`/`+0x0c` details, `+0x0e`/`+0x10` shape,
`+0x12` templateId, `+0x16` gameId, `+0x1e` serverId, `+0x22` playerId,
`+0x2a` alive, `+0x2b` status, `+0x2f`/`+0x33` walk/run, `+0x37` appearance,
`+0x41` level, модели/dye/`showStyle`/`appearance2`/`scale`/`guildLogoId`, затем `+0x13d` unk.

## Refs (от начала пакета, включая заголовок)

| off | поле |
|-----|------|
| +0x04 | servants count / offset |
| +0x08 | name offset |
| +0x0a | details offset / length |
| +0x0e | shape offset / length |

Хвост: `string name`, `bytes details`, `bytes shape`, `array servants` (пусто).

## templateId

`1XXYY`: `XX = 1 + race*2 + gender`, `YY = 1 + class` → `10000 + XX*100 + YY`.
