# S_SPAWN_ME, клиент 115.02

Хендлер: RVA `0xe46c60` (опкод `64411`).
Дизасм: `notes/s-spawn-me-disasm.txt`.

## Layout

| off | поле |
|-----|------|
| +0x04 | `uint64 gameId` (тот же, что в `S_LOGIN`) |
| +0x0c | `float x` |
| +0x10 | `float y` |
| +0x14 | `float z` |
| +0x18 | `int16 w` |
| +0x1a | `bool alive` |
| +0x1b | `bool isVisible` |

Проверено в `0x19ac400` (TeleportScene) и ветке `0x13fc610` (GameScene): читают `[pkt+4]` как qword и байт `[pkt+0x1b]`.

Шлётся в ответ на `C_LOAD_TOPO_FIN`.
