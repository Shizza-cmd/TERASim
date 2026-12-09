# S_SPAWN_ME, client 115.02

Handler: RVA `0xe46c60` (opcode `64411`).
Disasm: `notes/s-spawn-me-disasm.txt`.

## Layout

| off | field |
|-----|-------|
| +0x04 | `uint64 gameId` (same as in `S_LOGIN`) |
| +0x0c | `float x` |
| +0x10 | `float y` |
| +0x14 | `float z` |
| +0x18 | `int16 w` |
| +0x1a | `bool alive` |
| +0x1b | `bool isVisible` |

Verified in `0x19ac400` (TeleportScene) and the `0x13fc610` branch (GameScene): they read `[pkt+4]` as a qword and the byte `[pkt+0x1b]`.

Sent in reply to `C_LOAD_TOPO_FIN`.
