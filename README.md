# TERASim

Open-source server stack for the TERA Live / Gameforge EU client **115.02** (DataCenter protocol **387463**).

Written mainly in Rust, with some C and C++ where the stack needs it.

If you want to help, reach out on [Discord](https://discord.gg/CwAYPFccRu).

## License

TERASim is free software under the **GNU LGPL-3.0** (or later). See [`LICENSE`](LICENSE) for the Lesser GPL and [`COPYING`](COPYING) for the GPL terms it incorporates. This is **not** AGPL.

## Disclaimer

TERASim is not affiliated with Krafton, Bluehole, or Gameforge. All brands and trademarks belong to their respective owners. TERASim is not Krafton-approved software.

## Workspace

Root [`Cargo.toml`](Cargo.toml) is a Cargo workspace with three crates:

| Crate | Role |
| --- | --- |
| **arbiter** (`tera-arbiter`) | Login / ticket server for the local client |
| **launcher** (`tera-launcher`) | Starts the live client and applies lobby patches |
| **hydra** | Scanner for an unpacked live `TERA.exe` — handler tables, opcodes, lobby layout |

Packet and handler notes live under [`protocol/`](protocol/) (including `387463.map` and defs). Design notes and the project journal are under [`notes/`](notes/) and [`notes/devlog/`](notes/devlog/).

Layouts are learned from the real client: **hydra** reads the unpacked live binary; the **launcher** starts that client against the local stack.

## Status (as of 2026-12-09)

What works on a local build, from the project’s own [devlog](notes/devlog/):

- Local login through to the lobby
- Character create, list, and select
- Launcher patch so race select opens in the lobby
- Enter world on Arcadia (zone **7001**) with real `SER_POS` coordinates
- HP / MP / RE bars show numbers
- Hotbar swing plays (`S_ACTION_STAGE` / `S_ACTION_END`)

Still missing for real world play: **walk and jump** — `C_PLAYER_LOCATION` is not handled yet.

## Build and run

GNU Make targets (Windows with a POSIX-ish `sh`, or a Unix shell) are documented in the root [`Makefile`](Makefile):

```text
make build      build the workspace; copy tera-launcher.exe to the repo root
make arbiter    build and run the login server (:7801) and tickets (:17802)
make launcher   build tera-launcher.exe into the root and run it
make serve      same arbiter in the background (log: arbiter.log)
make run        serve, then launcher; stop arbiter when the launcher exits
make stop       stop this repo’s tera-arbiter
make smoke      live TERA scenario (default: scenarios/lobby-create.json)
make release    release build; copy tera-launcher.exe to the root
make clean      cargo clean and remove tera-launcher.exe
```

You need a live TERA 115.02 client install for the launcher and hydra to talk to; this repo does not ship game binaries.
