# 2026-12-09 — Landing camera no longer re-jumps

Result: Space still lifts; landing should stop bucking the camera. The mid-air `kind=5` report was being echoed as `S_USER_LOCATION`, which re-entered the jump apply and fought the client on the way down.

Under the hood:
- Arcadia log: `kind=5` shows up already several units above the mesh, then `kind=7` on the ground.
- Local player location is stored only. No `S_USER_LOCATION` echo for 0 / 5 / 7.
- Builder `s_user_location` kept for unit tests and later peer visibility.

Known bugs / next:
- Confirm jump still works without the echo. If Space dies, synthesize a takeoff echo from the last grounded pose instead of replaying mid-air.

Commit: (uncommitted)
