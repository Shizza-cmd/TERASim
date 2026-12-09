# 2026-11-20 — SelectScene наконец отпускает

Итог: smoke `lobby-enter` зелёный. Клиент шлёт `C_SELECT_USER`, arbiter отвечает `S_SELECT_USER` + заглушка `S_LOAD_TOPO`, панель выбора персонажа снимается. Это ещё не мир — но из лобби уже выпихивает.

Что под капотом:
- Разбор `C_SELECT_USER` / `S_SELECT_USER`, минимальный `S_LOAD_TOPO`.
- В smoke обход мёртвого StartGame: прямой send `C_SELECT_USER` на id персонажа.

Известные баги / дальше:
- Без полного `S_LOGIN` клиент уходит с лобби и крутит загрузку в никуда. Настоящий пробой мира — следующая глава.

Commit: `enter world from smoke via C_SELECT_USER` (`4acbba5`)
