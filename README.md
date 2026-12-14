# ErgoProxy

Портативная Windows-утилита в системном трее, объединяющая встроенный **Zapret** (для прямого доступа к YouTube и Discord без задержки) и лёгкий **Xray-core** с PAC-маршрутизацией **без TUN-адаптера** (только для сервисов с геоблокировкой и РКН-блоком).

Принцип: **«поставил — включил — забыл»**. Никакого постоянного «полного» VPN поверх всего ПК, никаких конфликтов с играми и локальной сетью.

---

## Возможности

- **Встроенный скрытый `Zapret 2.0.0` (`winws2.exe` + `WinDivert`)** — работает в фоне без консольного окна; доступны все 24 стратегии `general*` (по умолчанию **`general (ALT11)`**).
- **Встроенный тихий `Xray-core` без TUN (`VLESS + Reality` / `XHTTP` / `gRPC` / `RAW` / `WS` / `HTTPUpgrade`)** — поднимает локальные порты `SOCKS5 :17808` и `HTTP :17809` из подписки `3x-ui` или прямых ссылок `vless://`, с автопереключением (`burstObservatory` + `leastPing`) при наличии двух и более серверов.
- **Умное разделение трафика через локальный PAC (`127.0.0.1:17810/proxy.pac`)**:

  | Куда идёт трафик | Сервисы |
  |---|---|
  | **Напрямую через встроенный Zapret** | YouTube, Discord (включая голосовые каналы) |
  | **Напрямую (без прокси)** | `.ru`, `.su`, `.рф`, `.by`, VK, Yandex, локальные сети, Radmin/EasyTier, игры, остальные сайты |
  | **Через твой прокси (VPS)** | AI-платформы (Claude, Gemini, ChatGPT, Cursor, Perplexity, Grok), Google OAuth, Instagram, Spotify, SoundCloud (+ CDN `soundcloud.cloud`), TikTok, X (Twitter), Telegram Web, плюс свои домены из кнопки **«+ Домены»** |

- **Нативная поддержка `Antigravity IDE`** — галочка *«Проксировать Antigravity»* выставляет `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`/`NODE_USE_ENV_PROXY=1` в пользовательском окружении Windows и чисто удаляет их при выключении/выходе.
- **Telegram Desktop в один клик** — кнопка *«Подключить Telegram»* (`tg://socks?server=127.0.0.1&port=17808`).
- **Автозапуск с Windows без лишних UAC-окон** — задача Планировщика задач `ErgoProxy Autostart` (запуск свёрнутым в трей и автоматическое подключение).
- **Мягкое автообновление через GitHub Releases** — проверка при запуске, окно «Обновить» / «Обновить позже», проверка `SHA-256` и автоматическая замена `.exe` с сохранением всех настроек и подписки в `%APPDATA%\ErgoProxy\config.json`.

---

## Быстрый старт (для пользователей)

1. Скачай **`ErgoProxy.exe`** со страницы [Releases](https://github.com/acneangelx/ergo-proxy/releases).
2. Положи в удобную папку (например, `D:\Tools\ErgoProxy\ErgoProxy.exe`) и запусти — подтверди запрос прав администратора (нужен драйверу `WinDivert` для Zapret).
3. Вставь свою ссылку подписки `3x-ui` (или `vless://`) в поле **Подписка** и нажми **🔄**.
4. Нажми **`⏻ ВКЛЮЧИТЬ`**.
5. *(По желанию)* отметь **«Автозапуск с Windows»** и **«Проксировать Antigravity»**.

---

## Сборка из исходников (для разработчика)

Требования:
- Windows 10/11 (x64), Python 3.12+
- Распакованный **Zapret 2.0.0** и бинарник **`xray.exe`** (пути можно задать переменными окружения `ERGO_ZAPRET_DIR`, `ERGO_XRAY_EXE`, `ERGO_DEPLOY_EXE`).

```powershell
pip install -r requirements.txt
python tests\test_ergoproxy.py
python build.py
```

После сборки в папке `dist\` появятся два файла:
- `dist\ErgoProxy.exe`
- `dist\ErgoProxy.exe.sha256`

### Как выпустить обновление для друзей за 1 минуту
1. Подними `APP_VERSION` в [`src/constants.py`](src/constants.py) (например, `"1.2.0"`).
2. Собери бинарник: `python build.py`.
3. Создай новый [GitHub Release](https://github.com/acneangelx/ergo-proxy/releases/new) с тегом `v1.2.0`, опиши изменения и прикрепи **оба файла**: `dist\ErgoProxy.exe` и `dist\ErgoProxy.exe.sha256`.
4. При следующем запуске у всех пользователей появится окно с кнопкой **«Обновить»** — программа скачает новую версию, сверит `SHA-256`, сама заменит `.exe` и перезапустится с сохранением всех настроек.
