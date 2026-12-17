# ErgoProxy

Портативная Windows-утилита в системном трее, объединяющая встроенный **Zapret 2.0.0** (для прямого доступа к YouTube и Discord без задержки) и лёгкий **Xray-core 26.10.31** с PAC-маршрутизацией **без постоянного TUN-адаптера** — только для сервисов с геоблокировкой и РКН-блоком.

Принцип: **«поставил — включил — забыл»**. Никакого «тяжёлого» системного VPN поверх всего ПК, никаких конфликтов с играми и локальной сетью.

---

## Интерфейс

<table>
  <tr>
    <td align="center">
      <img src="docs/preview-dark.png" alt="ErgoProxy v2.0.0 — Тёмная тема" width="100%">
      <br>
      <sub><b>Тёмная тема</b></sub>
    </td>
    <td align="center">
      <img src="docs/preview-light.png" alt="ErgoProxy v2.0.0 — Светлая тема" width="100%">
      <br>
      <sub><b>Светлая тема</b></sub>
    </td>
  </tr>
</table>

---

## Как распределяется трафик

| Куда идёт трафик | Сервисы |
|---|---|
| **Напрямую через встроенный Zapret** | YouTube, `googlevideo.com`, YouTube API/плеер (`youtubei.googleapis.com`, `youtube.googleapis.com` и др.), Discord (включая голосовые каналы по UDP) |
| **Напрямую (без прокси)** | Домены `.ru`, `.su`, `.рф`, `.by`, VK, Yandex, локальные сети, Radmin / EasyTier, игры, торренты, остальные сайты |
| **Через ваш прокси (Xray VLESS)** | AI-платформы (ChatGPT, Claude, Gemini, Antigravity, Cursor, Perplexity, Grok), Google OAuth, Instagram, Spotify, SoundCloud (+ CDN `soundcloud.cloud`), TikTok, X (Twitter), Telegram Web и любые пользовательские домены |
| **Через Xray Wintun TUN (опционально)** | Игровой трафик **CS2 / FACEIT** — точечно по `connect IP:port` или целиком, с обходом для FACEIT AC, YouTube, Discord и `.ru/.su/.by/.рф` |

---

## Основные возможности v2.0.0

- **Новый GPU-интерфейс на Windows WebView2:**
  - Монохромные **Тёмная**, **Светлая** и системная (**Авто**) темы с настройкой прозрачности окна (`100%` / `94%` / `88%`).
  - Интерактивная 3D-сфера запуска/остановки и индикация активных маршрутов (`Zapret` · `Proxy` · `CS2 TUN`).
  - Кликабельные виджеты **Zapret** и **Proxy** (живой спарклайн скорости и трафика за сессию, список серверов подписки).
  - Упорядоченные 3-вкладочные Настройки (**Общие** · **CS2 / VPN** · **Вид**), чёткие векторные иконки без эмодзи, корректная работа в панели задач Windows 11.

- **Встроенный Zapret 2.0.0 и качественный подбор стратегий:**
  - Работает в фоне без консольного окна (`winws2.exe` + `WinDivert`); по умолчанию используется **`general (ALT11)`**, доступны все стратегии `general*`.
  - **Настройка «Видео YouTube»** в разделе *Настройки → Общие* (`Стандарт` / `Усиленный` / `Альт.` / `Выкл`) и исправление IP-конфликта API YouTube (служебные домены идут напрямую через Zapret, как и ролики).
  - **Улучшенный тест стратегий** (кнопка на виджете Zapret: *Быстрый (8)* или *Полный (все)*):
    - устойчивое чтение **32 КБ GET** (отлавливает обрыв ТСПУ после 16–20 КБ);
    - прозрачный ретрай для `googlevideo.com`;
    - реальная проверка **Discord Voice** через UDP STUN (`19302`);
    - двойная проверка интернета без прокси (`ya.ru` + `vk.com`).
  - **Автоподбор при сбое** срабатывает только если текущая стратегия действительно потеряла доступ к YouTube/Discord.

- **Быстрый и стабильный Xray-core 26.10.31:**
  - Поддержка URL-подписок `3x-ui` и прямых ссылок `vless://` (`REALITY`, `XHTTP`, `gRPC`, `RAW/TCP`, `WS`, `HTTPUpgrade`).
  - Локальные порты `SOCKS5 :17808`, `HTTP :17809` и локальный PAC-сервер `127.0.0.1:17810/proxy.pac`.
  - При двух и более серверах автоматически работает балансировщик `leastPing` (`burstObservatory` каждые **15 с**).
  - Тюнинг `sockopt` (`tcpKeepAlive`, `tcpNoDelay`), `sniffing.routeOnly`, `UseIPv4`, параллельный старт с быстрым TCP-поллингом, O(1) маршрутизация PAC и умный reload без разрыва Discord и YouTube.

- **Добавление сервисов и доменов в 1 клик:**
  - Введите название сервиса (`notion`, `figma`) или сайт (`miro.com`) — утилита объединит базу [`v2fly/domain-list-community`](https://github.com/v2fly/domain-list-community) и живой анализ HTML/CSP страницы и сразу сохранит связанные домены.
  - Управление в виде удобных тегов с удалением в 1 клик или пакетное редактирование в режиме **«Текст»**.

- **Надёжный Killswitch и автоматизация:**
  - **Win32 Job Object (`KILL_ON_JOB_CLOSE`)**, перехват завершения сеанса Windows (`WM_QUERYENDSESSION` / `WM_ENDSESSION`) и очистка «осиротевших» процессов `runtime\xray.exe`.
  - **Строгий Domain Killswitch** в PAC: проксируемые домены не откатываются тихо в `DIRECT` (исключается утечка реального IP при перезапуске Xray).
  - **Фоновый Watchdog** следит за процессами и восстанавливает работу после сна или смены сети.
  - **Автообновление URL-подписки каждые 6 часов** в фоне (применяется только в простое `<= 16 KB/s` и не затрагивает активный `CS2 TUN`).
  - Ротация логов (`2 МБ × 3` файла) и снижение потребления RAM при сворачивании в трей.

- **Дополнительные интеграции:**
  - **Antigravity IDE** — настраивает `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` / `NODE_USE_ENV_PROXY=1` в пользовательском окружении Windows и чисто удаляет их при выключении или выходе.
  - **Telegram Desktop** — подключение локального `SOCKS5 127.0.0.1:17808` в один клик.
  - **CS2 / FACEIT VPN** — игровой туннель на встроенном `wintun.dll` для входа на EU-серверы.
  - **Автозапуск с Windows** (задача Планировщика `ErgoProxy Autostart` со сворачиванием в трей) и **встроенное автообновление** через GitHub Releases с проверкой `SHA-256`.

---

## Быстрый старт (для пользователей)

1. Скачайте **`ErgoProxy.exe`** со страницы [Releases](https://github.com/acneangelx/ergo-proxy/releases).
2. Поместите файл в постоянную папку (например, `D:\Tools\ErgoProxy\ErgoProxy.exe`) и запустите — подтвердите запрос UAC (требуется драйверу `WinDivert` для Zapret).
3. Вставьте ссылку подписки `3x-ui` или `vless://` в поле **Подписка** и нажмите кнопку обновления (или «Вставить»).
4. Нажмите на центральную сферу **`OFF` → `ON`**.
5. При необходимости откройте **Настройки** и включите **Автозапуск с Windows** или **Проксировать Antigravity**.

> Примечание: настройки, подписка, домены и логи хранятся в `%APPDATA%\ErgoProxy\` (приложение при обновлении сохраняет их полностью), а распакованные бинарники — в `%LOCALAPPDATA%\ErgoProxy\runtime\`.

---

## Автообновление

При запуске ErgoProxy в фоне проверяет [последний релиз на GitHub](https://github.com/acneangelx/ergo-proxy/releases/latest) (или по кнопке *«Проверить обновления»* в Настройках и меню трея). Когда выходит новая версия:

- появляется баннер с кнопками **«Обновить»** / **«Позже»**;
- программа скачивает новый `.exe`, проверяет контрольную сумму **`SHA-256`** из `.sha256`, подменяет бинарник на месте и перезапускается без потери настроек.

---

## Сборка из исходников (для разработчика)

### Требования
- Windows 10 / 11 (x64) с **Microsoft Edge WebView2 Runtime** (предустановлен в Windows 11 и большинстве Windows 10)
- Python **3.12+**
- Распакованный **Zapret 2.0.0** и бинарники **`xray.exe`** + **`wintun.dll`** (пути по умолчанию можно переопределить переменными окружения `ERGO_ZAPRET_DIR`, `ERGO_XRAY_EXE`, `ERGO_WINTUN_DLL`, `ERGO_DIST_DIR`, `ERGO_DEPLOY_EXE`)

```powershell
pip install -r requirements.txt
python tests\test_ergoproxy.py
python build.py --no-deploy
```

После сборки в папке `dist\` появятся:
- `dist\ErgoProxy.exe`
- `dist\ErgoProxy.exe.sha256`

Для публикации обновления: поднимите `APP_VERSION` в [`src/constants.py`](src/constants.py), прогоните тесты, соберите бинарник через `python build.py --no-deploy` и создайте GitHub Release с тегом `vX.Y.Z`, приложив **оба файла** (`ErgoProxy.exe` и `ErgoProxy.exe.sha256`).

---

## Структура проекта

```text
ErgoProxy/
├── assets/ergoproxy.ico       # Монохромная векторная иконка (multi-size ICO)
├── docs/                      # Скриншоты интерфейса для документации
├── src/
│   ├── main.py                # Точка входа, AppUserModelID, single-instance mutex
│   ├── constants.py           # Версия, порты, таймауты, списки доменов и маршрутов
│   ├── config.py              # Загрузка и валидация %APPDATA%\ErgoProxy\config.json
│   ├── controller.py          # Оркестрация Zapret/Xray/PAC, Watchdog, телеметрия, sleep/sync
│   ├── pac_server.py          # Локальный HTTP PAC-сервер и O(1) Domain Killswitch
│   ├── subscription.py        # Парсер 3x-ui / vless:// и генератор конфига Xray 26.10.31
│   ├── domain_finder.py       # Онлайн-поиск доменов сервиса (v2fly + живой анализ HTML/CSP)
│   ├── strategy_tester.py     # Многофакторный бенчмарк Zapret (32 КБ GET + UDP STUN)
│   ├── runtime_manager.py     # Распаковка встроенного runtime_bundle.zip
│   ├── xray_runner.py         # Управление xray.exe, Job Object и счётчик трафика
│   ├── zapret_runner.py       # Запуск winws2.exe, парсинг .bat и режим видео YouTube
│   ├── win_system.py          # WinAPI, Job Object, Win32 lifecycle watcher, реестр/PAC, Antigravity
│   ├── theme.py               # Нативный Win32 DWM/layered chrome, иконка окна, панель задач Win11
│   ├── tray.py                # Иконка и контекстное меню в системном трее (pystray)
│   ├── icon_render.py         # Генерация монохромных иконок статуса и .ico
│   ├── ui.py                  # Мост WebView2 (ErgoWebApi) и жизненный цикл окна
│   ├── updater.py             # Проверка GitHub Releases, SHA-256 и безопасная автозамена .exe
│   └── web_ui/                # Фронтенд (index.html, styles.css, app.js)
├── tests/test_ergoproxy.py    # Модульные и интеграционные тесты
├── build.py                   # Сборка единого standalone .exe (PyInstaller)
└── requirements.txt           # Python-зависимости
```
