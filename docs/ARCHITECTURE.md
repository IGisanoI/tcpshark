# Архитектура TcpShark

Проект живёт в `C:\LLM\Goodline\TcpShark\` (с 2026-11-26). Код — пакет
`tcpshark\` (модули ниже), точка входа для сборки — `app_entry.py`.
Зависимости: только стандартная библиотека Python (tkinter, ctypes, socket,
struct, threading). Windows-only. Сборка одной командой: `python build.py`
(нужен PyInstaller; переопределить интерпретатор: переменная окружения
`TCPSHARK_PYTHON`).

## Модули пакета (с 1.2.0)

- `config.py` — константы: APP_TITLE, DUMPS_DIR (рядом с exe / с корнем
  проекта), NPCAP_URLS, VERSION.
- `npcap.py` — обнаружение/скачивание/установка Npcap + сырой libpcap API
  через ctypes (find_wpcap, load_wpcap, list_devices, short_ascii_path,
  pick_device_for). `self_test()` проверяет список, open/compile/setfilter,
  одно чтение и close без смены настроек. Глобальный `WPCAP` живёт здесь.
- `packet.py` — разбор пакетов: parse_packet, normalize_frame (DLT_NULL),
  parse_sni (TLS ClientHello), parse_dns (с компрессией указателей).
- `capture.py` — CaptureThread (BPF, поток-«насос» на адаптер, ручная запись
  pcap), build_process_bpf, get_udp_endpoints. Состояния created/starting/
  running/stopped/failed; ошибки и предупреждения передаются через callbacks.
- `trace.py` — icmp_ping (IcmpSendEcho), TracerThread (WinMTR-стиль),
  build_report_text.
- `conntab.py` — таблица TCP-соединений Windows (GetExtendedTcpTable,
  строки по 24 байта — см. ISSUES.md) + имена процессов
  (CreateToolhelp32Snapshot).
- `environ.py` — среда ПК абонента: VPN/прокси-процессы, обходы DPI
  (GoodbyeDPI, ByeDPI/ciadpi, Zapret/winws, PowerTunnel), системный прокси
  (HKCU), ручной DNS vs DHCP (реестр + Get-NetAdapter), hosts, туннельные
  адаптеры; маркеры блокировок (block_signals); действия-исправления
  (disable_system_proxy, flush_dns, reset_adapter); сборка zip-архива для
  админов (build_escalation_zip).
- `dump_analysis.py` — чтение pcap, TCP-потоки с ролями client/server по SYN,
  non-overlap sequence-диапазоны для повторов, TCP-reassembly полного TLS
  ClientHello (split/coalesced/out-of-order), DNS/SNI, RST/FIN. ACK с противоположной
  стороны закрывает pending data-сегменты: median/p95/max/n по ↑/↓, первое время
  отправки сохраняется при повторе. Общая 5-секундная шкала считает TCP-throughput,
  повторы/RST/FIN и фактическую длину последнего окна. TCP payload обрезается по
  IPv4 total length: Ethernet padding не создаёт fake данные/ACK/retrans. `format_report()` форматирует
  готовый analysis: top 8, все потоки или фильтр без повторного чтения pcap;
  `report()` сохраняет CLI-режим. GUI копирует/сохраняет текущий текст отчёта.
- `servercheck.py` — DNS/ICMP/TCP/TLS с этапом сбоя, без прав администратора.
- `dnscheck.py` — общий DNS A/UDP-движок: source/transaction/question validation,
  отдельные timeout/NXDOMAIN/no-A/SERVFAIL/REFUSED, DNS по имени адаптера и источнику
  (static/DHCP), текстовый отчёт. Разные CDN-ответы не называются доказательством подмены.
- `sitecheck.py` — полный HTTP/HTTPS URL (path/query), все полученные IPv4, прямой
  HTTP к выбранному IP с правильными Host и TLS SNI, redirect chain/final URL,
  DNS/TCP/TLS/HTTP-тайминги и фактические block signals. Сертификат не проверяется;
  время HTTP — до первого ответа основной страницы, без ресурсов и JavaScript.
- `app.py` — весь GUI (класс App) и рабочие потоки вкладок; `main()`.

`import tcpshark` по-прежнему работает (пакет реэкспортирует ключевые имена —
тесты см. TESTING.md).

## Слои (сверху вниз)

### 1. Npcap через ctypes (без библиотек-обёрток)
- `find_wpcap()` → ищет wpcap.dll в C:\Windows\System32\Npcap и т.п.
- `load_wpcap()` → настраивает restype/argtypes: pcap_findalldevs, pcap_open_live,
  pcap_compile, pcap_setfilter, pcap_next_ex, pcap_close, pcap_datalink.
- `list_devices()` → имена адаптеров (`\Device\NPF_...`), **кэш 5 секунд**
  (`_devices_cache`) — прогревается при старте, чтобы старт дампа был мгновенным.
- errbuf-параметры: `(ctypes.c_char * 256)()`, аргтайпы — `c_char_p`
  (НЕ create_string_buffer и НЕ byref — ловили TypeError'ы).
- **Путь дампа пишется вручную**: pcap_dump_open использует ANSI fopen и падает
  на кириллических путях (и 8.3-имена могут быть отключены). Поэтому pcap-файл
  пишем сами: заголовок `struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)`
  (network=1, Ethernet), затем per-packet `"<IIII"` (ts_sec, ts_usec, caplen, len).

### 2. Нормализация кадров
`normalize_frame(raw, linktype)`: Npcap Loopback-адаптер отдаёт **DLT_NULL**
(4 байта семейства: 2=AF_INET, 23/30=AF_INET6), а не Ethernet. Пакеты приводятся
к Ethernet (фейковый заголовок 00:00...+ethertype) — иначе ни парсер, ни
pcap-файл (network=1) их не понимают. Linktype берётся через pcap_datalink.

### 3. Захват — `CaptureThread(threading.Thread)`
- Аргументы: bpf, out_path, on_packet, write_dump, remote_ip, track_pid, all_devices,
  on_error, on_warning. `WPCAP` читается из модуля npcap при запуске, не при импорте.
- `_pump_safe()` ловит любые исключения насоса; open/compile/setfilter/read/write/
  callback-ошибки попадают в `errors`/`warnings` и сразу уходят в GUI. Фатальная
  ошибка ставит state=failed и stop_flag; файлы и адаптеры закрываются в finally.
- `_resolve_devices()`: слушает ВСЕ физические адаптеры + Loopback (если нужно).
  КРИТИЧНО: у пользователя sing-box TUN — трафик приложений может идти через
  TUN-адаптер, поэтому «только первый физический» = пропуск пакетов.
- По одному **потоку-«насосу» на адаптер** (`_pump`), общий файл с threading.Lock:
  один неактивный адаптер (pcap timeout 1 с) не задерживает остальные.
-Discovery и фильтры: per-connection BPF без слова "tcp" (ловит и UDP):
  `host R and host L and port RP and port LP`; для процесса — `build_process_bpf(pid)`
  (TCP-соединения + UDP-эндпоинты через GetExtendedUdpTable), обновление фильтра
  каждую 1 с через pcap_compile+pcap_setfilter (для track_pid).
- `parse_packet(raw)` → eth+IPv4/IPv6, TCP (флаги побитово: FIN SYN RST PSH ACK)
  и UDP ("UDP"), поля: src, dst, flags, len, payload.
- Скорость живого просмотра: on_packet кладёт в pkt_buffer (≤20000), GUI забирает
  максимум 1000 строк каждые 200 мс (_flush_packets), в таблице ≤2000 строк.
  Старые строки удаляются одним bulk delete, НЕ по одной с get_children() в цикле.
  Overflow view идёт в pkt_view_dropped и виден в статусе; pcap остаётся полным.

### 4. Таблица соединений Windows (iphlpapi)
`get_tcp_connections()`: GetExtendedTcpTable, class 5 (OWNER_MODULE_ALL), AF_INET.
**ВАЖНО (проверено сверкой с netstat): строки реально приходят по 24 байта**
(MIB_TCPROW_OWNER_PID: state, laddr, lport, raddr, rport, pid) — несмотря на
«документированные» 168 байт структуры OWNER_MODULE. Раньше с 168 теряли 6/7 строк.
dwNumEntries — валиден. size.value после второго вызова = реальный размер.
Порты байтообёрнуты: `(p >> 8) | ((p & 0xFF) << 8)`.
Имена процессов: CreateToolhelp32Snapshot (работает без админа), кэш
`_process_names`, обновляется перед каждым rebuild.

### 5. ICMP-трассировка (WinMTR-стиль)
`icmp_ping(ip, ttl, timeout_ms)` через IcmpSendEcho (iphlpapi):
- IP_OPTION_INFORMATION x64: Ttl/Tos/Flags/OptionsSize(4 байта)+pad+OptionsData(8) = 16.
- ICMP_ECHO_REPLY x64: Address(4), Status(4), RoundTripTime(4), DataSize(2),
  Reserved(2), Data(8), Options(8) = 32.
- Валидные статусы: 0 (IP_SUCCESS) и 11013 (TTL_EXPIRED_TRANSIT — ответ
  промежуточного роутера, rtt тоже валиден). 11010 = таймаут.

`TracerThread`:
- `__init__` фильтрует и дедуплицирует цели (без 127.x/0.0.0.0/169.254.x), max 4.
- `_work(target)`: домен резолвится в IP ОДИН РАЗ (icmp_ping требует IP!).
  **Discovery параллельный**: TTL-батчи по 5, 2 попытки, таймаут 600 мс;
  payload 64 байта + DF. Повторный IP роутера дедуплицируется. Молчаливый TTL
  между известными хопами сохраняется как «Нет ответа», а не исчезает из таблицы.
- **Статистика**: каждый хоп пингуется в своём потоке. Для сопоставимости с WinMTR:
  64 байта, DF=on, timeout 5000 мс, интервал 1 с от старта probe при успехе;
  после timeout следующий probe идёт сразу. Настройки попадают в txt-отчёт.
- `snapshot()` под lock; `fmt_rows()` для таблиц/отчётов; `build_report_text()`
  для txt-отчётов. Потери intermediate hop без потерь дальше не считаются verdict.

### 6. Имена сайтов (SNI/DNS/PTR)
- `parse_sni(payload)` — Server Name из TLS ClientHello (запускается на пакетах,
  чей первый байт payload == 0x16; НЕ привязано к порту 443).
- `parse_dns(payload)` — имя вопроса + A-записи ответа (pointer-компрессия
  обрабатывается, read_name на while со счётчиком шагов).
- В App: `sni_map` (ключ 4-tuple соединения), `dns_map` (ip→домен),
  `ptr_map` (ip→имя по reverse DNS, lazy-потоки для незнакомых внешних IP).
  Наполняются фоновым счётчиком ПОСТОЯННО (даже без дампа) и в on_dump_packet.
  Лимит 5000 записей с полной очисткой при переполнении.
- `site_of(info)`: SNI → DNS → PTR. Колонка «Сайт» в живом просмотре.

### 7. GUI — класс App(tk.Tk) (app.py)
- Шесть вкладок (ttk.Notebook): tab_conn (соединения), tab_res (проверка сайта
  и сервера), tab_trace (панели трассировки), tab_iperf (скорость), tab_dns
  (DNS-проверка), tab_env (среда ПК + исправления + архив для админов).
  OBS tab удалён в v1.10.0 (D18).
  Разделы 8–11 ниже описывают вкладки 3–5 — они тоже в app.py.
- rebuild_tree() каждые 2 с (отключено во время дампа): группы по (pid, process),
  разворачивание групп и ВЫДЕЛЕНИЕ (group по pid + conn по remote) восстанавливаются.
- Фильтр is_internet_conn: скрывает 127./10./192.168./172.16-31/169.254./0.0.0.0/
  LISTENING/CLOSED/TIME_WAIT.
- dump: start_dump (соединение), start_process_dump (группа; build_process_bpf),
  begin_capture/stop_dump/_wait_capture_stop (не блокирует GUI — after-поллинг).
- Живой просмотр pkt_frame вставляется before=btn_frame на время дампа.
- iperf: `-i60 --forceflush` (выбор Danil после полевого теста); stdout читается raw `os.read()` chunks, потому что
  text iteration/readline могут удерживать live-лог до EOF. Все строки chunk
  идут в Tk одним callback. После нуля countdown показывает «завершение соединений»,
  пока процесс жив. Clear/Save работают с видимым логом без остановки теста.
- Сайт-чек: run_site_check → _check_worker → `sitecheck.check_site`; вывод через
  check_line (маркеры ok/warn/bad/head/dim). `dnscheck.query_a` общий с DNS-вкладкой.
  Полный URL сохраняется, DirectHTTPSConnection разделяет connect-IP и Host/SNI.
  Последние сайт/server/DNS-отчёты хранятся отдельно для Copy/Save и escalation zip.
  DNS Stop/сайт Stop сигналятся также из on_close.
- Буфер обмена: _enable_clipboard на все Entry — явные привязки Ctrl+V/C/X/A,
  Shift+Insert, <<Paste>> и т.п. + правый клик меню. Чтение буфера — сначала
  WinAPI (OpenClipboard/CF_UNICODETEXT), потом Tk (браузеры кладут text/html).
  Глобальный bind_all Ctrl+V → вставка в сфокусированный Entry (_global_paste,
  использует event.widget).

### 8. Трассировочные панели (вкладка 3)
`trace_panels[]` — список словарей {target, thread, frame, tree, status,
stop_btn, exp_btn, timer, started, expanded}. Каждая панель = LabelFrame в
scrollable Canvas (trace_canvas + trace_inner), своя TracerThread и таймер
refresh каждые 2 с. Кнопки: ■ Остановить, 💾 Отчёт (txt/csv через диалог),
✕ Убрать, ⤢ Развернуть (tree height 8↔30).Resize-grips: нижний край (высота,
шаг ~20 px на строку, клампы 4..80) и правый край (ширина колонки «Хост»,
min 80). Обработчики сохраняются на grip._press/_motion для тестов.
Дедупликация: панель с той же целью не создаётся второй раз.

### 9. Автоустановка Npcap
check_npcap → если wpcap.dll нет → диалог → download_npcap (nmap.org/npcap/dist,
несколько версий) → тихая установка `npcap-xxx.exe /S` → релaunch от админа.

## Права и запуск
- Захват требует админа; без админа: список соединений работает, захват нет.
- relaunch_as_admin: ShellExecuteW "runas".
- Прочее: `is_admin()` через IsUserAnAdmin.
