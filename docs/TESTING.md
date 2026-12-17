# TESTING.md — как тестировать (headless-паттерны)

GUI-тесты пишутся без реального клика: App создаётся свёрнутым, mainloop не
запускается, вместо него периодический `app.update()`. Всё в тестах —
`app.withdraw(); app.update()`.

## Базовый шаблон
```python
import sys, io, os, time
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tcpshark
tcpshark.messagebox.showinfo = lambda *a, **k: None      # без диалогов
app = tcpshark.App(); app.withdraw(); app.update()
app.check_npcap = lambda: None                            # без фонового счётчика (изоляция)
assert tcpshark.load_wpcap()                              # захват требует Npcap
...
deadline = time.time() + N
while <условие> and time.time() < deadline:
    app.update(); time.sleep(0.1)                         # прокачивает after-колбэки
app.destroy()
```

## Ловушки тестов
1. **stdout с кириллицей** в cmd-пайпе молча пуст: писать тесты файлом и
   оборачивать stdout (`io.TextIOWrapper(..., encoding="utf-8")`).
2. **messagebox блокирует** — мокать (`tcpshark.messagebox.showinfo = ...`).
3. **race accept→capture**: если в тесте accept() возвращает управление до
   старта захвата, а клиент шлёт данные сразу после connect — первый пакет
   (ClientHello!) уходит ДО старта захвата. Решение: клиент спит 0.5-1.5 с
   после connect, основной поток успевает запустить begin_capture.
4. **event_generate pointer-событий не диспетчерится в withdrawn-окне** —
   вызывать обработчики напрямую (для resize-grips они сохранены на объектах:
   `grip._press(FakeEvent(...))`, `grip._motion(...)`), FakeEvent с x_root/y_root.
5. **event_generate("<Control-v>")** может не сработать без фокуса — вызвать
   `entry._paste()` напрямую или сфокусировать + app.update().
6. **pcap-файл занят/пуст**, если поток захвата ещё не закрыл dumper — ждать
   `while app.capture` после stop_dump.
7. **TUN sing-box**: если активен, ICMP фейковый (0 мс) — трассировочные тесты
   валидны только на локальных целях или при выключенном TUN.
8. Кодировка ping-вывода — cp866 (`encoding="cp866", errors="replace"`).

## Готовые приёмы из прошлых тестов
- Список соединений: `tcpshark.refresh_process_names(); tcpshark.get_tcp_connections()`
- Живой поток с own loopback-сервером: bind 127.0.0.1:порт, listen, client
  поток + accept, bpf `tcp and host 127.0.0.1 and port X and port Y`,
  `CaptureThread(bpf, out, on_packet=cb, remote_ip="127.0.0.1")` — 40-100
  пакетов за 5-7 с.
- UDP loopback: sendto 127.0.0.1:порт; SNI через синтетический ClientHello
  (пример в WORKLOG/git истории test_site.py).
- Трассировка без сети: цель 192.168.3.1 (шлюз, TUN не перехватывает).
- Проверки сайта: `app.check_line` мокается в `lines`, затем worker-поток
  `app._check_worker("gog.com")` + join; ассерты по маркерам ([1]...[7], ✅).

## Сборка
```
python build.py
```
Одна команда: убивает запущенные экземпляры, PyInstaller (onefile, windowed),
копирует exe в `package\`, собирает `dist\TcpShark_vX.Y.zip`. Интерпретатор
для сборки: `set TCPSHARK_PYTHON=C:\...\python.exe` (на машине разработки
уже есть Python 3.15 + PyInstaller 6.22).

## Смоук-тест (headless, без кликов)
```
python tests\smoke_test.py
```
Проверяет: импорт пакета и живой WPCAP, Npcap, разбор пакета/SNI/DNS, таблицу
соединений, ICMP, трассировку, DNS, сайт-чек, среду ПК, отчёты и окно. Отдельные
регрессии v1.6.0: синтетический пакет проходит реальный pump → pcap → чтение;
принудительные open/read/write/callback-ошибки; остановленный фоновый захват;
fake-Npcap self-test (success/read/compile failure) с обязательным close.
Регрессии v1.7.0: малый поток вне top 8 находится фильтром по DNS-имени/IP и
кнопкой «Показать все»; GUI использует готовый analysis, не перечитывая pcap.
Регрессии v1.8.0: split/coalesced/out-of-order TLS ClientHello, mid-stream роли,
частичные TCP-overlap повторы и знаменатели процентов, точные data→ACK значения
median/p95/max/n для обеих сторон, 5-секундная шкала с неполным последним окном,
Copy/Save именно текущего filtered-текста.
Регрессии v1.9.0: iperf `--forceflush` + короткий interval, оба направления,
движение countdown и его отмена, Clear/Save видимого лога; ICMP size/DF/timeout,
WinMTR-совместимые статистические probes и сохранение silent hop.
Регрессии v1.9.1: один GUI callback на raw chunk с несколькими строками,
остаточный partial-line и состояние «завершение соединений» после нуля.
Регрессия v1.9.2: полевой выбор Danil — `-i60` вместо `-i1`; остальные исправления
raw read/batching/countdown/Clear/Save сохранены.
Регрессии v1.9.3: padded pure ACK не создаёт payload/повторы, а padded TLS
ClientHello сохраняется. Реальный ExitLag pcap сверен line-for-line с trimmed proof.
Регрессии v1.9.4: 30 000 строк рендерятся по 1000 за pass, таблица ≤2000, capture
не останавливается; overflow view считается и виден в статусе.
v1.10.0: OBS tests удалены вместе с feature, server GUI check сохранён.
v1.10.1: environment findings содержат exact exe и все PID; synthetic ExitLag regression.
v1.12.0: пустой iperf-сервер блокирует запуск до поиска exe; ручной адрес без пробелов
по краям попадает в `-c` и не сохраняется. Трассировка останавливается после ответа
цели, а при молчании цели сохраняет и проверяет все TTL до 30; поздний ответ хвостового
hop обновляет адрес и статистику.
Всего 95 проверок.
Должен напечатать `SMOKE OK` без traceback от фоновых потоков.

Контролируемые регрессии сайта/DNS v1.11.0:
```
python tests\site_dns_test.py
```
26 проверок: полный URL/path/query, запрет нестандартного порта, fake DNS с
A/NXDOMAIN/no-A/SERVFAIL/timeout/wrong-ID/stop, метки адаптеров, реальный local
HTTP Host+path, redirect/final URL, правильный SNI при выбранном IP, все IPv4,
CDN-различия без verdict, Copy/Save, DNS GUI и три отчёта в escalation ZIP.
v1.12.2: Tk font measurement общей CDN-заметки, ширина Note ≥ text+padding и stretch=True.
Должен напечатать `SITE/DNS OK`.

Дополнительные release-проверки:
```
python tests\layout_audit.py
python tests\iperf_live_audit.py <IP-или-домен-сервера>
python tests\package_audit.py
```
`iperf_live_audit.py` запускает реальные 10 секунд с 60 потоками через обычный
Tk mainloop. С `-i60` промежуточных interval-строк не ждём: проверяем, что стартовая
строка видна ДО exit, а финальный receiver summary доходит. Ручной `update()` для
такого фонового теста не подходит: after-callbacks из worker могут не идти.
`layout_audit.py` проверяет enforced minimum 1000×500, запрет geometry 533×484,
границы и requested size вложенных controls/labels, notebook/tab strip и нижнюю
панель на всех шести вкладках при 1100×500 и 1000×500.
`package_audit.py` запускает именно dist\TcpShark.exe,
ждёт реальное окно, сохраняет скриншот, закрывает его через WM_CLOSE и проверяет
ZIP (целостность, README + EXE, совпадение размера EXE). Для скриншота нужен Pillow
в тестовом Python; само приложение по-прежнему использует только stdlib.

pip может ломаться из-за SOCKS-прокси в системе: добавить NO_PROXY=* (проверено)
или `--proxy direct`. curl: `--noproxy "*"` для прямого доступа.
