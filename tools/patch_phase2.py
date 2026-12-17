# -*- coding: utf-8 -*-
"""Phase 2 patch for app.py: env tab, fix buttons, escalation, block signals.
Every replacement is asserted to occur exactly once. Historical record."""
import io, os, sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

PATH = r"C:\LLM\Goodline\TcpShark\tcpshark\app.py"
src = open(PATH, encoding="utf-8").read()

PATCHES = []

def rep(old, new):
    PATCHES.append((old, new))

# --- 1. import environ
rep("from .trace import (IP_SUCCESS, IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_TRANSIT,\n"
    "                    icmp_ping, TracerThread, build_report_text)\n",
    "from .trace import (IP_SUCCESS, IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_TRANSIT,\n"
    "                    icmp_ping, TracerThread, build_report_text)\n"
    "from . import environ\n")

# --- 2. create + register the sixth tab
rep('        self.tab_dns = ttk.Frame(nb, padding=10)\n',
    '        self.tab_dns = ttk.Frame(nb, padding=10)\n'
    '        self.tab_env = ttk.Frame(nb, padding=10)\n')
rep('        nb.add(self.tab_dns, text="  DNS-проверка  ")\n',
    '        nb.add(self.tab_dns, text="  DNS-проверка  ")\n'
    '        nb.add(self.tab_env, text="  Среда ПК  ")\n')

# --- 3. env tab UI, inserted before the bottom button bar
rep("        bottom = ttk.Frame(self, padding=6)\n",
    '''        # ---- tab 6: subscriber environment + fixes + escalation archive
        ebar = ttk.Frame(self.tab_env)
        ebar.pack(fill="x", pady=(0, 4))
        ttk.Button(ebar, text="▶ Проверить среду ПК",
                   command=self.env_scan).pack(side="left")
        ttk.Label(ebar, foreground="#666",
                  text=("VPN, прокси, обходы DPI, системный прокси, ручной DNS, "
                        "hosts, туннельные адаптеры")).pack(side="left", padx=10)
        self.env_text = tk.Text(self.tab_env, height=16, wrap="word",
                                state="disabled", font=("Consolas", 9),
                                background="#fafafa")
        esb = ttk.Scrollbar(self.tab_env, orient="vertical",
                            command=self.env_text.yview)
        self.env_text.configure(yscrollcommand=esb.set)
        self.env_text.pack(side="left", fill="both", expand=True)
        esb.pack(side="right", fill="y")
        for tag, color in (("ok", "#0a7a2f"), ("warn", "#b06000"), ("bad", "#c02020"),
                           ("head", "#204a87"), ("dim", "#777777")):
            self.env_text.tag_configure(tag, foreground=color)
        fix = ttk.LabelFrame(self.tab_env, text=" Действия (исправления) ", padding=6)
        fix.pack(fill="x", pady=6)
        ttk.Button(fix, text="Отключить системный прокси",
                   command=self.env_disable_proxy).pack(side="left")
        ttk.Button(fix, text="Очистить DNS-кэш",
                   command=self.env_flush_dns).pack(side="left", padx=6)
        ttk.Label(fix, text="Адаптер:").pack(side="left", padx=(12, 2))
        self.env_adapter = ttk.Combobox(fix, state="readonly", width=28)
        self.env_adapter.pack(side="left")
        ttk.Button(fix, text="⟳", width=3,
                   command=self.env_refresh_adapters).pack(side="left", padx=2)
        ttk.Button(fix, text="Сбросить адаптер",
                   command=self.env_reset_adapter).pack(side="left", padx=6)
        ttk.Button(self.tab_env, text="📦 Собрать архив для админов",
                   command=self.collect_escalation).pack(anchor="w", pady=(0, 4))
        self.env_thread = None

        bottom = ttk.Frame(self, padding=6)\n''')

# --- 4. block-signal flags in _check_worker
rep('        say(f"Проверка: {target}", "head")\n        ips = []\n',
    '        say(f"Проверка: {target}", "head")\n'
    '        self._blk = {"dns_local_ok": None, "dns_public_ok": None,\n'
    '                     "dns_mismatch": False, "tcp443_ok": None,\n'
    '                     "tls_ok": None, "http_status": None}\n'
    '        ips = []\n')

rep('                say(f"    ✅ {target} = {\', \'.join(ips)}", "ok")\n'
    '            except Exception as e:\n'
    '                say(f"    ⚠ локальный DNS не отвечает: {e}", "warn")\n',
    '                self._blk["dns_local_ok"] = True\n'
    '                say(f"    ✅ {target} = {\', \'.join(ips)}", "ok")\n'
    '            except Exception as e:\n'
    '                self._blk["dns_local_ok"] = False\n'
    '                say(f"    ⚠ локальный DNS не отвечает: {e}", "warn")\n')

rep('                    if got:\n                        ips = sorted(got)\n',
    '                    if got:\n'
    '                        self._blk["dns_public_ok"] = True\n'
    '                        ips = sorted(got)\n')

rep('            dt = tcp_connect(ip or target, 443)\n'
    '            say(f"    ✅ TCP 443 проходит за {dt*1000:.0f} мс", "ok")\n'
    '        except Exception as e:\n'
    '            say(f"    ❌ TCP 443 не проходит: {e}", "bad")\n',
    '            dt = tcp_connect(ip or target, 443)\n'
    '            self._blk["tcp443_ok"] = True\n'
    '            say(f"    ✅ TCP 443 проходит за {dt*1000:.0f} мс", "ok")\n'
    '        except Exception as e:\n'
    '            self._blk["tcp443_ok"] = False\n'
    '            say(f"    ❌ TCP 443 не проходит: {e}", "bad")\n')

rep('                ver = ss.version() or "TLS"\n'
    '                say(f"    ✅ TLS проходит за {dt*1000:.0f} мс ({ver})", "ok")\n'
    '            except Exception as e:\n'
    '                say(f"    ❌ TLS не проходит: {e}", "bad")\n',
    '                ver = ss.version() or "TLS"\n'
    '                self._blk["tls_ok"] = True\n'
    '                say(f"    ✅ TLS проходит за {dt*1000:.0f} мс ({ver})", "ok")\n'
    '            except Exception as e:\n'
    '                self._blk["tls_ok"] = False\n'
    '                say(f"    ❌ TLS не проходит: {e}", "bad")\n')

rep('                with opener.open(req, timeout=10) as resp:\n'
    '                    dt = time.time() - t0\n',
    '                with opener.open(req, timeout=10) as resp:\n'
    '                    self._blk["http_status"] = resp.status\n'
    '                    dt = time.time() - t0\n')

rep('                if code:\n'
    '                    say(f"    ✅ HTTP {code} за {time.time()-t0:.1f} с (ответ сервера есть)", "ok")\n',
    '                if code:\n'
    '                    self._blk["http_status"] = code\n'
    '                    say(f"    ✅ HTTP {code} за {time.time()-t0:.1f} с (ответ сервера есть)", "ok")\n')

rep('                else:\n'
    '                    say(f"    ⚠ {dns_ip}: ОТЛИЧАЕТСЯ — даёт {\', \'.join(sorted(got))}", "warn")\n',
    '                else:\n'
    '                    self._blk["dns_mismatch"] = True\n'
    '                    say(f"    ⚠ {dns_ip}: ОТЛИЧАЕТСЯ — даёт {\', \'.join(sorted(got))}", "warn")\n')

rep('        say("Готово.", "head")\n        self._check_done()\n',
    '        signals = environ.block_signals(**self._blk)\n'
    '        if signals:\n'
    '            say("Признаки блокировки/фильтрации:", "head")\n'
    '            for s in signals:\n'
    '                say(f"    ⚠ {s}", "warn")\n'
    '        say("Готово.", "head")\n        self._check_done()\n')

# --- 5. new methods before the live-packet-view section
rep("    # ---------- live packet view\n",
    '''    # ---------- environment tab

    def env_line(self, text, mark=""):
        def put():
            self.env_text.configure(state="normal")
            tag = mark if mark in ("ok", "warn", "bad", "head", "dim") else None
            self.env_text.insert("end", text + "\\n", tag or ())
            self.env_text.see("end")
            self.env_text.configure(state="disabled")
        try:
            self.after(0, put)
        except Exception:
            pass

    def env_scan(self):
        if self.env_thread and self.env_thread.is_alive():
            return
        self.env_text.configure(state="normal")
        self.env_text.delete("1.0", "end")
        self.env_text.configure(state="disabled")
        self.env_thread = threading.Thread(target=self._env_worker, daemon=True)
        self.env_thread.start()

    def _env_worker(self):
        say = self.env_line
        say("Проверка среды ПК ...", "head")
        # 1. VPN / proxy / DPI-bypass processes
        say("[1] VPN, прокси, обходы DPI ...", "head")
        try:
            res = environ.check_processes()
            for v in res["vpn"]:
                say(f"    ⚠ найден VPN/прокси: {v} — может перехватывать трафик", "warn")
            if not res["vpn"]:
                say("    ✅ VPN/прокси-процессы не найдены", "ok")
            for v in res["dpi"]:
                say(f"    ⚠ найден обход DPI: {v} — МОДИФИЦИРУЕТ пакеты, "
                    "ломает соединения неочевидно", "warn")
            if not res["dpi"]:
                say("    ✅ обходы DPI не найдены", "ok")
        except Exception as e:
            say(f"    ❌ не удалось проверить процессы: {e}", "bad")
        # 2. Windows system proxy
        say("[2] Системный прокси Windows ...", "head")
        sp = environ.check_system_proxy()
        if sp["error"]:
            say(f"    ❌ ошибка чтения: {sp['error']}", "bad")
        elif sp["enabled"]:
            say(f"    ⚠ системный прокси ВКЛЮЧЁН: {sp['server'] or 'сервер не задан'}",
                "warn")
            if sp["autoconfig_url"]:
                say(f"    ⚠ включён автоконфиг (PAC): {sp['autoconfig_url']}", "warn")
        else:
            say("    ✅ системный прокси выключен", "ok")
            if sp["autoconfig_url"]:
                say(f"    ⚠ но задан автоконфиг (PAC): {sp['autoconfig_url']}", "warn")
        # 3. DNS per adapter
        say("[3] DNS на сетевых адаптерах ...", "head")
        for rec in environ.check_dns_config():
            if "error" in rec:
                say(f"    ❌ ошибка чтения: {rec['error']}", "bad")
                continue
            if rec["static"]:
                say(f"    ⚠ {rec['name']}: DNS задан ВРУЧНУЮ: {', '.join(rec['static'])}",
                    "warn")
            elif rec["dhcp"]:
                say(f"    ✅ {rec['name']}: DNS по DHCP ({', '.join(rec['dhcp'])})", "ok")
        # 4. hosts file
        say("[4] Файл hosts ...", "head")
        h = environ.check_hosts()
        if h["error"]:
            say(f"    ❌ не удалось прочитать hosts: {h['error']}", "bad")
        elif h["entries"]:
            for e in h["entries"]:
                say(f"    ⚠ запись в hosts: {e}", "warn")
        else:
            say("    ✅ hosts чист (только комментарии)", "ok")
        # 5. tunnel adapters
        say("[5] Туннельные адаптеры ...", "head")
        tun = environ.check_tun_adapters()
        if tun["error"]:
            say(f"    ⚠ не удалось проверить адаптеры: {tun['error']}", "warn")
        elif tun["adapters"]:
            for a in tun["adapters"]:
                say(f"    ⚠ туннельный адаптер с IPv4: {a} — пинг/трассировка "
                    "могут показывать фейк (0 мс)", "warn")
        else:
            say("    ✅ активных туннельных адаптеров не найдено", "ok")
        say("Готово.", "head")

    # ---------- environment fix actions (explicit, confirmed)

    def env_disable_proxy(self):
        if not messagebox.askyesno(APP_TITLE,
                "Отключить системный прокси Windows у этого ПК?\\n"
                "(обратимо: Панель управления → Свойства браузера → Прокси)"):
            return
        ok, msg = environ.disable_system_proxy()
        self.env_line(("✅ " if ok else "❌ ") + msg, "ok" if ok else "bad")

    def env_flush_dns(self):
        ok, out = environ.flush_dns()
        self.env_line(("✅ DNS-кэш очищен" if ok else "❌ " + out), "ok" if ok else "bad")

    def env_refresh_adapters(self):
        names = [n for n, _ in environ.active_adapters()]
        self.env_adapter["values"] = names
        if names and not self.env_adapter.get():
            self.env_adapter.set(names[0])
        self.env_line("Список адаптеров: " + (", ".join(names) if names else "не получен"),
                      "dim")

    def env_reset_adapter(self):
        if not is_admin():
            messagebox.showinfo(APP_TITLE,
                "Сброс адаптера требует прав администратора.\\n"
                "Нажмите «Перезапустить от администратора».")
            return
        name = self.env_adapter.get().strip()
        if not name:
            self.env_refresh_adapters()
            name = self.env_adapter.get().strip()
        if not name:
            messagebox.showinfo(APP_TITLE, "Сначала выберите адаптер (кнопка ⟳).")
            return
        if not messagebox.askyesno(APP_TITLE,
                f"Перезапустить адаптер «{name}»?\\n\\n"
                "ВНИМАНИЕ: связь пропадёт на несколько секунд.\\n"
                "УДАЛЁННАЯ СЕССИЯ МОЖЕТ ОБОРВАТЬСЯ.\\n"
                "Продолжить?"):
            return
        def work():
            ok, msg = environ.reset_adapter(name)
            self.env_line(("✅ " if ok else "❌ ") + msg, "ok" if ok else "bad")
        threading.Thread(target=work, daemon=True).start()

    # ---------- escalation archive (for sysadmins: dumps, logs, results)

    def _text_of(self, widget):
        return widget.get("1.0", "end").strip()

    def collect_escalation(self):
        texts = {}
        if self._text_of(self.env_text):
            texts["environment.txt"] = self._text_of(self.env_text)
        if self._text_of(self.iperf_text):
            texts["iperf_log.txt"] = self._text_of(self.iperf_text)
        for p in self.trace_panels:
            snap, done = p["thread"].snapshot()
            if any(snap.values()):
                texts["trace_%s.txt" % p["target"].replace(".", "_")] = \\
                    build_report_text(snap, done, p["started"])
        attachments = filedialog.askopenfilenames(
            parent=self, title="Приложить дампы/отчёты (Esc — пропустить)",
            initialdir=DUMPS_DIR,
            filetypes=[("Дампы и отчёты", "*.pcap *.txt *.csv *.log"),
                       ("Все файлы", "*.*")])
        if not texts and not attachments:
            messagebox.showinfo(APP_TITLE,
                "Нет данных для архива: запустите проверку среды, тест скорости "
                "или трассировку, либо приложите файлы.")
            return
        fname = filedialog.asksaveasfilename(
            parent=self, title="Сохранить архив для админов",
            initialdir=DUMPS_DIR,
            initialfile="escalation_%s.zip" % time.strftime("%Y%m%d_%H%M%S"),
            filetypes=[("ZIP-архив", "*.zip")])
        if not fname:
            return
        try:
            environ.build_escalation_zip(fname, texts, list(attachments))
            self.env_line(f"✅ архив для админов: {fname} "
                          f"({len(texts)} отчётов, {len(attachments)} файлов)", "ok")
        except OSError as e:
            messagebox.showerror(APP_TITLE, f"Не удалось создать архив: {e}")

    # ---------- live packet view\n''')

for i, (old, new) in enumerate(PATCHES, 1):
    n = src.count(old)
    assert n == 1, f"patch {i}: anchor found {n} times (expected 1): {old[:70]!r}"
    src = src.replace(old, new, 1)

open(PATH, "w", encoding="utf-8").write(src)
print(f"applied {len(PATCHES)} patches to app.py")
