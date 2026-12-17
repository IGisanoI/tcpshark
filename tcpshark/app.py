# -*- coding: utf-8 -*-
"""TcpShark GUI application (tkinter). All windows, tabs and workers."""
import ctypes
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from .config import APP_TITLE, DUMPS_DIR, NPCAP_URLS
from .npcap import (is_admin, relaunch_as_admin, find_wpcap,
                    download_npcap, install_npcap, load_wpcap,
                    list_devices, pick_device_for)
from . import npcap  # live binding for npcap.WPCAP (set later by load_wpcap)
from .packet import parse_packet, parse_sni, parse_dns, TCP_FLAG_NAMES
from .conntab import AF_INET, MIB_TCP_STATE, refresh_process_names, get_tcp_connections
from .capture import CaptureThread, build_process_bpf, get_udp_endpoints
from .trace import (IP_SUCCESS, IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_TRANSIT,
                    icmp_ping, TracerThread, build_report_text)
from . import environ
from .dump_analysis import analyze as analyze_pcap, format_report as format_dump_report
from .servercheck import check_server, format_server_report
from .dnscheck import query_a, configured_dns, format_dns_report
from .sitecheck import check_site, parse_site_target, CheckStopped

# ---------------------------------------------------------------- GUI

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1100x600")
        self.minsize(1000, 500)
        self.counters = {}        # (local, remote) -> bytes
        self.counter_lock = threading.Lock()
        self.capture = None
        self.dump_target = None   # connection key being dumped
        self.count_capture = None # background per-connection byte counting capture
        self._build_ui()
        self.after(500, self.check_npcap)
        self.after(2000, self.refresh_table)
        # warm-up: fetch iperf3 on first launch on a new PC
        threading.Thread(target=lambda: self.ensure_iperf(quiet=True), daemon=True).start()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build_ui(self):
        top = ttk.Frame(self, padding=6)
        top.pack(fill="x")
        self.status_var = tk.StringVar(value="Загрузка...")
        ttk.Label(top, textvariable=self.status_var).pack(side="left")
        self.npcap_test_btn = ttk.Button(top, text="Проверка Npcap",
                                         command=self.run_npcap_self_test)
        self.npcap_test_btn.pack(side="right", padx=6)
        self.admin_btn = ttk.Button(top, text="Перезапустить от администратора",
                                    command=self.relaunch_admin)
        self.admin_btn.pack(side="right")
        self.admin_btn.pack_forget()

        # Pack fixed outer bars BEFORE the expanding notebook. Packing the
        # bottom bar later leaves it clipped when the window is short.
        bottom = ttk.Frame(self, padding=6)
        bottom.pack(fill="x", side="bottom")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=6)
        self.tab_conn = ttk.Frame(nb)
        self.tab_res = ttk.Frame(nb, padding=10)
        self.tab_trace = ttk.Frame(nb, padding=10)
        self.tab_iperf = ttk.Frame(nb, padding=10)
        self.tab_dns = ttk.Frame(nb, padding=10)
        self.tab_env = ttk.Frame(nb, padding=10)
        nb.add(self.tab_conn, text="  Соединения программ  ")
        nb.add(self.tab_res, text="  Диагностика сайта  ")
        nb.add(self.tab_trace, text="  Трассировка  ")
        nb.add(self.tab_iperf, text="  Скорость (iperf)  ")
        nb.add(self.tab_dns, text="  DNS-проверка  ")
        nb.add(self.tab_env, text="  Среда ПК  ")

        # ---- tab 1: connections grouped by process
        bar = ttk.Frame(self.tab_conn, padding=(0, 6))
        bar.pack(fill="x")
        self.internet_only = tk.BooleanVar(value=True)
        self.analyze_btn = ttk.Button(bar, text="Разобрать дамп",
                                      command=self.analyze_dump_file)
        self.analyze_btn.pack(side="right")
        ttk.Checkbutton(bar, variable=self.internet_only,
                        text="Показывать только интернет-соединения (скрыть локальные и служебные)",
                        command=self.refresh_table_now).pack(side="left")
        self.conn_hint_var = tk.StringVar(value="")
        ttk.Label(self.tab_conn, textvariable=self.conn_hint_var,
                  foreground="#b06000", wraplength=1000, justify="left").pack(
                      fill="x", padx=4, pady=(0, 4))

        cols = ("local", "remote", "state", "bytes")
        headers = ("Локальный адрес", "Удалённый адрес", "Состояние", "Байт (захвачено)")
        frame = ttk.Frame(self.tab_conn)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=cols, show="tree headings")
        self.tree.column("#0", width=260, anchor="w", stretch=False)
        self.tree.heading("#0", text="Программа")
        for c, h in zip(cols, headers):
            self.tree.heading(c, text=h)
            self.tree.column(c, width=180 if c in ("local", "remote") else 110,
                             anchor="w", stretch=(c != "bytes"))
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda e: self.start_dump())
        self.tree.bind("<Return>", lambda e: self.start_dump())
        self.tree.bind("<<TreeviewSelect>>", self.update_dump_buttons)
        self.tree.tag_configure("dumping", background="#ffe0b2")
        self.row_conn = {}   # tree item id -> connection dict
        self.row_pid = {}    # tree item id (group) -> pid
        self.row_proc = {}   # tree item id (group) -> process name
        self.expanded_pids = set()

        # ---- tab 2: site health check + reusable server check
        server_bar = ttk.LabelFrame(self.tab_res, text=" Проверить сервер ", padding=5)
        server_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(server_bar, text="IP/домен:").pack(side="left")
        self.server_entry = ttk.Entry(server_bar, width=28)
        self.server_entry.pack(side="left", padx=4)
        self._enable_clipboard(self.server_entry)
        ttk.Label(server_bar, text="Порт:").pack(side="left")
        self.server_port = ttk.Entry(server_bar, width=6)
        self.server_port.insert(0, "443")
        self.server_port.pack(side="left", padx=4)
        self.server_tls = tk.BooleanVar(value=True)
        ttk.Checkbutton(server_bar, text="TLS", variable=self.server_tls).pack(side="left")
        self.server_btn = ttk.Button(server_bar, text="▶ Проверить сервер",
                                     command=self.run_server_check)
        self.server_btn.pack(side="left", padx=4)
        self.server_thread = None
        self.server_stop = threading.Event()
        self.server_report_text = ""
        self.site_report_text = ""

        ttk.Label(self.tab_res, text="Полный адрес сайта или IP:",
                  font=("", 11)).pack(anchor="w")
        row = ttk.Frame(self.tab_res)
        row.pack(fill="x", pady=6)
        self.res_entry = ttk.Entry(row, font=("", 11))
        self.res_entry.pack(side="left", fill="x", expand=True)
        self._enable_clipboard(self.res_entry)
        self.check_btn = ttk.Button(row, text="▶ Проверить", command=self.run_site_check)
        self.check_btn.pack(side="left", padx=(8, 0))
        ttk.Label(self.tab_res, foreground="#666", wraplength=900, justify="left",
                  text=("DNS → пинг → трассировка → TCP → TLS → HTTP → сравнение DNS. "
                        "Поддерживаются путь и параметры URL; проверяются все IPv4-адреса. "
                        "HTTP-время — до первого ответа основной страницы, без загрузки "
                        "картинок и JavaScript.")).pack(anchor="w", pady=4)
        check_actions = ttk.Frame(self.tab_res)
        check_actions.pack(fill="x", pady=(0, 4))
        ttk.Button(check_actions, text="Копировать отчёт",
                   command=lambda: self.copy_diagnostic_report(
                       self._text_of(self.check_text))).pack(side="left")
        ttk.Button(check_actions, text="Сохранить отчёт",
                   command=lambda: self.save_diagnostic_report(
                       self._text_of(self.check_text), "website_server_report.txt")).pack(
                           side="left", padx=6)
        self.check_text = tk.Text(self.tab_res, height=24, wrap="word",
                                  state="disabled", font=("Consolas", 9),
                                  background="#fafafa")
        ctsb = ttk.Scrollbar(self.tab_res, orient="vertical", command=self.check_text.yview)
        self.check_text.configure(yscrollcommand=ctsb.set)
        self.check_text.pack(side="left", fill="both", expand=True)
        ctsb.pack(side="right", fill="y")
        for tag, color in (("ok", "#0a7a2f"), ("warn", "#b06000"), ("bad", "#c02020"),
                           ("head", "#204a87"), ("dim", "#777777")):
            self.check_text.tag_configure(tag, foreground=color)
        self.check_thread = None
        self.check_stop = threading.Event()
        # Ctrl+V anywhere in the window, whatever holds focus
        for seq in ("<Control-v>", "<Control-V>", "<Shift-Insert>", "<Control-Insert>",
                    "<<Paste>>"):
            self.bind_all(seq, self._global_paste, add=True)

        # ---- tab 3: standalone traceroute (WinMTR-style panels)
        trow = ttk.Frame(self.tab_trace)
        trow.pack(fill="x", pady=(0, 6))
        ttk.Label(trow, text="IP или домен:").pack(side="left")
        self.trace_entry = ttk.Entry(trow)
        self.trace_entry.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self._enable_clipboard(self.trace_entry)
        self.trace_entry.bind("<Return>", lambda e: self.trace_start())
        ttk.Button(trow, text="▶ Трассировать", command=self.trace_start).pack(
            side="left", padx=(8, 0))
        self.trace_panels = []    # panel dicts: target, thread, frame, tree, ...

        # scrollable container for trace panels
        self.trace_canvas = tk.Canvas(self.tab_trace, highlightthickness=0)
        tcsb = ttk.Scrollbar(self.tab_trace, orient="vertical",
                             command=self.trace_canvas.yview)
        self.trace_inner = ttk.Frame(self.trace_canvas)
        self.trace_inner.bind(
            "<Configure>",
            lambda e: self.trace_canvas.configure(
                scrollregion=self.trace_canvas.bbox("all")))
        self.trace_canvas.create_window((0, 0), window=self.trace_inner, anchor="nw",
                                        width=self.trace_canvas.winfo_width())
        self.trace_canvas.bind("<Configure>", lambda e: self.trace_canvas.itemconfig(
            self.trace_canvas.find_withtag("all")[0], width=e.width))
        self.trace_canvas.pack(side="left", fill="both", expand=True)
        tcsb.pack(side="right", fill="y")

        def _on_mousewheel(event):
            self.trace_canvas.yview_scroll(int(-event.delta / 120), "units")
        self.trace_canvas.bind("<MouseWheel>", _on_mousewheel)
        self.trace_inner.bind("<MouseWheel>", _on_mousewheel)
        self.tab_trace.bind("<MouseWheel>", _on_mousewheel)

        # ---- tab 4: iperf speed test (server is entered manually each launch)
        sbar = ttk.Frame(self.tab_iperf)
        sbar.pack(fill="x", pady=(0, 4))
        ttk.Label(sbar, text="Сервер iperf3 (IP или домен, порт 5201):").pack(side="left")
        self.iperf_server_var = tk.StringVar(value="")
        self.iperf_server_entry = ttk.Entry(sbar, textvariable=self.iperf_server_var)
        self.iperf_server_entry.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self._enable_clipboard(self.iperf_server_entry)
        self.iperf_server_entry.bind("<Return>", lambda e: self.iperf_run())
        ibar = ttk.Frame(self.tab_iperf)
        ibar.pack(fill="x", pady=(0, 4))
        ttk.Label(ibar, text="Направление:").pack(side="left")
        self.iperf_dir_var = tk.StringVar(value="Двунаправленный (▼▲)")
        self.iperf_dir = ttk.Combobox(
            ibar, state="readonly", width=26, textvariable=self.iperf_dir_var,
            values=["Двунаправленный (▼▲)",
                    "Входящая ▼ (скачивание)",
                    "Исходящая ▲ (отдача)"])
        self.iperf_dir.pack(side="left", padx=(4, 8))
        self.iperf_run_btn = ttk.Button(ibar, text="▶ Запустить тест",
                                        command=self.iperf_run)
        self.iperf_run_btn.pack(side="left")
        self.iperf_stop_btn = ttk.Button(ibar, text="■ Остановить",
                                         command=self.iperf_stop, state="disabled")
        self.iperf_stop_btn.pack(side="left")
        self.iperf_clear_btn = ttk.Button(ibar, text="Очистить",
                                          command=self.iperf_clear)
        self.iperf_clear_btn.pack(side="right")
        self.iperf_save_btn = ttk.Button(ibar, text="Сохранить",
                                         command=self.iperf_save)
        self.iperf_save_btn.pack(side="right", padx=(0, 6))
        # manual duration / stream count
        pbar = ttk.Frame(self.tab_iperf)
        pbar.pack(fill="x", pady=(0, 4))
        self.iperf_status = tk.StringVar(value="")
        self.iperf_t_var = tk.StringVar(value="300")
        self.iperf_p_var = tk.StringVar(value="60")
        vcmd = (self.register(lambda new: new == "" or new.isdigit()), "%P")
        ttk.Label(pbar, text="Длительность (сек):").pack(side="left")
        ttk.Entry(pbar, textvariable=self.iperf_t_var, width=6,
                  validate="key", validatecommand=vcmd).pack(side="left", padx=(4, 12))
        ttk.Label(pbar, text="Потоков:").pack(side="left")
        ttk.Entry(pbar, textvariable=self.iperf_p_var, width=6,
                  validate="key", validatecommand=vcmd).pack(side="left", padx=(4, 12))
        self.iperf_status_label = ttk.Label(pbar, textvariable=self.iperf_status,
                                           foreground="#0a7a2f")
        self.iperf_status_label.pack(side="left", padx=10)
        ttk.Label(self.tab_iperf, foreground="#666", wraplength=700, justify="left",
                  text=("«Двунаправленный» = два теста ПО ОЧЕРЕДИ (сначала ▼ "
                        "входящая, затем ▲ исходящая), чтобы направления не делили "
                        "канал и не занижали друг друга. Можно выбрать точечно "
                        "входящую или исходящую. Длительность = ВРЕМЯ ПЕРЕДАЧИ "
                        "одного теста (при двунаправленном ×2) + подключение и "
                        "завершение. Промежуточный отчёт — каждые 60 секунд. Потоки и "
                        "длительность настраиваются (по умолчанию 300 сек / 60 "
                        "потоков). iperf3 версии 3.22 скачается сам. Адрес сервера "
                        "нужно вводить при каждом запуске; он нигде не сохраняется.")).pack(
            anchor="w", pady=4)
        self.iperf_text = tk.Text(self.tab_iperf, height=22, wrap="word",
                                  state="disabled", font=("Consolas", 9),
                                  background="#fafafa")
        isb = ttk.Scrollbar(self.tab_iperf, orient="vertical",
                            command=self.iperf_text.yview)
        self.iperf_text.configure(yscrollcommand=isb.set)
        self.iperf_text.pack(side="left", fill="both", expand=True)
        isb.pack(side="right", fill="y")
        self.iperf_proc = None
        self.iperf_thread = None
        self.iperf_stop_flag = False
        self.iperf_running = False
        self.iperf_timer = None
        self.iperf_started_at = 0.0
        self.iperf_total_secs = 0
        self.iperf_phase_text = ""

        # ---- tab 5: DNS checker (who answers what, spoofing detector)
        dbar = ttk.Frame(self.tab_dns)
        dbar.pack(fill="x", pady=(0, 4))
        ttk.Label(dbar, text="Домен:").pack(side="left")
        self.dns_entry = ttk.Entry(dbar)
        self.dns_entry.pack(side="left", fill="x", expand=True, padx=(6, 8))
        self._enable_clipboard(self.dns_entry)
        self.dns_entry.bind("<Return>", lambda e: self.dns_check())
        self.dns_btn = ttk.Button(dbar, text="▶ Проверить", command=self.dns_check)
        self.dns_btn.pack(side="left")
        # add custom DNS server
        ttk.Label(dbar, text="   Свой DNS:").pack(side="left")
        self.dns_custom_entry = ttk.Entry(dbar, width=16)
        self.dns_custom_entry.pack(side="left", padx=(4, 2))
        ttk.Button(dbar, text="+ Добавить",
                   command=self.dns_add_custom).pack(side="left")
        self.dns_hint = tk.StringVar(
            value="Опрос ~20 серверов параллельно. Разные ответы подсвечены; "
                  "для CDN это может быть нормой.")
        ttk.Label(self.tab_dns, textvariable=self.dns_hint,
                  foreground="#666", wraplength=900, justify="left").pack(
                      anchor="w", pady=2)
        dns_actions = ttk.Frame(self.tab_dns)
        dns_actions.pack(fill="x", pady=(0, 4))
        ttk.Button(dns_actions, text="Копировать отчёт",
                   command=lambda: self.copy_diagnostic_report(
                       self.dns_report_text)).pack(side="left")
        ttk.Button(dns_actions, text="Сохранить отчёт",
                   command=lambda: self.save_diagnostic_report(
                       self.dns_report_text, "dns_report.txt")).pack(
                           side="left", padx=6)
        dframe = ttk.Frame(self.tab_dns)
        dframe.pack(fill="both", expand=True)
        dcols = ("server", "answers", "ms", "note")
        dheads = ("DNS-сервер", "Ответил адресами", "Время, мс", "Заметка")
        self.dns_tree = ttk.Treeview(dframe, columns=dcols, show="headings")
        for c, h in zip(dcols, dheads):
            self.dns_tree.heading(c, text=h)
            self.dns_tree.column(c, width=170 if c == "server" else
                                 (330 if c == "answers" else 80),
                                 anchor="w", stretch=(c == "answers"))
        self.dns_tree.column("note", width=280, stretch=True)
        dsb = ttk.Scrollbar(dframe, orient="vertical", command=self.dns_tree.yview)
        self.dns_tree.configure(yscrollcommand=dsb.set)
        self.dns_tree.pack(side="left", fill="both", expand=True)
        dsb.pack(side="right", fill="y")
        self.dns_tree.tag_configure("diff", background="#ffe0b2")
        self.dns_tree.tag_configure("fail", background="#ffcdd2")
        self.dns_thread = None
        self.dns_stop = threading.Event()
        self.dns_report_text = ""

        # ---- tab 6: subscriber environment + fixes + escalation archive
        ebar = ttk.Frame(self.tab_env)
        ebar.pack(fill="x", pady=(0, 4))
        ttk.Button(ebar, text="▶ Проверить среду ПК",
                   command=self.env_scan).pack(side="left")
        ttk.Label(ebar, foreground="#666",
                  text=("VPN, прокси, обходы DPI, системный прокси, ручной DNS, "
                        "hosts, туннельные адаптеры")).pack(side="left", padx=10)

        # Fixed action areas must be packed before the expanding report. Keeping
        # them below it prevents the report's requested width from pushing the
        # action buttons beyond the right edge of a small window.
        fix = ttk.LabelFrame(self.tab_env, text=" Действия (исправления) ", padding=6)
        archive_button = ttk.Button(self.tab_env, text="📦 Собрать архив для админов",
                                    command=self.collect_escalation)
        archive_button.pack(side="bottom", anchor="w", pady=(0, 4))
        fix.pack(side="bottom", fill="x", pady=6)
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
        self.env_thread = None

        self.btn_frame = bottom
        capture_buttons = ttk.Frame(bottom)
        capture_buttons.pack(fill="x")
        self.dump_btn = ttk.Button(capture_buttons, text="▶ Дамп выбранного соединения",
                                   command=self.start_dump, state="disabled")
        self.dump_btn.pack(side="left")
        self.proc_btn = ttk.Button(capture_buttons, text="▶ Дамп всего процесса",
                                   command=self.start_dump, state="disabled")
        self.proc_btn.pack(side="left", padx=6)
        self.stop_btn = ttk.Button(capture_buttons, text="■ Остановить дамп",
                                   command=self.stop_dump, state="disabled")
        self.stop_btn.pack(side="left", padx=6)
        ttk.Label(capture_buttons, text="Двойной клик: дамп соединения или всей программы (.pcap в папке dumps)").pack(side="left")
        self.dump_status = tk.StringVar(value="")
        self.dump_status_label = ttk.Label(bottom, textvariable=self.dump_status,
                                           justify="left", anchor="w")
        self.dump_status_label.pack(fill="x", anchor="w", pady=(3, 0))
        self.dump_status_label.bind("<Configure>", lambda e: self.dump_status_label.configure(
            wraplength=max(200, e.width)))

        # live packet view (hidden until a dump is running)
        self.pkt_frame = ttk.Frame(self, padding=(6, 0))
        pcols = ("no", "time", "src", "dst", "site", "flags", "len", "payload")
        pheads = ("№", "Время", "Источник", "Назначение", "Сайт", "Флаги", "Байт", "Данных")
        self.ptree = ttk.Treeview(self.pkt_frame, columns=pcols, show="headings", height=12)
        for c, h in zip(pcols, pheads):
            self.ptree.heading(c, text=h)
            self.ptree.column(c, width=110 if c in ("no", "time", "flags", "len", "payload")
                              else (200 if c in ("src", "dst") else 180), anchor="w")
        pvsb = ttk.Scrollbar(self.pkt_frame, orient="vertical", command=self.ptree.yview)
        self.ptree.configure(yscrollcommand=pvsb.set)
        self.ptree.pack(side="left", fill="both", expand=True)
        pvsb.pack(side="right", fill="y")
        self.pkt_buffer = []      # rows waiting to be shown (from capture thread)
        self.pkt_no = 0
        self.pkt_view_dropped = 0
        self.pkt_flush_job = None
        # domain knowledge gathered from traffic:
        # sni: (src,sport,dst,dport) -> site ; dns: ip -> site ; ptr: ip -> site
        self.sni_map = {}
        self.dns_map = {}
        self.ptr_map = {}
        self.ptr_pending = set()
        self.name_lock = threading.Lock()

    def learn_names(self, raw, info):
        """Remember TLS SNI / DNS answers seen in a packet (cheap, best-effort)."""
        try:
            if info is None or len(raw) < 54:
                return
            et = struct.unpack(">H", raw[12:14])[0]
            if et == 0x0800:
                ihl = (raw[14] & 0x0F) * 4
                proto = raw[14 + 9]
                l4 = 14 + ihl
            else:
                return                     # IPv6 handled rarely; skip for names
            src_ip = socket.inet_ntoa(raw[14+12:14+16])
            dst_ip = socket.inet_ntoa(raw[14+16:14+20])
            if proto == 6:                 # TCP
                tcp = raw[l4:]
                sport, dport = struct.unpack(">HH", tcp[:4])
                doff = (tcp[12] >> 4) * 4
                payload = tcp[doff:]
                if payload and payload[0] == 0x16:   # TLS handshake record
                    for s in parse_sni(payload):
                        with self.name_lock:
                            if len(self.sni_map) > 5000:
                                self.sni_map.clear()
                            self.sni_map[(src_ip, str(sport), dst_ip, str(dport))] = s
                elif sport == 53 and payload:
                    _, answers = parse_dns(payload)
                    with self.name_lock:
                        if len(self.dns_map) > 5000:
                            self.dns_map.clear()
                        for ip, name in answers:
                            self.dns_map[ip] = name
            elif proto == 17:              # UDP
                udp = raw[l4:]
                sport, dport = struct.unpack(">HH", udp[:4])
                payload = udp[8:]
                if sport == 53 and payload:
                    _, answers = parse_dns(payload)
                    with self.name_lock:
                        if len(self.dns_map) > 5000:
                            self.dns_map.clear()
                        for ip, name in answers:
                            self.dns_map[ip] = name
        except Exception:
            pass

    def site_of(self, info):
        """Best-effort site name for a packet row."""
        try:
            src_ip, sport = info["src"].rsplit(":", 1)
            dst_ip, dport = info["dst"].rsplit(":", 1)
            with self.name_lock:
                hit = self.sni_map.get((src_ip, sport, dst_ip, dport))
                if not hit:
                    hit = self.dns_map.get(dst_ip) or self.dns_map.get(src_ip)
                if not hit:
                    hit = self.ptr_map.get(dst_ip) or self.ptr_map.get(src_ip)
                # queue a reverse-DNS lookup once per unknown remote IP
                for ip in (dst_ip, src_ip):
                    if (not hit and ip not in self.ptr_map
                            and ip not in self.ptr_pending
                            and not ip.startswith(("127.", "192.168.", "172.16.", "10."))):
                        self.ptr_pending.add(ip)
                        threading.Thread(target=self._ptr_lookup, daemon=True,
                                         args=(ip,)).start()
                return hit or ""
        except Exception:
            return ""

    def _ptr_lookup(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
            with self.name_lock:
                self.ptr_map[ip] = name
        except Exception:
            with self.name_lock:
                self.ptr_map[ip] = ""

    def refresh_table_now(self):
        # immediate rebuild outside the periodic timer
        if not self.capture:
            self.rebuild_tree()

    # ---------- clipboard for entry fields

    def _get_clipboard_text(self):
        """Clipboard text via WinAPI first (browsers put text/html into the
        clipboard, which Tk sometimes returns instead of plain text), then Tk."""
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        CF_UNICODETEXT = 13
        if u32.OpenClipboard(None):
            try:
                if u32.IsClipboardFormatAvailable(CF_UNICODETEXT):
                    h = u32.GetClipboardData(CF_UNICODETEXT)
                    if h:
                        ptr = k32.GlobalLock(h)
                        if ptr:
                            try:
                                return ctypes.wstring_at(ptr)
                            finally:
                                k32.GlobalUnlock(h)
            finally:
                u32.CloseClipboard()
        try:
            return self.clipboard_get()
        except Exception:
            return None

    def _paste_into(self, entry):
        text = self._get_clipboard_text()
        if not text:
            return
        try:
            entry.delete("sel.first", "sel.last")
        except Exception:
            pass
        entry.insert("insert", text)

    def _global_paste(self, event):
        """Ctrl+V anywhere in the app: paste into the focused entry."""
        w = getattr(event, "widget", None)
        if w is None or w.winfo_class() != "TEntry":
            w = self.focus_get()
        if w is not None and w.winfo_class() == "TEntry":
            self._paste_into(w)
        return "break"

    def _enable_clipboard(self, entry):
        """Explicit Ctrl+V/C/A/X + Shift+Insert + right-click menu."""
        paste = lambda _e=None: (self._paste_into(entry), "break")[1]
        copy_sel = lambda _e=None: (entry.clipboard_clear(),
                                    entry.clipboard_append(entry.get("sel.first", "sel.last"))
                                    if entry.selection_present() else None, "break")[2]
        cut_sel = lambda _e=None: (entry.clipboard_clear(),
                                   entry.clipboard_append(entry.get("sel.first", "sel.last"))
                                   if entry.selection_present() else None,
                                   entry.delete("sel.first", "sel.last")
                                   if entry.selection_present() else None, "break")[3]
        select_all = lambda _e=None: (entry.select_range(0, "end"),
                                      entry.icursor("end"), "break")[2]

        menu = tk.Menu(entry, tearoff=0)
        menu.add_command(label="Вставить", command=paste)
        menu.add_command(label="Копировать", command=copy_sel)
        menu.add_command(label="Вырезать", command=cut_sel)
        menu.add_command(label="Выделить всё", command=select_all)

        def popup(e):
            try:
                menu.tk_popup(e.x_root, e.y_root)
            finally:
                menu.grab_release()
            return "break"

        for seq in ("<Control-v>", "<Control-V>", "<Control-Insert>", "<Shift-Insert>",
                    "<<Paste>>"):
            entry.bind(seq, paste)
        for seq in ("<Control-c>", "<Control-C>", "<Control-Insert>", "<<Copy>>"):
            entry.bind(seq, copy_sel)
        for seq in ("<Control-x>", "<Control-X>", "<<Cut>>"):
            entry.bind(seq, cut_sel)
        for seq in ("<Control-a>", "<Control-A>", "<<SelectAll>>"):
            entry.bind(seq, select_all)
        entry.bind("<Button-3>", popup)

    # ---------- npcap

    def check_npcap(self):
        if load_wpcap():
            self.status_var.set("Npcap: OK" + ("" if is_admin() else "  (без прав администратора захват недоступен)"))
            if not is_admin():
                self.admin_btn.pack(side="right", padx=6)
            threading.Thread(target=lambda: list_devices(), daemon=True).start()  # warm-up
            self.start_counter_capture()
        else:
            self.status_var.set("Npcap не найден — предлагаю установить")
            if messagebox.askyesno(APP_TITLE,
                "Npcap не установлен. Без него захват трафика невозможен.\n"
                "Скачать и установить Npcap сейчас? (потребуются права администратора)"):
                threading.Thread(target=self.install_npcap_worker, daemon=True).start()
            else:
                self.status_var.set("Работает без захвата: только список соединений")

    def install_npcap_worker(self):
        self.set_status_threadsafe("Установка Npcap ...")
        try:
            ok = install_npcap(lambda msg: self.set_status_threadsafe(msg))
            if ok and load_wpcap():
                self.set_status_threadsafe("Npcap установлен ✓")
                if not is_admin():
                    relaunch_as_admin()
                    self.after(500, self.destroy)
                    return
                self.after(0, self.start_counter_capture)
            else:
                self.set_status_threadsafe("Установка Npcap не завершилась. Перезапустите программу.")
        except Exception as e:
            self.set_status_threadsafe(f"Ошибка установки: {e}")

    def set_status_threadsafe(self, msg):
        self.after(0, lambda: self.status_var.set(msg))

    def run_npcap_self_test(self):
        if not is_admin():
            messagebox.showinfo(APP_TITLE,
                "Проверка Npcap открывает адаптер и требует прав администратора.\n"
                "Настройки системы она не меняет.")
            return
        self.npcap_test_btn["state"] = "disabled"
        self.status_var.set("Проверка Npcap: список, фильтр и чтение (до 1 с)...")

        def work():
            try:
                result = npcap.self_test()
            except Exception as e:
                result = {"ok": False, "device": None,
                          "lines": [f"ОШИБКА запуска проверки: {type(e).__name__}: {e}"]}
            self.after(0, lambda: self._npcap_self_test_done(result))
        threading.Thread(target=work, daemon=True).start()

    def _npcap_self_test_done(self, result):
        self.npcap_test_btn["state"] = "normal"
        self.status_var.set("Npcap: проверка пройдена" if result["ok"]
                            else "Npcap: проверка НЕ пройдена")
        win = tk.Toplevel(self)
        win.title("Проверка Npcap — настройки не изменялись")
        win.geometry("850x500")
        frame = ttk.Frame(win, padding=8)
        frame.pack(fill="both", expand=True)
        text = tk.Text(frame, wrap="word", font=("Consolas", 10), background="#fafafa")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        header = ("Проверка Npcap: только чтение.\n"
                  "Открыт один адаптер, применён тестовый фильтр, выполнено одно чтение.\n"
                  "Сетевые настройки и фильтры других захватов не менялись.\n\n")
        text.insert("1.0", header + "\n".join(result["lines"]))
        text.configure(state="disabled")
        self._npcap_report_text = text

    def relaunch_admin(self):
        relaunch_as_admin()
        self.destroy()

    # ---------- background byte counters

    def start_counter_capture(self):
        if self.count_capture or not is_admin():
            return
        t = CaptureThread("tcp or udp", "", on_packet=self._count_packet,
                          write_dump=False, remote_ip=None, all_devices=True,
                          on_error=self._counter_capture_error,
                          on_warning=self._counter_capture_warning)
        self.count_capture = t
        t.start()

    def _counter_capture_error(self, msg):
        self.set_status_threadsafe(f"Npcap: фоновый захват остановлен — {msg}")

    def _counter_capture_warning(self, msg):
        self.set_status_threadsafe(f"Npcap: предупреждение фонового захвата — {msg}")

    def _check_counter_capture(self):
        t = self.count_capture
        if t and not t.is_alive() and t.state != "created":
            if t.error:
                self.status_var.set(f"Npcap: фоновый захват остановлен — {t.error}")
            self.count_capture = None

    def _count_packet(self, raw, ts_sec=0, ts_usec=0):
        info = parse_packet(raw)
        if not info:
            return
        self.learn_names(raw, info)
        total = info["len"]
        with self.counter_lock:
            for k in ((info["src"], info["dst"]), (info["dst"], info["src"])):
                self.counters[k] = self.counters.get(k, 0) + total

    # ---------- table

    PRIVATE_PREFIXES = ("127.", "10.", "192.168.", "169.254.", "0.0.0.0",
                        "224.", "239.", "255.", "[::1]", "[fe80:", "[fd", "[::")

    def is_internet_conn(self, c):
        raddr, rport = c["remote"].rsplit(":", 1)
        if c["state"] in ("LISTENING", "CLOSED", "TIME_WAIT") or raddr in ("0.0.0.0", "*", ""):
            return False
        if raddr.startswith(self.PRIVATE_PREFIXES):
            return False
        if raddr.startswith("172."):
            second = int(raddr.split(".")[1]) if raddr.split(".")[1].isdigit() else 0
            if 16 <= second <= 31:
                return False
        return True

    def local_relay_hint(self, conns):
        """Name processes hidden by the internet filter because they use loopback."""
        if not self.internet_only.get():
            return ""
        local = {}
        for c in conns:
            remote = c["remote"].rsplit(":", 1)[0]
            if (c["state"] == "ESTABLISHED" and remote.startswith(("127.", "[::1]"))
                    and not self.is_internet_conn(c)):
                local.setdefault((c["pid"], c["process"]), []).append(c["remote"])
        visible_pids = {c["pid"] for c in conns if self.is_internet_conn(c)}
        hints = []
        for (pid, proc), remotes in sorted(local.items(), key=lambda x: x[0][1]):
            if pid in visible_pids:
                continue
            common = max(set(remotes), key=remotes.count)
            hints.append(f"{proc} → {common}")
        if not hints:
            return ""
        return ("Скрыты программы с локальными соединениями: " + "; ".join(hints) +
                ". Возможен локальный прокси/VPN: реальный сервер за ним не виден. "
                "Снимите фильтр выше; также проверьте вкладку «Среда ПК».")

    def rebuild_tree(self):
        refresh_process_names()
        conns = get_tcp_connections()
        self.conn_hint_var.set(self.local_relay_hint(conns))
        if self.internet_only.get():
            conns = [c for c in conns if self.is_internet_conn(c)]
        sel = self.tree.selection()
        sel_conn = self.tree.set(sel[0], "remote") if sel and sel[0] in self.row_conn else None
        sel_pid = self.row_pid.get(sel[0]) if sel and sel[0] in self.row_pid else None
        # remember expanded groups
        expanded = set()
        for iid in self.tree.get_children():
            if self.tree.item(iid, "open") and iid in self.expanded_pids:
                expanded.add(self.expanded_pids[iid])
        self.tree.delete(*self.tree.get_children())
        self.row_conn.clear()
        self.row_pid.clear()
        self.row_proc.clear()
        self.expanded_pids = {}
        groups = {}
        for c in conns:
            groups.setdefault((c["pid"], c["process"]), []).append(c)
        for (pid, proc), lst in sorted(groups.items(),
                                       key=lambda kv: (-sum(1 for x in kv[1] if x["state"] == "ESTABLISHED"), kv[0][1])):
            est = sum(1 for x in lst if x["state"] == "ESTABLISHED")
            total = sum(self.counters.get((x["local"], x["remote"]), 0) for x in lst)
            pid_iid = self.tree.insert("", "end", open=(pid in expanded),
                text=f"{proc}  ({len(lst)} соед., {est} актив.)",
                values=("", "", "", f"{total:,}".replace(",", " ") if total else ""))
            self.expanded_pids[pid_iid] = pid
            self.row_pid[pid_iid] = pid
            self.row_proc[pid_iid] = proc
            for x in sorted(lst, key=lambda c: (c["state"] != "ESTABLISHED", c["remote"])):
                b = self.counters.get((x["local"], x["remote"]), 0)
                tags = ("dumping",) if self.dump_target and \
                    (x["local"], x["remote"]) == self.dump_target else ()
                iid = self.tree.insert(pid_iid, "end", values=(
                    x["local"], x["remote"], x["state"],
                    f"{b:,}".replace(",", " ") if b else "—"), tags=tags)
                self.row_conn[iid] = x
                if sel_conn and x["remote"] == sel_conn:
                    self.tree.selection_set(iid)
            if sel_pid is not None and pid == sel_pid:
                self.tree.selection_set(pid_iid)
        self.update_dump_buttons()

    def refresh_table(self):
        try:
            self._check_counter_capture()
            if not self.capture:
                self.rebuild_tree()
        except Exception as e:
            self.status_var.set(f"Ошибка обновления списка соединений: {e}")
        finally:
            self.after(2000, self.refresh_table)

    def update_dump_buttons(self, *_):
        if self.capture:
            return
        sel = self.tree.selection()
        is_conn = bool(sel and sel[0] in self.row_conn)
        is_group = bool(sel and sel[0] in self.row_pid)
        self.dump_btn["state"] = "normal" if is_conn else "disabled"
        self.proc_btn["state"] = "normal" if is_group else "disabled"

    # ---------- dump

    def analyze_dump_file(self):
        path = filedialog.askopenfilename(
            parent=self, title="Разобрать дамп", initialdir=DUMPS_DIR,
            filetypes=[("Дампы PCAP", "*.pcap"), ("Все файлы", "*.*")])
        if not path:
            return
        self.analyze_btn["state"] = "disabled"
        self.dump_status.set("Анализирую дамп...")

        def work():
            try:
                analysis = analyze_pcap(path)
                text = format_dump_report(path, analysis)
            except Exception as e:
                self.after(0, lambda e=e: messagebox.showerror(
                    APP_TITLE, f"Не удалось разобрать дамп: {e}"))
            else:
                self.after(0, lambda: self._show_dump_report(path, text, analysis))
            finally:
                self.after(0, lambda: (
                    self.analyze_btn.configure(state="normal"),
                    self.dump_status.set("")))
        threading.Thread(target=work, daemon=True).start()

    def _show_dump_report(self, path, text=None, analysis=None):
        win = tk.Toplevel(self)
        win.title("Разбор дампа — " + os.path.basename(path))
        win.geometry("1000x600")
        frame = ttk.Frame(win, padding=8)
        frame.pack(fill="both", expand=True)

        query_var = tk.StringVar()
        controls = ttk.Frame(frame)
        controls.pack(fill="x", pady=(0, 8))
        if analysis is not None:
            ttk.Label(controls, text="Сайт/IP:").pack(side="left", padx=(0, 6))
            query_entry = ttk.Entry(controls, textvariable=query_var)
            query_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        body = ttk.Frame(frame)
        body.pack(fill="both", expand=True)
        report_text = tk.Text(body, wrap="word", font=("Consolas", 10),
                              background="#fafafa")
        scroll = ttk.Scrollbar(body, orient="vertical", command=report_text.yview)
        report_text.configure(yscrollcommand=scroll.set)
        report_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        def refresh(show_all=False):
            new_text = format_dump_report(path, analysis, show_all=show_all,
                                          query=query_var.get())
            report_text.configure(state="normal")
            report_text.delete("1.0", "end")
            report_text.insert("1.0", new_text)
            report_text.configure(state="disabled")
            report_text.yview_moveto(0)

        def show_all():
            query_var.set("")
            refresh(show_all=True)

        def current_text():
            return report_text.get("1.0", "end-1c")

        def copy_report():
            win.clipboard_clear()
            win.clipboard_append(current_text())

        def save_report():
            target = filedialog.asksaveasfilename(
                parent=win, title="Сохранить отчёт",
                initialdir=os.path.dirname(path) or DUMPS_DIR,
                initialfile=os.path.splitext(os.path.basename(path))[0] + "_report.txt",
                defaultextension=".txt",
                filetypes=[("Текстовый отчёт", "*.txt"), ("Все файлы", "*.*")])
            if not target:
                return
            try:
                with open(target, "w", encoding="utf-8-sig", newline="\n") as f:
                    f.write(current_text() + "\n")
            except OSError as e:
                messagebox.showerror(APP_TITLE, f"Не удалось сохранить отчёт: {e}",
                                     parent=win)
            else:
                messagebox.showinfo(APP_TITLE, "Отчёт сохранён.", parent=win)

        if analysis is not None:
            filter_btn = ttk.Button(controls, text="Фильтр", command=refresh)
            filter_btn.pack(side="left", padx=(0, 6))
            show_all_btn = ttk.Button(controls, text="Показать все", command=show_all)
            show_all_btn.pack(side="left")
            query_entry.bind("<Return>", lambda _event: refresh())
            self._report_query = query_var
            self._report_filter_btn = filter_btn
            self._report_show_all_btn = show_all_btn
            self._refresh_dump_report = refresh
            self._show_all_dump_report = show_all

        copy_btn = ttk.Button(controls, text="Копировать", command=copy_report)
        copy_btn.pack(side="right", padx=(6, 0))
        save_btn = ttk.Button(controls, text="Сохранить", command=save_report)
        save_btn.pack(side="right", padx=(6, 0))
        self._report_copy_btn = copy_btn
        self._report_save_btn = save_btn
        self._copy_dump_report = copy_report
        self._save_dump_report = save_report

        report_text.insert("1.0", text if text is not None else format_dump_report(path, analysis))
        report_text.configure(state="disabled")
        self._report_text = report_text  # keeps headless tests simple

    def start_dump(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_TITLE, "Выберите соединение или программу в списке.")
            return
        if sel[0] in self.row_pid:
            return self.start_process_dump(sel[0])
        conn = self.row_conn.get(sel[0])
        if not conn:
            messagebox.showinfo(APP_TITLE, "Выберите соединение в списке (строку с адресами).")
            return
        local, remote = conn["local"], conn["remote"]
        if not npcap.WPCAP:
            messagebox.showerror(APP_TITLE, "Npcap не установлен — дамп невозможен.")
            return
        if not is_admin():
            messagebox.showerror(APP_TITLE, "Захват требует прав администратора.\n"
                                 "Нажмите «Перезапустить от администратора».")
            return
        raddr, rport = remote.rsplit(":", 1)
        laddr, lport = local.rsplit(":", 1)
        bpf = f"host {raddr} and host {laddr} and port {rport} and port {lport}"
        os.makedirs(DUMPS_DIR, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        safe = f"{conn['process']}-{raddr.replace(':', '_')}_{rport}"
        path = os.path.join(DUMPS_DIR, f"dump_{safe}_{ts}.pcap")
        self.begin_capture(CaptureThread(bpf, path, remote_ip=raddr,
                                         on_packet=self.on_dump_packet),
                           (local, remote),
                           f"Дамп идёт: {conn['process']} {local} ⇄ {remote}")

    def start_process_dump(self, group_iid):
        """Dump all current (and newly opened) connections of a process."""
        pid = self.row_pid[group_iid]
        proc = self.row_proc[group_iid]
        if not npcap.WPCAP:
            messagebox.showerror(APP_TITLE, "Npcap не установлен — дамп невозможен.")
            return
        if not is_admin():
            messagebox.showerror(APP_TITLE, "Захват требует прав администратора.\n"
                                 "Нажмите «Перезапустить от администратора».")
            return
        bpf = build_process_bpf(pid)
        if not bpf:
            messagebox.showinfo(APP_TITLE,
                f"У процесса {proc} сейчас нет активных интернет-соединений.\n"
                "Откройте в игре/программе сетевую активность и попробуйте снова.")
            return
        os.makedirs(DUMPS_DIR, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in proc)
        path = os.path.join(DUMPS_DIR, f"dump_{safe}_{ts}.pcap")
        self.begin_capture(CaptureThread(bpf, path, remote_ip=None,
                                         on_packet=self.on_dump_packet,
                                         track_pid=pid),
                           None, f"Дамп идёт: {proc} (все соединения процесса)")

    # ---------- site health check and server check

    def run_server_check(self):
        if self.server_thread and self.server_thread.is_alive():
            self.server_stop.set()
            self.server_btn["state"] = "disabled"
            return
        target = self.server_entry.get().strip()
        try:
            port = int(self.server_port.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showinfo(APP_TITLE, "Введите порт от 1 до 65535.")
            return
        if not target:
            messagebox.showinfo(APP_TITLE, "Введите IP или домен сервера.")
            return
        self.server_stop = threading.Event()
        self.server_btn["text"] = "■ Остановить"
        self.check_line(f"\n=== Проверка сервера {target}:{port} ===", "head")
        use_tls = self.server_tls.get()

        def work():
            try:
                result = check_server(target, port, use_tls=use_tls,
                                      stop_event=self.server_stop)
                text = format_server_report(result)
            except Exception as e:
                text = f"Ошибка проверки: {e}"
            self.after(0, lambda: self._server_check_done(text))
        self.server_thread = threading.Thread(target=work, daemon=True)
        self.server_thread.start()

    def _server_check_done(self, text):
        self.server_report_text = text.strip()
        for line in text.splitlines():
            mark = ("bad" if line.startswith("❌") else
                    "warn" if line.startswith("⚠") else
                    "ok" if line.startswith("✅") else "")
            self.check_line(line, mark)
        self.server_btn["text"] = "▶ Проверить сервер"
        self.server_btn["state"] = "normal"

    def run_site_check(self):
        if self.check_thread and self.check_thread.is_alive():
            self.check_stop.set()
            self.check_btn["text"] = "▶ Проверить"
            return
        target = self.res_entry.get().strip()
        try:
            parse_site_target(target)
        except ValueError as e:
            messagebox.showinfo(APP_TITLE, str(e))
            return
        self.check_text.configure(state="normal")
        self.check_text.delete("1.0", "end")
        self.check_text.configure(state="disabled")
        self.check_stop.clear()
        self.check_btn["text"] = "■ Остановить"
        self.check_thread = threading.Thread(target=self._check_worker,
                                             daemon=True, args=(target,))
        self.check_thread.start()

    def check_line(self, text, mark=""):
        def put():
            self.check_text.configure(state="normal")
            tag = mark if mark in ("ok", "warn", "bad", "head", "dim") else None
            if tag:
                self.check_text.insert("end", text + "\n", tag)
            else:
                self.check_text.insert("end", text + "\n")
            self.check_text.see("end")
            self.check_text.configure(state="disabled")
        try:
            self.after(0, put)
        except Exception:
            pass

    def _is_ip(self, s):
        try:
            socket.inet_aton(s)
            return True
        except OSError:
            return False

    def _check_worker(self, target):
        lines = []

        def say(text, mark=""):
            lines.append(text)
            self.check_line(text, mark)

        try:
            check_site(target, say, self.check_stop)
        except CheckStopped:
            say("Остановлено.", "head")
        except (OSError, ValueError) as e:
            say(f"Ошибка проверки: {e}", "bad")
        except Exception as e:
            say(f"Неожиданная ошибка проверки: {e}", "bad")
        finally:
            self.site_report_text = "\n".join(lines).strip()
            self._check_done()

    def _check_done(self):
        def done():
            self.check_btn["text"] = "▶ Проверить"
        try:
            self.after(0, done)
        except Exception:
            pass

    def _dns_query(self, name, server, timeout=3):
        """Compatibility hook: A-records from one server, or None on failure."""
        result = query_a(name, server, timeout=timeout)
        return result.answers or None

    # ---------- DNS checker

    BUILTIN_DNS = [
        ("Google", "8.8.8.8"), ("Google 2", "8.8.4.4"),
        ("Cloudflare", "1.1.1.1"), ("Cloudflare 2", "1.0.0.1"),
        ("Quad9", "9.9.9.9"), ("AdGuard", "94.140.14.14"),
        ("AdGuard 2", "94.140.15.15"), ("OpenDNS", "208.67.222.222"),
        ("OpenDNS 2", "208.67.220.220"), ("Яндекс", "77.88.8.8"),
        ("Яндекс 2", "77.88.8.1"), ("DNS.Watch", "84.200.69.80"),
        ("DNS.Watch 2", "84.200.70.40"), ("Level3", "4.2.2.1"),
        ("Level3 2", "4.2.2.2"), ("CleanBrowsing", "185.228.168.9"),
        ("Mullvad", "194.242.2.2"), ("ControlD", "76.76.2.0"),
        ("NextDNS", "45.90.28.0"), ("Comss.one", "83.220.169.155"),
    ]

    def _dns_custom_list(self):
        """User-added DNS servers, stored in HKCU (no files)."""
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\TcpShark")
            val, _ = winreg.QueryValueEx(key, "CustomDNS")
            winreg.CloseKey(key)
            return [s.strip() for s in val.split(",") if s.strip()]
        except Exception:
            return []

    def _dns_custom_save(self, servers):
        try:
            import winreg
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\TcpShark")
            winreg.SetValueEx(key, "CustomDNS", 0, winreg.REG_SZ, ",".join(servers))
            winreg.CloseKey(key)
        except Exception:
            pass

    def dns_add_custom(self):
        """Add the typed IP as a custom DNS server for future checks."""
        ip = self.dns_custom_entry.get().strip()
        if not ip:
            return
        try:
            socket.inet_aton(ip)
        except OSError:
            messagebox.showinfo(APP_TITLE, f"«{ip}» не похож на IP-адрес DNS-сервера.")
            return
        cur = self._dns_custom_list()
        if ip not in cur:
            cur.append(ip)
            self._dns_custom_save(cur)
        self.dns_custom_entry.delete(0, "end")
        self.dns_hint.set(f"Свои серверы ({len(cur)}): {', '.join(cur)}   "
                          "(добавлены, будут опрашиваться вместе с остальными)")

    def dns_check(self):
        if self.dns_thread and self.dns_thread.is_alive():
            self.dns_stop.set()
            self.dns_btn["state"] = "disabled"
            self.dns_hint.set("Останавливаю DNS-проверку ...")
            return
        target = self.dns_entry.get().strip()
        for p in ("https://", "http://"):
            if target.lower().startswith(p):
                target = target[len(p):]
        target = target.split("/")[0].split("?")[0].strip().rstrip(".")
        if ":" in target:
            target = target.split(":")[0]
        if not target:
            messagebox.showinfo(APP_TITLE, "Введите домен, например gog.com")
            return
        self.dns_stop.clear()
        self.dns_report_text = ""
        self.dns_tree.delete(*self.dns_tree.get_children())
        self.dns_btn["text"] = "■ Остановить"
        self.dns_thread = threading.Thread(target=self._dns_worker,
                                           daemon=True, args=(target,))
        self.dns_thread.start()

    def _dns_query_timed(self, name, server, timeout=2.5):
        """Compatibility hook: (answers set or None, error text, elapsed ms)."""
        result = query_a(name, server, timeout=timeout)
        return result.answers, result.note or None, result.elapsed_ms

    def _dns_system_list(self):
        """Configured DNS server IPs, retained for older tests and integrations."""
        out = []
        for _, ip in configured_dns():
            if ip not in out:
                out.append(ip)
        return out

    def _dns_worker(self, target):
        from collections import Counter
        from .dnscheck import DNSResult

        servers = configured_dns() + list(self.BUILTIN_DNS)
        for ip in self._dns_custom_list():
            servers.append((f"свой ({ip})", ip))
        results = [None] * len(servers)

        def ask(i, ip):
            try:
                results[i] = query_a(target, ip, stop_event=self.dns_stop)
            except Exception as e:
                results[i] = DNSResult(None, f"ошибка: {e}", 0.0, "error")

        threads = [threading.Thread(target=ask, daemon=True, args=(i, ip))
                   for i, (_, ip) in enumerate(servers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        counts = Counter(frozenset(r.answers) for r in results
                         if r and r.answers)
        majority = counts.most_common(1)[0][0] if counts else None

        def put_rows():
            self.dns_tree.delete(*self.dns_tree.get_children())
            report_rows = []
            for (name, ip), result in zip(servers, results):
                if result is None:
                    result = DNSResult(None, "поток завершился без результата", 0.0,
                                       "error")
                answers = result.answers
                tags = ()
                note = result.note or ""
                if answers is None:
                    tags = ("fail",)
                elif not answers:
                    answers_text = "— нет A-записей"
                else:
                    answers_text = ", ".join(sorted(answers))
                    if majority is not None and frozenset(answers) != majority:
                        tags = ("diff",)
                        note = "ОТЛИЧАЕТСЯ от большинства; возможен CDN"
                if answers is None:
                    answers_text = ""
                self.dns_tree.insert("", "end", values=(
                    f"{name}  {ip}", answers_text, f"{result.elapsed_ms:.0f}", note),
                    tags=tags)
                report_rows.append((name, ip, DNSResult(
                    result.answers, note, result.elapsed_ms, result.kind)))
            self.dns_report_text = format_dns_report(target, report_rows)
            self.dns_btn["text"] = "▶ Проверить"
            self.dns_btn["state"] = "normal"
            self.dns_hint.set("Готово. Разные адреса могут быть нормой для CDN; "
                              "это не доказывает подмену DNS.")
        try:
            self.after(0, put_rows)
        except Exception:
            pass

    # ---------- environment tab

    def env_line(self, text, mark=""):
        def put():
            self.env_text.configure(state="normal")
            tag = mark if mark in ("ok", "warn", "bad", "head", "dim") else None
            self.env_text.insert("end", text + "\n", tag or ())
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
                "Отключить системный прокси Windows у этого ПК?\n"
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
                "Сброс адаптера требует прав администратора.\n"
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
                f"Перезапустить адаптер «{name}»?\n\n"
                "ВНИМАНИЕ: связь пропадёт на несколько секунд.\n"
                "УДАЛЁННАЯ СЕССИЯ МОЖЕТ ОБОРВАТЬСЯ.\n"
                "Продолжить?"):
            return
        def work():
            ok, msg = environ.reset_adapter(name)
            self.env_line(("✅ " if ok else "❌ ") + msg, "ok" if ok else "bad")
        threading.Thread(target=work, daemon=True).start()

    # ---------- escalation archive (for sysadmins: dumps, logs, results)

    def _text_of(self, widget):
        return widget.get("1.0", "end").strip()

    def copy_diagnostic_report(self, text):
        if not text:
            messagebox.showinfo(APP_TITLE, "Пока нет данных для копирования.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()

    def save_diagnostic_report(self, text, default_name):
        if not text:
            messagebox.showinfo(APP_TITLE, "Пока нет данных для сохранения.")
            return
        target = filedialog.asksaveasfilename(
            parent=self, title="Сохранить отчёт", initialdir=DUMPS_DIR,
            initialfile=default_name, defaultextension=".txt",
            filetypes=[("Текстовый отчёт", "*.txt")])
        if not target:
            return
        try:
            with open(target, "w", encoding="utf-8-sig", newline="\n") as report:
                report.write(text)
        except OSError as e:
            messagebox.showerror(APP_TITLE, f"Не удалось сохранить отчёт: {e}")

    def collect_escalation(self):
        texts = {}
        if self._text_of(self.env_text):
            texts["environment.txt"] = self._text_of(self.env_text)
        if self._text_of(self.iperf_text):
            texts["iperf_log.txt"] = self._text_of(self.iperf_text)
        for filename, report in (("website_check.txt", self.site_report_text),
                                 ("server_check.txt", self.server_report_text),
                                 ("dns_check.txt", self.dns_report_text)):
            if report:
                texts[filename] = report
        for p in self.trace_panels:
            snap, done = p["thread"].snapshot()
            if any(snap.values()):
                texts["trace_%s.txt" % p["target"].replace(".", "_")] = \
                    build_report_text(snap, done, p["started"])
        attachments = filedialog.askopenfilenames(
            parent=self, title="Приложить дампы/отчёты (Esc — пропустить)",
            initialdir=DUMPS_DIR,
            filetypes=[("Дампы и отчёты", "*.pcap *.txt *.csv *.log"),
                       ("Все файлы", "*.*")])
        if not texts and not attachments:
            messagebox.showinfo(APP_TITLE,
                "Нет данных для архива: запустите проверку сайта, DNS, сервера, "
                "среды, скорости или трассировку, либо приложите файлы.")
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

    # ---------- live packet view

    def begin_capture(self, thread, dump_target, status_msg):
        if self.capture:
            messagebox.showinfo(APP_TITLE, "Дамп уже идёт. Сначала остановите его.")
            return
        self.capture = thread
        self.capture_notice = ""
        self.dump_target = dump_target
        self.pkt_frame.pack(fill="both", expand=True, before=self.btn_frame)
        self.ptree.delete(*self.ptree.get_children())
        self.pkt_buffer.clear()
        self.pkt_no = 0
        self.pkt_view_dropped = 0
        thread.on_error = self._capture_error
        thread.on_warning = self._capture_warning
        self.dump_btn["state"] = "disabled"
        self.proc_btn["state"] = "disabled"
        self.stop_btn["state"] = "normal"
        self.dump_status.set(f"{status_msg}\nФайл: {thread.out_path}")
        thread.start()
        self._schedule_pkt_flush()

    def _capture_error(self, msg):
        self._capture_problem(msg, "Ошибка захвата")

    def _capture_warning(self, msg):
        self._capture_problem(msg, "Предупреждение захвата")

    def _capture_problem(self, msg, title):
        def show():
            if not self.capture:
                return
            self.capture_notice = f"{title}: {msg}"
            self.dump_status.set(f"{self.capture_notice}\nФайл: {self.capture.out_path}")
        try:
            self.after(0, show)
        except Exception:
            pass

    # ---------- traceroute panels

    def trace_start(self):
        target = self.trace_entry.get().strip()
        for p in ("https://", "http://"):
            if target.lower().startswith(p):
                target = target[len(p):]
        target = target.split("/")[0].split(":")[0].split("?")[0].strip()
        if not target:
            messagebox.showinfo(APP_TITLE, "Введите IP или домен для трассировки.")
            return
        for p in self.trace_panels:
            if p["target"].lower() == target.lower():
                messagebox.showinfo(APP_TITLE,
                    f"Панель трассировки до {target} уже открыта.")
                return
        tracer = TracerThread([target])
        if not tracer.targets:
            messagebox.showinfo(APP_TITLE, "Локальные адреса (127.x и т.п.) трассировать не нужно.")
            return
        self._make_trace_panel(target, tracer)

    def _make_trace_panel(self, target, tracer):
        panel = ttk.LabelFrame(self.trace_inner,
                               text=f"  Трассировка: {target}  ", padding=6)
        panel.pack(fill="x", expand=True, pady=(0, 8), padx=2)
        top = ttk.Frame(panel)
        top.pack(fill="x")
        status = tk.StringVar(value="идёт сбор ...")
        ttk.Label(top, textvariable=status, foreground="#0a7a2f").pack(
            side="left", fill="x", expand=True)
        ttk.Button(top, text="💾 Отчёт", width=9,
                   command=lambda: self._trace_save_panel(p)).pack(side="left", padx=4)
        stop_btn = ttk.Button(top, text="■ Остановить", width=12,
                              command=lambda: self._trace_stop_panel(p))
        stop_btn.pack(side="left", padx=4)
        exp_btn = ttk.Button(top, text="⤢ Развернуть", width=12,
                             command=lambda: self._trace_toggle_expand(p))
        exp_btn.pack(side="left", padx=4)
        ttk.Button(top, text="✕ Убрать", width=8,
                   command=lambda: self._trace_remove_panel(p)).pack(side="left")
        cols = ("hop", "host", "ip", "loss", "sent", "recv",
                "best", "avg", "worst", "last")
        heads = ("Hop", "Хост", "IP", "Потери", "Отправлено", "Принято",
                 "Лучший", "Средний", "Худший", "Последний")
        tframe = ttk.Frame(panel)
        tframe.pack(fill="both", expand=True)
        tree = ttk.Treeview(tframe, columns=cols, show="headings", height=8)
        widths = {"hop": 45, "host": 200, "ip": 130, "loss": 60, "sent": 75,
                  "recv": 65, "best": 60, "avg": 65, "worst": 60, "last": 70}
        for c, h in zip(cols, heads):
            tree.heading(c, text=h)
            tree.column(c, width=widths[c],
                        anchor="e" if c in ("loss", "sent", "recv", "best", "avg", "worst", "last")
                        else "w", stretch=(c == "host"))
        vsb = ttk.Scrollbar(tframe, orient="vertical", command=tree.yview)
        # правый край: тянуть для изменения ширины таблицы
        grip_w = tk.Frame(tframe, bg="#b8b8b8", cursor="sb_h_double_arrow", width=6)
        grip_w.pack_propagate(False)
        grip_w.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        def _resize_width(e, tree=tree):
            base = getattr(tree, "_width_drag_base", None)
            if base is None:
                return
            tree.column("host", width=max(80, base + (e.x_root - base_x[0])))
        base_x = [0]

        def _width_press(e):
            base_x[0] = e.x_root
            tree._width_drag_base = int(tree.column("host", "width"))

        grip_w.bind("<Button-1>", _width_press)
        grip_w.bind("<B1-Motion>", _resize_width)
        grip_w._press, grip_w._motion = _width_press, _resize_width

        # нижний край: тянуть для изменения высоты (количества видимых строк)
        grip_h = tk.Frame(panel, bg="#b8b8b8", cursor="sb_v_double_arrow", height=6)
        grip_h.pack_propagate(False)
        grip_h.pack(fill="x")
        base_y = [0, 0]

        def _height_press(e):
            base_y[0] = e.y_root
            base_y[1] = int(tree.cget("height"))

        def _resize_height(e, tree=tree):
            if base_y[1] == 0:
                return
            tree.configure(height=max(4, min(80, base_y[1] + (e.y_root - base_y[0]) // 20)))

        grip_h.bind("<Button-1>", _height_press)
        grip_h.bind("<B1-Motion>", _resize_height)
        grip_h._press, grip_h._motion = _height_press, _resize_height
        p = {"target": target, "thread": tracer, "frame": panel, "tree": tree,
             "status": status, "stop_btn": stop_btn, "exp_btn": exp_btn,
             "timer": None, "started": time.time(), "expanded": False}
        self.trace_panels.append(p)
        tracer.start()
        p["timer"] = self.after(1500, lambda: self._trace_panel_refresh(p))

    def _trace_toggle_expand(self, p):
        p["expanded"] = not p["expanded"]
        p["tree"].configure(height=30 if p["expanded"] else 8)
        p["exp_btn"].configure(text="⤡ Свернуть" if p["expanded"] else "⤢ Развернуть")

    def _trace_panel_refresh(self, p):
        if p not in self.trace_panels:
            return
        th = p["thread"]
        snap, done = th.snapshot()
        tree = p["tree"]
        tree.delete(*tree.get_children())
        for target, hops in snap.items():
            for h in sorted(hops, key=lambda x: x["ttl"]):
                sent, recv = h["sent"], h["recv"]
                loss = 100.0 * (sent - recv) / sent if sent else 0.0
                avg = h["sum"] / recv if recv else None
                tree.insert("", "end", values=(
                    h["ttl"], h["host"] or "", h["ip"] or "*",
                    f"{loss:.0f}%", sent, recv,
                    *("" if v is None else f"{v:.0f}" for v in
                      (h["min"], avg, h["max"] if recv else None, h["last"]))))
            if not hops:
                tree.insert("", "end", values=("—", "", "нет ответа", "", 0, 0, "", "", "", ""))
        hops_total = sum(len(v) for v in snap.values())
        pings_total = sum(sum(h["sent"] for h in v) for v in snap.values())
        if not th.is_alive():
            p["status"].set(f"остановлено: {hops_total} хопов, {pings_total} пингов")
            p["stop_btn"]["state"] = "disabled"
            return
        if th.stop_flag:
            p["status"].set("останавливается ...")
        else:
            p["status"].set(f"идёт сбор: {hops_total} хопов, {pings_total} пингов")
        p["timer"] = self.after(2000, lambda: self._trace_panel_refresh(p))

    def _trace_stop_panel(self, p):
        p["thread"].stop_flag = True
        p["stop_btn"]["state"] = "disabled"

    def _trace_remove_panel(self, p):
        p["thread"].stop_flag = True
        if p["timer"]:
            try:
                self.after_cancel(p["timer"])
            except Exception:
                pass
        if p in self.trace_panels:
            self.trace_panels.remove(p)
        p["frame"].destroy()

    def _trace_stop_all(self):
        for p in self.trace_panels:
            p["thread"].stop_flag = True

    def _trace_save_panel(self, p):
        snap, done = p["thread"].snapshot()
        if not any(snap.values()):
            messagebox.showinfo(APP_TITLE, "Пока нет данных для сохранения.")
            return
        fname = filedialog.asksaveasfilename(
            parent=self, title="Сохранить отчёт трассировки",
            initialdir=DUMPS_DIR,
            initialfile=f"trace_{p['target'].replace('.', '_')}_{time.strftime('%Y%m%d_%H%M%S')}.txt",
            filetypes=[("Текстовый отчёт", "*.txt"), ("CSV", "*.csv")])
        if not fname:
            return
        try:
            if fname.lower().endswith(".csv"):
                import csv
                with open(fname, "w", newline="", encoding="utf-8-sig") as f:
                    w = csv.writer(f, delimiter=";")
                    w.writerow(["target", "hop", "host", "ip", "loss_percent",
                                "sent", "recv", "best_ms", "avg_ms", "worst_ms", "last_ms"])
                    for r in TracerThread.fmt_rows(snap, done):
                        w.writerow([r[0], r[1] if r[1] is not None else "", r[2], r[3],
                                    f"{r[4]:.1f}", r[5], r[6],
                                    *("" if v is None else round(v, 1) for v in r[7:11])])
            else:
                with open(fname, "w", encoding="utf-8") as f:
                    f.write(build_report_text(snap, done, p["started"]))
            p["status"].set(f"отчёт сохранён: {fname}")
        except OSError as e:
            messagebox.showerror(APP_TITLE, f"Не удалось сохранить файл: {e}")

    # ---------- iperf speed test

    IPERF_URLS = [
        # готовая сборка iperf 3.22 для Windows. Официальный esnet отдаёт в
        # релизах только tar.gz с исходниками (без iperf3.exe) — не годится.
        "https://github.com/ar51an/iperf3-win-builds/releases/download/3.22/iperf-3.22-win64.zip",
    ]
    IPERF_DIR = os.path.join(os.path.dirname(DUMPS_DIR), "iperf3")

    def _find_iperf(self):
        """iperf3.exe from the auto-downloaded folder, next to the program, or PATH."""
        for p in (os.path.join(self.IPERF_DIR, "iperf3.exe"),
                  os.path.join(os.path.dirname(DUMPS_DIR), "iperf3.exe")):
            if os.path.exists(p):
                return p
        import shutil
        return shutil.which("iperf3")

    def _iperf_supports_bidir(self, exe):
        """--bidir появился в iperf3 3.7; старые (3.1.3 с iperf.fr) не подходят."""
        try:
            CREATE_NO_WINDOW = 0x08000000
            out = subprocess.run([exe, "--version"], capture_output=True,
                                 text=True, encoding="utf-8", errors="replace",
                                 creationflags=CREATE_NO_WINDOW, timeout=10).stdout
            m = re.search(r"(\d+)\.(\d+)", out)
            if m:
                return (int(m.group(1)), int(m.group(2))) >= (3, 7)
        except Exception:
            pass
        return True  # версию узнать не удалось — пусть пробует запуститься

    def ensure_iperf(self, quiet=False):
        """Download+unpack iperf3 on first use; returns path or None."""
        found = self._find_iperf()
        if found:
            return found
        if not quiet:
            self._iperf_set_status("Скачиваю iperf3 ...")
        os.makedirs(self.IPERF_DIR, exist_ok=True)
        zpath = os.path.join(self.IPERF_DIR, "iperf3.zip")
        last_err = None
        for url in self.IPERF_URLS:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "TcpShark/1.0"})
                with urllib.request.urlopen(req, timeout=120) as r, open(zpath, "wb") as f:
                    while True:
                        chunk = r.read(65536)
                        if not chunk:
                            break
                        f.write(chunk)
                import zipfile
                with zipfile.ZipFile(zpath) as z:
                    z.extractall(self.IPERF_DIR)
                try:
                    os.remove(zpath)
                except OSError:
                    pass
                exe = os.path.join(self.IPERF_DIR, "iperf3.exe")
                if os.path.exists(exe):
                    if not quiet:
                        self._iperf_set_status("")
                        self._iperf_say("iperf3 скачан и готов ✓", "ok")
                    return exe
                last_err = "в архиве нет iperf3.exe"
            except Exception as e:
                last_err = e
        self._iperf_set_status("")
        self._iperf_say(f"Не удалось скачать iperf3: {last_err}", "bad")
        return None

    def iperf_run(self):
        if self.iperf_thread and self.iperf_thread.is_alive():
            return
        server = self.iperf_server_var.get().strip()
        if not server:
            messagebox.showinfo(APP_TITLE,
                "Введите IP или домен iperf3-сервера. Адрес не сохраняется после закрытия программы.")
            self.iperf_server_entry.focus_set()
            return
        exe = self._find_iperf()
        if exe and not self._iperf_supports_bidir(exe):
            self._iperf_say("Найден старый iperf3 (нет --bidir) — скачиваю 3.22 ...",
                            "warn")
            try:
                os.remove(exe)
            except OSError:
                pass
            exe = None
        if not exe:
            self._iperf_say("iperf3 не найден — скачиваю iperf 3.22 ...", "head")
            exe = self.ensure_iperf()
        if not exe:
            messagebox.showerror(APP_TITLE,
                "Не удалось получить iperf3.exe.\nПроверьте интернет-соединение "
                "или положите iperf3.exe рядом с программой.")
            return
        try:
            secs = int(self.iperf_t_var.get() or "300")
            streams = int(self.iperf_p_var.get() or "60")
        except ValueError:
            secs, streams = 300, 60
        secs = max(1, min(secs, 3600))
        streams = max(1, min(streams, 128))
        # Danil's field choice: compact 60-second report blocks, batched for Tk.
        args = [exe, "-c", server,
                f"-P{streams}", f"-t{secs}", "-i60", "--forceflush"]
        mode = self.iperf_dir_var.get()
        if "Входящая" in mode:
            mode = "in"
            args.append("-R")
        elif "Исходящая" in mode:
            mode = "out"
        else:
            # одновременный --bidir делит канал пополам и занижает входящую;
            # поэтому "двунаправленный" = два теста ПО ОЧЕРЕДИ (см. _iperf_worker)
            mode = "bidir"
        self.iperf_stop_flag = False
        self.iperf_thread = threading.Thread(target=self._iperf_worker,
                                             daemon=True, args=(args, mode, secs))
        self.iperf_thread.start()

    def _iperf_worker(self, args, mode, secs):
        total_secs = secs * (2 if mode == "bidir" else 1)
        self.iperf_phase_text = {"in": "▼ входящая", "out": "▲ исходящая"}.get(
            mode, "Тест 1/2: ▼ входящая")
        self._iperf_set_ui(running=True, mode=mode, total_secs=total_secs)
        try:
            if mode == "bidir":
                self._iperf_say("Тест 1/2: ▼ входящая (скачивание)", "head")
                code = self._iperf_exec(args + ["-R"])
                if self.iperf_stop_flag:
                    return
                self.iperf_phase_text = "Тест 2/2: ▲ исходящая"
                self._iperf_say("Тест 2/2: ▲ исходящая (отдача)", "head")
                code = self._iperf_exec(args)
                if code == 0:
                    self._iperf_say("Оба теста завершены.", "head")
                return
            self._iperf_exec(args)
        finally:
            self.iperf_proc = None
            self._iperf_set_ui(running=False)

    def _iperf_exec(self, args):
        self._iperf_say(f"Запуск: {' '.join(args[1:])}", "head")
        try:
            CREATE_NO_WINDOW = 0x08000000
            self.iperf_proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                bufsize=0, creationflags=CREATE_NO_WINDOW)
            # Text-wrapper reads can hold flushed subprocess output until EOF.
            # Raw os.read() returns each available chunk immediately. All complete
            # lines from one chunk reach Tk in ONE callback, not one callback/stream.
            pending = b""
            while True:
                chunk = os.read(self.iperf_proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                pending += chunk
                lines = []
                while b"\n" in pending:
                    raw_line, pending = pending.split(b"\n", 1)
                    lines.append(raw_line.decode("utf-8", errors="replace").rstrip())
                if lines:
                    self._iperf_say("\n".join(lines))
            if pending:
                self._iperf_say(pending.decode("utf-8", errors="replace").rstrip())
            code = self.iperf_proc.wait()
            if code == 0:
                self._iperf_say("Тест завершён.", "head")
            else:
                self._iperf_say(f"iperf3 завершился с кодом {code}.", "warn")
            return code
        except Exception as e:
            self._iperf_say(f"Ошибка запуска iperf3: {e}", "bad")
            return 1

    def iperf_clear(self):
        self.iperf_text.configure(state="normal")
        self.iperf_text.delete("1.0", "end")
        self.iperf_text.configure(state="disabled")

    def iperf_save(self):
        text = self._text_of(self.iperf_text)
        if not text:
            messagebox.showinfo(APP_TITLE, "Пока нет данных для сохранения.")
            return
        target = filedialog.asksaveasfilename(
            parent=self, title="Сохранить результаты iperf",
            initialdir=DUMPS_DIR if os.path.isdir(DUMPS_DIR) else os.path.dirname(DUMPS_DIR),
            initialfile="iperf_report.txt", defaultextension=".txt",
            filetypes=[("Текстовый отчёт", "*.txt"), ("Все файлы", "*.*")])
        if not target:
            return
        try:
            with open(target, "w", encoding="utf-8-sig", newline="\n") as f:
                f.write(text + "\n")
        except OSError as e:
            messagebox.showerror(APP_TITLE, f"Не удалось сохранить отчёт: {e}")
        else:
            messagebox.showinfo(APP_TITLE, "Результаты iperf сохранены.")

    def iperf_stop(self):
        self.iperf_stop_flag = True
        if self.iperf_proc:
            try:
                self.iperf_proc.terminate()
                self._iperf_say("Остановлено пользователем.", "warn")
            except Exception:
                pass

    def _iperf_say(self, text, mark=""):
        def put():
            self.iperf_text.configure(state="normal")
            tag = mark if mark in ("ok", "warn", "bad", "head", "dim") else None
            self.iperf_text.insert("end", text + "\n", tag or ())
            self.iperf_text.see("end")
            self.iperf_text.configure(state="disabled")
        try:
            self.after(0, put)
        except Exception:
            pass

    def _iperf_set_status(self, msg):
        try:
            self.after(0, lambda: self.iperf_status.set(msg))
        except Exception:
            pass

    @staticmethod
    def _iperf_time(seconds):
        seconds = max(0, int(seconds))
        return f"{seconds // 60}:{seconds % 60:02d}"

    def _iperf_status_tick(self):
        self.iperf_timer = None
        if not self.iperf_running:
            return
        elapsed = max(0, time.monotonic() - self.iperf_started_at)
        remaining = max(0, int(self.iperf_total_secs - elapsed + 0.999))
        if remaining:
            status = (f"{self.iperf_phase_text} — прошло {self._iperf_time(elapsed)}, "
                      f"осталось ~{self._iperf_time(remaining)}")
        else:
            status = (f"{self.iperf_phase_text} — прошло {self._iperf_time(elapsed)}, "
                      "завершение соединений…")
        self.iperf_status.set(status)
        self.iperf_timer = self.after(500, self._iperf_status_tick)

    def _iperf_set_ui(self, running, mode="", total_secs=0):
        def apply():
            self.iperf_run_btn["state"] = "disabled" if running else "normal"
            try:
                self.iperf_dir.configure(state="disabled" if running else "readonly")
                self.iperf_server_entry.configure(state="disabled" if running else "normal")
            except Exception:
                pass
            self.iperf_stop_btn["state"] = "normal" if running else "disabled"
            if running:
                self.iperf_running = True
                self.iperf_started_at = time.monotonic()
                self.iperf_total_secs = total_secs
                if not self.iperf_phase_text:
                    self.iperf_phase_text = {"in": "▼ входящая", "out": "▲ исходящая"}.get(
                        mode, "▼▲ двунаправленный")
                self._iperf_status_tick()
            else:
                self.iperf_running = False
                if self.iperf_timer is not None:
                    self.after_cancel(self.iperf_timer)
                    self.iperf_timer = None
                self.iperf_status.set("")
        try:
            self.after(0, apply)
        except Exception:
            pass

    def on_dump_packet(self, raw, ts_sec, ts_usec):
        info = parse_packet(raw)
        if not info:
            return
        self.learn_names(raw, info)
        info["site"] = self.site_of(info)
        t = time.strftime("%H:%M:%S", time.localtime(ts_sec)) + f".{ts_usec // 1000:03d}"
        if len(self.pkt_buffer) < 20000:
            self.pkt_buffer.append((t, info))
        else:
            # Only the live view is limited. Capture and pcap writing are unaffected.
            self.pkt_view_dropped += 1

    def _schedule_pkt_flush(self):
        self.pkt_flush_job = self.after(200, self._flush_packets)

    def _flush_packets(self):
        self.pkt_flush_job = None
        # Never hand an unbounded burst to Tk. At 200 ms, 1000 rows/pass still
        # renders up to 5000 packets/s while the capture callback stays productive.
        rows = self.pkt_buffer[:1000]
        del self.pkt_buffer[:1000]
        for t, info in rows:
            self.pkt_no += 1
            site = info.get("site") or self.site_of(info)
            self.ptree.insert("", "end", values=(
                self.pkt_no, t, info["src"], info["dst"], site,
                info["flags"], info["len"], info["payload"]))
        # One Tcl delete call; no repeated get_children() per removed row.
        children = self.ptree.get_children()
        excess = len(children) - 2000
        if excess > 0:
            self.ptree.delete(*children[:excess])
        if rows:
            self.ptree.yview_moveto(1.0)
        if self.capture:
            notice = getattr(self, "capture_notice", "")
            status = notice or f"Дамп идёт: пакетов {self.capture.packets}"
            if self.pkt_view_dropped:
                status += f"; в таблице пропущено {self.pkt_view_dropped}"
            self.dump_status.set(f"{status}\nФайл: {self.capture.out_path}")
            if not self.capture.is_alive():
                self._finish_capture()
                return
            self._schedule_pkt_flush()

    def stop_dump(self):
        if not self.capture:
            return
        # ask the capture thread to finish; finalize when it's really done
        self.stop_btn["state"] = "disabled"
        self.dump_status.set(f"Останавливаю дамп...\nФайл: {self.capture.out_path}")
        self.capture.stop_flag = True
        self.after(200, self._wait_capture_stop)

    def _wait_capture_stop(self):
        if not self.capture:
            return
        if self.capture.is_alive():
            self.after(200, self._wait_capture_stop)
            return
        self._finish_capture()

    def _finish_capture(self):
        thread = self.capture
        if thread is None:
            return
        self.capture = None
        self.dump_target = None
        err = thread.error
        warnings = list(getattr(thread, "warnings", []))
        n = thread.packets
        path = getattr(thread, "out_path", "")
        if self.pkt_flush_job:
            self.after_cancel(self.pkt_flush_job)
            self.pkt_flush_job = None
        self.pkt_frame.pack_forget()
        self.update_dump_buttons()
        self.stop_btn["state"] = "disabled"
        msg = f"Дамп прерван: {n} пакетов" if err else f"Дамп остановлен: {n} пакетов"
        if err:
            msg += f"\nОшибка: {err}"
        if warnings:
            msg += "\nПредупреждения: " + "; ".join(warnings)
        file_msg = (f"Файл: {path}" if path and os.path.exists(path)
                    else f"Файл не создан: {path}")
        self.dump_status.set(f"{msg}\n{file_msg}")
        self.capture_notice = ""
        details = f"{msg}\n{file_msg}"
        if not err and n == 0:
            details += "\nПакеты не захвачены. Проверьте фильтр и сетевую активность."
        if err:
            messagebox.showerror(APP_TITLE, details)
        else:
            messagebox.showinfo(APP_TITLE, details)

    def on_close(self):
        if self.capture:
            self.capture.stop_flag = True
        self.server_stop.set()
        self.check_stop.set()
        self.dns_stop.set()
        self._trace_stop_all()
        if self.pkt_flush_job:
            self.after_cancel(self.pkt_flush_job)
        if self.count_capture:
            self.count_capture.stop_flag = True
        if self.iperf_proc:
            try:
                self.iperf_proc.terminate()
            except Exception:
                pass
        self.destroy()

def main():
    App().mainloop()

if __name__ == "__main__":
    main()
