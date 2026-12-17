# -*- coding: utf-8 -*-
"""Real 10-second iperf gate using the same Tk mainloop as the application.

With the field-approved -i60, a short test has no intermediate interval report.
This gate proves startup output arrives before exit and the final summary works.
"""
import io
import json
import os
import sys
import time

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import tcpshark

if len(sys.argv) != 2 or not sys.argv[1].strip():
    print("Usage: python tests/iperf_live_audit.py <iperf-server-ip-or-hostname>")
    sys.exit(2)

tcpshark.App.check_npcap = lambda self: None
tcpshark.App.ensure_iperf = lambda self, quiet=False: None
tcpshark.messagebox.showerror = lambda *args, **kwargs: None
app = tcpshark.App()
app.iperf_server_var.set(sys.argv[1].strip())
app.iperf_t_var.set("10")
app.iperf_p_var.set("60")
app.iperf_dir_var.set("Входящая ▼ (скачивание)")
started = time.monotonic()
early_text = ""
status_samples = {}
final_text = ""
finished_normally = False


def audit_tick():
    global early_text, final_text, finished_normally
    elapsed = time.monotonic() - started
    for second in (1, 3, 5, 7):
        if elapsed >= second and second not in status_samples:
            status_samples[second] = app.iperf_status.get()
    # Sixty connections can take about four seconds to open. Sample midway.
    if not early_text and elapsed >= 6.5:
        early_text = app._text_of(app.iperf_text)
    if app.iperf_thread and not app.iperf_thread.is_alive() and elapsed > 4:
        final_text = app._text_of(app.iperf_text)
        finished_normally = True
        app.destroy()
        return
    if elapsed >= 35:
        final_text = app._text_of(app.iperf_text)
        app.destroy()
        return
    app.after(100, audit_tick)


try:
    app.iperf_run()
    app.after(100, audit_tick)
    app.mainloop()
finally:
    if app.iperf_proc:
        app.iperf_stop()

startup_early = "Запуск:" in early_text
finished = finished_normally and "Тест завершён." in final_text and "receiver" in final_text
summaries = [line for line in final_text.splitlines()
             if "[SUM]" in line and ("sender" in line or "receiver" in line)]
print(json.dumps({
    "status": "IPERF LIVE OK" if startup_early and finished else "IPERF LIVE FAILED",
    "startup_output_before_exit": startup_early,
    "finished_with_receiver_summary": finished,
    "status_samples": status_samples,
    "summary": summaries,
}, ensure_ascii=False))
if not (startup_early and finished):
    print("EARLY TEXT:\n" + early_text[-3000:])
    print("FINAL TEXT:\n" + final_text[-3000:])
    sys.exit(1)
