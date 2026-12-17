# -*- coding: utf-8 -*-
"""Headless geometry audit: report visible controls clipped by the root window."""
import io
import os
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tcpshark

tcpshark.App.check_npcap = lambda self: None
tcpshark.App.ensure_iperf = lambda self, quiet=False: None
tcpshark.messagebox.askyesno = lambda *a, **k: False
app = tcpshark.App()
app.withdraw()
nb = app.tab_conn.master
classes = {"TButton", "TEntry", "TCheckbutton", "TCombobox"}
failed = []
for width, height in ((1100, 500), (900, 500)):
    app.geometry(f"{width}x{height}")
    for tab in (app.tab_conn, app.tab_res, app.tab_trace, app.tab_iperf,
                app.tab_dns, app.tab_env):
        nb.select(tab)
        app.update()
        root_x, root_y = app.winfo_rootx(), app.winfo_rooty()
        stack = [tab]
        while stack:
            parent = stack.pop()
            stack.extend(parent.winfo_children())
            for widget in parent.winfo_children():
                if widget.winfo_class() not in classes or not widget.winfo_manager():
                    continue
                x = widget.winfo_rootx() - root_x
                y = widget.winfo_rooty() - root_y
                right = x + widget.winfo_width()
                bottom = y + widget.winfo_height()
                if x < 0 or y < 0 or right > width + 1 or bottom > height + 1:
                    name = str(widget.cget("text")) if widget.winfo_class() != "TEntry" else "Entry"
                    failed.append((width, nb.tab(tab, "text").strip(), name, x, y, right, bottom))
app.geometry("1100x500")
app.update()
bar_bottom = app.btn_frame.winfo_y() + app.btn_frame.winfo_height()
if bar_bottom > app.winfo_height() + 1:
    failed.append((1100, "bottom", "capture bar", 0, app.btn_frame.winfo_y(), 0, bar_bottom))
app.destroy()
if failed:
    for row in failed:
        print("CLIPPED", row)
    sys.exit(1)
print("LAYOUT OK: controls fit at 1100x500 and 900x500 on all six tabs")
