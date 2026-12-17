# -*- coding: utf-8 -*-
"""Geometry audit: enforce the minimum window and detect clipped controls."""
import io
import os
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tcpshark

MIN_WIDTH, MIN_HEIGHT = 1000, 500
tcpshark.App.check_npcap = lambda self: None
tcpshark.App.ensure_iperf = lambda self, quiet=False: None
tcpshark.messagebox.askyesno = lambda *a, **k: False
app = tcpshark.App()
app.deiconify()
nb = app.tab_conn.master
classes = {"TButton", "TEntry", "TCheckbutton", "TCombobox", "TLabel", "TLabelframe"}
failed = []

# A tiny geometry request must be refused by the window manager.
app.geometry("533x484")
app.update()
actual = (app.winfo_width(), app.winfo_height())
if actual[0] < MIN_WIDTH or actual[1] < MIN_HEIGHT:
    failed.append(("minimum", "root", "window", 533, 484, actual[0], actual[1]))
if app.minsize() != (MIN_WIDTH, MIN_HEIGHT):
    failed.append(("minimum", "root", "minsize property", *app.minsize(), 0, 0))

for width, height in ((1100, 500), (MIN_WIDTH, MIN_HEIGHT)):
    app.geometry(f"{width}x{height}")
    for tab in (app.tab_conn, app.tab_res, app.tab_trace, app.tab_iperf,
                app.tab_dns, app.tab_env):
        nb.select(tab)
        app.update()
        root_width, root_height = app.winfo_width(), app.winfo_height()
        root_x, root_y = app.winfo_rootx(), app.winfo_rooty()

        # The notebook request includes its complete tab strip. The bottom bar
        # has a long label that must remain inside the root as well.
        for widget, name in ((nb, "notebook and tabs"), (app.btn_frame, "capture bar")):
            if widget.winfo_reqwidth() > root_width + 1:
                failed.append((root_width, nb.tab(tab, "text").strip(), name,
                               widget.winfo_reqwidth(), 0, root_width, 0))
            x = widget.winfo_rootx() - root_x
            y = widget.winfo_rooty() - root_y
            right = x + widget.winfo_width()
            bottom = y + widget.winfo_height()
            if x < 0 or y < 0 or right > root_width + 1 or bottom > root_height + 1:
                failed.append((root_width, nb.tab(tab, "text").strip(), name,
                               x, y, right, bottom))

        stack = [tab]
        while stack:
            parent = stack.pop()
            children = parent.winfo_children()
            stack.extend(children)
            for widget in children:
                if widget.winfo_class() not in classes or not widget.winfo_manager():
                    continue
                x = widget.winfo_rootx() - root_x
                y = widget.winfo_rooty() - root_y
                actual_width, actual_height = widget.winfo_width(), widget.winfo_height()
                right = x + actual_width
                bottom = y + actual_height
                name = str(widget.cget("text")) if widget.winfo_class() != "TEntry" else "Entry"
                if (x < 0 or y < 0 or right > root_width + 1 or bottom > root_height + 1 or
                        actual_width + 1 < widget.winfo_reqwidth() or
                        actual_height + 1 < widget.winfo_reqheight()):
                    failed.append((root_width, nb.tab(tab, "text").strip(), name,
                                   x, y, right, bottom))

app.destroy()
if failed:
    for row in failed:
        print("CLIPPED", row)
    sys.exit(1)
print("LAYOUT OK: minimum 1000x500 is enforced; every control fits on all six tabs")
