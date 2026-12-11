# SPDX-License-Identifier: 0BSD
#
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""Show capture-protected windows during Flee the Facility tournaments."""

from __future__ import annotations

import ctypes as ct
from ctypes import wintypes as win
from dataclasses import dataclass
from datetime import datetime
from pathlib import PureWindowsPath
import sys
import time


WDA_NONE = 0x00
WDA_MONITOR = 0x01
WDA_EXCLUDEFROMCAPTURE = 0x11
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SCAN_INTERVAL_MS = 750
RECENT_SECONDS = 30

INDICATOR_CLEAR = "#72f358"
INDICATOR_DETECTED = "#ff5366"
INDICATOR_UNAVAILABLE = "#a5b3ce"

CAPTURE_MODES = {
    WDA_EXCLUDEFROMCAPTURE: "Excluded from capture",
    WDA_MONITOR: "Monitor only",
}


@dataclass(frozen=True)
class ProtectedProcess:
    pid: int
    name: str
    affinity: int


@dataclass(frozen=True)
class ScanResult:
    protected: tuple[ProtectedProcess, ...]
    readable: int
    unreadable: int


class DesktopScanner:
    def __init__(self):
        self.user32 = ct.WinDLL("user32", use_last_error=True)
        self.kernel32 = ct.WinDLL("kernel32", use_last_error=True)
        self.enum_callback = ct.WINFUNCTYPE(win.BOOL, win.HWND, win.LPARAM)
        self.user32.EnumWindows.argtypes = (self.enum_callback, win.LPARAM)
        self.user32.EnumWindows.restype = win.BOOL
        self.user32.GetWindowDisplayAffinity.argtypes = (win.HWND, ct.POINTER(win.DWORD))
        self.user32.GetWindowDisplayAffinity.restype = win.BOOL
        self.user32.GetWindowThreadProcessId.argtypes = (win.HWND, ct.POINTER(win.DWORD))
        self.user32.GetWindowThreadProcessId.restype = win.DWORD
        self.kernel32.OpenProcess.argtypes = (win.DWORD, win.BOOL, win.DWORD)
        self.kernel32.OpenProcess.restype = win.HANDLE
        self.kernel32.QueryFullProcessImageNameW.argtypes = (
            win.HANDLE, win.DWORD, win.LPWSTR, ct.POINTER(win.DWORD)
        )
        self.kernel32.QueryFullProcessImageNameW.restype = win.BOOL
        self.kernel32.CloseHandle.argtypes = (win.HANDLE,)
        self.kernel32.CloseHandle.restype = win.BOOL

    def process_name(self, pid: int) -> str:
        handle = self.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return "Name unavailable"

        try:
            path = ct.create_unicode_buffer(32768)
            size = win.DWORD(len(path))
            if self.kernel32.QueryFullProcessImageNameW(handle, 0, path, ct.byref(size)):
                return PureWindowsPath(path.value).name
            return "Name unavailable"
        finally:
            self.kernel32.CloseHandle(handle)

    def scan(self) -> ScanResult:
        windows = []

        @self.enum_callback
        def collect_window(hwnd, _):
            windows.append(hwnd)
            return True

        ct.set_last_error(0)
        if not self.user32.EnumWindows(collect_window, 0):
            error = ct.get_last_error()
            if error:
                raise ct.WinError(error)

        readable = 0
        unreadable = 0
        protected = set()

        for hwnd in windows:
            affinity = win.DWORD()
            if not self.user32.GetWindowDisplayAffinity(hwnd, ct.byref(affinity)):
                unreadable += 1
                continue

            if affinity.value == WDA_NONE:
                readable += 1
            elif affinity.value in CAPTURE_MODES:
                readable += 1
                pid = win.DWORD()
                self.user32.GetWindowThreadProcessId(hwnd, ct.byref(pid))
                protected.add((pid.value, affinity.value))
            else:
                unreadable += 1

        names = {pid: self.process_name(pid) for pid in {pid for pid, _ in protected} if pid}
        findings = tuple(
            ProtectedProcess(pid, names.get(pid, "Name unavailable"), affinity)
            for pid, affinity in sorted(protected)
        )
        return ScanResult(findings, readable, unreadable)


def show_overlay(root, scanner):
    import tkinter as tk
    from tkinter import font, ttk

    root.title("FTF Cheat Indicator")
    root.attributes("-topmost", True)

    panel_color = "#151c30"
    table_color = "#1b253d"
    heading_color = "#293757"
    text_color = "#f4f7ff"
    muted_text = "#c2cde3"

    panel = tk.Frame(root, bg=panel_color, padx=14, pady=12)
    panel.pack(fill="both", expand=True)

    status = tk.StringVar(value="Checking capture protection…")
    detail = tk.StringVar(value="Waiting for first scan")
    base_font = font.nametofont("TkDefaultFont")
    status_font = (base_font.actual("family"), max(13, base_font.actual("size")), "bold")
    header = tk.Frame(panel, bg=panel_color)
    header.pack(fill="x", pady=(0, 8))
    tk.Label(
        header, textvariable=status, font=status_font, bg=panel_color, fg=text_color
    ).pack(side="left")

    size = max(34, base_font.metrics("linespace") + 16)
    indicator = tk.Canvas(header, width=size, height=size, bg=panel_color, highlightthickness=0)
    indicator.pack(side="right", padx=(14, 0))
    indicator.create_oval(3, 5, size - 1, size - 1, fill="#090d18", outline="")
    light = indicator.create_oval(
        2, 2, size - 4, size - 4, fill=INDICATOR_UNAVAILABLE, outline="#e8efff", width=1
    )
    indicator.create_oval(size * 0.23, size * 0.20, size * 0.39, size * 0.33, fill="#f4f7ff", outline="")

    table = ttk.Frame(panel)
    table.pack(fill="both", expand=True)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(
        "Detector.Treeview", background=table_color, fieldbackground=table_color, foreground=text_color,
        rowheight=base_font.metrics("linespace") + 9, borderwidth=0,
    )
    style.configure("Detector.Treeview.Heading", background=heading_color, foreground=text_color, relief="flat")
    style.map("Detector.Treeview.Heading", background=[("active", heading_color)])
    style.map("Detector.Treeview", background=[("selected", "#375681")], foreground=[("selected", text_color)])
    columns = ("capture", "process", "pid", "state")
    results = ttk.Treeview(table, columns=columns, show="headings", height=3, style="Detector.Treeview")
    results.tag_configure("recent", foreground=muted_text)
    for column, label, sample, stretch in (
        ("capture", "Detection", "Excluded from capture", False),
        ("process", "Process", "example-process.exe", True),
        ("pid", "PID", "4294967295", False),
        ("state", "State", "Current", False),
    ):
        results.heading(column, text=label, anchor="w")
        results.column(column, width=base_font.measure(sample) + 16, stretch=stretch)

    scrollbar = ttk.Scrollbar(table, orient="vertical", command=results.yview)
    results.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    results.pack(side="left", fill="both", expand=True)
    tk.Label(panel, textvariable=detail, bg=panel_color, fg=muted_text).pack(anchor="w", pady=(7, 0))

    recent: dict[ProtectedProcess, float] = {}
    previous_rows = None
    refresh_timer = None

    def refresh():
        nonlocal previous_rows, refresh_timer
        now = time.monotonic()
        current = set()
        light_color = INDICATOR_UNAVAILABLE
        try:
            result = scanner.scan()
        except OSError as error:
            status.set("Scan failed. Retrying…")
            detail.set(f"Windows error {error.winerror or error.errno or 'unknown'}")
        else:
            current = set(result.protected)
            recent.update((finding, now) for finding in current)
            if current:
                status.set("Capture protection detected")
                light_color = INDICATOR_DETECTED
            elif result.readable:
                status.set("No capture protection detected")
                light_color = INDICATOR_CLEAR
            else:
                status.set("Scan returned no readable affinities")
            scanned_at = datetime.now().strftime("%H:%M:%S")
            detail.set(f"Last scan {scanned_at}   |   {result.readable} read   |   {result.unreadable} unreadable")
        indicator.itemconfigure(light, fill=light_color)

        for finding, seen_at in list(recent.items()):
            if now - seen_at >= RECENT_SECONDS:
                del recent[finding]

        ordered = sorted(
            recent, key=lambda item: (item not in current, item.name.casefold(), item.pid, item.affinity)
        )
        rows = [
            (CAPTURE_MODES[item.affinity], item.name, item.pid or "Unknown",
             "Current" if item in current else "Recent")
            for item in ordered
        ]
        if rows != previous_rows:
            top = results.yview()[0]
            results.delete(*results.get_children())
            for row in rows:
                results.insert("", "end", values=row, tags=(row[-1].lower(),))
            results.yview_moveto(top)
            previous_rows = rows

        refresh_timer = root.after(SCAN_INTERVAL_MS, refresh)

    def stop_refresh(event):
        if event.widget is root and refresh_timer is not None:
            root.after_cancel(refresh_timer)

    root.bind("<Destroy>", stop_refresh, add="+")
    root.update_idletasks()
    width = max(500, root.winfo_reqwidth())
    height = root.winfo_reqheight()
    root.minsize(width, height)
    left = max(0, root.winfo_screenwidth() - width - 28)
    root.geometry(f"{width}x{height}+{left}+28")
    refresh()


def main():
    if sys.platform != "win32":
        raise SystemExit("FTF Cheat Indicator requires Windows to read desktop capture protection.")

    try:
        import tkinter as tk
    except ImportError:
        raise SystemExit("Install Python with Tcl/Tk support to run FTF Cheat Indicator.") from None

    root = tk.Tk()
    show_overlay(root, DesktopScanner())
    root.mainloop()


if __name__ == "__main__":
    main()
