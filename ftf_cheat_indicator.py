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
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path, PureWindowsPath
import re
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
DOT_SIZES = (12, 16, 24, 32)
DEFAULT_DOT_SIZE = 16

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


def show_overlay(root, scanner, settings_path=None):
    import tkinter as tk
    from tkinter import colorchooser

    if settings_path is None:
        local_app_data = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        settings_path = local_app_data / "FTF Cheat Indicator" / "dot.json"
    try:
        saved = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}

    root.title("FTF Cheat Indicator")
    root.overrideredirect(True)
    root.attributes("-topmost", True)

    size = saved.get("size")
    diameter = tk.IntVar(root, value=size if type(size) is int and size in DOT_SIZES else DEFAULT_DOT_SIZE)
    colors = {"clear": INDICATOR_CLEAR, "alert": INDICATOR_DETECTED, "unavailable": INDICATOR_UNAVAILABLE}
    for state in ("clear", "alert"):
        color = saved.get(state)
        if isinstance(color, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", color):
            colors[state] = color.lower()

    canvas = tk.Canvas(root, highlightthickness=0, borderwidth=0)
    canvas.pack(fill="both", expand=True)
    light = canvas.create_oval(0, 0, 0, 0, outline="")
    position = (max(0, root.winfo_screenwidth() - diameter.get() - 24), 24)
    coords = saved.get("position")
    if isinstance(coords, list) and len(coords) == 2 and all(type(value) is int and abs(value) < 2**31 for value in coords):
        monitor_from_point = ct.windll.user32.MonitorFromPoint
        monitor_from_point.argtypes = (win.POINT, win.DWORD)
        monitor_from_point.restype = win.HMONITOR
        center = win.POINT(coords[0] + diameter.get() // 2, coords[1] + diameter.get() // 2)
        if monitor_from_point(center, 0):
            position = tuple(coords)

    recent: dict[ProtectedProcess, float] = {}
    current = set()
    status = "Waiting for first scan"
    detail = ""
    state = "unavailable"
    refresh_timer = None
    drag_origin = None
    dragged = False

    def paint():
        mask = next(key for key in ("#ff00ff", "#00ffff", "#ffff00") if key not in colors.values())
        if canvas.cget("background") != mask:
            root.configure(background=mask)
            canvas.configure(background=mask)
            root.attributes("-transparentcolor", mask)
        canvas.itemconfigure(light, fill=colors[state])

    def place(x, y):
        nonlocal position
        position = (x, y)
        size = diameter.get()
        root.geometry(f"{size}x{size}+{x}+{y}")
        canvas.coords(light, 0, 0, size, size)

    def save_settings():
        data = {"size": diameter.get(), "clear": colors["clear"], "alert": colors["alert"], "position": position}
        temp = settings_path.with_suffix(f".{os.getpid()}.tmp")
        with suppress(OSError):
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                temp.write_text(json.dumps(data), encoding="utf-8")
                temp.replace(settings_path)
            finally:
                temp.unlink(missing_ok=True)

    def resize():
        place(*position)
        save_settings()

    def choose_color(key, title):
        _, selected = colorchooser.askcolor(colors[key], title=title, parent=root)
        if selected:
            colors[key] = selected.lower()
            paint()
            save_settings()

    def popup(menu, event):
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    details_menu = tk.Menu(root, tearoff=False, disabledforeground="#333333")

    def show_details(event):
        details_menu.delete(0, "end")
        details_menu.add_command(label=status, state="disabled")
        if detail:
            details_menu.add_command(label=detail, state="disabled")
        ordered = sorted(recent, key=lambda item: (item not in current, item.name.casefold(), item.pid, item.affinity))
        if ordered:
            details_menu.add_separator()
        for item in ordered:
            suffix = " (recent)" if item not in current else ""
            label = f"{item.name} (PID {item.pid or 'unknown'})  ·  {CAPTURE_MODES[item.affinity]}{suffix}"
            details_menu.add_command(label=label, state="disabled")
        popup(details_menu, event)

    settings_menu = tk.Menu(root, tearoff=False)
    sizes = tk.Menu(settings_menu, tearoff=False)
    for size in DOT_SIZES:
        sizes.add_radiobutton(label=f"{size} px", variable=diameter, value=size, command=resize)
    settings_menu.add_cascade(label="Dot size", menu=sizes)
    settings_menu.add_command(label="Clear color…", command=lambda: choose_color("clear", "Clear color"))
    settings_menu.add_command(label="Alert color…", command=lambda: choose_color("alert", "Alert color"))
    settings_menu.add_separator()
    settings_menu.add_command(label="Exit", command=root.destroy)

    def start_drag(event):
        nonlocal drag_origin, dragged
        drag_origin = (event.x_root, event.y_root, *position)
        dragged = False

    def move_dot(event):
        nonlocal dragged
        if drag_origin is None:
            return
        start_x, start_y, x, y = drag_origin
        dx, dy = event.x_root - start_x, event.y_root - start_y
        if dragged or max(abs(dx), abs(dy)) >= 3:
            dragged = True
            place(x + dx, y + dy)

    def end_drag(event):
        nonlocal drag_origin
        if drag_origin is None:
            return
        drag_origin = None
        if dragged:
            save_settings()
        else:
            show_details(event)

    canvas.bind("<ButtonPress-1>", start_drag)
    canvas.bind("<B1-Motion>", move_dot)
    canvas.bind("<ButtonRelease-1>", end_drag)
    canvas.bind("<ButtonRelease-3>", lambda event: popup(settings_menu, event))

    def refresh():
        nonlocal current, status, detail, state, refresh_timer
        now = time.monotonic()
        current = set()
        state = "unavailable"
        try:
            result = scanner.scan()
        except OSError:
            status = "Scan unavailable"
            detail = "Retrying…"
        else:
            current = set(result.protected)
            recent.update((finding, now) for finding in current)
            if current:
                status = "Capture protection detected"
                state = "alert"
            elif result.readable:
                status = "No capture protection detected"
                state = "clear"
            else:
                status = "No readable windows"
            scanned_at = datetime.now().strftime("%H:%M:%S")
            detail = f"Last scan {scanned_at}  ·  {result.readable} read  ·  {result.unreadable} unreadable"
        paint()

        for finding, seen_at in list(recent.items()):
            if now - seen_at >= RECENT_SECONDS:
                del recent[finding]

        refresh_timer = root.after(SCAN_INTERVAL_MS, refresh)

    def stop_refresh(event):
        if event.widget is root and refresh_timer is not None:
            root.after_cancel(refresh_timer)

    root.bind("<Destroy>", stop_refresh, add="+")
    place(*position)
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
