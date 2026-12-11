# FTF Cheat Indicator

One dot for Flee the Facility. It starts green when no Windows capture flags are found, turns red when there’s a match, and goes gray if the scan is unavailable.

**[Download FTFCheatIndicator.exe](../../releases/latest/download/FTFCheatIndicator.exe)** for Windows 10 or 11 (x64).

Drag the dot to move it. Right-click to change the size or colors, or to exit. Left-click to see the scan time, detection type, process name, and PID.

Use borderless windowed mode and stream the full game monitor. Legitimate apps can also be flagged, and some externals can escape detection.

## Build

Run `./build.ps1` in PowerShell with 64-bit Python 3.12 and Tcl/Tk installed. It builds `dist/FTFCheatIndicator.exe`.

[BSD Zero Clause License](LICENSE)
