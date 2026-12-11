# FTF Cheat Indicator

Windows overlay checker for Flee the Facility tournaments. A red light means capture protection was detected. The table shows the detection type, process name, and PID. Green means no flags were found in the windows the scan could read. Gray means the scan is unavailable.

**[Download FTFCheatIndicator.exe](../../releases/latest/download/FTFCheatIndicator.exe)** for Windows 10 or 11 (x64).

Play in borderless windowed mode, stream the full game monitor, and keep the detector and its timestamp visible. Legitimate apps can also be flagged, and some externals can escape detection.

The detector uses Win32 display affinity. macOS, Android, iPhone, and iPad are unsupported.

## Build

Run `./build.ps1` in PowerShell with 64-bit Python 3.12 and Tcl/Tk installed. It builds `dist/FTFCheatIndicator.exe`.

[BSD Zero Clause License](LICENSE)
