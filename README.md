# Tournament Overlay Check

Tournament Overlay Check shows desktop windows that report Windows capture protection. The always-on-top panel lists the executable name, PID, and capture mode. A live timestamp confirms the scan is updating, and findings stay visible as **Recent** for 30 seconds after they stop appearing.

## Run during a tournament

1. Download `TournamentOverlayCheck.exe` from the [latest release](../../releases/latest) and open it on Windows 10 (version 2004 or later) or Windows 11. The x64 executable bundles Python and Tkinter.
2. Put the game in borderless windowed mode and move the checker onto the game monitor.
3. Share the entire game monitor, such as with [OBS Display Capture](https://obsproject.com/kb/display-capture-sources). Check in the stream preview that the panel is visible and the scan timestamp is advancing while the game has focus.
4. Review any entries before taking action. Recording controls and other legitimate software can use capture protection.

## Detection limits

The checker reads Windows display affinity for top-level windows on the current desktop. It reports `WDA_EXCLUDEFROMCAPTURE` as **Excluded from capture** and `WDA_MONITOR` as **Monitor only**. Failed or unrecognized affinity reads contribute to the **unreadable** count. If Windows denies lookup of an executable name, the panel still shows the PID when available. [Microsoft’s display affinity documentation](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getwindowdisplayaffinity)

In-game drawings, overlays that use other capture mechanisms, and changes to the checker or the stream can escape detection. Exclusive fullscreen and other topmost windows can obscure the panel. A scan with no findings does not establish fair play. Use the panel as one signal for referee review.

The checker runs offline. Findings stay in memory for the lifetime of the app. Displayed findings include executable names and PIDs, which will appear on a stream that shows the panel.

## Run from source

Use Python 3.10 or later with Tcl/Tk installed. Run the following from the repository directory.

```powershell
py tournament_overlay_check.py
```

## Build the executable

Use 64-bit Python 3.12 with Tcl/Tk on Windows and make sure `python` is on `PATH`. From the repository directory, run the build script in PowerShell.

```powershell
.\build.ps1
```

The script installs the build requirements into `.venv` and produces `dist\TournamentOverlayCheck.exe`. The GitHub Actions workflow uses the same script and publishes the executable as a release asset for `v*` tags.

## License

The project source is available under the [Zero-Clause BSD License](LICENSE). The executable bundles [CPython](https://github.com/python/cpython), [Tcl](https://github.com/tcltk/tcl), [Tk](https://github.com/tcltk/tk), and the [PyInstaller bootloader](https://github.com/pyinstaller/pyinstaller/tree/v6.22.3/bootloader). Their license notices are embedded in the executable.
