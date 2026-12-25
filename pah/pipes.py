"""In which letters the reader of a pipe takes them.

An agent, Git Bash, a program and a file get UTF-8. PowerShell and cmd on Windows read what a program writes into a pipe of theirs in
the code page of the console: UTF-8 arrives there garbled, so they get that code page.
"""
from __future__ import annotations

import codecs
import re
import sys

SHELLS = ("powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe")
PLAIN = {"…": "...", "—": "-", "–": "-", "│": "|"}  # what the screens draw with, for a code page that has none of it


def escaped(text: str) -> str:
    """JSON in ASCII alone: it means the same, and reads the same in every code page."""
    return re.sub(r"[^\x00-\x7f]", lambda m: _units(m.group()), text)


def _units(letter: str) -> str:
    pair = letter.encode("utf-16-be", "surrogatepass")
    return "".join(f"\\u{pair[n]:02x}{pair[n + 1]:02x}" for n in range(0, len(pair), 2))


def _missing(err: UnicodeError) -> tuple[str, int]:
    """A letter that the code page does not have, in letters that it has."""
    letter = err.object[err.start]
    return PLAIN.get(letter) or _units(letter), err.start + 1


codecs.register_error("pah-missing", _missing)


def maker(handle: int) -> str:
    """The program that made this pipe, and so reads it: `cmd.exe`. Nothing for a file, and where Windows does not say."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32")
    kernel.GetNamedPipeServerProcessId.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG))
    kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD), wintypes.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    number = wintypes.ULONG()
    if not kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(number)):
        return ""
    process = kernel.OpenProcess(0x1000, False, number.value)  # the right to ask for its name and nothing more
    if not process:
        return ""
    try:
        name, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        return name.value.rpartition("\\")[2].lower() if kernel.QueryFullProcessImageNameW(process, 0, name, ctypes.byref(size)) else ""
    finally:
        kernel.CloseHandle(process)


def encoding(stream, needed: str = "") -> str:
    """The encoding for a stream that is no terminal. `needed` are letters that it must have: Korean in a code page without them stays UTF-8."""
    if sys.platform != "win32" or sys.flags.utf8_mode:
        return "utf-8"
    try:
        import ctypes
        import msvcrt

        if maker(msvcrt.get_osfhandle(stream.fileno())) not in SHELLS:
            return "utf-8"
        page = codecs.lookup(f"cp{ctypes.WinDLL('kernel32').GetConsoleOutputCP()}").name
        needed.encode(page)
        return page
    except (AttributeError, ImportError, LookupError, OSError, ValueError):
        return "utf-8"
