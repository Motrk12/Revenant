"""Resource readings for the console's System widgets (CPU, memory, disk, uptime).

Standard library only, so the backend gains no dependency for a status widget: /proc on Linux (the
Docker deployment), the Win32 API on Windows (running the backend natively on the laptop). A
platform that offers neither reports None, and the console shows "unavailable" rather than a guess.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import socket
import sys
import threading
import time
from datetime import UTC, datetime

# Imported with the app, so this is the backend's start time to within a second.
STARTED_AT = datetime.now(UTC)

_cpu_lock = threading.Lock()
_cpu_prev: tuple[float, float] | None = None  # (idle, total) from the previous reading


def _cpu_times() -> tuple[float, float] | None:
    """Cumulative (idle, total) CPU time, in arbitrary but consistent units."""
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/stat", encoding="ascii") as f:
                fields = [float(x) for x in f.readline().split()[1:]]
        except (OSError, ValueError):
            return None
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0.0)  # idle + iowait
        return idle, sum(fields)
    if sys.platform == "win32":
        idle, kernel, user = (ctypes.c_ulonglong() for _ in range(3))
        if not ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            return None
        # kernel time already includes idle time
        return float(idle.value), float(kernel.value + user.value)
    return None


def cpu_percent() -> float | None:
    """Busy share of all CPUs since the previous call (the first call samples over 100 ms)."""
    global _cpu_prev
    with _cpu_lock:
        now = _cpu_times()
        if now is None:
            return None
        prev = _cpu_prev
        if prev is None:
            time.sleep(0.1)
            prev, now = now, _cpu_times() or now
        _cpu_prev = now
        d_idle, d_total = now[0] - prev[0], now[1] - prev[1]
        if d_total <= 0:
            return 0.0
        return round(max(0.0, min(100.0, 100.0 * (1.0 - d_idle / d_total))), 1)


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def memory() -> dict | None:
    """Physical memory: total and used bytes, and the used share."""
    total = available = None
    if sys.platform.startswith("linux"):
        try:
            info = {}
            with open("/proc/meminfo", encoding="ascii") as f:
                for line in f:
                    key, _, rest = line.partition(":")
                    info[key] = int(rest.split()[0]) * 1024
            total, available = info.get("MemTotal"), info.get("MemAvailable")
        except (OSError, ValueError, IndexError):
            return None
    elif sys.platform == "win32":
        stat = _MemoryStatusEx()
        stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            total, available = stat.ullTotalPhys, stat.ullAvailPhys
    if not total or available is None:
        return None
    used = total - available
    return {"total_bytes": total, "used_bytes": used, "percent": round(100.0 * used / total, 1)}


def disk(path: str = ".") -> dict | None:
    """The volume holding the backend's working directory (where the database and logs live)."""
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return None
    return {
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "percent": round(100.0 * usage.used / usage.total, 1) if usage.total else 0.0,
    }


def snapshot() -> dict:
    now = datetime.now(UTC)
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(terse=True),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "started_at": STARTED_AT,
        "uptime_seconds": int((now - STARTED_AT).total_seconds()),
        "cpu_percent": cpu_percent(),
        "memory": memory(),
        "disk": disk(),
    }
