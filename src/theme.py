"""Windows DWM chrome, layered opacity, theme detection, and HWND helpers (no Tkinter)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
from pathlib import Path

from .config import clamp_window_opacity, normalize_theme_mode

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None

OPACITY_CHOICES: tuple[tuple[str, float], ...] = (
    ("100%", 1.0),
    ("94%", 0.94),
    ("88%", 0.88),
)

_PERSONALIZE_KEY = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
_GWL_STYLE = -16
_GWL_EXSTYLE = -20
_WS_MINIMIZEBOX = 0x00020000
_WS_SYSMENU = 0x00080000
_WS_EX_TOOLWINDOW = 0x00000080
_WS_EX_APPWINDOW = 0x00040000
_WS_EX_LAYERED = 0x00080000
_LWA_ALPHA = 0x00000002
_SWP_NOSIZE = 0x0001
_SWP_NOMOVE = 0x0002
_SWP_NOZORDER = 0x0004
_SWP_NOACTIVATE = 0x0010
_SWP_FRAMECHANGED = 0x0020
_WM_SETICON = 0x0080
_ICON_SMALL = 0
_ICON_BIG = 1
_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_LR_DEFAULTSIZE = 0x0040
_SW_RESTORE = 9


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


_CLSID_TASKBAR_LIST = _Guid(
    0x56FDF344, 0xFD6D, 0x11D0, (ctypes.c_ubyte * 8)(0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90)
)
_IID_TASKBAR_LIST = _Guid(
    0x56FDF342, 0xFD6D, 0x11D0, (ctypes.c_ubyte * 8)(0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90)
)


_SHELL32 = None
_OLE32 = None
_DWMAPI = None
_USER32 = None
if sys.platform == "win32":
    # Private WinDLL instances keep ctypes.windll.* untouched so pywebview's SetWindowPos never gets argtypes mismatch.
    _SHELL32 = ctypes.WinDLL("shell32", use_last_error=True)
    _SHELL32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
    _SHELL32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long

    _OLE32 = ctypes.WinDLL("ole32", use_last_error=True)
    _OLE32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _OLE32.CoInitializeEx.restype = ctypes.c_long
    _OLE32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_Guid),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_Guid),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _OLE32.CoCreateInstance.restype = ctypes.c_long
    _OLE32.CoUninitialize.argtypes = []

    _DWMAPI = ctypes.WinDLL("dwmapi", use_last_error=True)
    _DWMAPI.DwmSetWindowAttribute.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _DWMAPI.DwmSetWindowAttribute.restype = ctypes.c_long

    _USER32 = ctypes.WinDLL("user32", use_last_error=True)
    _U32_GET_LONG = getattr(_USER32, "GetWindowLongPtrW", _USER32.GetWindowLongW)
    _U32_SET_LONG = getattr(_USER32, "SetWindowLongPtrW", _USER32.SetWindowLongW)
    _U32_GET_LONG.argtypes = [ctypes.c_void_p, ctypes.c_int]
    _U32_GET_LONG.restype = ctypes.c_ssize_t
    _U32_SET_LONG.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
    _U32_SET_LONG.restype = ctypes.c_ssize_t
    _USER32.SetLayeredWindowAttributes.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_ubyte,
        ctypes.c_uint32,
    ]
    _USER32.SetLayeredWindowAttributes.restype = ctypes.c_int
    _USER32.SetWindowPos.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    _USER32.SetWindowPos.restype = ctypes.c_int
    _USER32.LoadImageW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    _USER32.LoadImageW.restype = ctypes.c_void_p
    _USER32.SendMessageW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    _USER32.SendMessageW.restype = ctypes.c_ssize_t
    _USER32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    _USER32.ShowWindow.restype = ctypes.c_int
    _USER32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
    _USER32.SetForegroundWindow.restype = ctypes.c_int


def set_app_user_model_id(app_id: str = "ErgoProxy.App") -> None:
    """Bind an explicit AppUserModelID so Windows 11 groups and pins the taskbar icon reliably."""
    if sys.platform != "win32" or _SHELL32 is None:
        return
    try:
        _SHELL32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def ensure_taskbar_tab(hwnd: int) -> None:
    """Ask Windows Shell ITaskbarList to register hwnd as a visible taskbar button."""
    if sys.platform != "win32" or not hwnd or _OLE32 is None:
        return

    did_init = False
    ptr = ctypes.c_void_p()
    try:
        hr_init = int(_OLE32.CoInitializeEx(None, 2))  # COINIT_APARTMENTTHREADED
        did_init = hr_init in (0, 1)
        hr_ci = int(
            _OLE32.CoCreateInstance(
                ctypes.byref(_CLSID_TASKBAR_LIST),
                None,
                1,
                ctypes.byref(_IID_TASKBAR_LIST),
                ctypes.byref(ptr),
            )
        )
        if hr_ci == 0 and ptr.value:
            vtable = ctypes.cast(
                ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p))[0],
                ctypes.POINTER(ctypes.c_void_p),
            )
            release_fn = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)(vtable[2])
            try:
                hr_init_fn = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p)(vtable[3])
                add_tab_fn = ctypes.WINFUNCTYPE(
                    ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p
                )(vtable[4])
                if int(hr_init_fn(ptr)) == 0:
                    add_tab_fn(ptr, ctypes.c_void_p(hwnd))
            finally:
                release_fn(ptr)
    except Exception:
        pass
    finally:
        if did_init:
            try:
                _OLE32.CoUninitialize()
            except Exception:
                pass


def opacity_to_label(value: float) -> str:
    """Map numeric opacity to nearest segmented-button preset label."""
    clamped = clamp_window_opacity(value)
    best_label, _ = min(OPACITY_CHOICES, key=lambda item: abs(item[1] - clamped))
    return best_label


def label_to_opacity(label: str) -> float:
    """Resolve preset label back to float opacity."""
    for item_label, val in OPACITY_CHOICES:
        if item_label == label:
            return val
    return 0.94


def get_windows_system_theme() -> str:
    """Return 'light' or 'dark' based on Windows Personalize registry preference."""
    if sys.platform != "win32" or winreg is None:
        return "dark"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PERSONALIZE_KEY) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return "light" if int(val) == 1 else "dark"
    except Exception:
        return "dark"


def resolve_effective_theme(theme_mode: str) -> str:
    """Resolve 'dark', 'light', or 'auto' into effective 'dark' or 'light'."""
    mode = normalize_theme_mode(theme_mode)
    if mode == "auto":
        return get_windows_system_theme()
    return mode


def _dwm_set_int(hwnd: int, attr: int, value: int) -> None:
    if _DWMAPI is None:
        return
    c_val = ctypes.c_int(value)
    _DWMAPI.DwmSetWindowAttribute(
        ctypes.c_void_p(hwnd),
        attr,
        ctypes.byref(c_val),
        ctypes.sizeof(c_val),
    )


def apply_hwnd_chrome(
    hwnd: int,
    theme: str = "dark",
    opacity: float = 0.94,
    icon_path: Path | None = None,
) -> None:
    """Apply rounded Win11 corners, border color, layered opacity, and icon directly via Win32."""
    if sys.platform != "win32" or not hwnd or _USER32 is None:
        return

    is_light = str(theme).strip().lower() == "light"
    alpha = clamp_window_opacity(opacity)
    alpha_byte = max(60, min(255, int(round(alpha * 255))))

    # DWM rounded corners, dark/light attribute, border color (0x00BBGGRR)
    attrs = (
        (20, 0 if is_light else 1),                    # DWMWA_USE_IMMUTABLE_DARK_MODE
        (33, 2),                                       # DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND
        (34, 0x00D8D4D4 if is_light else 0x002B2727),  # DWMWA_BORDER_COLOR
        (35, 0x00F6F6F7 if is_light else 0x000D0B0B),  # DWMWA_CAPTION_COLOR
    )
    for attr, val in attrs:
        try:
            _dwm_set_int(hwnd, attr, val)
        except Exception:
            pass

    # Thread-safe taskbar styles + layered opacity via Win32 (keeps frameless borderless geometry)
    try:
        style = int(_U32_GET_LONG(ctypes.c_void_p(hwnd), _GWL_STYLE))
        want_style = style | _WS_MINIMIZEBOX | _WS_SYSMENU
        if want_style != style:
            _U32_SET_LONG(ctypes.c_void_p(hwnd), _GWL_STYLE, want_style)

        exstyle = int(_U32_GET_LONG(ctypes.c_void_p(hwnd), _GWL_EXSTYLE))
        want_exstyle = (exstyle | _WS_EX_APPWINDOW | _WS_EX_LAYERED) & ~_WS_EX_TOOLWINDOW
        if want_exstyle != exstyle:
            _U32_SET_LONG(ctypes.c_void_p(hwnd), _GWL_EXSTYLE, want_exstyle)

        _USER32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), 0, alpha_byte, _LWA_ALPHA)
        _USER32.SetWindowPos(
            ctypes.c_void_p(hwnd),
            None,
            0,
            0,
            0,
            0,
            _SWP_NOMOVE | _SWP_NOSIZE | _SWP_NOZORDER | _SWP_NOACTIVATE | _SWP_FRAMECHANGED,
        )
    except Exception:
        pass

    # Crisp .ico assignment for taskbar / Alt+Tab when frameless
    if icon_path is not None and icon_path.is_file():
        try:
            for size_px, icon_slot in ((16, _ICON_SMALL), (32, _ICON_BIG)):
                hicon = _USER32.LoadImageW(
                    None,
                    str(icon_path),
                    _IMAGE_ICON,
                    size_px,
                    size_px,
                    _LR_LOADFROMFILE,
                )
                if hicon:
                    _USER32.SendMessageW(ctypes.c_void_p(hwnd), _WM_SETICON, icon_slot, hicon)
        except Exception:
            pass


def bring_hwnd_to_front(hwnd: int) -> None:
    """Restore and focus window cleanly via Win32."""
    if sys.platform != "win32" or not hwnd or _USER32 is None:
        return
    try:
        _USER32.ShowWindow(ctypes.c_void_p(hwnd), _SW_RESTORE)
        _USER32.SetForegroundWindow(ctypes.c_void_p(hwnd))
    except Exception:
        pass
