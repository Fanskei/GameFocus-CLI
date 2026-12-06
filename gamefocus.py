#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GameFocus CLI
=============
Консольный оптимизатор Windows для игр с механикой «Snapshot & Boost».

Идея простая и безопасная: вместо того чтобы *убивать* фоновые программы
(браузер, Discord, OneDrive, лаунчеры), утилита ставит их на паузу
(`NtSuspendProcess` через `psutil.suspend()`), очищает рабочие наборы
процессов (`EmptyWorkingSet` из psapi.dll) и возвращает всё как было,
как только вы выходите из игрового режима.

Всё в одном файле, намеренно. Разделы:

    1. Константы и встроенный конфиг (белый список + жёсткий защитный список)
    2. Утилиты (админ-права, форматирование, атомарная запись JSON)
    3. WindowsMemoryAPI  — тонкая обёртка над kernel32/psapi
    4. ConfigManager     — чтение/создание config.json
    5. SnapshotManager   — журнал снимка snapshot.json (журнал восстановления)
    6. ProcessManager    — поиск целей, заморозка, разморозка
    7. MemoryOptimizer   — очистка ОЗУ с подсчётом освобождённых мегабайт
    8. GameFocusApp      — интерфейс (rich) и сценарии работы
    9. main()            — разбор аргументов командной строки

Автор: сообщество GameFocus CLI. Лицензия: MIT.
"""

from __future__ import annotations

import argparse
import atexit
import ctypes
import ctypes.wintypes as wt
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# --------------------------------------------------------------------------- #
#  Зависимости третьих сторон
# --------------------------------------------------------------------------- #
# rich и psutil — единственные внешние пакеты. Если их нет, объясняем
# по-человечески, что делать, вместо голого traceback.

try:
    import psutil

    from rich.align import Align
    from rich.box import ROUNDED
    from rich.console import Console, Group
    from rich.live import Live
    from rich.markup import escape
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
    )
    from rich.prompt import Confirm, Prompt
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
except ImportError as _missing:  # pragma: no cover - зависит от окружения
    sys.stderr.write(
        "\n  Не хватает зависимостей: "
        f"{getattr(_missing, 'name', 'psutil/rich')}\n\n"
        "  Установите их командой:\n"
        "      pip install -r requirements.txt\n"
        "  или напрямую:\n"
        "      pip install psutil rich\n\n"
    )
    raise SystemExit(1)


__version__ = "1.0.0"
__all__ = [
    "GameFocusApp",
    "ConfigManager",
    "SnapshotManager",
    "ProcessManager",
    "MemoryOptimizer",
    "WindowsMemoryAPI",
    "main",
]

APP_TITLE = "GameFocus CLI"


# =========================================================================== #
#  1. КОНСТАНТЫ И ВСТРОЕННЫЙ КОНФИГ
# =========================================================================== #
# Ниже — значения по умолчанию. При первом запуске они копируются в
# config.json рядом со скриптом, и дальше пользователь правит уже его.

DEFAULT_CONFIG: dict = {
    "version": 1,
    "_comment": (
        "Списки можно свободно редактировать. Ключ 'protected_extra' только "
        "ДОБАВЛЯЕТ защиту: встроенный защитный список отключить нельзя."
    ),
    # Белый список: процессы, которые разрешено ставить на паузу.
    # Сравнение идёт по имени исполняемого файла без учёта регистра.
    "background_targets": {
        "browsers": [
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "opera.exe",
            "brave.exe",
            "vivaldi.exe",
            "yandex.exe",
            "browser.exe",
        ],
        "launchers": [
            "steamwebhelper.exe",
            "epicgameslauncher.exe",
            "eadesktop.exe",
            "origin.exe",
            "battle.net.exe",
            "galaxyclient.exe",
            "ubisoftconnect.exe",
            "riotclientservices.exe",
            "riotclientux.exe",
            "goggalaxy.exe",
            "playnite.desktopapp.exe",
        ],
        "messengers": [
            "discord.exe",
            "telegram.exe",
            "whatsapp.exe",
            "slack.exe",
            "skype.exe",
            "viber.exe",
            "zoom.exe",
            "teams.exe",
            "ms-teams.exe",
            "element.exe",
        ],
        "cloud_sync": [
            "onedrive.exe",
            "dropbox.exe",
            "googledrivefs.exe",
            "megasync.exe",
            "nextcloud.exe",
            "yandexdisk.exe",
        ],
    },
    # Дополнительные процессы, которые пользователь хочет защитить.
    "protected_extra": [],
    # Поведение программы.
    "options": {
        "confirm_before_suspend": True,
        "clear_memory": True,
        "monitor_refresh_hz": 1.0,
        "restore_on_startup_prompt": True,
    },
}

# Жёсткий защитный список. Живёт ТОЛЬКО в коде и не может быть отключён
# через config.json: это страховка от «оптимизации», после которой система
# теряет звук, сеть или рабочий стол.
PROTECTED_PROCESSES: frozenset[str] = frozenset(
    {
        # --- Ядро и подсистемы Windows ---
        "system",
        "system idle process",
        "idle",
        "registry",
        "memory compression",
        "secure system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "lsaiso.exe",
        "lsass.exe",
        "services.exe",
        "svchost.exe",
        "sgrmbroker.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "logonui.exe",
        "spoolsv.exe",
        "audiodg.exe",
        "conhost.exe",
        "wudfhost.exe",
        "wmiprvse.exe",
        "dllhost.exe",
        "msdtc.exe",
        "searchindexer.exe",
        # --- Оболочка и пользовательский интерфейс ---
        "explorer.exe",
        "sihost.exe",
        "ctfmon.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "searchapp.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "lockapp.exe",
        # --- Безопасность / обновления ---
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "mpdefendercoreservice.exe",
        "smartscreen.exe",
        "wuauclt.exe",
        "trustedinstaller.exe",
        "msiexec.exe",
        "taskmgr.exe",
        # --- Среды, в которых крутится сам GameFocus ---
        "python.exe",
        "pythonw.exe",
        "py.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "windowsterminal.exe",
        "wt.exe",
        "openconsole.exe",
        "conhost.exe",
        "code.exe",
        # --- Драйверы видеокарт: их пауза ломает оверлеи и запись ---
        "nvcontainer.exe",
        "nvidia share.exe",
        "nvidia web helper.exe",
        "amdow.exe",
        "radeonsoftware.exe",
        "igfxem.exe",
    }
)

# Аккаунты, от имени которых крутятся системные службы. Их процессы
# не трогаем никогда — даже если имя случайно попало в белый список.
PROTECTED_USERS: frozenset[str] = frozenset(
    {
        "system",
        "nt authority\\system",
        "local service",
        "nt authority\\local service",
        "network service",
        "nt authority\\network service",
    }
)

# Коды доступа Win32, нужные для OpenProcess.
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SET_QUOTA = 0x0100


# =========================================================================== #
#  2. УТИЛИТЫ
# =========================================================================== #


def is_windows() -> bool:
    """Программа целиком завязана на Win32 API."""
    return os.name == "nt"


def is_admin() -> bool:
    """Проверка прав администратора без внешних зависимостей."""
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def human_mb(num_bytes: float) -> str:
    """Байты -> читаемая строка (MB/GB)."""
    mb = num_bytes / (1024 * 1024)
    if abs(mb) >= 1024:
        return f"{mb / 1024:.2f} GB"
    return f"{mb:.0f} MB"


def enable_utf8_console() -> None:
    """
    Включаем UTF-8 в консоли Windows, чтобы рамки rich и кириллица
    отрисовывались корректно в старом cmd.exe.
    """
    if not is_windows():
        return
    try:
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        ctypes.windll.kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass


def atomic_write_json(path: Path, payload: dict) -> None:
    """
    Атомарная запись JSON.

    Пишем во временный файл и делаем os.replace(): если питание пропадёт
    посреди записи, вместо битого snapshot.json останется либо старая
    версия, либо новая — но не «половина».
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    os.replace(tmp, path)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def render_bar(percent: float, width: int = 28) -> Text:
    """
    Рисуем полоску загрузки вручную, без сторонних ProgressBar-объектов:
    так её можно вставить в любую таблицу или панель.
    """
    percent = max(0.0, min(100.0, float(percent)))
    filled = int(round(width * percent / 100.0))
    color = "green" if percent < 60 else ("yellow" if percent < 85 else "red")
    bar = Text()
    bar.append("█" * filled, style=color)
    bar.append("░" * (width - filled), style="grey37")
    bar.append(f" {percent:5.1f}%", style=color)
    return bar


def self_and_ancestors() -> set[int]:
    """
    PID текущего процесса и всех его родителей. Их запрещено замораживать:
    заморозка собственного родителя (например, терминала VS Code) выглядит
    как «программа зависла».
    """
    pids: set[int] = {os.getpid()}
    try:
        proc = psutil.Process(os.getpid())
        depth = 0
        while proc is not None and depth < 32:
            pids.add(proc.pid)
            try:
                proc = proc.parent()
            except psutil.Error:
                break
            depth += 1
    except psutil.Error:
        pass
    return pids


# =========================================================================== #
#  3. WINDOWS MEMORY API
# =========================================================================== #


class WindowsMemoryAPI:
    """
    Минимальная обёртка над тем, что нужно от Win32:

        OpenProcess      — получить дескриптор процесса
        EmptyWorkingSet  — вытолкнуть «холодные» страницы в файл подкачки
        CloseHandle      — не течь дескрипторами
        IsProcessCritical— не заморозить критичный процесс
    """

    def __init__(self) -> None:
        if not is_windows():
            raise RuntimeError("WindowsMemoryAPI доступен только на Windows")

        # use_last_error=True позволяет потом прочитать GetLastError()
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._psapi = ctypes.WinDLL("psapi", use_last_error=True)

        # --- сигнатуры: без argtypes ctypes на x64 ломает указатели ---
        self._k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        self._k32.OpenProcess.restype = wt.HANDLE

        self._k32.CloseHandle.argtypes = [wt.HANDLE]
        self._k32.CloseHandle.restype = wt.BOOL

        self._psapi.EmptyWorkingSet.argtypes = [wt.HANDLE]
        self._psapi.EmptyWorkingSet.restype = wt.BOOL

        # IsProcessCritical появился в Windows 8.1; на всякий случай
        # не падаем, если его вдруг нет.
        try:
            self._k32.IsProcessCritical.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
            self._k32.IsProcessCritical.restype = wt.BOOL
            self._has_is_critical = True
        except AttributeError:
            self._has_is_critical = False

    # -- открытие дескриптора ------------------------------------------------
    def _open(self, pid: int, access: int) -> Optional[int]:
        handle = self._k32.OpenProcess(access, False, pid)
        return handle or None

    def _close(self, handle: int) -> None:
        try:
            self._k32.CloseHandle(handle)
        except Exception:
            pass

    # -- публичные операции --------------------------------------------------
    def is_critical(self, pid: int) -> bool:
        """
        Просим систему ответить, помечен ли процесс как критичный.
        Критичный процесс нельзя не только убивать, но и подвешивать.
        """
        if not self._has_is_critical:
            return False
        handle = self._open(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        if not handle:
            return False
        try:
            flag = wt.BOOL(0)
            ok = self._k32.IsProcessCritical(handle, ctypes.byref(flag))
            return bool(ok and flag.value)
        finally:
            self._close(handle)

    def trim(self, pid: int) -> bool:
        """
        EmptyWorkingSet: помечает неиспользуемые страницы процесса как
        кандидатов на выгрузку. Это НЕ «освобождение» памяти в смысле
        malloc — физическая память вернётся системе, а при следующем
        обращении данные поднимутся обратно с диска.
        """
        if pid in (0, 4):
            return False
        handle = self._open(pid, PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA)
        if not handle:
            return False
        try:
            return bool(self._psapi.EmptyWorkingSet(handle))
        finally:
            self._close(handle)


# =========================================================================== #
#  4. CONFIG MANAGER
# =========================================================================== #


class ConfigManager:
    """
    Читает config.json, а если его нет — создаёт из DEFAULT_CONFIG.

    Ведёт себя бережно: битый файл не сносит молча, а откладывает в
    config.json.broken и поднимает свежий конфиг, чтобы программа
    продолжала работать.
    """

    def __init__(self, path: Path, console: Console) -> None:
        self.path = Path(path)
        self.console = console
        self.data: dict = {}
        self.load()

    # -- чтение --------------------------------------------------------------
    def load(self) -> None:
        if not self.path.exists():
            self.data = json.loads(json.dumps(DEFAULT_CONFIG))  # глубокое копирование
            self.save()
            self.console.print(
                f"[cyan]·[/] Создан конфиг по умолчанию: {escape(str(self.path))}"
            )
            return

        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if not isinstance(loaded, dict):
                raise ValueError("корень config.json должен быть объектом")
        except (OSError, ValueError) as exc:
            backup = self.path.with_suffix(self.path.suffix + ".broken")
            try:
                os.replace(self.path, backup)
            except OSError:
                pass
            self.console.print(
                f"[yellow]![/] config.json не читается ({escape(str(exc))}). "
                f"Старая версия сохранена как {escape(backup.name)}."
            )
            self.data = json.loads(json.dumps(DEFAULT_CONFIG))
            self.save()
            return

        # Дополняем недостающие ключи, не затирая пользовательские значения.
        self.data = self._merge_defaults(loaded)

    def save(self) -> None:
        atomic_write_json(self.path, self.data)

    @staticmethod
    def _merge_defaults(loaded: dict) -> dict:
        merged = json.loads(json.dumps(DEFAULT_CONFIG))
        for key, value in loaded.items():
            if key == "background_targets" and isinstance(value, dict):
                for cat, names in value.items():
                    if isinstance(names, list):
                        merged["background_targets"][cat] = [
                            str(n).strip().lower() for n in names if str(n).strip()
                        ]
            elif key == "options" and isinstance(value, dict):
                merged["options"].update(value)
            elif key == "protected_extra" and isinstance(value, list):
                merged["protected_extra"] = [str(n).strip().lower() for n in value if str(n).strip()]
            else:
                merged[key] = value
        return merged

    # -- удобные представления ----------------------------------------------
    def targets_by_category(self) -> dict[str, list[str]]:
        raw = self.data.get("background_targets", {})
        out: dict[str, list[str]] = {}
        for category, names in raw.items():
            if isinstance(names, list) and names:
                out[str(category)] = [str(n).strip().lower() for n in names if str(n).strip()]
        return out

    def whitelist(self) -> set[str]:
        """Объединение всех разрешённых имён."""
        names: set[str] = set()
        for group in self.targets_by_category().values():
            names.update(group)
        return names

    def protected(self) -> frozenset[str]:
        """
        Жёсткий список + пользовательский. Пользователь может расширять
        защиту, но не сужать её.
        """
        extra = self.data.get("protected_extra") or []
        return frozenset(PROTECTED_PROCESSES | {str(n).strip().lower() for n in extra if str(n).strip()})

    def options(self) -> dict:
        base = dict(DEFAULT_CONFIG["options"])
        base.update(self.data.get("options") or {})
        return base


# =========================================================================== #
#  5. SNAPSHOT MANAGER
# =========================================================================== #


@dataclass
class SnapshotEntry:
    """
    Одна запись журнала. create_time хранится не для красоты: PID в Windows
    переиспользуются, и при восстановлении мы обязаны убедиться, что перед
    нами тот же самый процесс, а не чужой с тем же номером.
    """

    pid: int
    name: str
    create_time: float = 0.0
    category: str = ""

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "name": self.name,
            "create_time": self.create_time,
            "category": self.category,
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "SnapshotEntry":
        try:
            ct = float(raw.get("create_time") or 0.0)
        except (TypeError, ValueError):
            ct = 0.0
        return cls(
            pid=int(raw.get("pid", -1)),
            name=str(raw.get("name") or ""),
            create_time=ct,
            category=str(raw.get("category") or ""),
        )


class SnapshotManager:
    """
    Файл snapshot.json — это журнал восстановления.

    Он пишется ПОСЛЕ каждого успешно замороженного процесса. Если игра
    упадёт, терминал закроют крестиком или выдернут шнур питания, при
    следующем запуске GameFocus увидит журнал и разморозит всё обратно.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def write(self, entries: list[SnapshotEntry], host: str = "") -> None:
        payload = {
            "app": APP_TITLE,
            "version": __version__,
            "created_at": utc_now_iso(),
            "host": host or os.environ.get("COMPUTERNAME", ""),
            "count": len(entries),
            "entries": [e.to_dict() for e in entries],
        }
        atomic_write_json(self.path, payload)

    def read(self) -> list[SnapshotEntry]:
        """Читает журнал. Битый файл считается мусором и удаляется."""
        if not self.path.exists():
            return []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
            raw_entries = payload.get("entries") or []
            out: list[SnapshotEntry] = []
            for raw in raw_entries:
                if isinstance(raw, dict):
                    entry = SnapshotEntry.from_dict(raw)
                    if entry.pid > 0 and entry.name:
                        out.append(entry)
            return out
        except (OSError, ValueError):
            self.clear()
            return []

    def clear(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


# =========================================================================== #
#  6. PROCESS MANAGER
# =========================================================================== #


class ProcessManager:
    """
    Поиск целей и управление их состоянием.

    Здесь живёт вся «политика безопасности»: что вообще можно заморозить.
    """

    def __init__(self, config: ConfigManager, mem_api: WindowsMemoryAPI) -> None:
        self.config = config
        self.mem_api = mem_api
        self.self_pids = self_and_ancestors()

    # -- фильтры -------------------------------------------------------------
    def _reason_to_skip(self, proc: psutil.Process, info: dict) -> Optional[str]:
        """Возвращает причину пропуска или None, если процесс можно морозить."""
        pid = info.get("pid", -1)
        name = (info.get("name") or "").lower()
        username = (info.get("username") or "").lower()

        if pid <= 4:
            return "системный PID"
        if pid in self.self_pids:
            return "сам GameFocus или его родитель"
        if not name:
            return "имя недоступно"
        if name in self.config.protected():
            return "защищённый процесс"
        if username in PROTECTED_USERS or "\\system" in username:
            return "системная служба"
        try:
            if self.mem_api.is_critical(pid):
                return "процесс помечен критичным"
        except Exception:
            pass
        return None

    # -- сканирование --------------------------------------------------------
    def find_background(self) -> tuple[list[dict], list[dict]]:
        """
        Возвращает (кандидаты, пропущенные).

        Кандидат — это словарь с готовыми к показу полями: pid, name, category,
        user, ram_mb, status, create_time.
        """
        whitelist = self.config.whitelist()
        category_of: dict[str, str] = {}
        for category, names in self.config.targets_by_category().items():
            for name in names:
                category_of.setdefault(name, category)

        candidates: list[dict] = []
        skipped: list[dict] = []

        for proc in psutil.process_iter(["pid", "name", "username", "status", "create_time"]):
            info = proc.info
            name = (info.get("name") or "").lower()
            if name not in whitelist:
                continue

            entry = {
                "pid": int(info.get("pid") or -1),
                "name": info.get("name") or name,
                "category": category_of.get(name, "другое"),
                "user": (info.get("username") or "—").split("\\")[-1],
                "status": info.get("status") or "unknown",
                "create_time": float(info.get("create_time") or 0.0),
                "ram_bytes": 0,
            }
            try:
                entry["ram_bytes"] = int(proc.memory_info().rss)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            reason = self._reason_to_skip(proc, info)
            if reason:
                entry["reason"] = reason
                skipped.append(entry)
            else:
                candidates.append(entry)

        # Самые «тяжёлые» — первыми: именно они дают основной выигрыш.
        candidates.sort(key=lambda e: e["ram_bytes"], reverse=True)
        skipped.sort(key=lambda e: e["name"].lower())
        return candidates, skipped

    # -- действия ------------------------------------------------------------
    @staticmethod
    def suspend(proc: psutil.Process) -> tuple[bool, str]:
        """
        Ставим процесс на паузу.

        psutil на Windows вызывает NtSuspendProcess: потоки перестают
        получать кванты, но память, дескрипторы и состояние остаются
        целыми. Для программы это выглядит как «зависание на паузе»,
        снять которое умеет только NtResumeProcess.
        """
        try:
            proc.suspend()
            return True, ""
        except psutil.NoSuchProcess:
            return False, "процесс уже завершился"
        except psutil.AccessDenied:
            return False, "нужны права администратора"
        except Exception as exc:  # noqa: BLE001 - показываем текст ошибки как есть
            return False, str(exc)

    @staticmethod
    def resume(entry: SnapshotEntry) -> tuple[str, str]:
        """
        Разморозка по записи журнала. Возвращает (статус, пояснение).

        Статусы: 'resumed' | 'gone' | 'mismatch' | 'error'.
        """
        try:
            proc = psutil.Process(entry.pid)
        except psutil.NoSuchProcess:
            return "gone", "процесс уже завершён"
        except psutil.AccessDenied:
            return "error", "нет доступа"

        # Проверка на переиспользованный PID: время старта должно совпасть.
        if entry.create_time:
            try:
                actual = float(proc.create_time())
            except psutil.Error:
                actual = 0.0
            if actual and abs(actual - entry.create_time) > 1.0:
                return "mismatch", "PID занят другим процессом"

        try:
            proc.resume()
            return "resumed", ""
        except psutil.NoSuchProcess:
            return "gone", "процесс завершился во время разморозки"
        except psutil.AccessDenied:
            return "error", "нужны права администратора"
        except Exception as exc:  # noqa: BLE001
            return "error", str(exc)

    def build_entry(self, info: dict) -> SnapshotEntry:
        return SnapshotEntry(
            pid=int(info["pid"]),
            name=str(info["name"]),
            create_time=float(info.get("create_time") or 0.0),
            category=str(info.get("category") or ""),
        )


# =========================================================================== #
#  7. MEMORY OPTIMIZER
# =========================================================================== #


class MemoryOptimizer:
    """
    Очистка рабочих наборов всех доступных процессов.

    Считаем освобождённое двумя способами и показываем оба:
      * сумма падений RSS по процессам — сколько отдали именно мы;
      * прирост System Available — сколько реально стало доступно системе.
    """

    def __init__(self, console: Console, api: WindowsMemoryAPI) -> None:
        self.console = console
        self.api = api

    # -- вспомогательное -----------------------------------------------------
    @staticmethod
    def _all_processes() -> list[psutil.Process]:
        procs: list[psutil.Process] = []
        for proc in psutil.process_iter(["pid"]):
            procs.append(proc)
        return procs

    @staticmethod
    def _rss_map(procs: list[psutil.Process]) -> dict[int, int]:
        out: dict[int, int] = {}
        for proc in procs:
            try:
                out[proc.pid] = int(proc.memory_info().rss)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return out

    # -- основной сценарий ---------------------------------------------------
    def optimize(self) -> dict:
        """
        Выполняет очистку и возвращает статистику:

            {
                "freed_bytes": int,          # сумма падений RSS
                "available_gain_bytes": int, # прирост доступной памяти
                "trimmed": int,              # сколько процессов удалось обработать
                "failed": int,               # сколько не пустило (обычно системные)
                "before_percent": float,     # занятость ОЗУ до
                "after_percent": float,      # занятость ОЗУ после
                "elapsed": float,
            }
        """
        started = time.perf_counter()
        vm_before = psutil.virtual_memory()
        procs = self._all_processes()

        with Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=34, complete_style="cyan", finished_style="green"),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        ) as progress:
            # Проход 1: запоминаем исходный RSS.
            task = progress.add_task("Читаю рабочие наборы...", total=len(procs))
            rss_before: dict[int, int] = {}
            for proc in procs:
                try:
                    rss_before[proc.pid] = int(proc.memory_info().rss)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                progress.advance(task)

            # Проход 2: собственно EmptyWorkingSet.
            task = progress.add_task("Очищаю неиспользуемый кэш ОЗУ...", total=len(procs))
            trimmed = 0
            failed = 0
            for proc in procs:
                if self.api.trim(proc.pid):
                    trimmed += 1
                else:
                    failed += 1
                progress.advance(task)

            # Проход 3: пересчитываем RSS, чтобы честно измерить результат.
            task = progress.add_task("Замеряю результат...", total=len(procs))
            rss_after = self._rss_map(procs)
            progress.advance(task, len(procs))

        elapsed = time.perf_counter() - started
        freed = 0
        for pid, before in rss_before.items():
            after = rss_after.get(pid)
            if after is not None and before > after:
                freed += before - after

        vm_after = psutil.virtual_memory()
        available_gain = max(0, int(vm_after.available) - int(vm_before.available))

        return {
            "freed_bytes": int(freed),
            "available_gain_bytes": available_gain,
            "trimmed": trimmed,
            "failed": failed,
            "before_percent": float(vm_before.percent),
            "after_percent": float(vm_after.percent),
            "elapsed": elapsed,
        }


# =========================================================================== #
#  8. ПРИЛОЖЕНИЕ (ИНТЕРФЕЙС + СЦЕНАРИИ)
# =========================================================================== #

CATEGORY_STYLE = {
    "browsers": ("🌐", "green"),
    "launchers": ("🎮", "magenta"),
    "messengers": ("💬", "cyan"),
    "cloud_sync": ("☁", "blue"),
}

CATEGORY_LABEL = {
    "browsers": "браузеры",
    "launchers": "лаунчеры",
    "messengers": "мессенджеры",
    "cloud_sync": "облако/синхронизация",
}


class GameFocusApp:
    """Собирает вместе конфиг, снимок, процессы и память."""

    def __init__(self, base_dir: Path, dry_run: bool = False, console: Optional[Console] = None) -> None:
        self.console = console or Console(highlight=False)
        self.base_dir = Path(base_dir)
        self.dry_run = dry_run

        self.config_path = self.base_dir / "config.json"
        self.snapshot_path = self.base_dir / "snapshot.json"

        self.mem_api = WindowsMemoryAPI()
        self.config = ConfigManager(self.config_path, self.console)
        self.snapshot = SnapshotManager(self.snapshot_path)
        self.processes = ProcessManager(self.config, self.mem_api)
        self.memory = MemoryOptimizer(self.console, self.mem_api)

        # Пока в журнале есть записи, аварийный выход должен их разморозить.
        atexit.register(self._emergency_restore)

    # ---------------------------------------------------------------- вывод --
    def banner(self) -> None:
        grid = Table.grid(padding=(0, 1))
        grid.add_column(justify="left")
        grid.add_row(
            Text(f"{APP_TITLE} {__version__}", style="bold white"),
            Text("Snapshot & Boost для Windows", style="cyan"),
        )
        grid.add_row(
            Text("пауза фона · очистка ОЗУ · безопасный откат", style="grey62"),
            Text(""),
        )
        self.console.print(Panel(Align.left(grid), border_style="cyan", box=ROUNDED, padding=(0, 2)))

        badges = Text()
        badges.append("  psutil + rich  ", style="black on cyan")
        badges.append(" ")
        badges.append(" права администратора", style="black on green" if is_admin() else "black on yellow")
        badges.append(" " + ("✓ есть" if is_admin() else "нет доступа")
                     , style="green" if is_admin() else "yellow")
        self.console.print(badges)
        self.console.print()

    def main_menu(self) -> str:
        self.console.print(Rule(style="grey37"))
        table = Table.grid(padding=(0, 2))
        table.add_column(justify="right", style="bold cyan", width=3)
        table.add_column()
        table.add_row("1", "Snapshot & Boost — заморозить фон и очистить ОЗУ")
        table.add_row("2", "Восстановить процессы из снимка")
        table.add_row("3", "Живой монитор CPU / RAM")
        table.add_row("4", "Показать конфиг и защищённые процессы")
        table.add_row("0", "Выход")
        self.console.print(table)
        self.console.print(Rule(style="grey37"))
        return Prompt.ask(
            "[bold]Выберите пункт[/]",
            choices=["0", "1", "2", "3", "4"],
            default="1",
            show_choices=False,
        )

    def _info(self, message: str) -> None:
        self.console.print(f"[cyan]·[/] {message}")

    def _ok(self, message: str) -> None:
        self.console.print(f"[green]✓[/] {message}")

    def _warn(self, message: str) -> None:
        self.console.print(f"[yellow]![/] {message}")

    def _err(self, message: str) -> None:
        self.console.print(f"[red]✗[/] {message}")

    # ------------------------------------------------------------- сценарии --
    def run(self, args: argparse.Namespace) -> int:
        self.banner()

        if args.restore:
            return self.do_restore()

        if args.monitor:
            return self.do_monitor()

        if not self._recover_stale_snapshot():
            return 1

        while True:
            try:
                choice = self.main_menu()
            except (EOFError, KeyboardInterrupt):
                self.console.print()
                return 0

            if choice == "0":
                return 0
            if choice == "1":
                self.do_boost()
            elif choice == "2":
                self.do_restore()
            elif choice == "3":
                self.do_monitor()
            elif choice == "4":
                self.do_show_config()

    # -- восстановление после сбоя -------------------------------------------
    def _recover_stale_snapshot(self) -> bool:
        """
        Стартовая проверка: остался ли snapshot.json от прошлого запуска.
        Возвращает False, только если пользователь отказался и решил выйти.
        """
        entries = self.snapshot.read()
        if not entries:
            return True

        self.console.print(
            Panel(
                Text.assemble(
                    ("Найден незакрытый снимок предыдущей сессии.\n", "yellow"),
                    (
                        f"В нём {len(entries)} замороженных процессов — возможно, "
                        "прошлый запуск завершился аварийно.\n",
                        "white",
                    ),
                    ("Сейчас они будут разморожены.", "cyan"),
                ),
                border_style="yellow",
                box=ROUNDED,
                title="[yellow]Восстановление[/]",
            )
        )
        self.console.print(self._snapshot_table(entries))
        self.do_restore()
        return True

    # -- Snapshot & Boost ----------------------------------------------------
    def do_boost(self) -> None:
        opts = self.config.options()

        # Если журнал уже есть, сначала наводим порядок: иначе два снимка
        # смешаются и откат станет непредсказуемым.
        if self.snapshot.exists():
            self._warn("Найден предыдущий снимок — сначала восстановлю его.")
            self.do_restore()

        self.console.print(Rule("[bold]Поиск фоновых процессов[/]", style="cyan"))
        with self.console.status("[cyan]Сканирую процессы...[/]", spinner="dots"):
            candidates, skipped = self.processes.find_background()

        if skipped:
            self.console.print(
                f"[grey62]Пропущено из белого списка по соображениям безопасности: "
                f"{len(skipped)}[/]"
            )

        if not candidates:
            self._ok("Фоновых процессов из белого списка не найдено — очищаю только память.")
            self.console.print()
            self._run_memory_cleanup()
            self.console.print()
            return

        self.console.print(self._candidates_table(candidates))
        total_ram = sum(c["ram_bytes"] for c in candidates)
        self.console.print(
            f"[grey62]Итого:[/] [bold]{len(candidates)}[/] процессов, "
            f"[bold]{human_mb(total_ram)}[/] резидентной памяти. "
            f"Ни один из них не будет закрыт — только поставлен на паузу."
        )
        self.console.print()

        if self.dry_run:
            self._warn("Режим --dry-run: ничего не заморожено, снимок не создан.")
            return

        if opts.get("confirm_before_suspend", True):
            if not Confirm.ask(f"[bold]Заморозить {len(candidates)} процессов?[/]", default=True):
                self._info("Отменено. Ничего не изменено.")
                return

        self.console.print()
        self._suspend_all(candidates)
        self.console.print()
        self._run_memory_cleanup()
        self.console.print()

        self._enter_game_session()

    def _candidates_table(self, candidates: list[dict]) -> Panel:
        table = Table(
            box=ROUNDED,
            border_style="cyan",
            header_style="bold cyan",
            expand=False,
            pad_edge=False,
        )
        table.add_column("PID", justify="right", style="grey70", width=7)
        table.add_column("Процесс", style="white", min_width=18)
        table.add_column("Категория", style="grey70", width=20)
        table.add_column("Пользователь", style="grey70", width=12)
        table.add_column("ОЗУ", justify="right", style="green", width=9)

        for item in candidates:
            icon, color = CATEGORY_STYLE.get(item["category"], ("•", "white"))
            label = CATEGORY_LABEL.get(item["category"], item["category"])
            table.add_row(
                str(item["pid"]),
                escape(item["name"]),
                Text(f"{icon} {label}", style=color),
                escape(str(item["user"])),
                human_mb(item["ram_bytes"]),
            )

        return Panel(
            table,
            title=f"[bold]Найдено фоновых процессов: {len(candidates)}[/]",
            border_style="cyan",
            box=ROUNDED,
        )

    def _suspend_all(self, candidates: list[dict]) -> None:
        """
        Замораживаем по одному и после каждого успеха переписываем журнал.
        Такая «журналируемость» — главная страховка: что бы ни случилось,
        на диске всегда лежит актуальный список того, кого надо разморозить.
        """
        entries: list[SnapshotEntry] = []
        self.snapshot.clear()

        with Progress(
            SpinnerColumn(style="magenta"),
            TextColumn("[bold magenta]{task.description}"),
            BarColumn(bar_width=34, complete_style="magenta", finished_style="green"),
            MofNCompleteColumn(),
            console=self.console,
            transient=True,
        ) as progress:
            task = progress.add_task("Ставлю процессы на паузу...", total=len(candidates))
            for item in candidates:
                try:
                    proc = psutil.Process(item["pid"])
                except psutil.NoSuchProcess:
                    progress.advance(task)
                    continue

                ok, reason = self.processes.suspend(proc)
                if ok:
                    entries.append(self.processes.build_entry(item))
                    self.snapshot.write(entries)
                else:
                    progress.console.print(
                        f"  [yellow]![/] {escape(item['name'])} (PID {item['pid']}): {escape(reason)}"
                    )
                progress.advance(task)

        if entries:
            self.snapshot.write(entries)
            self._ok(f"Заморожено процессов: [bold]{len(entries)}[/] — снимок сохранён в snapshot.json")
        else:
            self._warn("Не удалось заморозить ни один процесс.")

    # -- очистка памяти ------------------------------------------------------
    def _run_memory_cleanup(self) -> None:
        if not self.config.options().get("clear_memory", True):
            self._info("Очистка ОЗУ отключена в config.json (options.clear_memory).")
            return

        if not is_admin():
            self._warn(
                "Запуск без прав администратора: часть системных процессов "
                "не пустит к своему рабочему набору."
            )

        self.console.print(Rule("[bold]Очистка оперативной памяти[/]", style="green"))
        stats = self.memory.optimize()

        table = Table(box=ROUNDED, border_style="green", show_header=False, pad_edge=False)
        table.add_column(style="grey62", width=26)
        table.add_column(style="bold white")
        table.add_row("Освобождено (RSS)", f"[bold green]{human_mb(stats['freed_bytes'])}[/]")
        table.add_row("Доступно системе", f"+{human_mb(stats['available_gain_bytes'])}")
        table.add_row(
            "Загрузка ОЗУ",
            f"{stats['before_percent']:.1f}% → [bold]{stats['after_percent']:.1f}%[/]",
        )
        table.add_row("Обработано процессов", f"{stats['trimmed']} (пропущено {stats['failed']})")
        table.add_row("Время", f"{stats['elapsed']:.2f} c")

        self.console.print(
            Panel(table, title="[bold green]Результат очистки[/]", border_style="green", box=ROUNDED)
        )
        self.console.print(
            "[grey62]EmptyWorkingSet выгружает «холодные» страницы в файл подкачки: "
            "память вернётся системе, а данные при следующем обращении поднимутся "
            "обратно автоматически.[/]"
        )

    # -- игровой режим -------------------------------------------------------
    def _enter_game_session(self) -> None:
        entries = self.snapshot.read()
        self.console.print(
            Panel(
                Text.assemble(
                    ("ИГРОВОЙ РЕЖИМ АКТИВЕН\n\n", "bold magenta"),
                    (
                        "Фоновые процессы заморожены, кэш ОЗУ очищен.\n"
                        "Запускайте игру. Нажмите ",
                        "white",
                    ),
                    ("Q", "bold black on yellow"),
                    (" (или Esc) для выхода и восстановления системы.", "white"),
                ),
                border_style="magenta",
                box=ROUNDED,
                title=f"[bold magenta]Заморожено: {len(entries)}[/]",
            )
        )

        started = time.monotonic()
        psutil.cpu_percent(interval=None)  # первый вызов всегда врёт — прогреваем
        try:
            with Live(
                self._render_session(entries, started),
                console=self.console,
                refresh_per_second=4,
                transient=False,
            ) as live:
                while True:
                    key = self._read_key()
                    if key is not None and key.lower() in ("q", "й", "k", "\x1b"):
                        break
                    live.update(self._render_session(entries, started))
                    time.sleep(0.5)
        except KeyboardInterrupt:
            self.console.print()
            self._warn("Прервано с клавиатуры — восстанавливаю процессы.")

        self.console.print()
        self.do_restore()

    @staticmethod
    def _read_key() -> Optional[str]:
        """
        Неблокирующее чтение клавиши. msvcrt есть только на Windows;
        на других ОС просто ждём Ctrl+C (программа всё равно Windows-only).
        """
        if not is_windows():
            return None
        try:
            import msvcrt

            if msvcrt.kbhit():
                return msvcrt.getwch()
        except Exception:
            return None
        return None

    def _render_session(self, entries: list[SnapshotEntry], started: float) -> Panel:
        cpu = psutil.cpu_percent(interval=None)
        vm = psutil.virtual_memory()
        elapsed = int(time.monotonic() - started)
        hh, rem = divmod(elapsed, 3600)
        mm, ss = divmod(rem, 60)

        body = Table.grid(padding=(0, 2))
        body.add_column(justify="right", style="grey62", width=10)
        body.add_column()
        body.add_row("CPU", render_bar(cpu))
        body.add_row("RAM", render_bar(vm.percent))
        body.add_row("Память", f"[white]{human_mb(vm.used)}[/] / {human_mb(vm.total)}")
        body.add_row("Заморожено", f"[magenta]{len(entries)}[/] процессов")
        body.add_row("Сессия", f"{hh:02d}:{mm:02d}:{ss:02d}")

        footer = Text("  [Q] выйти из игрового режима и разморозить фон  ", style="black on yellow")
        return Panel(
            Group(body, Text(""), Align.center(footer)),
            title="[bold magenta]ИГРОВОЙ РЕЖИМ[/]",
            border_style="magenta",
            box=ROUNDED,
        )

    # -- восстановление ------------------------------------------------------
    def _snapshot_table(self, entries: list[SnapshotEntry]) -> Panel:
        table = Table(box=ROUNDED, border_style="yellow", header_style="bold yellow", pad_edge=False)
        table.add_column("PID", justify="right", style="grey70", width=7)
        table.add_column("Процесс", style="white")
        table.add_column("Категория", style="grey70")
        for entry in entries:
            label = CATEGORY_LABEL.get(entry.category, entry.category or "—")
            table.add_row(str(entry.pid), escape(entry.name), label)
        return Panel(table, title="[yellow]Журнал снимка[/]", border_style="yellow", box=ROUNDED)

    def do_restore(self) -> int:
        entries = self.snapshot.read()
        if not entries:
            self._info("Снимок пуст — восстанавливать нечего.")
            return 0

        self.console.print(Rule("[bold]Восстановление процессов[/]", style="green"))
        resumed = gone = mismatch = errors = 0

        with Progress(
            SpinnerColumn(style="green"),
            TextColumn("[bold green]{task.description}"),
            BarColumn(bar_width=34, complete_style="green", finished_style="green"),
            MofNCompleteColumn(),
            console=self.console,
            transient=True,
        ) as progress:
            task = progress.add_task("Размораживаю...", total=len(entries))
            for entry in entries:
                status, reason = self.processes.resume(entry)
                if status == "resumed":
                    resumed += 1
                elif status == "gone":
                    gone += 1
                elif status == "mismatch":
                    mismatch += 1
                    progress.console.print(
                        f"  [yellow]![/] {escape(entry.name)} (PID {entry.pid}): {escape(reason)}"
                    )
                else:
                    errors += 1
                    progress.console.print(
                        f"  [red]✗[/] {escape(entry.name)} (PID {entry.pid}): {escape(reason)}"
                    )
                progress.advance(task)

        self.snapshot.clear()

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="grey62", width=14)
        summary.add_column(style="bold white")
        summary.add_row("Разморожено", f"[green]{resumed}[/]")
        if gone:
            summary.add_row("Уже закрыты", str(gone))
        if mismatch:
            summary.add_row("PID переиспользован", f"[yellow]{mismatch}[/]")
        if errors:
            summary.add_row("Ошибки", f"[red]{errors}[/]")

        self.console.print(
            Panel(summary, title="[bold green]Система восстановлена[/]", border_style="green", box=ROUNDED)
        )
        self.console.print("[grey62]Журнал snapshot.json удалён — отката больше нет.[/]")
        return 0

    def _emergency_restore(self) -> None:
        """
        Вызывается при любом выходе из интерпретатора. Если программа
        упала или терминал закрыли крестиком, процессы не останутся
        замороженными навсегда.
        """
        try:
            entries = self.snapshot.read()
            if not entries:
                return
            for entry in entries:
                self.processes.resume(entry)
            self.snapshot.clear()
        except Exception:
            # Аварийный обработчик не имеет права бросать исключения.
            pass

    # -- монитор -------------------------------------------------------------
    def do_monitor(self) -> int:
        self.console.print(Rule("[bold]Живой монитор[/]", style="cyan"))
        self.console.print("[grey62]Выход — Q или Ctrl+C.[/]")
        psutil.cpu_percent(interval=None)
        started = time.monotonic()
        try:
            with Live(self._render_monitor(started), console=self.console, refresh_per_second=2) as live:
                while True:
                    key = self._read_key()
                    if key is not None and key.lower() in ("q", "й", "k", "\x1b"):
                        break
                    live.update(self._render_monitor(started))
                    time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        self.console.print()
        return 0

    def _render_monitor(self, started: float) -> Panel:
        cpu = psutil.cpu_percent(interval=None)
        per_core = psutil.cpu_percent(interval=None, percpu=True)
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()

        body = Table.grid(padding=(0, 2))
        body.add_column(justify="right", style="grey62", width=10)
        body.add_column()
        body.add_row("CPU", render_bar(cpu, width=40))
        body.add_row("RAM", render_bar(vm.percent, width=40))
        body.add_row("Swap", render_bar(swap.percent, width=40))
        body.add_row("Память", f"{human_mb(vm.used)} / {human_mb(vm.total)}  [grey62](свободно {human_mb(vm.available)})[/]")

        # Топ-5 процессов по памяти — быстрый способ увидеть виновника.
        top = Table(box=ROUNDED, border_style="grey37", header_style="bold grey62", pad_edge=False)
        top.add_column("PID", justify="right", style="grey70", width=7)
        top.add_column("Процесс", style="white")
        top.add_column("ОЗУ", justify="right", style="green", width=9)
        rows: list[tuple[int, str, int]] = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                rows.append((proc.info["pid"], proc.info["name"] or "?", proc.memory_info().rss))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        rows.sort(key=lambda r: r[2], reverse=True)
        for pid, name, rss in rows[:5]:
            top.add_row(str(pid), escape(name), human_mb(rss))

        cores = " ".join(f"{c:4.0f}" for c in per_core[:16])
        elapsed = int(time.monotonic() - started)

        return Panel(
            Group(
                body,
                Text(""),
                Text(f"Ядра: {cores}", style="grey62"),
                Text(""),
                top,
                Text(""),
                Text(f"Наблюдение: {elapsed} c   ·   Q — выход", style="grey62"),
            ),
            title="[bold cyan]Нагрузка системы[/]",
            border_style="cyan",
            box=ROUNDED,
        )

    # -- конфиг --------------------------------------------------------------
    def do_show_config(self) -> None:
        self.console.print(Rule("[bold]Конфигурация[/]", style="cyan"))
        self.console.print(f"[grey62]Файл:[/] {escape(str(self.config.path))}")

        targets = Table(box=ROUNDED, border_style="cyan", header_style="bold cyan", pad_edge=False)
        targets.add_column("Категория", style="white")
        targets.add_column("Процессов", justify="right", style="green", width=10)
        targets.add_column("Примеры", style="grey62")
        for category, names in self.config.targets_by_category().items():
            icon, color = CATEGORY_STYLE.get(category, ("•", "white"))
            targets.add_row(
                Text(f"{icon} {CATEGORY_LABEL.get(category, category)}", style=color),
                str(len(names)),
                escape(", ".join(names[:4]) + ("…" if len(names) > 4 else "")),
            )
        self.console.print(targets)

        protected = sorted(self.config.protected())
        preview = ", ".join(protected[:12]) + (f" … всего {len(protected)}" if len(protected) > 12 else "")
        self.console.print(
            Panel(
                Text.assemble(
                    ("Эти процессы не будут заморожены никогда:\n", "yellow"),
                    (preview, "grey62"),
                ),
                title="[bold yellow]Защитный список[/]",
                border_style="yellow",
                box=ROUNDED,
            )
        )

        opts = self.config.options()
        opt_table = Table(box=ROUNDED, border_style="grey37", show_header=False, pad_edge=False)
        opt_table.add_column(style="grey62", width=30)
        opt_table.add_column(style="white")
        for key, value in opts.items():
            opt_table.add_row(key, str(value))
        self.console.print(Panel(opt_table, title="[bold]Опции[/]", border_style="grey37", box=ROUNDED))


# =========================================================================== #
#  9. ТОЧКА ВХОДА
# =========================================================================== #


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="gamefocus",
        description="GameFocus CLI — безопасная оптимизация Windows для игр (Snapshot & Boost).",
    )
    parser.add_argument(
        "--restore",
        action="store_true",
        help="только восстановить процессы из snapshot.json и выйти",
    )
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="только открыть живой монитор CPU/RAM",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="показать найденные процессы, ничего не замораживая",
    )
    parser.add_argument(
        "--dir",
        default=None,
        help="каталог для config.json и snapshot.json (по умолчанию — папка скрипта)",
    )
    parser.add_argument("--version", action="version", version=f"{APP_TITLE} {__version__}")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    enable_utf8_console()

    if not is_windows():
        sys.stderr.write("GameFocus CLI работает только на Windows.\n")
        return 2

    args = parse_args(argv)
    base_dir = Path(args.dir).expanduser().resolve() if args.dir else Path(__file__).resolve().parent

    app = GameFocusApp(base_dir=base_dir, dry_run=args.dry_run)
    try:
        return app.run(args)
    except KeyboardInterrupt:
        app.console.print()
        app.console.print("[yellow]Прервано. Проверяю снимок...[/]")
        app._emergency_restore()
        return 130
    except Exception as exc:  # noqa: BLE001 - последний рубеж
        app.console.print()
        app.console.print(f"[red]Непредвиденная ошибка:[/] {escape(str(exc))}")
        app.console.print("[yellow]Пытаюсь восстановить замороженные процессы...[/]")
        app._emergency_restore()
        return 1


if __name__ == "__main__":
    sys.exit(main())
