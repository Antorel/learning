"""Запуск локального экземпляра AuthCorrelator."""

import argparse
import hashlib
import http.client
import json
import os
import socket
import sys
import webbrowser
from pathlib import Path
from threading import Thread
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
IDENTITY_PATH = "/authcorrelator/instance"
IDENTITY = {
    "application": "authcorrelator-v1",
    "project": hashlib.sha256(os.fsencode(os.path.normcase(str(ROOT)))).hexdigest(),
}


def linux_listener_pid(port: int, proc: Path = Path("/proc")) -> int | None:
    """Проверить команду, каталог проекта и сокет слушателя в Linux."""
    endpoint = f"0100007F:{port:04X}"
    try:
        rows = (proc / "net/tcp").read_text(encoding="ascii").splitlines()[1:]
        inodes = {fields[9] for row in rows if len(fields := row.split()) > 9
                  and fields[1] == endpoint and fields[3] == "0A"}
        if not inodes:
            return None
        candidates = list(proc.iterdir())
    except (OSError, UnicodeError):
        return None

    for process in candidates:
        if not process.name.isascii() or not process.name.isdecimal():
            continue
        try:
            args = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")[1:]
            if args[:2] == [b"-X", b"utf8"]:
                args = args[2:]
            if args[:2] == [b"-m", b"authcorrelator.launch"]:
                script = ROOT / "app.py"
            elif args[:3] == [b"-m", b"streamlit", b"run"] and len(args) >= 4:
                script = (process / "cwd").resolve(strict=True) / os.fsdecode(args[3])
            else:
                continue
            if (process / "cwd").resolve(strict=True) != ROOT or script.resolve(strict=True) != ROOT / "app.py":
                continue
            for descriptor in (process / "fd").iterdir():
                try:
                    target = os.readlink(descriptor)
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]") and target[8:-1] in inodes:
                    return int(process.name)
        except (OSError, ValueError):
            continue
    return None


def instance_pid(port: int) -> int | None:
    if sys.platform.startswith("linux"):
        return linux_listener_pid(port)
    connection = http.client.HTTPConnection(HOST, port, timeout=0.5)
    try:
        connection.request("GET", IDENTITY_PATH)
        response = connection.getresponse()
        if response.status != 200 or response.getheader("Content-Type") != "application/json":
            return None
        data = json.loads(response.read(512))
        if isinstance(data, dict) and all(data.get(key) == value for key, value in IDENTITY.items()):
            pid = data.get("pid")
            if type(pid) is int and pid > 0:
                return pid
    except (OSError, ValueError, http.client.HTTPException):
        pass
    finally:
        connection.close()
    return None


def can_bind(port: int) -> bool:
    with socket.socket() as probe:
        if os.name != "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            return False
    return True


def open_browser(url: str) -> None:
    try:
        if webbrowser.open(url):
            return
    except (OSError, webbrowser.Error):
        pass
    print(f"Откройте адрес в браузере вручную: {url}", flush=True)


def http_ready(port: int) -> bool:
    connection = http.client.HTTPConnection(HOST, port, timeout=0.5)
    try:
        connection.request("GET", "/_stcore/health")
        response = connection.getresponse()
        return response.status == 200 and response.read(16).strip() == b"ok"
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def open_when_ready(port: int, url: str, pid: int) -> bool:
    deadline = monotonic() + 30
    while monotonic() < deadline:
        if http_ready(port) and instance_pid(port) == pid:
            open_browser(url)
            return True
        sleep(0.15)
    print(f"Сервер не подтвердил готовность на {url}. Проверьте сообщения запуска.", file=sys.stderr)
    return False


def handle_conflict(port: int, url: str, no_browser: bool) -> int:
    if (pid := instance_pid(port)) is not None:
        print(f"AuthCorrelator уже запущен: {url}", flush=True)
        return 0 if no_browser or open_when_ready(port, url, pid) else 1
    alternative_port = 8767 if port == 8766 else 8766
    if os.name == "nt":
        diagnose = f'netstat -ano -p tcp | Select-String ":{port}"'
        alternative = rf".\scripts\windows\start.ps1 -Port {alternative_port}"
    else:
        diagnose = f"ss -ltnp 'sport = :{port}'"
        alternative = f"bash scripts/linux/start.sh --port {alternative_port}"
    print(f"Порт {port} занят или недоступен. Экземпляр AuthCorrelator не подтверждён.\n"
          f"Диагностика: {diagnose}\nАльтернативный запуск: {alternative}", file=sys.stderr)
    return 1


def run_streamlit(port: int) -> None:
    if sys.platform.startswith("linux"):
        from streamlit.web import cli

        # Тот же CLI и параметры, что у прямого python -m streamlit run app.py.
        cli.main(args=[
            "run", "app.py", "--server.address", HOST, "--server.port", str(port),
            "--server.headless", "true", "--browser.serverAddress", HOST, "--browser.serverPort", str(port),
            "--browser.gatherUsageStats", "false", "--server.baseUrlPath", "",
        ], prog_name="streamlit")
        return

    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from streamlit import App

    async def identify(_request):
        return JSONResponse({**IDENTITY, "pid": os.getpid()})

    App(ROOT / "app.py", routes=[Route(IDENTITY_PATH, identify)]).run(config={
        "server.address": HOST, "server.port": port, "server.headless": True,
        "browser.serverAddress": HOST, "browser.serverPort": port, "browser.gatherUsageStats": False,
    })


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Запустить локальный AuthCorrelator.")
    parser.add_argument("--port", type=int, default=8765, help="локальный порт, по умолчанию 8765")
    parser.add_argument("--no-browser", action="store_true", help="запустить без открытия браузера")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Допустимый диапазон порта от 1 до 65535.")
    url = f"http://{HOST}:{args.port}"
    if not can_bind(args.port):
        return handle_conflict(args.port, url, args.no_browser)

    if not args.no_browser:
        Thread(target=open_when_ready, args=(args.port, url, os.getpid()), daemon=True).start()
    try:
        run_streamlit(args.port)
    except KeyboardInterrupt:
        return 0
    except SystemExit as error:
        # Параллельный запуск может занять порт между проверкой и привязкой.
        if error.code and not can_bind(args.port):
            return handle_conflict(args.port, url, args.no_browser)
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
