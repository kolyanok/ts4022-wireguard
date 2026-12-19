#!/usr/bin/env python3
"""TS-4022. Оформление шапки и страницы входа. Python 3.9+, только доверенная LAN."""
import argparse
import hashlib
import importlib.util
import ipaddress
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

BASE = Path(__file__).resolve().parent
BINARY = BASE / "logo-mips"
LOGO_SHA256 = "eb583f79cc839e2be36aa07ef276ca4cfa19cec4566cd0fa1165923aac0cda05"
_spec = importlib.util.spec_from_file_location("ts4022_setup", BASE / "setup.py")
setup = importlib.util.module_from_spec(_spec)
try:
    _spec.loader.exec_module(setup)
except OSError:
    sys.exit("Не удалось прочитать setup.py. Распакуй архив целиком.")

MODES = {
    "both": "Новые логотипы в шапке и на странице входа.",
    "login": "Новый логотип только на странице входа. Шапка вернётся к штатному виду.",
    "header": "Новый логотип только в шапке. На странице входа вернётся штатный логотип.",
    "undo": "Возврат обоих штатных логотипов и службы WG 0.6.1.",
}


def command(addr, port, data, mode):
    ip = ipaddress.IPv4Address(addr)
    if (ip not in setup.LAN or str(ip) in (setup.ROUTER, "192.168.0.0", "192.168.0.255")
            or mode not in MODES or not isinstance(port, int) or not 1024 <= port <= 65535 or not data):
        raise ValueError("Проверь адрес Mac и параметры передачи.")
    # Stock BusyBox has md5sum for transfer errors. Use a trusted local network.
    digest = hashlib.md5(data, usedforsecurity=False).hexdigest()
    return (
        f"(umask 077; d=/run/tslogo.{secrets.token_hex(8)}; "
        "grep -q ' /run tmpfs ' /proc/mounts && "
        "awk '/^MemAvailable:/ {n=$2} END {exit (n<28672)}' /proc/meminfo && "
        """mkdir "$d" && trap 'cd / && rm -r "$d"' EXIT && cd "$d" && """
        f"nc {ip} {port} </dev/null | head -c {len(data)} > app && "
        f"echo '{digest}  app' | md5sum -c - && chmod 700 app && "
        f"./app {mode}) || echo LOGO_STOP"
    )


def send_once(listener, data, timeout=180):
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout()
        listener.settimeout(remaining)
        sock, (ip, _) = listener.accept()
        with sock:
            if ip != setup.ROUTER:
                continue
            sock.settimeout(60)
            sock.sendall(data)
            return


def main(argv=None):
    parser = argparse.ArgumentParser(description="Оформление TS-4022 с установленным TS4022-Always 0.6.1 или 0.6.2.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--login-only", dest="mode", action="store_const", const="login", help=MODES["login"])
    group.add_argument("--header-only", dest="mode", action="store_const", const="header", help=MODES["header"])
    group.add_argument("--undo", dest="mode", action="store_const", const="undo", help=MODES["undo"])
    parser.set_defaults(mode="both")
    parser.add_argument("--dry-run", action="store_true", help="Проверить файл на Mac без передачи.")
    args = parser.parse_args(argv)
    data = setup.read_checked(BINARY, LOGO_SHA256)
    print(MODES[args.mode])
    if args.dry_run:
        print("SHA-256 файла logo-mips совпадает. Сетевых подключений не было.")
        return
    if args.mode != "undo":
        print("Обновление службы WG 0.6.1 до 0.6.2 или смена оформления в 0.6.2.")
        print("Изменятся утилита службы, манифест и настройка логотипов. Логотип входа виден до авторизации.")
    print("Профиль WG сохраняется, останавливать туннель не требуется.")
    print("Используй только доверенную локальную сеть. Дождись результата на роутере.")
    addr = setup.local_ipv4()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((addr, 0))
        listener.listen(2)
        print("За 3 минуты вставь строку целиком в открытую консоль TS-4022 с приглашением #.\n")
        print(command(addr, listener.getsockname()[1], data, args.mode), flush=True)
        send_once(listener, data)
    expected = "LOGO_OFF" if args.mode == "undo" else "LOGO_OK"
    print(f"\nФайл отправлен. Дождись {expected} на роутере, затем обнови страницу через Cmd+Shift+R.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nПередача остановлена. Проверь вывод на роутере.")
    except socket.timeout:
        sys.exit("Истекло время ожидания. Проверь консоль TS-4022 и разрешение локальной сети на Mac.")
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
