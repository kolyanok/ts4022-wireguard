#!/usr/bin/env python3
"""TS4022-Always. Одноразовая отправка профиля WireGuard с Mac. Python 3.9+."""

import argparse
import base64
import binascii
import hashlib
import hmac
import ipaddress as ip
import json
from pathlib import Path
import platform
import re
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import time

EXPECTED = "889ab9f775683c6e5028f38c49060ac17310468acde9fe8562946cb500e3b3ca"
MODULE_SHA256 = "d4ed55e44eb4caf92bd55c13be8535963de33dec2128f54aca864f0444789bd2"
SERVICE_SHA256 = "e69ef2f516fb0124490fb91745e7ce8ad0d8d6714cc2442df706842b527d9447"
BINARY = Path(__file__).resolve().with_name("setup-mips")
ROUTER = "192.168.0.1"
LAN = ip.IPv4Network("192.168.0.0/24")


def read_checked(path, expected):
    try:
        data = path.read_bytes()
    except OSError:
        raise ValueError(f"Не удалось прочитать {path.name}. Распакуй архив целиком.") from None
    if not data or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Контрольная сумма {path.name} не совпала. Передача отменена.")
    return data


def local_ipv4():
    if platform.system() == "Darwin":
        route = subprocess.check_output(["/sbin/route", "-n", "get", ROUTER], text=True)
        if not re.search(r"interface:\s+en[0-9]+\s*$", route, re.M):
            raise ValueError("Маршрут к TS-4022 должен идти через Wi-Fi или Ethernet.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((ROUTER, 9))
        addr = probe.getsockname()[0]
    if ip.IPv4Address(addr) not in LAN or addr in (ROUTER, "192.168.0.0", "192.168.0.255"):
        raise ValueError("Подключи Mac к сети TS-4022 192.168.0.0/24.")
    return addr


def parse_fields(text):
    parts = {}
    fields = {
        "interface": {"privatekey", "address", "mtu", "dns", "listenport", "table", "fwmark", "saveconfig"},
        "peer": {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"},
    }
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.partition("#")[0].strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section not in fields or section in parts:
                raise ValueError("Нужен обычный WireGuard .conf с одной секцией [Interface] и одним [Peer].")
            current = section
            parts[current] = {}
            continue
        name, sep, value = line.partition("=")
        name, value = name.strip().lower(), value.strip()
        if name in {"preup", "postup", "predown", "postdown"}:
            raise ValueError("Профили с командами Pre/PostUp или Down не поддерживаются.")
        if name in {"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}:
            raise ValueError("Профиль похож на AmneziaWG. Нужен обычный WireGuard.")
        if current is None or not sep or not value or name not in fields[current]:
            raise ValueError(f"Строка {number} содержит неизвестный или пустой параметр.")
        if name in parts[current]:
            if name not in {"address", "allowedips", "dns"}:
                raise ValueError(f"Дублирующийся параметр в строке {number}.")
            value = parts[current][name] + "," + value
        parts[current][name] = value
    if set(parts) != {"interface", "peer"}:
        raise ValueError("Нужны секции [Interface] и [Peer].")
    return parts["interface"], parts["peer"]


def key(value, field):
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or not any(raw):
            raise ValueError()
    except (ValueError, TypeError, binascii.Error):
        raise ValueError(f"Проверь {field} в конфигурации.") from None
    return base64.b64encode(raw).decode("ascii")


def usable(a):
    return (a.version == 4 and 0 < a.packed[0] < 224 and not a.is_loopback
            and not a.is_link_local and a not in LAN)


def endpoint(value, resolve=True):
    host, _, port = value.rpartition(":")
    if not host or ":" in host or not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("Endpoint должен быть доменом или IPv4 с UDP-портом.")
    hostname = ""
    try:
        addr = ip.IPv4Address(host)
    except ValueError:
        hostname = host.removesuffix(".").lower()
        if (len(hostname) > 253 or re.fullmatch(r"[0-9.]+", hostname)
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in hostname.split("."))):
            raise ValueError("Некорректное имя в Endpoint.") from None
        if not resolve:
            # No DNS query in dry-run. Never send this representation to the router.
            return None, hostname, int(port)
        try:
            addrs = socket.getaddrinfo(hostname, int(port), socket.AF_INET, socket.SOCK_DGRAM)
            addr = ip.IPv4Address(addrs[0][4][0])
        except (IndexError, UnicodeError, OSError, ValueError):
            raise ValueError("Mac не смог определить IPv4 для Endpoint.") from None
    if not usable(addr):
        raise ValueError("Нужен доступный IPv4 Endpoint вне локальной сети.")
    return addr, hostname, int(port)


def selected_routes(routes, allowed, local, remote):
    if len(routes) > 8:
        raise ValueError("Можно указать до восьми маршрутов --route.")
    selected = []
    covered = list(ip.collapse_addresses(allowed))
    for item in routes:
        try:
            if not re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", item):
                raise ValueError()
            network = ip.IPv4Network(item, strict=True)
        except ValueError:
            raise ValueError("Для --route нужен IPv4 или адрес начала сети с маской, например 192.168.228.0/24.") from None
        if network.prefixlen < 16:
            raise ValueError("Допустимы только сети от /16 до /32. Маршрут по умолчанию запрещён.")
        if (not usable(network.network_address) or not usable(network.broadcast_address)
                or network.overlaps(LAN) or (remote is not None and remote in network)
                or (local in network and network.prefixlen > 30)):
            raise ValueError("Маршрут недопустим или конфликтует с LAN, Endpoint либо адресом туннеля.")
        if any(network.overlaps(other) for other in selected):
            raise ValueError("Маршруты --route пересекаются или повторяются.")
        if not any(network.subnet_of(net) for net in covered):
            raise ValueError(f"Сеть {network} не покрыта AllowedIPs этого пира.")
        selected.append(network)
    return [str(n) for n in selected]


def load_profile(text, routes=(), install=False, *, update=False, resolve=True):
    if install and update:
        raise ValueError("Выбери один режим, --install или --update.")
    interface, peer = parse_fields(text)
    private = key(interface.get("privatekey"), "PrivateKey")
    public = key(peer.get("publickey"), "PublicKey")
    psk = key(peer["presharedkey"], "PresharedKey") if "presharedkey" in peer else None
    try:
        addresses = [ip.ip_interface(x.strip()).ip for x in interface.get("address", "").split(",")]
        allowed = [ip.ip_network(x.strip(), strict=False) for x in peer.get("allowedips", "").split(",")]
    except ValueError:
        raise ValueError("Проверь Address и AllowedIPs в профиле WireGuard.") from None
    local4 = [a for a in addresses if a.version == 4]
    nets = [n for n in allowed if n.version == 4]
    if len(local4) != 1 or not usable(local4[0]) or not nets:
        raise ValueError("Нужен один IPv4 в Address вне 192.168.0.0/24 и хотя бы один IPv4-префикс AllowedIPs.")
    local = local4[0]
    keep = peer.get("persistentkeepalive", "0").lower()
    if keep == "off":
        keep = "0"
    if not re.fullmatch("[0-9]{1,5}", keep) or int(keep) > 120:
        raise ValueError("Допустим PersistentKeepalive от 1 до 120 секунд. Для off и 0 применяется 25 секунд.")
    remote, hostname, port = endpoint(peer.get("endpoint", ""), resolve)
    if remote == local:
        raise ValueError("Endpoint совпадает с адресом внутри туннеля.")
    selected = selected_routes(routes, nets, local, remote)
    profile = {
        "Nonce": secrets.token_hex(16), "Key": private, "PeerKey": public, "PSK": psk,
        "Address": str(local), "Endpoint": f"{remote}:{port}" if remote else "",
        "EndpointHost": hostname, "Keep": int(keep) or 25, "Routes": selected,
        "Install": install, "Update": update, "ModuleSHA256": MODULE_SHA256, "ServiceSHA256": SERVICE_SHA256,
    }
    notes = []
    if any(x.version == 6 for x in addresses + allowed):
        notes.append("IPv6 в туннель не направляется.")
    if not remote:
        notes.append("Имя Endpoint проверено без DNS. Проверка его IPv4 будет при отправке.")
    extras = set(interface) - {"privatekey", "address"}
    if extras:
        notes.append("Настройки профиля, которые не применяются — " + ", ".join(sorted(extras)) + ".")
    return profile, notes


def pack(profile):
    if not profile["Endpoint"]:
        raise ValueError("Сначала нужно определить IPv4 Endpoint.")
    return json.dumps(profile, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def command(addr, binary_port, profile_port, data, payload):
    # Only a nonce and checksums go in the command. BusyBox md5sum catches
    # accidental corruption. The initial nc/terminal transfer requires trusted LAN.
    digest = hashlib.md5(data).hexdigest()
    commitment = hashlib.sha256(payload).hexdigest()
    return (
        f"(umask 077; d=/run/tswgsetup.{secrets.token_hex(8)}; "
        "grep -q ' /run tmpfs ' /proc/mounts && "
        "awk '/^MemAvailable:/ {n=$2} END {exit (n<28672)}' /proc/meminfo && "
        'mkdir "$d" && cd "$d" && trap \'cd / && rm -r "$d"\' EXIT && '
        f"nc {addr} {binary_port} </dev/null | head -c {len(data)} > app && "
        f"echo '{digest}  app' | md5sum -c - && chmod 700 app && "
        f"./app import {addr}:{profile_port} {commitment}) || echo TSWG_STOP"
    )


def transmit(sock, payload, module, service, read_pin=input):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # The DER fingerprint is compared on this exact TLS connection before
    # transmitting the profile. The receiver generates a one-use certificate.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock.settimeout(45)
    with ctx.wrap_socket(sock, server_hostname=None) as link:
        cert = link.getpeercert(binary_form=True)
        if not cert:
            raise ValueError("Устройство не прислало сертификат.")
        fingerprint = base64.urlsafe_b64encode(hashlib.sha256(cert).digest()).decode("ascii").rstrip("=")
        pin = read_pin("\nВставь отпечаток из консоли роутера (43 символа) и нажми Enter: ").strip()
        if not re.fullmatch("[a-zA-Z0-9_-]{43}", pin) or not hmac.compare_digest(pin, fingerprint):
            raise ValueError("Отпечаток не совпал. Ключи не переданы.")
        for data in (payload, module, service):
            link.sendall(struct.pack("!I", len(data)))
            link.sendall(data)
        reply = b""
        while len(reply) < 3:
            part = link.recv(3 - len(reply))
            if not part:
                break
            reply += part
        if reply != b"OK\n":
            raise ValueError("Нет подтверждения передачи. Проверь вывод в консоли TS-4022.")


def serve(addr, profile, data, module, service):
    payload = pack(profile)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as binary, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tls:
        for listener in (binary, tls):
            listener.bind((addr, 0))
            listener.listen(2)
        line = command(addr, binary.getsockname()[1], tls.getsockname()[1], data, payload)
        print("\nВставь строку целиком в уже открытую консоль TS-4022 с приглашением # в течение 3 минут.\n")
        print(line, flush=True)
        deadline = time.monotonic() + 180
        listeners = [binary, tls]
        while time.monotonic() < deadline:
            ready, _, _ = select.select(listeners, [], [], max(0, deadline - time.monotonic()))
            for listener in ready:
                conn, (source, _) = listener.accept()
                with conn:
                    if source != ROUTER:
                        continue
                    if listener is binary:
                        conn.settimeout(30)
                        conn.sendall(data)
                        conn.shutdown(socket.SHUT_WR)
                        binary.close()
                        listeners.remove(binary)
                    else:
                        binary.close()
                        tls.close()
                        transmit(conn, payload, module, service)
                        print("Передача подтверждена. Дождись завершения операции в консоли роутера.")
                        return
        raise TimeoutError()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="TS4022-Always. По умолчанию только проверка WireGuard в RAM.",
        allow_abbrev=False)
    parser.add_argument("config", type=Path, help="Локальный файл WireGuard .conf")
    parser.add_argument("--route", action="append", default=[], metavar="IPv4[/CIDR]",
                        help="Выбранный адрес или сеть, например 192.168.228.0/24. До восьми --route.")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--install", action="store_true", help="Установить с автозапуском после успешной проверки.")
    operation.add_argument("--update", action="store_true", help="Обновить профиль и выбранные сети. Туннель перезапустится.")
    parser.add_argument("--dry-run", action="store_true", help="Проверить профиль и файлы на Mac без обращения к сети.")
    args = parser.parse_args(argv)
    if not args.config.is_file() or args.config.stat().st_size > 65536:
        raise ValueError("Укажи клиентский .conf до 64 КиБ.")
    data = read_checked(BINARY, EXPECTED)
    module = read_checked(BINARY.with_name("wireguard.ko"), MODULE_SHA256)
    service = read_checked(BINARY.with_name("wgsvc.gz"), SERVICE_SHA256)
    profile, notes = load_profile(args.config.read_text(encoding="utf-8-sig"), args.route, args.install,
                                  update=args.update, resolve=not args.dry_run)
    print("TS4022-Always 0.6.2 · WireGuard в ядре")
    mode = "обновление профиля." if args.update else ("установка с автозапуском." if args.install else "проверка в RAM.")
    print("Планируемый режим — " + mode)
    if args.update:
        print("Список маршрутов заменится целиком. Без --route старые маршруты будут удалены.")
    print(f"PersistentKeepalive — {profile['Keep']} с. Маршрут по умолчанию сохраняется.")
    if profile["Routes"]:
        print("Выбраны сети для туннеля — " + ", ".join(profile["Routes"]) + ".")
    else:
        print("Для LAN маршруты не выбраны. Чтобы указать удалённую сеть, добавь --route.")
    if not args.install and not args.update:
        print("Проверка подтвердит рукопожатие и создание маршрутов. Затем временный туннель будет закрыт.")
    for note in notes:
        print(note)
    if args.dry_run:
        print("Профиль и контрольные суммы проверены на Mac. Роутер не затронут.")
        return 0
    addr = local_ipv4()
    print("Используй доверенную LAN. Отключи тот же профиль на других устройствах.")
    print("Загрузка модуля ядра может привести к зависанию. Нужен доступ к питанию роутера.")
    if args.install:
        print("При успешной проверке программа запишет профиль с приватным ключом в /var/config/ts4022-wg "
              "для доступа root и включит автозапуск.")
    elif args.update:
        print("Активный туннель остановится и запустится заново. Профиль с приватным ключом будет обновлён "
              "в /var/config/ts4022-wg для доступа root. Настройки автозапуска сохранятся.")
    serve(addr, profile, data, module, service)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nПередача остановлена. Проверь состояние на роутере.")
    except (TimeoutError, socket.timeout):
        sys.exit("Истекло время ожидания. Проверь консоль роутера и доступ Python к сети на Mac.")
    except UnicodeError:
        sys.exit("Профиль должен быть текстовым файлом UTF-8.")
    except ValueError as error:
        sys.exit(str(error))
    except (OSError, subprocess.CalledProcessError):
        sys.exit("Ошибка доступа к файлам или связи с TS-4022. Проверь консоль роутера и доступ Python к сети на Mac.")
