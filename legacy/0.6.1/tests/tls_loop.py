"""Python sender + actual Go receiver. Loopback only. No installation or load."""

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from test_setup import fixture, s


def flip(data):
    return data[:-1] + bytes([data[-1] ^ 1])


def scenario(binary, env, module, service, mode):
    routes = [] if mode == "probe" else ["192.168.228.0/24", "10.8.0.1"]
    profile, _ = s.load_profile(fixture(), routes, install=mode == "install", update=mode == "update")
    payload = s.pack(profile)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        commit = hashlib.sha256(payload).digest()
        if mode == "digest":
            commit = flip(commit)
        child_env = dict(env, TSWG_TEST_TLS="loopback", TSWG_TEST_MODE=mode,
                         TSWG_TEST_PORT=str(listener.getsockname()[1]), TSWG_TEST_HASH=commit.hex())
        with subprocess.Popen([str(binary), "-test.run=^TestLoopbackTransfer$", "-test.timeout=20s"],
                              env=child_env, stdout=subprocess.PIPE, text=True) as child:
            try:
                conn, _ = listener.accept()

                def read_pin(_):
                    line = child.stdout.readline().strip()
                    if not line.startswith("FP ") or len(line) != 46:
                        raise AssertionError("unexpected fingerprint response")
                    pin = line[3:]
                    if mode == "pin":
                        return ("B" if pin.startswith("A") else "A") + pin[1:]
                    return pin

                with conn:
                    try:
                        s.transmit(conn, payload, flip(module) if mode == "module" else module,
                                   flip(service) if mode == "service" else service, read_pin=read_pin)
                    except (ValueError, ConnectionError, OSError):
                        accepted = False
                    else:
                        accepted = True
                if accepted != (mode in {"probe", "install", "update"}):
                    raise AssertionError(f"unexpected sender outcome in {mode}: {child.stdout.read()[-280:]}")
                if child.wait(timeout=10):
                    raise AssertionError(f"receiver test failed in {mode}: {child.stdout.read()[-300:]}")
            finally:
                if child.poll() is None:
                    child.terminate()
    print("PASS TLS loopback", mode)


def main():
    folder = s.BINARY.parent
    module = s.read_checked(folder / "wireguard.ko", s.MODULE_SHA256)
    service = s.read_checked(folder / "wgsvc.gz", s.SERVICE_SHA256)
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "transfer-test"
        env = dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off")
        subprocess.run(["go", "test", "-tags=installer", "-buildvcs=false", "-c", "-o", str(binary),
                        "-ldflags", "-X local/ts4022-wg.serviceHash=" + s.SERVICE_SHA256, "."],
                       cwd=folder / "src", env=env, check=True, timeout=120)
        for mode in ("probe", "install", "update", "pin", "digest", "module", "service"):
            scenario(binary, env, module, service, mode)


if __name__ == "__main__":
    main()
