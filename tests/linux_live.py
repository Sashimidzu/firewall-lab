"""Integration test. Run ONLY inside a disposable Linux network namespace."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def main():
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("Запустите в отдельном сетевом пространстве с одним lo")
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "live.jsonl"
        process = subprocess.Popen([sys.executable, "-m", "firewall", "--log", str(log),
                                    "live", "lo"])
        table = f"fwlab_{process.pid}"
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("Ошибка запуска NFQUEUE")
                if table in subprocess.check_output(["nft", "list", "tables"], text=True):
                    break
                time.sleep(.05)
            else:
                raise TimeoutError("Нет таблицы nftables")
            for port, expected in [(39001, True), (39002, False)]:
                with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server,
                      socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client):
                    server.bind(("127.0.0.1", port))
                    server.settimeout(.8)
                    client.sendto(b"test", server.getsockname())
                    try:
                        received = server.recv(16) == b"test"
                    except socket.timeout:
                        received = False
                    print(f"UDP/{port} delivered={received}", flush=True)
                    if received != expected:
                        raise AssertionError(port)
            events = [json.loads(line) for line in log.read_text().splitlines()]
            if [(e["dport"], e["action"]) for e in events] != [(39001, "allow"), (39002, "deny")]:
                raise AssertionError(events)
        finally:
            process.terminate()
            process.wait(timeout=5)
        if process.returncode or table in subprocess.check_output(["nft", "list", "tables"], text=True):
            raise RuntimeError("Ошибка завершения или очистки таблицы")
        print("OK: NFQUEUE / UDP / nftables cleanup")


if __name__ == "__main__":
    main()
