"""Two loopback families, no DNS, VPN, external services or administrator needed."""
import os
import socket
import subprocess
import sys
import time

socket.setdefaulttimeout(5)
v4, v6 = "127.0.0.1", "::1"


def command(name):
    proc.stdin.write(name + "\n")
    proc.stdin.flush()
    row = list(map(int, proc.stdout.readline().split()))
    assert len(row) == 11, row
    return row


def udp_exchange():
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
        for client in (a, b):
            client.connect(local)
        for length in (0, 1, 300, 1200):
            inputs = [os.urandom(length) for _ in range(2)]
            a.send(inputs[0])
            b.send(inputs[1])
            packets = [udp.recvfrom(2048) for _ in inputs]
            assert packets[0][1] != packets[1][1]
            for message, peer in reversed(packets):
                udp.sendto(message[::-1], peer)
            assert a.recv(2048) == inputs[0][::-1]
            assert b.recv(2048) == inputs[1][::-1]


def read_all(sock):
    return b"".join(iter(lambda: sock.recv(65536), b""))


with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp, socket.socket(socket.AF_INET6) as tcp:
    udp.bind((v6, 0))
    remote = udp.getsockname()[:2]
    tcp.bind(remote)
    tcp.listen()
    busy = socket.socket(type=socket.SOCK_DGRAM)
    busy.bind((v4, 0))
    local = busy.getsockname()
    with subprocess.Popen([sys.argv[1], str(local[1]), str(remote[1])],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert command("connect")[-1] == 1
            with socket.socket() as released:
                released.bind(local)
            busy.close()
            assert command("connect")[0] == 1
            udp_exchange()
            row = command("stats")
            assert row[2] == 2 and row[5:10] == [8, 8, 3002, 3002, 0], row
            time.sleep(1.15)
            assert command("stats")[2] == 0
            with socket.create_connection(local) as client, tcp.accept()[0] as server:
                payload = os.urandom(131077)
                client.sendall(payload)
                client.shutdown(socket.SHUT_WR)
                assert read_all(server) == payload
                server.sendall(payload[::-1])
                server.shutdown(socket.SHUT_WR)
                assert read_all(client) == payload[::-1]
            row = command("stats")
            assert row[3:5] == [len(payload)] * 2 and row[9] == 0, row
            assert command("stale")[:3] == [0, 0, 0]
            assert command("connect")[0] == 1
            udp_exchange()
            assert command("disconnect")[:3] == [0, 0, 0]
            assert command("connect")[0] == 1
            assert command("stop")[:3] == [0, 0, 0]
            with socket.socket(type=socket.SOCK_DGRAM) as released:
                released.bind(local)
            assert proc.wait(timeout=3) == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
print("Relay passed: bind rollback, UDP isolation/expiry, TCP half-close, VPN loss/recovery")
