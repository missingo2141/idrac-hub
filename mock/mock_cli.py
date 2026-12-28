"""Mock switch CLI over SSH (paramiko) and Telnet.  python mock/mock_cli.py <ip>   SSH :22 admin / sw-pass-123, Telnet :23"""
import asyncio
import socket
import sys
import threading

import paramiko

IP = sys.argv[1]
HOSTKEY = paramiko.RSAKey.generate(2048)


def cli(read_line, write):
    write(b"\r\ncore-sw-01#")
    while True:
        line = read_line()
        if line is None:
            return
        cmd = line.strip()
        if cmd in ("exit", "quit"):
            write(b"\r\nBye\r\n")
            return
        out = {"show version": "Cisco IOS Software, C2960X, Version 15.2(7)E4\r\nuptime is 10 days",
               "show clock": "*12:00:00.000 AEDT Mon Dec 28 2026"}.get(cmd, f"% Unknown command: {cmd}" if cmd else "")
        write(f"\r\n{out}\r\ncore-sw-01#".encode() if out else b"\r\ncore-sw-01#")


class Server(paramiko.ServerInterface):
    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL if (u, p) == ("admin", "sw-pass-123") else paramiko.AUTH_FAILED

    def get_allowed_auths(self, u):
        return "password"

    def check_channel_request(self, kind, cid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        self.pty = a
        return True

    def check_channel_shell_request(self, ch):
        return True

    def check_channel_window_change_request(self, ch, w, h, pw, ph):
        print("SSH resize", w, h, flush=True)
        return True


def ssh_conn(sock):
    t = paramiko.Transport(sock)
    t.add_server_key(HOSTKEY)
    srv = Server()
    t.start_server(server=srv)
    ch = t.accept(20)
    if not ch:
        return
    print("SSH pty", getattr(srv, "pty", None)[1:3] if getattr(srv, "pty", None) else None, flush=True)
    buf = bytearray()

    def read_line():
        while True:
            d = ch.recv(1)
            if not d:
                return None
            if d in (b"\r", b"\n"):
                s = buf.decode(errors="replace")
                buf.clear()
                return s
            buf.extend(d)
            ch.send(d)                       # echo
    cli(read_line, ch.send)
    ch.close()
    t.close()


def ssh_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((IP, 22))
    s.listen(5)
    while True:
        c, _ = s.accept()
        threading.Thread(target=ssh_conn, args=(c,), daemon=True).start()


async def telnet(r, w):
    w.write(bytes([255, 253, 31, 255, 251, 1, 255, 251, 3]) + b"\r\nUser Access Verification\r\n\r\nUsername: ")
    await w.drain()
    state = {"stage": "user", "buf": bytearray()}
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue = asyncio.Queue()

    async def reader():
        while True:
            d = await r.read(1024)
            if not d:
                await lines.put(None)
                return
            i = 0
            while i < len(d):
                b = d[i]
                if b == 255 and i + 1 < len(d):
                    if d[i + 1] == 250:                          # subnegotiation
                        end = d.find(bytes([255, 240]), i)
                        sb = d[i + 2:end]
                        if sb[:1] == bytes([31]):
                            print("TELNET NAWS", int.from_bytes(sb[1:3], "big"), int.from_bytes(sb[3:5], "big"), flush=True)
                        i = end + 2
                        continue
                    i += 3
                    continue
                if b in (13, 10):
                    if b == 13 and state["buf"] is not None:
                        await lines.put(state["buf"].decode(errors="replace"))
                        state["buf"] = bytearray()
                elif b != 0:
                    state["buf"].append(b)
                    if state["stage"] != "pass":
                        w.write(bytes([b]))
                i += 1
    asyncio.create_task(reader())
    user = await lines.get()
    state["stage"] = "pass"
    w.write(b"\r\nPassword: ")
    pw = await lines.get()
    state["stage"] = "cli"
    if (user, pw) != ("admin", "sw-pass-123"):
        w.write(b"\r\n% Authentication failed\r\n")
        w.close()
        return
    w.write(b"\r\ncore-sw-01#")
    while True:
        line = await lines.get()
        if line is None:
            return
        out = {"show version": "Cisco IOS Software, C2960X, Version 15.2(7)E4"}.get(line.strip(), f"% Unknown command: {line.strip()}" if line.strip() else "")
        w.write(f"\r\n{out}\r\ncore-sw-01#".encode() if out else b"\r\ncore-sw-01#")
        await w.drain()


async def main():
    threading.Thread(target=ssh_server, daemon=True).start()
    await asyncio.start_server(telnet, IP, 23)
    print("cli up", flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
