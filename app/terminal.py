"""In-browser SSH and Telnet terminals (xterm.js <-> WebSocket <-> device).

Browser -> Hub messages (JSON text): {"t": "d", "d": "<keystrokes>"} | {"t": "r", "cols": 120, "rows": 40}
Hub -> browser: binary frames with terminal output; text frames {"t": "status", ...} for connection events.
"""
import asyncio
import json
import socket
import threading
import time

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA, TTYPE, NAWS = 1, 3, 24, 31


async def _status(ws, **kw):
    try:
        await ws.send_text(json.dumps({"t": "status", **kw}))
    except Exception:
        pass


async def _read_browser(ws, on_data, on_resize):
    while True:
        msg = await ws.receive()
        if msg.get("type") == "websocket.disconnect":
            return
        raw = msg.get("text")
        if raw is None and msg.get("bytes") is not None:
            on_data(msg["bytes"])
            continue
        try:
            m = json.loads(raw or "{}")
        except ValueError:
            continue
        if m.get("t") == "d":
            on_data(m.get("d", "").encode("utf-8", "replace"))
        elif m.get("t") == "r":
            on_resize(max(20, min(int(m.get("cols", 80)), 500)), max(5, min(int(m.get("rows", 24)), 200)))


# --------------------------------------------------------------------------- SSH
async def ssh_session(ws, host, port, user, password, cols=120, rows=36):
    from . import ssh as hubssh
    loop = asyncio.get_running_loop()
    await _status(ws, msg=f"Connecting to {host}:{port} over SSH as {user}…")
    try:
        client = await asyncio.to_thread(hubssh._connect, host, port, user, password)
    except Exception as e:
        await _status(ws, error=str(e))
        return "failed: " + str(e)
    tr = client.get_transport()
    key = tr.get_remote_server_key()
    import base64, hashlib
    fp = ("SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")) if key else "?"
    await _status(ws, msg=f"Connected. Host key {key.get_name() if key else ''} {fp}", connected=True)
    chan = tr.open_session()
    chan.get_pty(term="xterm-256color", width=cols, height=rows)
    chan.invoke_shell()
    chan.settimeout(0.0)
    out_q: asyncio.Queue = asyncio.Queue()
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                if chan.recv_ready():
                    data = chan.recv(32768)
                    if not data:
                        break
                    loop.call_soon_threadsafe(out_q.put_nowait, data)
                elif chan.exit_status_ready() or chan.closed:
                    break
                else:
                    time.sleep(0.02)
            except socket.timeout:
                continue
            except Exception:
                break
        loop.call_soon_threadsafe(out_q.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()

    async def pump_out():
        while True:
            data = await out_q.get()
            if data is None:
                return
            await ws.send_bytes(data)

    def send(b):
        try:
            chan.sendall(b)
        except Exception:
            pass

    def resize(c, r):
        try:
            chan.resize_pty(width=c, height=r)
        except Exception:
            pass
    t_out = asyncio.create_task(pump_out())
    t_in = asyncio.create_task(_read_browser(ws, send, resize))
    done, pending = await asyncio.wait({t_out, t_in}, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    stop.set()
    try:
        chan.close()
        client.close()
    except Exception:
        pass
    await _status(ws, msg="Connection closed.", closed=True)
    return "closed"


# --------------------------------------------------------------------------- Telnet
class TelnetFilter:
    """Strips Telnet commands from the stream and answers option negotiation."""

    def __init__(self, writer, size):
        self.w, self.size, self.state, self.sb = writer, size, 0, bytearray()
        self.sent_naws = False

    def _reply(self, *b):
        self.w.write(bytes(b))

    def naws(self):
        c, r = self.size
        self.w.write(bytes([IAC, SB, NAWS]) + bytes([c >> 8, c & 255, r >> 8, r & 255]).replace(b"\xff", b"\xff\xff")
                     + bytes([IAC, SE]))

    def feed(self, data):
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if self.state == 0:
                if b == IAC:
                    self.state = 1
                else:
                    out.append(b)
            elif self.state == 1:                     # after IAC
                if b == IAC:
                    out.append(IAC)
                    self.state = 0
                elif b in (DO, DONT, WILL, WONT):
                    self.cmd = b
                    self.state = 2
                elif b == SB:
                    self.sb = bytearray()
                    self.state = 3
                else:
                    self.state = 0
            elif self.state == 2:                     # option byte
                opt, cmd = b, self.cmd
                if cmd == DO:
                    if opt == NAWS:
                        self._reply(IAC, WILL, NAWS)
                        self.naws()
                    elif opt == TTYPE:
                        self._reply(IAC, WILL, TTYPE)
                    elif opt == SGA:
                        self._reply(IAC, WILL, SGA)
                    else:
                        self._reply(IAC, WONT, opt)
                elif cmd == WILL:
                    self._reply(IAC, DO if opt in (ECHO, SGA) else DONT, opt)
                self.state = 0
            elif self.state == 3:                     # subnegotiation
                if b == IAC:
                    self.state = 4
                else:
                    self.sb.append(b)
            elif self.state == 4:
                if b == SE:
                    if self.sb[:2] == bytes([TTYPE, 1]):      # SEND terminal type
                        self.w.write(bytes([IAC, SB, TTYPE, 0]) + b"XTERM" + bytes([IAC, SE]))
                    self.state = 0
                else:
                    self.sb.append(b)
                    self.state = 3
            i += 1
        return bytes(out)


async def telnet_session(ws, host, port, cols=120, rows=36):
    await _status(ws, msg=f"Connecting to {host}:{port} over Telnet (unencrypted)…")
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
    except Exception as e:
        await _status(ws, error=f"Telnet connection failed: {e.__class__.__name__} {e}")
        return "failed"
    await _status(ws, msg="Connected. Log in below (Telnet sends your password unencrypted).", connected=True)
    flt = TelnetFilter(w, (cols, rows))

    async def pump_out():
        while True:
            data = await r.read(32768)
            if not data:
                return
            clean = flt.feed(data)
            await w.drain()
            if clean:
                await ws.send_bytes(clean)

    def send(b):
        w.write(b.replace(b"\xff", b"\xff\xff").replace(b"\r", b"\r\0") if b != b"\r" else b"\r\n")

    def resize(c, rw):
        flt.size = (c, rw)
        try:
            flt.naws()
        except Exception:
            pass
    t_out = asyncio.create_task(pump_out())
    t_in = asyncio.create_task(_read_browser(ws, send, resize))
    done, pending = await asyncio.wait({t_out, t_in}, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    try:
        w.close()
    except Exception:
        pass
    await _status(ws, msg="Connection closed.", closed=True)
    return "closed"
