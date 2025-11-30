# remote_desktop.py
# Enhanced Remote Desktop – Dynamic Resolution + Accurate Mouse Control + Screen Light Control
# --------------------------------------------------------------
# pip install mss pillow pynput numpy opencv-python cryptography pyautogui
# macOS extra: pip install pyobjc-framework-Quartz
# Linux extra (for brightness): sudo apt install light OR pip install screen-brightness-control
# --------------------------------------------------------------
# Run server: python remote_desktop.py server [port] [password]
# Run client: python remote_desktop.py client <server_ip> [port] [password]

import socket, threading, time, ssl, io, os, subprocess, queue, select, struct
import zlib, sys
from PIL import Image
from pynput import mouse, keyboard
import cv2, numpy as np, pyautogui
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from datetime import timezone, datetime

# --------------------------------------------------------------
# CONFIG
# --------------------------------------------------------------
COMPRESSION_LEVEL = 6
BASE_FPS = 10
MIN_FPS = 5
MAX_FPS = 30

# Protocol commands
CMD_STREAM     = 0x01   # mouse / keyboard
CMD_FILE_SEND  = 0x02
CMD_FILE_RECV  = 0x03
CMD_RESOLUTION = 0x04   # client → server resolution

# Screen light control
USE_SCREEN_LIGHT_CONTROL = True   # Set False to disable

# --------------------------------------------------------------
# Helper: cross-platform primary screen size
# --------------------------------------------------------------
def get_screen_size():
    """Return (w, h) of the primary monitor. Fallback 1920×1080."""
    try:
        w, h = pyautogui.size()
        if w > 0 and h > 0:
            return int(w), int(h)
    except Exception as e:
        print(f"[WARN] pyautogui.size() failed ({e}); using fallback 1920×1080")
    return 1920, 1080

SERVER_W, SERVER_H = get_screen_size()

def recv_exact(conn: ssl.SSLSocket, n: int, timeout: float = 5.0) -> bytes:
    """Receive exactly *n* bytes or raise EOFError/TimeoutError."""
    data = b""
    start = time.time()
    while len(data) < n:
        if time.time() - start > timeout:
            raise TimeoutError("recv_exact timeout")
        chunk = conn.recv(min(n - len(data), 4096))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data

class ScreenLightController:
    """Cross-platform brightness controller (Linux/macOS/Windows)."""
    def __init__(self):
        self.supported = False
        self.original_brightness = None
        self._detect_method()

    def _detect_method(self):
        if os.name == "posix":
            if os.uname().sysname == "Darwin":      # macOS
                self._set_brightness = self._macos_set_brightness
                self._get_brightness = self._macos_get_brightness
                self.supported = True
            else:                                   # Linux
                if subprocess.run(["which", "light"], capture_output=True).returncode == 0:
                    self._set_brightness = self._linux_light_set
                    self._get_brightness = self._linux_light_get
                    self.supported = True
                else:
                    try:
                        import screen_brightness_control as sbc
                        self._sbc = sbc
                        self._set_brightness = self._sbc_set
                        self._get_brightness = self._sbc_get
                        self.supported = True
                    except ImportError:
                        pass
        elif os.name == "nt":                       # Windows
            try:
                import wmi
                self._wmi = wmi.WMI(namespace="WMI")
                self._set_brightness = self._windows_set_brightness
                self._get_brightness = self._windows_get_brightness
                self.supported = True
            except ImportError:
                print("[LIGHT] wmi module missing – pip install wmi")

        if not self.supported:
            print("[LIGHT] No brightness control method available – disabled.")

    # ----- Linux (light) -----
    def _linux_light_set(self, v): subprocess.run(["light", "-S", str(v)], check=True)
    def _linux_light_get(self):
        r = subprocess.run(["light", "-G"], capture_output=True, text=True)
        return float(r.stdout.strip()) if r.returncode == 0 else None

    # ----- Linux (screen-brightness-control) -----
    def _sbc_set(self, v): self._sbc.set_brightness(v)
    def _sbc_get(self): return self._sbc.get_brightness()[0]

    # ----- macOS -----
    def _macos_set_brightness(self, v):
        script = f'tell application "System Events" to set volume {int(v * 16)}'
        subprocess.run(["osascript", "-e", script], check=True)
    def _macos_get_brightness(self):
        r = subprocess.run(["osascript", "-e", 'tell application "System Events" to get volume'],
                           capture_output=True, text=True)
        return int(r.stdout.strip()) / 16.0 if r.returncode == 0 else None

    # ----- Windows -----
    def _windows_set_brightness(self, v):
        self._wmi.WmiMonitorBrightnessMethods()[0].WmiSetBrightness(v, 0)
    def _windows_get_brightness(self):
        return self._wmi.WmiMonitorBrightness()[0].CurrentBrightness

    # ----- Public API -----
    def turn_off(self) -> bool:
        if not USE_SCREEN_LIGHT_CONTROL or not self.supported: return False
        try:
            self.original_brightness = self._get_brightness()
            if self.original_brightness is not None:
                self._set_brightness(0)
                print(f"[LIGHT] OFF (was {self.original_brightness})")
                return True
        except Exception as e:
            print(f"[LIGHT] turn_off error: {e}")
        return False

    def restore(self) -> bool:
        if not USE_SCREEN_LIGHT_CONTROL or not self.supported or self.original_brightness is None:
            return False
        try:
            self._set_brightness(int(self.original_brightness))
            print(f"[LIGHT] restored to {self.original_brightness}")
            self.original_brightness = None
            return True
        except Exception as e:
            print(f"[LIGHT] restore error: {e}")
        return False

light_ctrl = ScreenLightController() if USE_SCREEN_LIGHT_CONTROL else None

# --------------------------------------------------------------
# Cert generation (self-signed, only once)
# --------------------------------------------------------------
class CertGenerator:
    @staticmethod
    def generate_self_signed_cert():
        key = rsa.generate_private_key(65537, 2048, default_backend())
        pub = key.public_key()
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RemoteDesktopServer")])
        builder = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(pub)
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(timezone.utc)
                   .not_valid_after(timezone.utc + datetime.timedelta(days=365))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False))
        cert = builder.sign(key, hashes.SHA256(), default_backend())
        with open("cert.pem", "wb") as f: f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open("key.pem",  "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        print("Generated cert.pem & key.pem")

# ==============================================================
# SERVER
# ==============================================================
class RemoteDesktopServer:
    def __init__(self, host='0.0.0.0', port=5000, password="secret"):
        self.host, self.port, self.password = host, port, password
        self.context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.context.load_cert_chain("cert.pem", "key.pem")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ssl_sock = self.context.wrap_socket(self.sock, server_side=True)
        self.ssl_sock.bind((host, port))
        self.ssl_sock.listen(1)

        self.client_sock: ssl.SSLSocket | None = None
        self.running = False
        self.monitor = {"top":0, "left":0, "width":SERVER_W, "height":SERVER_H}
        self.client_w = self.client_h = None
        self.mouse_ctrl = mouse.Controller()
        self.kbd_ctrl   = keyboard.Controller()
        self.fps = BASE_FPS
        self.last_frame = time.time()
        self.file_active = False
        print(f"[SERVER] Listening {host}:{port} – screen {SERVER_W}×{SERVER_H}")

    # ----------------------------------------------------------
    # Auth + resolution exchange (robust)
    # ----------------------------------------------------------
    def _auth_and_res(self, conn: ssl.SSLSocket) -> bool:
        try:
            pwd = conn.recv(1024).decode().strip()
            if pwd != self.password:
                conn.sendall(b"AUTH_FAIL")
                return False
            conn.sendall(b"AUTH_OK")
            conn.sendall(struct.pack("<II", SERVER_W, SERVER_H))
            data = recv_exact(conn, 8)
            self.client_w, self.client_h = struct.unpack("<II", data)
            print(f"[SERVER] Client resolution {self.client_w}×{self.client_h}")
            return True
        except Exception as e:
            print(f"[SERVER] Auth/res error: {e}")
            return False

    # ----------------------------------------------------------
    def start(self):
        self.client_sock, addr = self.ssl_sock.accept()
        print(f"[SERVER] Connected {addr}")

        # Turn screen light off as soon as sharing starts
        if light_ctrl:
            light_ctrl.turn_off()

        if not self._auth_and_res(self.client_sock):
            self.client_sock.close()
            if light_ctrl:
                light_ctrl.restore()
            return

        self.running = True
        threading.Thread(target=self._stream, daemon=True).start()
        threading.Thread(target=self._handle_input, daemon=True).start()

    # ----------------------------------------------------------
    def _adapt_fps(self):
        now = time.time()
        dt = now - self.last_frame
        self.last_frame = now
        if dt > 1/MIN_FPS:   self.fps = MIN_FPS
        elif dt < 1/MAX_FPS: self.fps = MAX_FPS
        else:                self.fps = 1/dt

    # ----------------------------------------------------------
    def _stream(self):
        while self.running and self.client_sock:
            if self.file_active:
                time.sleep(0.05); continue
            try:
                # GNOME/Wayland – no flash
                if subprocess.run(['gnome-screenshot','-f','/tmp/_rd.png','--flash=false'],
                                  capture_output=True, timeout=2).returncode == 0:
                    img = Image.open('/tmp/_rd.png')
                    os.remove('/tmp/_rd.png')
                else:
                    img = pyautogui.screenshot(region=(0,0,self.monitor["width"],self.monitor["height"]))
                img = img.resize((self.monitor["width"], self.monitor["height"]), Image.Resampling.LANCZOS)
                buf = io.BytesIO()
                img.save(buf, format="PNG")
                comp = zlib.compress(buf.getvalue(), COMPRESSION_LEVEL)
                self.client_sock.sendall(struct.pack("<I", len(comp)))
                self.client_sock.sendall(comp)
                self._adapt_fps()
                time.sleep(1/self.fps)
            except Exception as e:
                print(f"[SERVER] stream error: {e}")
                time.sleep(0.5)

    # ----------------------------------------------------------
    def _handle_input(self):
        while self.running and self.client_sock:
            try:
                hdr = self.client_sock.recv(1)
                if not hdr: break
                cmd = hdr[0]
                if cmd == CMD_STREAM:
                    typ = self.client_sock.recv(1)[0]
                    if typ == 1:   # mouse
                        x,y,btn,press = struct.unpack("<iiBB", self.client_sock.recv(10))
                        self.mouse_ctrl.position = (x, y)
                        if press and btn:
                            bmap = {1: mouse.Button.left, 2: mouse.Button.right}
                            if btn in bmap:
                                self.mouse_ctrl.click(bmap[btn], 1)
                    elif typ == 2: # keyboard
                        ln = self.client_sock.recv(1)[0]
                        if ln == 1:
                            ch = self.client_sock.recv(1).decode()
                            self.kbd_ctrl.press(ch)
                            self.kbd_ctrl.release(ch)
                elif cmd == CMD_FILE_SEND:
                    self._recv_file()
                elif cmd == CMD_FILE_RECV:
                    name = self.client_sock.recv(256).decode().strip("\x00")
                    if os.path.exists(name):
                        self._send_file(name)
            except Exception as e:
                print(f"[SERVER] input error: {e}")
                break

    # ----------------------------------------------------------
    def _recv_file(self):
        self.file_active = True
        try:
            name = self.client_sock.recv(256).decode().strip("\x00")
            # Safe filename: Use basename only, create received/ dir if needed
            safe_name = os.path.basename(name)  # e.g., 'ab.pdf' from full path
            if not safe_name:  # Fallback if empty
                safe_name = "unnamed_file"
            # Optional: Prefix to avoid conflicts
            safe_name = f"received_{safe_name}"
            
            # Create received/ dir if it doesn't exist
            os.makedirs("received", exist_ok=True)
            safe_path = os.path.join("received", safe_name)
            
            sz = struct.unpack("<Q", self.client_sock.recv(8))[0]
            with open(safe_path, "wb") as f:
                rcv = 0
                while rcv < sz:
                    chunk = self.client_sock.recv(min(4096, sz-rcv))
                    if not chunk: break
                    f.write(chunk); rcv += len(chunk)
            print(f"[SERVER] received {safe_path} (original name: {name})")
        except Exception as e:
            print(f"[SERVER] recv_file error: {e}")
        finally:
            self.file_active = False

    def _send_file(self, name):
        self.file_active = True
        try:
            sz = os.path.getsize(name)
            self.client_sock.sendall(struct.pack("<Q", sz))
            with open(name, "rb") as f:
                while True:
                    chunk = f.read(4096)
                    if not chunk: break
                    self.client_sock.sendall(chunk)
            print(f"[SERVER] sent {name}")
        finally:
            self.file_active = False

    # ----------------------------------------------------------
    def stop(self):
        self.running = False
        if self.client_sock:
            try: self.client_sock.shutdown(socket.SHUT_RDWR)
            except: pass
            try: self.client_sock.close()
            except: pass
        self.ssl_sock.close()
        if light_ctrl:
            light_ctrl.restore()

# ==============================================================
# CLIENT
# ==============================================================
class RemoteDesktopClient:
    def __init__(self, srv_ip, srv_port=5000, pwd="secret"):
        self.srv_ip, self.srv_port, self.pwd = srv_ip, srv_port, pwd
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.ssl_sock: ssl.SSLSocket | None = None
        self.connected = False
        self.running = False

        self.client_w, self.client_h = get_screen_size()
        self.server_w = self.server_h = None
        self.scale_x = self.scale_y = 1.0

        self.win_name = "Remote Desktop"
        cv2.namedWindow(self.win_name, cv2.WINDOW_NORMAL)
        self.frame_q = queue.Queue(maxsize=1)
        self.file_active = False
        self.mouse_l = self.kbd_l = None

    # ----------------------------------------------------------
    def connect(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.ssl_sock = self.ctx.wrap_socket(sock, server_hostname=self.srv_ip)
            self.ssl_sock.connect((self.srv_ip, self.srv_port))
            self.ssl_sock.sendall(self.pwd.encode())

            auth = recv_exact(self.ssl_sock, 7, timeout=5)
            if auth != b"AUTH_OK":
                print(f"[CLIENT] Auth failed: {auth!r}")
                return

            data = recv_exact(self.ssl_sock, 8)
            self.server_w, self.server_h = struct.unpack("<II", data)
            print(f"[CLIENT] server {self.server_w}×{self.server_h}, local {self.client_w}×{self.client_h}")

            self.ssl_sock.sendall(struct.pack("<II", self.client_w, self.client_h))

            init_w, init_h = 960, 540
            cv2.resizeWindow(self.win_name, init_w, init_h)
            self._update_scale(init_w, init_h)

            self.connected = True
            self.running = True
            threading.Thread(target=self._recv_stream, daemon=True).start()
            self._start_input()
            threading.Thread(target=self._cmd_loop, daemon=True).start()
            self._display_loop()
        except Exception as e:
            print(f"[CLIENT] connect error: {e}")
            self.disconnect()

    # ----------------------------------------------------------
    def _update_scale(self, win_w, win_h):
        if win_w>0 and win_h>0 and self.server_w and self.server_h:
            self.scale_x = self.server_w / win_w
            self.scale_y = self.server_h / win_h

    # ----------------------------------------------------------
    def _recv_stream(self):
        while self.running and self.ssl_sock:
            try:
                sz_data = recv_exact(self.ssl_sock, 4)
                sz = struct.unpack("<I", sz_data)[0]
                comp = b""
                while len(comp) < sz:
                    chunk = self.ssl_sock.recv(sz - len(comp))
                    if not chunk: raise EOFError
                    comp += chunk
                img = Image.open(io.BytesIO(zlib.decompress(comp)))
                cv = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
                if self.frame_q.full(): self.frame_q.get_nowait()
                self.frame_q.put(cv)
            except Exception as e:
                print(f"[CLIENT] stream error: {e}")
                break

    # ----------------------------------------------------------
    def _display_loop(self):
        while self.running:
            try:
                r = cv2.getWindowImageRect(self.win_name)
                win_w, win_h = r[2], r[3]
                if win_w>0 and win_h>0:
                    self._update_scale(win_w, win_h)
                if not self.frame_q.empty():
                    cv2.imshow(self.win_name, self.frame_q.get_nowait())
                cv2.waitKey(1)
            except Exception as e:
                print(f"[CLIENT] display error: {e}")
            time.sleep(0.01)

    # ----------------------------------------------------------
    def _cmd_loop(self):
        while self.running:
            try:
                r, _, _ = select.select([sys.stdin], [], [], 0.1)
                if r:
                    line = sys.stdin.readline().strip()
                    if line.startswith("file:"):
                        self._send_file(line[5:])
                    elif line.startswith("get:"):
                        self._request_file(line[4:])
            except: pass

    # ----------------------------------------------------------
    def _safe_send(self, data: bytes):
        """Send only if socket is alive."""
        if self.connected and self.ssl_sock:
            try:
                self.ssl_sock.sendall(data)
            except Exception as e:
                print(f"[CLIENT] send error: {e}")
                self.disconnect()

    # ----------------------------------------------------------
    def _start_input(self):
        def on_move(x, y):
            if not (self.connected and self.running and not self.file_active): return
            sx = int(x * self.scale_x)
            sy = int(y * self.scale_y)
            sx = max(0, min(sx, self.server_w-1))
            sy = max(0, min(sy, self.server_h-1))
            self._safe_send(bytes([CMD_STREAM, 1]) + struct.pack("<iiBB", sx, sy, 0, 0))

        def on_click(x, y, btn, pressed):
            if not (self.connected and self.running and not self.file_active): return
            sx = int(x * self.scale_x)
            sy = int(y * self.scale_y)
            sx = max(0, min(sx, self.server_w-1))
            sy = max(0, min(sy, self.server_h-1))
            code = 1 if btn == mouse.Button.left else 2 if btn == mouse.Button.right else 0
            self._safe_send(bytes([CMD_STREAM, 1]) + struct.pack("<iiBB", sx, sy, code, 1 if pressed else 0))

        def on_key(k):
            if not (self.connected and self.running and not self.file_active): return
            try:
                if hasattr(k, "char") and k.char and len(k.char) == 1:
                    self._safe_send(bytes([CMD_STREAM, 2, 1]) + k.char.encode())
            except: pass

        self.mouse_l = mouse.Listener(on_move=on_move, on_click=on_click)
        self.kbd_l   = keyboard.Listener(on_press=on_key)
        self.mouse_l.start()
        self.kbd_l.start()

    # ----------------------------------------------------------
    def _send_file(self, path):
        if not os.path.exists(path): return
        self.file_active = True
        try:
            self._safe_send(bytes([CMD_FILE_SEND]))
            self._safe_send(path.encode().ljust(256, b"\x00"))
            self._safe_send(struct.pack("<Q", os.path.getsize(path)))
            with open(path, "rb") as f:
                while True:
                    c = f.read(4096)
                    if not c: break
                    self._safe_send(c)
            print(f"[CLIENT] sent {path}")
        finally:
            self.file_active = False

    def _request_file(self, name):
        try:
            self._safe_send(bytes([CMD_FILE_RECV]))
            self._safe_send(name.encode().ljust(256, b"\x00"))
            sz = struct.unpack("<Q", recv_exact(self.ssl_sock, 8))[0]
            with open(f"received_{name}", "wb") as f:
                rcv = 0
                while rcv < sz:
                    c = self.ssl_sock.recv(min(4096, sz-rcv))
                    if not c: break
                    f.write(c); rcv += len(c)
            print(f"[CLIENT] received received_{name}")
        except Exception as e:
            print(f"[CLIENT] request error: {e}")

    # ----------------------------------------------------------
    def disconnect(self):
        self.running = False
        self.connected = False

        # Stop listeners first – prevents callbacks after socket close
        if self.mouse_l: self.mouse_l.stop()
        if self.kbd_l:   self.kbd_l.stop()

        if self.ssl_sock:
            try: self.ssl_sock.shutdown(socket.SHUT_RDWR)
            except: pass
            try: self.ssl_sock.close()
            except: pass
        cv2.destroyAllWindows()

import unittest
from unittest.mock import patch, MagicMock

class TestScreenLightController(unittest.TestCase):
    def setUp(self):
        self.ctrl = ScreenLightController()

    @patch('subprocess.run')
    def test_linux_light(self, mock_run):
        mock_run.side_effect = lambda *a, **k: MagicMock(returncode=0)
        self.ctrl._set_brightness = self.ctrl._linux_light_set
        self.ctrl._get_brightness = lambda: 75.0
        self.assertTrue(self.ctrl.turn_off())
        mock_run.assert_called_with(["light", "-S", "0"], check=True)
        self.ctrl.original_brightness = 75
        self.assertTrue(self.ctrl.restore())
        mock_run.assert_called_with(["light", "-S", "75"], check=True)

    @patch('subprocess.run')
    def test_linux_failure(self, mock_run):
        mock_run.side_effect = subprocess.CalledProcessError(1, "light")
        self.ctrl._set_brightness = self.ctrl._linux_light_set
        self.assertFalse(self.ctrl.turn_off())

    def test_unsupported(self):
        self.ctrl.supported = False
        self.assertFalse(self.ctrl.turn_off())
        self.assertFalse(self.ctrl.restore())

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        unittest.main(argv=[''], exit=False)
        sys.exit(0)

# ==============================================================
# MAIN
# ==============================================================
if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python remote_desktop.py [server|client] …")
        sys.exit(1)

    mode = sys.argv[1]
    if mode == "server":
        if not os.path.exists("cert.pem") or not os.path.exists("key.pem"):
            CertGenerator.generate_self_signed_cert()
        port = int(sys.argv[2]) if len(sys.argv)>2 else 5000
        pwd  = sys.argv[3] if len(sys.argv)>3 else "secret"
        srv = RemoteDesktopServer(port=port, password=pwd)
        try:
            srv.start()
            while True: time.sleep(1)
        except KeyboardInterrupt:
            srv.stop()
    elif mode == "client":
        ip   = sys.argv[2]
        port = int(sys.argv[3]) if len(sys.argv)>3 else 5000
        pwd  = sys.argv[4] if len(sys.argv)>4 else "secret"
        cli = RemoteDesktopClient(ip, port, pwd)
        try:
            cli.connect()
        except KeyboardInterrupt:
            cli.disconnect()