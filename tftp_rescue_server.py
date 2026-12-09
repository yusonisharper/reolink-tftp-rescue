#!/usr/bin/env python3
"""Minimal TFTP server for the Reolink U-Boot rescue (Hikvision style), Python 3 standard library only.

Version: see SERVER_VERSION below (printed at start, --version). Works with every rescue U-Boot: the
early per-board builds and the generic injector (reolink_rescue_inject.py, cameras report "rescue v5"
and up).

The camera's U-Boot (default IP 192.168.1.99) talks to 192.168.1.11. On Windows this script adds
192.168.1.11/24 as a temporary second address to the LAN adapter (asks for administrator rights) and
removes it again when it exits; the PC's own address stays as it is. Run:
    python tftp_rescue_server.py <any original Reolink .pak / .paks>
then power-cycle the camera. Its U-Boot (default IP 192.168.1.99) asks for "firmware.pak"; this server answers
that name with the given file, so the .pak does not need renaming. The camera checks the PAK CRC and
board layout, writes kernel/rootfs(/app)/fdt, verifies them and boots by itself.
After the transfer the camera reports its progress / errors as read requests for "rescue-..."
(printed here); the server stops at the end result (use --keep to keep serving).
Any other TFTP server (e.g. Tftpd64) works too if the file is renamed to firmware.pak.

Supports RFC 1350 read requests with the blksize / tsize / timeout options (RFC 2347-2349).
"""
import argparse
import re
import subprocess
import os
import socket
import struct
import sys
import time

SERVER_VERSION = '2.2 (2026-12-09)'
# 2.2  status "same" (rescue v6 skips images already on NAND / eMMC)
# 2.1  size guards removed: rescue U-Boots with the download limit stop an oversized transfer themselves
#      (err-download); only the oldest per-board builds hang on files larger than their 26 MiB buffer
# 2.0  generic rescue support: all four package formats recognised, camera rescue version shown
#      ("got-v5"), new status codes (err-download, err-verify-buffer, err-align, info-nolimit, ...),
# 1.x  per-board rescue (B800 / CX410 / Duo 2V): status reports, 26 / 64 MiB guards

RRQ, WRQ, DATA, ACK, ERROR, OACK = 1, 2, 3, 4, 5, 6


def parse_rrq(pkt):
    parts = pkt[2:].split(b'\0')
    name, mode = parts[0].decode('latin1'), parts[1].decode('latin1').lower()
    opts = {}
    for k, v in zip(parts[2::2], parts[3::2]):
        if k:
            opts[k.decode('latin1').lower()] = v.decode('latin1')
    return name, mode, opts


def udp_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if hasattr(socket, 'SIO_UDP_CONNRESET'):     # Windows: don't turn ICMP errors into recv exceptions
        s.ioctl(socket.SIO_UDP_CONNRESET, False)
    return s


def send_file(client, data, opts, bind_ip, retries=6):
    s = udp_socket()
    s.bind((bind_ip, 0))
    timeout = 1.0
    blksize = 512
    oack = {}
    if 'blksize' in opts:
        blksize = max(8, min(int(opts['blksize']), 1468))
        oack['blksize'] = str(blksize)
    if 'timeout' in opts:
        t = int(opts['timeout'])
        if 1 <= t <= 255:
            timeout = min(float(t), 2.0)
            oack['timeout'] = opts['timeout']
    if 'tsize' in opts:
        oack['tsize'] = str(len(data))
    s.settimeout(timeout)
    nblocks = len(data) // blksize + 1          # last block shorter than blksize (may be empty)

    def xfer(pkt, want_block):
        """send pkt until the client acks want_block; returns False on failure"""
        for _ in range(retries):
            s.sendto(pkt, client)
            deadline = time.monotonic() + timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                s.settimeout(left)
                try:
                    r, addr = s.recvfrom(2048)
                except socket.timeout:
                    break
                except ConnectionResetError:     # Windows: ICMP port unreachable from an old packet
                    continue
                if addr != client or len(r) < 4:
                    continue
                op, blk = struct.unpack('>HH', r[:4])
                if op == ERROR:
                    msg = r[4:].rstrip(b'\0').decode('latin1', 'replace')
                    print(f'\n  client error: {msg}')
                    return False
                if op == ACK and blk == want_block & 0xffff:
                    return True
                # older / duplicate ACK: ignore (no resend, avoids the Sorcerer's Apprentice bug)
        print(f'\n  no ACK for block {want_block}, giving up')
        return False

    if oack:
        pkt = struct.pack('>H', OACK) + b''.join(k.encode() + b'\0' + v.encode() + b'\0' for k, v in oack.items())
        if not xfer(pkt, 0):
            return False
    t0 = time.monotonic()
    last = 0
    for i in range(nblocks):
        blk = i + 1
        chunk = data[i * blksize:(i + 1) * blksize]
        if not xfer(struct.pack('>HH', DATA, blk & 0xffff) + chunk, blk):
            return False
        now = time.monotonic()
        if now - last > 0.5 or blk == nblocks:
            last = now
            done = min(len(data), (i + 1) * blksize)
            print(f'\r  {done * 100 // len(data):3d}%  {done:>9d} / {len(data)} bytes', end='', flush=True)
    dt = time.monotonic() - t0
    print(f'\n  sent in {dt:.1f} s ({len(data) / max(dt, 1e-3) / 1e6:.1f} MB/s, block {blksize})')
    s.close()
    return True


SERVER_IP = '192.168.1.11'          # U-Boot default serverip on the B800 / CX410
PREFIX = 24
FW_RULE = 'Reolink TFTP rescue (temporary)'


def ps(cmd):
    """run a PowerShell command, return (rc, stdout)"""
    r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout or '').strip() + (r.stderr or '').strip()


class TempAddress:
    """Add SERVER_IP to the LAN adapter for the lifetime of the server (Windows), remove it afterwards.

    The address goes to the ActiveStore (gone after a reboot even if this script is killed) with
    SkipAsSource, so the PC keeps using its own address for everything else. A temporary inbound
    firewall rule for this Python and that address is added and removed the same way.
    """

    def __init__(self, ip, iface=None):
        self.ip, self.iface, self.ifindex, self.added, self.rule = ip, iface, None, False, False

    def present(self):
        rc, out = ps(f"(Get-NetIPAddress -AddressFamily IPv4 -IPAddress {self.ip} -ErrorAction SilentlyContinue | "
                     f"Measure-Object).Count")
        return out.strip().isdigit() and int(out.strip()) > 0

    def pick_iface(self):
        if self.iface:
            rc, out = ps(f"(Get-NetAdapter -Name '{self.iface}' -ErrorAction Stop).ifIndex")
        else:   # the adapter that carries the default route (the LAN the camera is on)
            rc, out = ps("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction Stop | "
                         "Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1).InterfaceIndex")
        if rc or not out.strip().isdigit():
            sys.exit(f'cannot find the network adapter ({out}); use --iface "<adapter name>"')
        self.ifindex = int(out.strip())
        rc, out = ps(f"$a = Get-NetAdapter -InterfaceIndex {self.ifindex}; "
                     f"$ip = (Get-NetIPAddress -InterfaceIndex {self.ifindex} -AddressFamily IPv4 | "
                     f"Select-Object -ExpandProperty IPAddress) -join ', '; \"$($a.Name) ($ip)\"")
        return out

    def __enter__(self):
        if self.present():
            print(f'{self.ip} already present on this PC, using it as is')
            return self
        desc = self.pick_iface()
        print(f'adding {self.ip}/{PREFIX} to {desc} (temporary, removed on exit)')
        rc, out = ps(f"New-NetIPAddress -InterfaceIndex {self.ifindex} -IPAddress {self.ip} -PrefixLength {PREFIX} "
                     f"-SkipAsSource $true -PolicyStore ActiveStore -ErrorAction Stop | Out-Null")
        if rc:
            sys.exit(f'adding {self.ip} failed: {out}')
        self.added = True
        for _ in range(50):       # duplicate address detection takes ~1-2 s
            rc, out = ps(f"(Get-NetIPAddress -IPAddress {self.ip} -InterfaceIndex {self.ifindex}).AddressState")
            if out.strip() == 'Preferred':
                break
            if out.strip() == 'Duplicate':
                self.__exit__()
                sys.exit(f'{self.ip} is already used by another device on this network')
            time.sleep(0.2)
        exe = sys.executable.replace("'", "''")
        ps(f"Get-NetFirewallRule -DisplayName '{FW_RULE}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
        rc, out = ps(f"New-NetFirewallRule -DisplayName '{FW_RULE}' -Direction Inbound -Action Allow -Protocol UDP "
                     f"-LocalAddress {self.ip} -Program '{exe}' -ErrorAction Stop | Out-Null")
        self.rule = rc == 0
        if not self.rule:
            print(f'warning: firewall rule not added ({out}); allow UDP for Python if the camera gets no reply')
        return self

    def __exit__(self, *exc):
        if self.rule:
            ps(f"Get-NetFirewallRule -DisplayName '{FW_RULE}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
            self.rule = False
        if self.added:
            rc, out = ps(f"Remove-NetIPAddress -IPAddress {self.ip} -InterfaceIndex {self.ifindex} "
                         f"-PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop")
            print(f'removed {self.ip}' if rc == 0 else f'could not remove {self.ip}: {out} (gone after a reboot)')
            self.added = False
        return False


def is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated():
    import ctypes
    args = subprocess.list2cmdline([os.path.abspath(__file__)] + sys.argv[1:] + ['--elevated'])
    r = ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, args, os.getcwd(), 1)
    if r <= 32:
        sys.exit('administrator rights are needed to add the IP address (or run with --no-ip)')
    print('continuing in a new administrator window')
    sys.exit(0)


STATUS_TEXT = {
    'got': 'camera received the file (size, RAM address)',
    'checked': 'package accepted (sections to write)',
    'write': 'writing (bytes, try)',
    'same': 'image already on flash, not written again (bytes)',
    'done-ok': 'ALL SECTIONS WRITTEN AND VERIFIED - camera boots the new firmware',
    'done-FAILED': 'FLASH NOT COMPLETE - power-cycle the camera to retry (keep this server running: --keep)',
    'info-nolimit': 'note: rescue could not limit the download size in U-Boot (bd_t bank not found)',
    'err-crc': 'checksum wrong after download (computed, expected): data damaged in transfer or in RAM',
    'err-crc-img': 'damaged image (RAM address, length)',
    'err-crc-hdr': 'damaged image header (index, RAM address)',
    'err-board': 'package is for another board / camera family',
    'err-layout': 'section does not match this camera\'s flash layout (offset, size)',
    'err-fdt-board': 'device tree is not for this SoC',
    'err-fdt-magic': 'fdt section is not a device tree',
    'err-kernel-magic': 'kernel section has another format than this camera\'s firmware (found, expected)',
    'err-not-pak': 'file is not a Reolink .pak / .paks',
    'err-pak-short': 'file too short', 'err-pak-header': 'PAK header damaged / unsupported',
    'err-paks-header': 'PAKS header unsupported', 'err-paks-image': 'PAKS image header damaged',
    'err-paks-layout': 'PAKS images do not add up to the file size', 'err-outside': 'section outside the file',
    'err-no-kernel-rootfs': 'package has no kernel or rootfs',
    'err-too-many-sections': 'too many sections',
    'err-size': 'file too large for the RAM buffer (size, limit)',
    'err-download': 'download aborted by the camera: file larger than its RAM buffer (limit, rescue version)',
    'err-verify-buffer': 'an image is larger than the camera\'s read-back buffer (length, limit)',
    'err-align': 'no room left in the RAM buffer to align the images',
    'err-flash-init': 'flash init failed',
    'err-write': 'flash write command failed', 'err-read': 'flash read-back command failed',
    'err-verify': 'read-back differs from the package',
}


def status_text(req):
    tag = req[len('rescue-'):]
    m = re.match(r'got-v(\d+)-', tag)
    if m:
        return f'camera received the file (size, RAM address); camera rescue version {m.group(1)}'
    if re.match(r'got-[0-9a-f]{8}-', tag):
        return 'camera received the file (size, RAM address); per-board rescue U-Boot (version 1-4)'
    for k in sorted(STATUS_TEXT, key=len, reverse=True):
        if tag == k or tag.startswith(k + '-'):
            return STATUS_TEXT[k]
    return ''


def serve(a, data, name, bind_ip):
    """Serve the package; afterwards print the camera's status reports (read requests for "rescue-...",
    answered with "file not found") until it reports the end result. U-Boots without status reports
    (the very first per-board builds) send none: the server then stops after STATUS_WAIT seconds."""
    srv = udp_socket()
    try:
        srv.bind((bind_ip, a.port))
    except OSError as e:
        sys.exit(f'cannot listen on {bind_ip}:{a.port}: {e} (another TFTP server running?)')
    print(f'serving {name} ({len(data)} bytes) as "{a.name}" on {bind_ip or "0.0.0.0"}:{a.port}')
    print('power-cycle the camera now (Ctrl+C to stop)')
    STATUS_WAIT = 60
    deadline = None          # set after a transfer: stop when it passes
    seen_status = False
    pending = None           # client that got the package but has not reported an end result yet
    try:
        while True:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    if not seen_status:
                        print(f'  no status from the camera within {STATUS_WAIT} s (U-Boot without status reports?); '
                              'it is probably writing the flash now. Do not power it off.')
                    break
                srv.settimeout(left)
            try:
                pkt, client = srv.recvfrom(2048)
            except ConnectionResetError:
                continue
            except socket.timeout:
                continue
            if len(pkt) < 4:
                continue
            op = struct.unpack('>H', pkt[:2])[0]
            if op != RRQ:
                srv.sendto(struct.pack('>HH', ERROR, 4) + b'read only\0', client)
                continue
            try:
                req, mode, opts = parse_rrq(pkt)
            except (IndexError, ValueError):
                continue
            base = os.path.basename(req.replace('\\', '/'))
            if base.startswith('rescue-'):
                srv.sendto(struct.pack('>HH', ERROR, 1) + b'status noted\0', client)
                seen_status = True
                print(f'{time.strftime("%H:%M:%S")} camera status: {base}   {status_text(base)}')
                if base.startswith(('rescue-done-', 'rescue-err-')):
                    pending = None
                if base.startswith('rescue-done-ok'):
                    print('  rescue finished.')
                    if not a.keep:
                        break
                    deadline = None
                    srv.settimeout(None)
                elif base.startswith(('rescue-done-', 'rescue-err-')):
                    # collect the follow-up details for a few seconds, then stop (unless --keep)
                    if not a.keep:
                        deadline = time.monotonic() + 3
                elif deadline is not None:
                    deadline = time.monotonic() + 15 * 60     # flash writing in progress (NAND: minutes)
                continue
            print(f'{time.strftime("%H:%M:%S")} {client[0]} asks for {req!r} {opts}')
            if base in (name, a.name) and pending == client[0] and not a.keep:
                # same camera asks again without an end result: it reset while checking/writing
                srv.sendto(struct.pack('>HH', ERROR, 1) + b'not again\0', client)
                print('  the camera asked again without reporting a result: it RESET during the check/write '
                      '(crash or power loss). Not sending the package again; the camera boots its current firmware. '
                      'Last status above shows how far it got.')
                break
            if base not in (name, a.name):
                srv.sendto(struct.pack('>HH', ERROR, 1) + b'file not found\0', client)
                print('  not our file, refused')
                continue
            if send_file(client, data, opts, bind_ip):
                print('  transfer complete. The camera now checks the package, writes and verifies the flash '
                      '(1-2 min on NOR, several minutes on NAND) and boots by itself. Do not power it off.')
                print('  waiting for the camera\'s status reports...')
                deadline = time.monotonic() + STATUS_WAIT
                seen_status = False
                pending = client[0]
    finally:
        srv.close()


def describe(data):
    """(kind, PAKS board, classic PAK type) of a firmware file"""
    if len(data) < 32:
        return 'unknown', '', 0
    m = struct.unpack_from('<I', data, 0)[0]
    if data[:4] in (b'SKAP', b'LOER'):
        if data[20:24] == b'DIDB':
            return 'PAKS', data[28:60].split(b'\0')[0].decode('latin1', 'replace'), 0
        if data[24:28] == b'DIDB':
            return 'PAKS (64-bit fields)', data[32:64].split(b'\0')[0].decode('latin1', 'replace'), 0
        return 'PAKS (unknown layout)', '', 0
    if m in (0x32725913, 0x32725923):
        w64 = struct.unpack_from('<I', data, 4)[0] == 0 and struct.unpack_from('<I', data, 12)[0] == 0
        t = struct.unpack_from('<I', data, 16 if w64 else 8)[0]
        return ('classic PAK (64-bit fields)' if w64 else 'classic PAK'), '', t
    return 'unknown', '', 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('file', help='original Reolink firmware (.pak or .paks)')
    ap.add_argument('--name', default='firmware.pak', help='file name the camera asks for')
    ap.add_argument('--ip', default=SERVER_IP, help=f'server address (default {SERVER_IP}, U-Boot default serverip)')
    ap.add_argument('--iface', help='network adapter to add the address to (default: the one with the default route)')
    ap.add_argument('--no-ip', action='store_true', help='do not add/remove the address, just listen on --ip')
    ap.add_argument('--port', type=int, default=69)
    ap.add_argument('--keep', action='store_true', help='keep serving after a complete transfer')
    ap.add_argument('--elevated', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--version', action='version', version=f'tftp_rescue_server {SERVER_VERSION}')
    a = ap.parse_args()
    print(f'tftp_rescue_server {SERVER_VERSION}')
    data = open(a.file, 'rb').read()
    name = os.path.basename(a.file)
    kind, board, ptype = describe(data)
    print(f'{name}: {len(data)} bytes ({len(data) / 2**20:.1f} MiB), {kind}'
          + (f', board {board}' if board else '') + (f', PAK type {ptype:#x}' if ptype else ''))
    if not kind.startswith(('PAK', 'classic')):
        print(f'warning: {name} is not a Reolink .pak/.paks file (the camera will refuse it)')
    manage = os.name == 'nt' and not a.no_ip and a.ip not in ('0.0.0.0', '', '127.0.0.1')
    if manage and not is_admin():
        relaunch_elevated()
    try:
        if manage:
            with TempAddress(a.ip, a.iface):
                serve(a, data, name, a.ip)
        else:
            serve(a, data, name, '' if a.ip == '0.0.0.0' else a.ip)
    except KeyboardInterrupt:
        print('stopped')
    finally:
        if a.elevated:
            input('press Enter to close this window')


if __name__ == '__main__':
    if os.name == 'nt':
        # closing the console window: raise KeyboardInterrupt in the main thread so cleanup runs
        try:
            import ctypes
            import _thread
            HANDLER = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

            def _on_close(ev):
                if ev in (2, 5, 6):          # CTRL_CLOSE / LOGOFF / SHUTDOWN
                    _thread.interrupt_main()
                    time.sleep(4)            # Windows kills the process ~5 s after the close event
                    return 1
                return 0
            _handler = HANDLER(_on_close)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(_handler, True)
        except Exception:
            pass
    main()
