import os
import shlex
import shutil
import struct
import sys
import time
import uuid
import zlib
import ctypes
try:
    import serial
except ImportError:
    print("pyserial is not installed. Run: pip install pyserial")
    sys.exit(1)

SAHARA_HELLO_REQ               = 0x01
SAHARA_HELLO_RSP               = 0x02
SAHARA_READ_DATA               = 0x03
SAHARA_END_TRANSFER            = 0x04
SAHARA_DONE_REQ                = 0x05
SAHARA_DONE_RSP                = 0x06
SAHARA_64BIT_MEMORY_READ_DATA  = 0x12
SAHARA_VERSION                 = 2
SAHARA_VERSION_SUPPORTED       = 2
SAHARA_MODE_IMAGE_TX_PENDING   = 0

FEATURE_UNCOMPRESSED_DOWNLOAD = 0x01
FEATURE_SECTOR_ADDRESSES      = 0x10
HELLO_PROTOCOL_VERSION        = 3
HELLO_COMPATIBLE_VERSION      = 2

CMD_WRITE_32BIT = 0x0F
CMD_GO          = 0x05
CMD_ACK         = 0x02
PACKET_TIMEOUT  = 60.0

RECTYPE_DATA     = 0
RECTYPE_EOF      = 1
RECTYPE_EXT_SEG  = 2
RECTYPE_START_SEG = 3
RECTYPE_EXT_ADDR = 4
RECTYPE_GO       = 5

_PROGRESS_LINE_WIDTH = 120
_BAR_LENGTH          = 20
_SECTOR_SIZE         = 512
_NO_DETAILS          = object()

_DEFAULT_CHUNK         = 512
_CHUNK_SIZES           = (512, 1024)
_BYPASS_TIMEOUT        = 5.0
_READHEX_CONFIRM_SECTORS = 256
_PROGRESS_INTERVAL     = 0.1
_PROGRESS_INTERVAL_NL  = 1.0

_ADDR_STATE     = {'mode': None, 'forced': None, 'reason': None}
_PROGRESS_STATE = {'active': False, 'logs': [], 'next': None}
_HELLO_STATE    = {'max_block': None}

_MBR_SIGNATURE       = b'\x55\xAA'
_GPT_SIGNATURE       = b'EFI PART'
_MBR_EXTENDED_TYPES  = (0x05, 0x0F, 0x85)
_MBR_PROTECTIVE_TYPE = 0xEE
_MAX_EBR_COUNT       = 256
_MAX_GPT_TABLE       = 1024 * 1024

_EMMC_VENDORS = {
    0x90: "SK Hynix",
    0x15: "Samsung",
    0x45: "SanDisk",
    0x11: "Toshiba",
    0x13: "Micron",
    0x70: "Kingston",
    0xFE: "Micron",
    0x2C: "Micron",
}


RESPONSE_DESCRIPTIONS = {
    0x02: "Response to hello",
    0x04: "Response to successful EMMC read",
    0x08: "Response to successful stream write",
    0x0A: "Response when phone is idle (NOP)",
    0x0C: "Response to successful phone reboot",
    0x0D: "Error",
    0x0E: "Log",
    0x16: "Response to successful close and flush of last partial flash write",
    0x18: "Response to successful protection bypass",
    0x1C: "Response to successful flash chip open",
    0x1E: "Response to successful flash erase (CMD38)",
    0x24: "Response to successful flash info read",
}

_HELP = [
    ("Programmer", [
        ("load -f <file> [-n]",           "Load a HEX/MBN/ELF programmer into the device"),
        ("hello",                         "Greet the programmer and show what it reports"),
        ("nop",                           "Check that the programmer responds"),
        ("bypass",                        "Send the security bypass packet (old programmers may ignore it)"),
        ("close",                         "Close a storage session that was left open"),
        ("reboot",                        "Reboot the phone"),
        ("raw <hex bytes>",               "Send raw bytes to the programmer"),
        ("addrmode [auto|sector|byte]",   "Show or force the addressing mode requested in hello"),
    ]),
    ("eMMC info", [
        ("initstorage",                   "Check that the eMMC can be opened"),
        ("getstorageinfo",                "Show the eMMC vendor, name and size"),
        ("readpartitiontable",            "Show the partition table (short)"),
        ("readfullpartitiontable",        "Show the partition table (all fields)"),
    ]),
    ("eMMC data", [
        ("read (-s <start> -l <count> | -p <part>) -f <file> [-c <size>] [-n]",
                                          "Read sectors into a file"),
        ("readhex (-s <start> -l <count> | -p <part> [-l <count>])",
                                          "Print sectors as hex"),
        ("write (-s <start> | -p <part>) -f <file> [-c <size>] [-n]",
                                          "Write a file to the eMMC"),
        ("erase (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
                                          "Overwrite sectors with zeros"),
        ("eraseall",                      "Erase the whole user area (CMD38), asks for confirmation"),
    ]),
    ("Tests", [
        ("storagetest (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
                                          "Write random data and verify it"),
        ("safestoragetest (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
                                          "Same, then restore the original data"),
    ]),
    ("Terminal", [
        ("help",                          "Show this help"),
        ("exit",                          "Quit"),
    ]),
]

_HELP_OPTIONS = [
    ("-s <start>", "first sector (decimal or 0x hex)"),
    ("-l <count>", "number of sectors (decimal or 0x hex)"),
    ("-p <part>",  "partition number or name, used instead of -s/-l"),
    ("-f <file>",  "file to read into, write from or load"),
    ("-c <size>",  "bytes per request: 512 or 1024 (default 512)"),
    ("-n",         "print progress on separate lines"),
]


def _build_help():
    lines = ["Streaming EDL Tool v1.2 Alpha"]
    for title, entries in _HELP:
        lines += ["", f"{title}:"]
        for cmd, desc in entries:
            lines += [f"  {cmd}", f"      - {desc}"]
    width = max(len(opt) for opt, _ in _HELP_OPTIONS)
    lines += ["", "Options:"]
    lines += [f"  {opt:<{width}}  {desc}" for opt, desc in _HELP_OPTIONS]
    return "\n".join(lines)


HELP_TEXT = _build_help()


class LazySerial:
    def __init__(self, port, baudrate=115200, timeout=1.0):
        self._port     = port
        self._baudrate = baudrate
        self._timeout  = timeout
        self._ser      = None

    def _ensure_open(self):
        if self._ser is None or not self._ser.is_open:
            self._ser = serial.Serial(self._port, self._baudrate, timeout=self._timeout, write_timeout=5.0)
        return self._ser

    def close(self):
        if self._ser and self._ser.is_open:
            self._ser.close()
            self._ser = None

    @property
    def is_open(self):
        return self._ser is not None and self._ser.is_open

    def __getattr__(self, name):
        return getattr(self._ensure_open(), name)


def _build_crc16_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC16_TABLE = _build_crc16_table()


def calc_crc16(data):
    crc = 0xFFFF
    for byte in data:
        crc = _CRC16_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFF


def hdlc_encode(payload):
    data_with_crc = bytes(payload) + struct.pack('<H', calc_crc16(payload))
    escaped = data_with_crc.replace(b'\x7d', b'\x7d\x5d').replace(b'\x7e', b'\x7d\x5e')
    return b'\x7e' + escaped + b'\x7e'


def hdlc_decode(packet):
    decoded = bytearray()
    escape = False
    for byte in packet:
        if byte == 0x7E:
            continue
        if byte == 0x7D:
            escape = True
            continue
        if escape:
            decoded.append(byte ^ 0x20)
            escape = False
        else:
            decoded.append(byte)
    if len(decoded) < 2:
        return None
    payload, crc_bytes = bytes(decoded[:-2]), bytes(decoded[-2:])
    if struct.pack('<H', calc_crc16(payload)) != crc_bytes:
        return None
    return payload


def _decode_text(data):
    return bytes(data).split(b'\x00', 1)[0].decode('ascii', errors='replace').strip()


def _on_log_packet(pkt):
    text = _decode_text(pkt[1:])
    if not text:
        return
    if _PROGRESS_STATE['active']:
        _PROGRESS_STATE['logs'].append(text)
    else:
        print(f"Device   > Log: {text}")


def _read_hdlc_packet(port, deadline, check_open=False):
    buf = bytearray()
    started = False
    while time.monotonic() < deadline:
        if check_open and not port.is_open:
            return None
        waiting = port.in_waiting
        raw = port.read(waiting if waiting > 0 else 1)
        if not raw:
            continue
        for byte in raw:
            if byte == 0x7E:
                if not started:
                    started = True
                elif len(buf) > 0:
                    pkt = hdlc_decode(buf)
                    buf = bytearray()
                    if not pkt:
                        continue
                    if pkt[0] == 0x0E:
                        _on_log_packet(pkt)
                        continue
                    return pkt
            elif started:
                buf.append(byte)
    return None


def send_sync(port, payload, timeout=PACKET_TIMEOUT, check_open=True):
    try:
        port.reset_input_buffer()
        port.write(hdlc_encode(payload))
    except (serial.SerialException, OSError) as e:
        print(f"Device   > Port error: {e}")
        return None
    try:
        return _read_hdlc_packet(port, time.monotonic() + timeout, check_open=check_open)
    except (serial.SerialException, OSError) as e:
        print(f"Device   > Port error: {e}")
        return None


def format_time(seconds):
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d: return f"{d}d {h:02}h {m:02}m {s:02}s"
    if h: return f"{h}h {m:02}m {s:02}s"
    if m: return f"{m}m {s:02}s"
    return f"{s}s"


def _hex_ascii_lines(data, bytes_per_line=16):
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        hex_part = " ".join(f"{b:02X}" for b in chunk).ljust(bytes_per_line * 3 - 1)
        txt_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        yield f"{hex_part}  |  {txt_part}"


def print_response(resp):
    bytes_per_line = 16
    code = resp[0] if resp else None
    desc = RESPONSE_DESCRIPTIONS.get(code, "Unknown response code") if code is not None else ""
    header = f"0x{code:02X} - {desc}" if code is not None else "empty"
    print(f"Device   > Response ({len(resp)} bytes)  [{header}]")
    if code == 0x0D and len(resp) >= 5:
        error_code = struct.unpack_from('<I', resp, 1)[0]
        error_text = _decode_text(resp[5:])
        print(f"Device   > Error code 0x{error_code:08X}" + (f": {error_text}" if error_text else ""))
    for line in _hex_ascii_lines(resp, bytes_per_line):
        print(line)
    print("-" * (bytes_per_line * 3 + bytes_per_line + 5))


def print_status(ok, msg_ok, msg_fail):
    print(f"Device   > {msg_ok if ok else msg_fail}")


def check_response(resp, expected_code, name, silent=False):
    if not resp:
        if not silent:
            print(f"Device   > Timeout (No Response to {name})")
        return False
    ok = resp[0] == expected_code
    if not silent:
        print_status(ok, f"{name} OK", f"{name} failed (0x{resp[0]:02X})")
        if not ok:
            print_response(resp)
    return ok


def _bar_fill_char():
    encoding = getattr(sys.stdout, 'encoding', None) or 'ascii'
    try:
        '\u2588'.encode(encoding)
        return '\u2588'
    except (UnicodeEncodeError, LookupError):
        return '#'


_BAR_FILL = _bar_fill_char()


def _terminal_width():
    columns = shutil.get_terminal_size(fallback=(_PROGRESS_LINE_WIDTH, 24)).columns
    return max(20, min(_PROGRESS_LINE_WIDTH, columns - 1))


def _build_progress_line(label, percent, offset, done_bytes, speed_kb, eta_text, width):
    head = f"Device   > {label}: "
    pct = f"{percent * 100:5.1f}%"
    optional = [
        f"|{offset:9d} Sector",
        f"|{done_bytes / 1024:11.1f} KB",
        f"|{speed_kb:6.1f} KB/s",
        f"| ETA: {eta_text}",
    ]
    while True:
        tail = " ".join([pct] + optional)
        bar_len = min(_BAR_LENGTH, width - len(head) - len(tail) - 3)
        if bar_len >= 8 or not optional:
            break
        optional.pop(0)
    if bar_len > 0:
        filled = int(bar_len * percent)
        bar = f"[{_BAR_FILL * filled}{'-' * (bar_len - filled)}] "
    else:
        bar = ""
    return f"{head}{bar}{tail}"


def _print_progress(label, done_bytes, total_bytes, offset, start_time, line_end):
    percent = min(done_bytes / total_bytes, 1.0) if total_bytes else 1.0
    elapsed = time.monotonic() - start_time
    speed_kb = (done_bytes / 1024) / elapsed if elapsed > 0 else 0.0
    if speed_kb > 0:
        eta_text = format_time(max(total_bytes - done_bytes, 0) / 1024 / speed_kb)
    else:
        eta_text = "--"
    width = _terminal_width()
    line = _build_progress_line(label, percent, offset, done_bytes, speed_kb, eta_text, width)[:width]
    if line_end == '\n':
        print(line, flush=True)
    else:
        print(f"{line:<{width}}", end='\r', flush=True)


def _report_failure(newline_needed, message, resp):
    prefix = "\n" if newline_needed else ""
    print(f"{prefix}Device   > {message}")
    if resp is _NO_DETAILS:
        return
    if resp:
        print_response(resp)
    else:
        print("Device   > Timeout (No Response)")


def parse_storage_info(resp):
    if not resp or len(resp) < 49 or resp[0] != 0x24:
        print("Device   > Failed to parse storage info (invalid response)")
        return

    block_count  = struct.unpack_from('<I', resp, 5)[0]
    manufacturer = resp[39]
    name         = resp[43:49].decode('ascii', errors='replace').strip('\x00 \t\r\n')

    vendor = _EMMC_VENDORS.get(manufacturer, f"Unknown (0x{manufacturer:02X})")

    total_kb = block_count * _SECTOR_SIZE / 1024
    total_mb = total_kb / 1024
    total_gb = total_mb / 1024

    print(f"Device   > Storage Vendor: {vendor}")
    print(f"Device   > Storage Name: {name}")
    print(f"Device   > Storage Size: {block_count} sectors  ({total_kb:.0f} KB / {total_mb:.0f} MB / {total_gb:.2f} GB)")


def make_hello():
    magic = b'QCOM fast download protocol host'
    features = FEATURE_UNCOMPRESSED_DOWNLOAD
    if _ADDR_STATE['forced'] != 'byte':
        features |= FEATURE_SECTOR_ADDRESSES
    return bytearray([0x01]) + magic + bytes([HELLO_PROTOCOL_VERSION, HELLO_COMPATIBLE_VERSION, features])


def parse_hello_response(resp):
    if not resp or resp[0] != 0x02 or len(resp) < 44:
        return None
    info = {
        'magic': bytes(resp[1:33]).decode('ascii', errors='replace'),
        'version': resp[33],
        'compat': resp[34],
        'max_block': struct.unpack_from('<I', resp, 35)[0],
        'base': struct.unpack_from('<I', resp, 39)[0],
        'flash_id': '',
        'window': None,
        'sector_count': None,
        'sector_sizes': [],
        'features': None,
    }
    id_len = resp[43]
    pos = 44
    if len(resp) < pos + id_len:
        return info
    info['flash_id'] = bytes(resp[pos:pos + id_len]).decode('ascii', errors='replace').strip('\x00 ')
    pos += id_len
    if len(resp) < pos + 4:
        return info
    info['window'], info['sector_count'] = struct.unpack_from('<HH', resp, pos)
    pos += 4
    count = info['sector_count']
    if len(resp) >= pos + 4 * count:
        info['sector_sizes'] = list(struct.unpack_from(f'<{count}I', resp, pos))
        pos += 4 * count
        info['features'] = bytes(resp[pos:])
    return info


def do_hello(ser, silent=False):
    resp = send_sync(ser, make_hello())
    ok = check_response(resp, 0x02, "Hello", silent)
    if ok:
        info = parse_hello_response(resp)
        _HELLO_STATE['max_block'] = info['max_block'] if info else None
        warning = _apply_hello_addressing(info)
        if warning and not silent:
            print(f"Device   > Warning: {warning}")
    return ok, resp


def _is_error(resp, code):
    return bool(resp) and resp[0] == 0x0D and len(resp) >= 5 and struct.unpack_from('<I', resp, 1)[0] == code


def _try_bypass(ser, silent=False):
    resp = send_sync(ser, bytearray([0x17, 0x00]), timeout=_BYPASS_TIMEOUT)
    ok = bool(resp) and resp[0] == 0x18
    if not silent:
        if ok:
            print("Device   > Bypass OK")
        elif not resp:
            print("Device   > Bypass: no response, probably not supported by this programmer, continuing")
        elif resp[0] == 0x0D:
            text = _decode_text(resp[5:]) if len(resp) > 5 else ""
            print(f"Device   > Bypass rejected by the programmer{': ' + text if text else ''}, continuing")
        else:
            print(f"Device   > Bypass: unexpected response 0x{resp[0]:02X}, continuing")
    return ok


def _check_open_multi(resp, silent=False):
    if not resp or resp[0] != 0x1C:
        return check_response(resp, 0x1C, "EMMC initialization", silent)
    if len(resp) < 2:
        if not silent:
            print("Device   > Warning: no status byte in the Opened Multi-image response, assuming success")
            print("Device   > EMMC initialization OK")
        return True
    if resp[1] != 0:
        if not silent:
            print(f"Device   > EMMC initialization failed (open multi-image status 0x{resp[1]:02X})")
            print_response(resp)
        return False
    if not silent:
        print("Device   > EMMC initialization OK")
    return True


def do_presequence(ser, silent=False):
    previous = _ADDR_STATE['mode']
    ok, _ = do_hello(ser, silent)
    if not ok:
        return False
    if not silent and _ADDR_STATE['mode'] != previous:
        print(f"Device   > Address mode: {_ADDR_STATE['mode']} ({_ADDR_STATE['reason']})")
    _try_bypass(ser, silent)
    return _check_open_multi(send_sync(ser, bytearray([0x1B, 0x21])), silent)


def _send_close(ser, timeout=PACKET_TIMEOUT):
    resp = send_sync(ser, bytearray([0x15]), timeout=timeout)
    deadline = time.monotonic() + timeout
    while resp and resp[0] in (0x04, 0x08):
        try:
            resp = _read_hdlc_packet(ser, deadline, check_open=True)
        except (serial.SerialException, OSError) as e:
            print(f"Device   > Port error: {e}")
            return None
    return resp


def _quiet_close(ser):
    try:
        _send_close(ser, timeout=5.0)
    except Exception:
        pass


def _ensure_hello(ser):
    ok, _ = do_hello(ser, silent=True)
    if not ok:
        print("Device   > Hello failed (no valid response), is the programmer running?")
    return ok


def _close_flush_check(ser):
    resp = _send_close(ser)
    check_response(resp, 0x16, "Close")


def _to_int(text):
    try:
        return int(text, 0)
    except ValueError:
        return int(text, 10)


def _parse_args(user_input, required, usage, posix=True, allow_partition=False,
                 allow_partition_length=False, allow_chunk=False):
    try:
        parts = shlex.split(user_input, posix=posix)
    except ValueError as e:
        print(f"Device   > Error: {e}. Usage: {usage}")
        return None
    if not posix:
        parts = [p.strip('"\'') for p in parts]
    result = {}
    if allow_partition and '-p' in parts:
        blocked_with_p = ('-s',) if allow_partition_length else ('-s', '-l')
        if any(flag in parts for flag in blocked_with_p):
            joined = "/".join(blocked_with_p)
            print(f"Device   > Error: -p cannot be combined with {joined}. Usage: {usage}")
            return None
        try:
            result['partition'] = parts[parts.index('-p') + 1]
        except IndexError:
            result['partition'] = ''
        if not result['partition'] or result['partition'].startswith('-'):
            print(f"Device   > Usage: {usage}")
            return None
        if allow_partition_length and '-l' in parts:
            try:
                part_length = _to_int(parts[parts.index('-l') + 1])
            except (ValueError, IndexError):
                print(f"Device   > Usage: {usage}")
                return None
            if part_length < 0:
                print(f"Device   > Usage: {usage}")
                return None
            result['partition_length'] = part_length
        required = [r for r in required if r[1] not in ('-s', '-l')]
    try:
        for key, flag, cast in required:
            token = parts[parts.index(flag) + 1]
            value = _to_int(token) if cast is int else cast(token)
            if cast is int and value < 0:
                raise ValueError(f"{flag} must not be negative")
            if cast is str and value.startswith('-'):
                raise ValueError(f"{flag} needs a value")
            result[key] = value
    except (ValueError, IndexError):
        print(f"Device   > Usage: {usage}")
        return None
    if allow_chunk:
        chunk = _DEFAULT_CHUNK
        if '-c' in parts:
            try:
                chunk = _to_int(parts[parts.index('-c') + 1])
            except (ValueError, IndexError):
                chunk = 0
            if chunk not in _CHUNK_SIZES:
                allowed = "/".join(str(size) for size in _CHUNK_SIZES)
                print(f"Device   > Error: -c must be {allowed}. Usage: {usage}")
                return None
        result['chunk'] = chunk
    result['newline'] = '-n' in parts
    return result


class _COMMTIMEOUTS(ctypes.Structure):
    _fields_ = [
        ("ReadIntervalTimeout", ctypes.c_ulong),
        ("ReadTotalTimeoutMultiplier", ctypes.c_ulong),
        ("ReadTotalTimeoutConstant", ctypes.c_ulong),
        ("WriteTotalTimeoutMultiplier", ctypes.c_ulong),
        ("WriteTotalTimeoutConstant", ctypes.c_ulong),
    ]


class RawSaharaPort:
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    def __init__(self, port_name, timeout=10.0):
        self._h = None
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        handle, pvoid, dword = ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong
        k32.CreateFileW.restype = handle
        k32.CreateFileW.argtypes = [ctypes.c_wchar_p, dword, dword, pvoid, dword, dword, handle]
        k32.SetCommTimeouts.restype = ctypes.c_int
        k32.SetCommTimeouts.argtypes = [handle, pvoid]
        for fn in (k32.ReadFile, k32.WriteFile):
            fn.restype = ctypes.c_int
            fn.argtypes = [handle, pvoid, dword, ctypes.POINTER(dword), pvoid]
        k32.CloseHandle.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [handle]
        self._k32 = k32

        name = port_name if port_name.startswith('\\\\.\\') else '\\\\.\\' + port_name
        h = k32.CreateFileW(
            name, self._GENERIC_READ | self._GENERIC_WRITE, 0, None,
            self._OPEN_EXISTING, 0, None
        )
        if h in (self._INVALID_HANDLE_VALUE, 0, None):
            raise OSError(f"CreateFile failed for {port_name} (err {ctypes.get_last_error()})")
        self._h = h

        timeout_ms = max(int(timeout * 1000), 1)
        timeouts = _COMMTIMEOUTS(0, 0, timeout_ms, 0, timeout_ms)
        if not k32.SetCommTimeouts(self._h, ctypes.byref(timeouts)):
            err = ctypes.get_last_error()
            self.close()
            raise OSError(f"SetCommTimeouts failed (err {err})")

    def read(self, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_ulong(0)
        if not self._k32.ReadFile(self._h, buf, n, ctypes.byref(got), None):
            return b""
        return buf.raw[:got.value]

    def write(self, data):
        data = bytes(data)
        sent = ctypes.c_ulong(0)
        if not self._k32.WriteFile(self._h, data, len(data), ctypes.byref(sent), None):
            raise OSError(f"WriteFile failed (err {ctypes.get_last_error()})")
        return sent.value

    def close(self):
        if getattr(self, "_h", None):
            self._k32.CloseHandle(self._h)
            self._h = None


class RawSaharaPortPosix:
    def __init__(self, port_name, timeout=10.0):
        import termios

        self._timeout = timeout

        self._fd = os.open(
            port_name,
            os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK
        )

        try:

            attrs = termios.tcgetattr(self._fd)

            attrs[0] &= ~(
                termios.IGNBRK |
                termios.BRKINT |
                termios.PARMRK |
                termios.ISTRIP |
                termios.INLCR |
                termios.IGNCR |
                termios.ICRNL |
                termios.IXON |
                termios.IXOFF |
                getattr(termios, 'IXANY', 0)
            )

            attrs[1] &= ~termios.OPOST

            attrs[2] &= ~(
                termios.CSIZE |
                termios.PARENB |
                getattr(termios, 'CSTOPB', 0) |
                getattr(termios, 'CRTSCTS', 0)
            )
            attrs[2] |= termios.CS8 | termios.CLOCAL | termios.CREAD

            attrs[3] &= ~(
                termios.ECHO |
                termios.ECHONL |
                termios.ICANON |
                termios.ISIG |
                getattr(termios, 'IEXTEN', 0)
            )

            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0

            try:
                termios.cfsetispeed(attrs, termios.B115200)
                termios.cfsetospeed(attrs, termios.B115200)
            except AttributeError:
                attrs[4] = attrs[5] = termios.B115200

            termios.tcsetattr(self._fd, termios.TCSANOW, attrs)

        except Exception:
            os.close(self._fd)
            self._fd = None
            raise

    @property
    def is_open(self):
        return getattr(self, "_fd", None) is not None

    def read(self, n):
        import select

        deadline = time.monotonic() + self._timeout
        buf = bytearray()

        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            try:
                r, _, _ = select.select([self._fd], [], [], remaining)
            except (InterruptedError, OSError):
                continue

            if not r:
                break

            try:
                chunk = os.read(self._fd, n - len(buf))
            except BlockingIOError:
                continue
            except OSError:
                break

            if chunk:
                buf.extend(chunk)
            else:
                time.sleep(0.001)

        return bytes(buf)

    def write(self, data):
        import select

        data = bytes(data)
        deadline = time.monotonic() + self._timeout
        off = 0

        while off < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            try:
                _, w, _ = select.select([], [self._fd], [], remaining)
            except (InterruptedError, OSError):
                continue

            if not w:
                break

            try:
                sent = os.write(self._fd, data[off:])
            except BlockingIOError:
                continue
            except OSError:
                break

            if sent <= 0:
                break

            off += sent

        return off

    def close(self):
        fd = getattr(self, "_fd", None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            self._fd = None


def _open_sahara_port(com_port):
    if sys.platform.startswith('win'):
        return RawSaharaPort(com_port, timeout=10.0)
    return RawSaharaPortPosix(com_port, timeout=10.0)


def _detect_loader_format(path):
    try:
        with open(path, 'rb') as f:
            head = f.read(16)
    except FileNotFoundError:
        return None, f"File not found: '{path}'"
    except OSError as e:
        return None, f"Cannot open file: {e}"
    if head[:4] == b'\x7fELF':
        return 'sahara', None
    if head[:3] == b'\xD1\xDC\x4B':
        return 'sahara', None
    if head.lstrip(b'\xef\xbb\xbf \t\r\n')[:1] == b':':
        return 'dmss_hex', None
    return None, f"Unknown loader file format (header bytes: {head[:4].hex().upper()})"


def _ihex_line_bytes(line):
    try:
        raw = bytes.fromhex(line[1:])
    except ValueError:
        return None
    if len(raw) < 5 or len(raw) != 5 + raw[0] or (sum(raw) & 0xFF) != 0:
        return None
    return raw


def _validate_ihex(f):
    """Check every record before anything is sent to the device. Returns an error text or None."""
    need_len = {RECTYPE_EXT_SEG: 2, RECTYPE_EXT_ADDR: 2, RECTYPE_START_SEG: 4, RECTYPE_GO: 4, RECTYPE_EOF: 0}
    seen_eof = False
    seen_data = False
    for num, line in enumerate(f, 1):
        line = line.strip()
        if not line:
            continue
        if not line.startswith(':'):
            return f"line {num} is not an Intel HEX record"
        raw = _ihex_line_bytes(line)
        if raw is None:
            return f"line {num}: bad checksum or length: {line}"
        rectype = raw[3]
        if rectype in need_len and raw[0] != need_len[rectype]:
            return f"line {num}: wrong data length for record type {rectype}"
        if rectype == RECTYPE_DATA:
            seen_data = True
        if rectype == RECTYPE_EOF:
            seen_eof = True
            break
    if not seen_eof:
        return "no end-of-file record, the file looks truncated"
    if not seen_data:
        return "no data records found"
    return None


def _load_dmss_hex(com_port, prog_filename, bNewline):
    try:
        port = serial.Serial(com_port, 115200, timeout=5.0)
        port.reset_input_buffer()
    except Exception as e:
        print(f"Device   > Could not open port: {e}")
        return
    try:
        _load_dmss_hex_port(port, prog_filename, bNewline)
    finally:
        port.close()


def _load_dmss_hex_port(port, prog_filename, bNewline):
    try:
        hex_file = open(prog_filename, 'r', encoding='utf-8-sig', errors='replace')
    except FileNotFoundError:
        print(f"Device   > File not found: '{prog_filename}'")
        port.close()
        return
    except Exception as e:
        print(f"Device   > Cannot open file: {e}")
        port.close()
        return

    current_high_addr = 0
    go_addr = None
    first_addr = None
    newline_needed = [False]
    line_end = '\n' if bNewline else '\r'

    print(f"Device   > Loading file : {prog_filename}...")

    def _dmss_send_chunk(target_addr, data):
        payload = bytearray([CMD_WRITE_32BIT])
        payload += struct.pack('>I', target_addr)
        payload += struct.pack('>H', len(data))
        payload += data
        rsp = send_sync(port, payload)
        newline_needed[0] = _flush_progress_logs(newline_needed[0])
        if rsp and rsp[0] == CMD_ACK:
            print(f"Device   > Loading at address: 0x{target_addr:08X}", end=line_end, flush=True)
            if line_end != '\n':
                newline_needed[0] = True
            return True
        _report_failure(newline_needed[0], f"Error during loading at 0x{target_addr:08X}", rsp)
        return False

    with hex_file as f:
        problem = _validate_ihex(f)
        if problem:
            print(f"Device   > HEX file rejected, nothing was sent: {problem}")
            port.close()
            return
        f.seek(0)
        write_buf = bytearray()
        target_addr = 0

        for line in f:
            line = line.strip()
            if not line.startswith(':') or len(line) < 11:
                continue
            raw = _ihex_line_bytes(line)
            if raw is None:
                print(f"Device   > Bad checksum/format in HEX line, aborting: {line}")
                port.close()
                return
            length, addr_hi, addr_lo, rectype = raw[0], raw[1], raw[2], raw[3]
            addr = (addr_hi << 8) | addr_lo
            data = raw[4:4 + length]
            if len(data) != length:
                print(f"Device   > Truncated HEX line, aborting: {line}")
                port.close()
                return

            if rectype == RECTYPE_DATA:
                record_addr = current_high_addr + addr
                if first_addr is None:
                    first_addr = record_addr
                if write_buf and record_addr != target_addr + len(write_buf):
                    if not _dmss_send_chunk(target_addr, bytes(write_buf)):
                        port.close()
                        return
                    write_buf = bytearray()
                if not write_buf:
                    target_addr = record_addr
                write_buf.extend(data)
                while len(write_buf) >= 256:
                    chunk = write_buf[:256]
                    if not _dmss_send_chunk(target_addr, chunk):
                        port.close()
                        return
                    target_addr += 256
                    write_buf = write_buf[256:]

            elif rectype == RECTYPE_EOF:
                break

            elif rectype in (RECTYPE_EXT_SEG, RECTYPE_EXT_ADDR):
                if write_buf:
                    if not _dmss_send_chunk(target_addr, bytes(write_buf)):
                        port.close()
                        return
                    write_buf = bytearray()
                shift = 4 if rectype == RECTYPE_EXT_SEG else 16
                current_high_addr = int.from_bytes(data[:2], 'big') << shift

            elif rectype == RECTYPE_START_SEG:
                if go_addr is None:
                    go_addr = (((int.from_bytes(data[:2], 'big') << 4) + int.from_bytes(data[2:4], 'big'))
                               & 0xFFFFFFFF)

            elif rectype == RECTYPE_GO:
                go_addr = int.from_bytes(data[:4], 'big')

        if write_buf:
            if not _dmss_send_chunk(target_addr, bytes(write_buf)):
                port.close()
                return

    prefix = "\n" if newline_needed[0] else ""
    if first_addr is None:
        print(f"{prefix}Device   > No data records found in the file, nothing loaded")
        port.close()
        return
    if go_addr is None:
        print(f"{prefix}Device   > No start address record in the file, using the first loaded address")
        go_addr = first_addr
        prefix = ""
    print(f"{prefix}Device   > Executing GO at 0x{go_addr:08X}")
    go_payload = bytearray([CMD_GO]) + struct.pack('>I', go_addr)
    final_rsp = send_sync(port, go_payload)
    if final_rsp and final_rsp[0] == CMD_ACK:
        time.sleep(5)
    else:
        _report_failure(False, f"GO failed at 0x{go_addr:08X}", final_rsp)
    port.close()
    return


def _load_sahara(com_port, prog_filename):
    try:
        port = _open_sahara_port(com_port)
    except Exception as e:
        print(f"Device   > Could not open port: {e}")
        return

    try:
        prog_file = open(prog_filename, 'rb')
    except FileNotFoundError:
        print(f"Device   > File not found: '{prog_filename}'")
        port.close()
        return
    except Exception as e:
        print(f"Device   > Cannot open file: {e}")
        port.close()
        return

    print(f"Device   > Loading file : {prog_filename}...")
    line_open = False

    def fail(message):
        nonlocal line_open
        if line_open:
            print()
            line_open = False
        print(f"Device   > {message}")

    try:
        hello = port.read(48)
        if len(hello) < 48 or struct.unpack_from('<I', hello, 0)[0] != SAHARA_HELLO_REQ:
            fail("Sahara Hello handshake failed (no/invalid HELLO_REQ)")
            return
        port.write(struct.pack(
            '<12I',
            SAHARA_HELLO_RSP, 0x30,
            SAHARA_VERSION, SAHARA_VERSION_SUPPORTED,
            0, SAHARA_MODE_IMAGE_TX_PENDING,
            0, 0, 0, 0, 0, 0,
        ))

        total_bytes = 0
        while True:
            hdr = port.read(8)
            if len(hdr) < 8:
                fail("Timeout waiting for Sahara read request")
                return
            cmd, _length = struct.unpack('<II', hdr)

            if cmd == SAHARA_READ_DATA:
                body = port.read(12)
                if len(body) < 12:
                    fail("Timeout reading Sahara read_data body")
                    return
                _id, offset, data_len = struct.unpack('<III', body)
            elif cmd == SAHARA_64BIT_MEMORY_READ_DATA:
                body = port.read(24)
                if len(body) < 24:
                    fail("Timeout reading Sahara read_data_64 body")
                    return
                _id, offset, data_len = struct.unpack('<QQQ', body)
            elif cmd == SAHARA_END_TRANSFER:
                break
            else:
                fail(f"Unexpected Sahara command: 0x{cmd:02X}")
                return

            prog_file.seek(offset)
            chunk = prog_file.read(data_len)
            if len(chunk) < data_len:
                fail(f"Programmer file is too short (device asked for {data_len} bytes at offset 0x{offset:X}, "
                     f"file has {len(chunk)})")
                return
            if port.write(chunk) != len(chunk):
                fail("Write to the port timed out")
                return
            total_bytes += len(chunk)
            print(f"Device   > Sent {total_bytes} bytes (offset 0x{offset:X}, len {len(chunk)})", end='\r', flush=True)
            line_open = True

        if line_open:
            print()
            line_open = False

        end_body = port.read(8)
        if len(end_body) < 8:
            fail("Timeout waiting for END_TRANSFER status")
            return
        _id, status = struct.unpack('<II', end_body)
        if status != 0:
            fail(f"Sahara image load failed, status: {status}")
            return

        port.write(struct.pack('<II', SAHARA_DONE_REQ, 8))
        done_resp = port.read(12)
        if len(done_resp) >= 4 and struct.unpack('<I', done_resp[:4])[0] == SAHARA_DONE_RSP:
            print("Device   > Sending OK, flash programmer running")
        else:
            print("Device   > Sahara Done failed (no/invalid DONE_RSP)")
    finally:
        prog_file.close()
        port.close()


def load_programmer(com_port, prog_filename, fmt, bNewline=False):
    if fmt == 'dmss_hex':
        del _PROGRESS_STATE['logs'][:]
        _PROGRESS_STATE['active'] = True
        try:
            _load_dmss_hex(com_port, prog_filename, bNewline)
        finally:
            _PROGRESS_STATE['active'] = False
            _flush_progress_logs(False)
        return
    if fmt == 'sahara':
        _load_sahara(com_port, prog_filename)
        return
    print(f"Device   > Unknown loader format: {fmt!r}")


def _flush_progress_logs(newline_needed):
    logs = _PROGRESS_STATE['logs']
    if not logs:
        return newline_needed
    if newline_needed:
        print()
    for text in logs:
        print(f"Device   > Log: {text}")
    del logs[:]
    return False


def _stream_loop(ser, start, length_sectors, bNewline, label, per_sector_fn):
    line_end = '\n' if bNewline else '\r'
    interval = _PROGRESS_INTERVAL_NL if bNewline else _PROGRESS_INTERVAL
    offset = start
    total_bytes = length_sectors * _SECTOR_SIZE
    done_bytes = 0
    start_time = time.monotonic()
    last_draw = None
    newline_needed = False

    del _PROGRESS_STATE['logs'][:]
    _PROGRESS_STATE['active'] = True
    _PROGRESS_STATE['next'] = None
    try:
        while done_bytes < total_bytes:
            ok, inc_sectors, err_msg, resp = per_sector_fn(ser, offset)
            had_logs = bool(_PROGRESS_STATE['logs'])
            newline_needed = _flush_progress_logs(newline_needed)
            if not ok:
                _report_failure(newline_needed, f"{err_msg} at sector: {offset}", resp)
                return False, False, start_time

            offset += inc_sectors
            _PROGRESS_STATE['next'] = offset
            done_bytes += inc_sectors * _SECTOR_SIZE
            now = time.monotonic()
            if (done_bytes >= total_bytes or had_logs or last_draw is None
                    or now - last_draw >= interval):
                _print_progress(label, done_bytes, total_bytes, offset - 1, start_time, line_end)
                last_draw = now
                newline_needed = not bNewline
        return True, newline_needed, start_time
    finally:
        _PROGRESS_STATE['active'] = False
        _flush_progress_logs(False)


def _finish(success, length_sectors, newline_needed, start_time, done_msg):
    prefix = "\n" if newline_needed else ""
    if success and length_sectors > 0:
        elapsed = time.monotonic() - start_time
        print(f"{prefix}Device   > {done_msg} | Time: {format_time(elapsed)}")


def _cmd_nop(ser, user_input):
    if not _ensure_hello(ser):
        return
    resp = send_sync(ser, bytearray([0x09]))
    if resp:
        print_response(resp)
    else:
        print("Device   > Device Timeout (No Response)")


def _cmd_hello(ser, user_input):
    ok, resp = do_hello(ser)
    info = ok and parse_hello_response(resp)
    if not info:
        return
    print(f"Device   > Protocol version: {info['version']} (compatible from {info['compat']})")
    print(f"Device   > Max block size: {info['max_block']} bytes")
    print(f"Device   > Flash base address: 0x{info['base']:08X}")
    print(f"Device   > Flash ID: {info['flash_id'] or '-'}")
    if info['window'] is not None:
        print(f"Device   > Window size: {info['window']}")
        print(f"Device   > Sector table: {info['sector_count']} entries (informational only, "
              f"not the real eMMC size, use getstorageinfo)")
    if info['features'] is not None:
        print(f"Device   > Feature bits: 0x{int.from_bytes(info['features'], 'little'):X}")
    print(f"Device   > Address mode: {_ADDR_STATE['mode']} ({_ADDR_STATE['reason']})")


def _cmd_bypass(ser, user_input):
    if _ensure_hello(ser):
        _try_bypass(ser)


def _cmd_close(ser, user_input):
    if not _ensure_hello(ser):
        return
    resp = send_sync(ser, bytearray([0x15]))
    if _is_error(resp, 0x0F):
        print("Device   > Nothing to close (storage is not open)")
        return
    check_response(resp, 0x16, "Close")


def _cmd_reboot(ser, user_input):
    if not do_hello(ser)[0]:
        return
    _try_bypass(ser)
    resp = send_sync(ser, bytearray([0x0B]))
    if resp and resp[0] == 0x0D:
        print("Device   > Reset refused, closing a storage session left open earlier and retrying")
        _quiet_close(ser)
        resp = send_sync(ser, bytearray([0x0B]))
    check_response(resp, 0x0C, "Reboot")
    _reset_addr_mode()


def _cmd_initstorage(ser, user_input):
    if do_presequence(ser):
        _close_flush_check(ser)


def _cmd_getstorageinfo(ser, user_input):
    if not do_presequence(ser):
        return
    resp = send_sync(ser, bytes.fromhex("23" + "00" * 33 + "addeb21c"))
    if resp and resp[0] == 0x24:
        print("Device   > Get Storage Information OK")
        parse_storage_info(resp)
    elif _is_error(resp, 0x05) and "Invalid Command" in _decode_text(resp[5:]):
        print("Device   > Get Storage Information is not supported by this programmer")
    elif resp:
        print(f"Device   > Get Storage Information failed (0x{resp[0]:02X})")
        print_response(resp)
    else:
        print("Device   > Timeout (No Response to Get Storage Information)")
    _close_flush_check(ser)


def _reset_addr_mode():
    _ADDR_STATE['mode'] = None
    _ADDR_STATE['reason'] = None


def _apply_hello_addressing(info):
    features = info['features'] if info else None
    if features and features[0] & FEATURE_SECTOR_ADDRESSES:
        mode, reason = 'sector', "hello feature bit 0x10 is set"
    elif features:
        mode, reason = 'byte', "hello feature bit 0x10 is not set"
    else:
        mode, reason = 'byte', "no feature bits in the hello response, byte addressing per protocol"
    forced = _ADDR_STATE['forced']
    warning = None
    if forced == mode:
        reason += ", as forced with addrmode"
    elif forced:
        warning = (f"addrmode {forced} was requested, but the programmer negotiated {mode} addressing; "
                   f"using {mode} so that sectors map correctly")
    _ADDR_STATE['mode'] = mode
    _ADDR_STATE['reason'] = reason
    return warning


def _lba_to_addr(lba):
    addr = lba * _SECTOR_SIZE if _ADDR_STATE['mode'] == 'byte' else lba
    return addr if 0 <= addr <= 0xFFFFFFFF else None


def _range_addressable(start, length):
    if length <= 0:
        return True
    return _lba_to_addr(start + length - 1) is not None


def _report_unaddressable():
    if _ADDR_STATE['mode'] == 'byte':
        print("Device   > Sector range is beyond the 4 GiB limit of 32-bit byte addressing")
    else:
        print("Device   > Sector range is beyond the 32-bit address space")


def _read_raw(ser, addr, length, timeout=PACKET_TIMEOUT):
    cmd = bytearray([0x03]) + struct.pack('<IH', addr, length)
    resp = send_sync(ser, cmd, timeout=timeout)
    if (resp and len(resp) >= 5 + length and resp[0] == 0x04
            and struct.unpack_from('<I', resp, 1)[0] == addr):
        return True, bytes(resp[5:5 + length]), resp
    return False, None, resp


def _read_sector(ser, lba, sectors=1):
    addr = _lba_to_addr(lba)
    if addr is None:
        return False, None, None
    return _read_raw(ser, addr, sectors * _SECTOR_SIZE)


def _write_sector(ser, lba, data):
    addr = _lba_to_addr(lba)
    if addr is None:
        return False, _NO_DETAILS
    cmd = bytearray([0x07]) + struct.pack('<I', addr) + bytes(data)
    resp = send_sync(ser, cmd)
    ok = bool(resp and resp[0] == 0x08 and len(resp) >= 5 and struct.unpack_from('<I', resp, 1)[0] == addr)
    return ok, resp


def _cmd_addrmode(ser, user_input):
    words = user_input.split()
    if len(words) == 1:
        forced = _ADDR_STATE['forced']
        state = f"{forced} (forced)" if forced else "auto"
        current = _ADDR_STATE['mode'] or "not known yet, run hello"
        print(f"Device   > Address mode: {state}, current: {current}")
        return
    value = words[1].lower()
    if value == 'auto':
        _ADDR_STATE['forced'] = None
    elif value in ('sector', 'byte'):
        _ADDR_STATE['forced'] = value
    else:
        print("Device   > Usage: addrmode [auto|sector|byte]")
        return
    _reset_addr_mode()
    print(f"Device   > Address mode set to {value}: it is sent to the programmer with the next hello, "
          f"the negotiated mode is shown by hello")


class _SectorReadError(Exception):
    @property
    def lba(self):
        return self.args[0]


_MBR_ENTRY = struct.Struct('<B3sB3sII')
_MBR_KEYS = ('boot', 'chs_start', 'type', 'chs_end', 'start', 'count')
_GPT_HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
_GPT_KEYS = ('sig', 'rev', 'size', 'crc', 'reserved', 'my', 'alt', 'first', 'last', 'guid', 'elba', 'count', 'esize', 'ecrc')
_GPT_ENTRY = struct.Struct('<16s16sQQQ72s')
_ATTR_RESERVED = 0x0000FFFFFFFFFFF8


def _read_lba(ser, lba):
    ok, data, _ = _read_sector(ser, lba) if lba <= 0xFFFFFFFF else (False, None, None)
    if not ok:
        raise _SectorReadError(lba)
    return bytes(data)


def _get_total_sectors(ser):
    resp = send_sync(ser, bytes.fromhex("23" + "00" * 33 + "addeb21c"), timeout=10.0)
    return struct.unpack_from('<I', resp, 5)[0] if resp and len(resp) >= 9 and resp[0] == 0x24 else None


def _format_size(num_bytes):
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} TB"


def _crc_status(stored, calculated):
    if calculated == stored:
        return f"OK ({stored:08X})"
    return f"BAD (stored {stored:08X}, calculated {'n/a' if calculated is None else f'{calculated:08X}'})"


def _chs(raw):
    return f"{((raw[1] & 0xC0) << 2) | raw[2]}/{raw[0]}/{raw[1] & 0x3F}"


def _parse_mbr_entries(sector):
    return [dict(zip(_MBR_KEYS, _MBR_ENTRY.unpack_from(sector, 446 + 16 * i))) for i in range(4)]


def _parse_gpt_header(hdr):
    h = dict(zip(_GPT_KEYS, _GPT_HEADER.unpack_from(hdr)))
    h['crc_calc'] = zlib.crc32(hdr[:16] + bytes(4) + hdr[20:h['size']]) if 92 <= h['size'] <= _SECTOR_SIZE else None
    return h


def _is_empty_mbr_entry(entry):
    return entry['type'] == 0 and entry['count'] == 0


def _special_entry(name, start, count):
    return {'number': None, 'name': name, 'type': '', 'start': start, 'count': count}


def _mbr_partition(number, e, start):
    return {
        'number': number, 'name': '', 'type': f"0x{e['type']:02X}", 'start': start, 'count': e['count'],
        'flag': "*" if e['boot'] == 0x80 else ("?" if e['boot'] else ""),
        'container': e['type'] in _MBR_EXTENDED_TYPES,
    }


def _mbr_header(mbr, entries):
    nonzero = sum(map(bool, mbr[:440]))
    return {
        'info': [
            ("Disk signature", f"{struct.unpack_from('<I', mbr, 440)[0]:08X}"),
            ("Reserved", mbr[444:446].hex().upper()),
            ("Boot signature", mbr[510:512].hex().upper()),
            ("Bootstrap code", f"present ({nonzero} of 440 bytes non-zero)" if nonzero else "empty (all 440 bytes are zero)"),
        ],
        'entries': entries,
        'bootstrap': bytes(mbr[:440]) if nonzero else None,
    }


def _scan_ebr_chain(ser, ext_start, number, notes):
    partitions, chain, ebr_lba, visited = [], [], ext_start, {ext_start}
    for _ in range(_MAX_EBR_COUNT):
        try:
            sector = _read_lba(ser, ebr_lba)
        except _SectorReadError as e:
            notes.append(f"Read Error at sector: {e.lba}")
            break
        if sector[510:512] != _MBR_SIGNATURE:
            notes.append(f"Invalid EBR signature at sector: {ebr_lba} (found {sector[510:512].hex().upper()})")
            break
        entries = _parse_mbr_entries(sector)
        logical, link = entries[:2]
        item = {
            'lba': ebr_lba, 'logical': None, 'next': None, 'signature': sector[510:512].hex().upper(),
            'unused': sum(map(bool, sector[:446])),
            'entries': entries,
        }
        chain.append(item)
        if not all(map(_is_empty_mbr_entry, entries[2:])):
            notes.append(f"EBR at sector {ebr_lba} has non-empty entries 3/4")
        if not _is_empty_mbr_entry(logical):
            partitions.append(_mbr_partition(number, logical, ebr_lba + logical['start']))
            item['logical'] = number
            number += 1
        if link['type'] not in _MBR_EXTENDED_TYPES or link['count'] == 0:
            break
        ebr_lba = item['next'] = ext_start + link['start']
        if ebr_lba in visited:
            notes.append(f"EBR chain loop detected at sector: {ebr_lba}")
            break
        visited.add(ebr_lba)
    else:
        notes.append(f"EBR chain too long, stopped after {_MAX_EBR_COUNT} entries")
    return partitions, chain


def _ebr_entries(chain):
    runs = []
    for lba in sorted({item['lba'] for item in chain}):
        if runs and lba == runs[-1][0] + runs[-1][1]:
            runs[-1][1] += 1
        else:
            runs.append([lba, 1])
    return [_special_entry(f"EBR{i}", start, count) for i, (start, count) in enumerate(runs, 1)]


def _scan_mbr(ser, entries, notes):
    partitions = [_special_entry("MBR", 0, 1)]
    ext = None
    for number, e in enumerate(entries, 1):
        if not _is_empty_mbr_entry(e):
            partitions.append(_mbr_partition(number, e, e['start']))
            if e['type'] in _MBR_EXTENDED_TYPES and ext is None:
                ext = e
    chain = []
    if ext:
        logicals, chain = _scan_ebr_chain(ser, ext['start'], 5, notes)
        partitions += logicals + _ebr_entries(chain)
    return {'kind': 'MBR', 'info': [], 'partitions': partitions, 'ebr_chain': chain, 'notes': notes}


def _verify_backup_gpt(ser, h, sectors, primary_raw):
    try:
        bh = _read_lba(ser, h['alt'])
    except _SectorReadError:
        return f"not readable (sector {h['alt']})"
    if not any(bh):
        return f"missing (sector {h['alt']} is empty)"
    if bh[:8] != _GPT_SIGNATURE:
        return f"BAD (no GPT signature at sector {h['alt']})"
    b = _parse_gpt_header(bh)
    problems = [text for bad, text in (
        (b['crc_calc'] != b['crc'], "header CRC"),
        (b['my'] != h['alt'], "header LBA"),
        (b['alt'] != h['my'], "backup LBA"),
        (b['ecrc'] != h['ecrc'], "entries CRC differs from primary"),
    ) if bad]
    try:
        b_raw = b"".join(_read_lba(ser, b['elba'] + i) for i in range(sectors))[:len(primary_raw)]
        if b_raw != primary_raw:
            problems.append("entries differ from primary")
    except _SectorReadError:
        problems.append("entries not readable")
    return f"BAD ({', '.join(problems)})" if problems else "OK (header CRC valid, entries identical to primary)"


def _scan_gpt(ser, hdr, notes, full):
    h = _parse_gpt_header(hdr)
    if h['esize'] < 128 or h['count'] == 0 or h['count'] * h['esize'] > _MAX_GPT_TABLE:
        notes.append(f"Invalid GPT header (entries: {h['count']}, entry size: {h['esize']})")
        return None

    size = h['count'] * h['esize']
    sectors = -(-size // _SECTOR_SIZE)
    raw = b"".join(_read_lba(ser, h['elba'] + i) for i in range(sectors))[:size]

    partitions = []
    for i in range(h['count']):
        type_guid, unique, first, last, attrs, name = _GPT_ENTRY.unpack_from(raw, i * h['esize'])
        if any(type_guid):
            partitions.append({
                'number': i + 1, 'name': name.decode('utf-16-le', errors='replace').split('\x00')[0],
                'type': str(uuid.UUID(bytes_le=type_guid)).upper(), 'unique': str(uuid.UUID(bytes_le=unique)).upper(),
                'attrs': attrs, 'start': first, 'count': max(last - first + 1, 0),
            })
    used = len(partitions)

    entries_end = h['elba'] + sectors
    primary_end = h['first'] if entries_end <= h['first'] <= h['last'] else entries_end
    partitions.append(_special_entry("PrimaryGPT", 0, primary_end))
    backup_start = h['last'] + 1 if primary_end <= h['last'] + 1 <= h['alt'] else h['alt'] - sectors
    backup_ok = primary_end <= backup_start <= h['alt']
    if backup_ok:
        partitions.append(_special_entry("BackupGPT", backup_start, h['alt'] - backup_start + 1))
    else:
        notes.append(f"Backup GPT location looks invalid (backup header LBA {h['alt']})")

    pad = hdr[h['size']:] if 92 <= h['size'] <= _SECTOR_SIZE else None
    nonzero = sum(map(bool, pad or b""))
    padding = ("n/a (invalid header size)" if pad is None else
               f"{nonzero} of {len(pad)} bytes non-zero" if nonzero else f"empty (all {len(pad)} bytes are zero)")
    info = [
        ("Signature", h['sig'].decode('ascii', errors='replace')),
        ("Revision", f"{h['rev'] >> 16}.{h['rev'] & 0xFFFF}"),
        ("Header size", str(h['size'])),
        ("Header CRC", _crc_status(h['crc'], h['crc_calc'])),
        ("Reserved", f"{h['reserved']:08X}"),
        ("Header LBA", str(h['my'])),
        ("Backup LBA", str(h['alt'])),
        ("Usable LBA", f"{h['first']} - {h['last']}"),
        ("Disk GUID", str(uuid.UUID(bytes_le=h['guid'])).upper()),
        ("Entries LBA", str(h['elba'])),
        ("Entries", f"{used} used / {h['count']} slots"),
        ("Entry size", str(h['esize'])),
        ("Entries CRC", _crc_status(h['ecrc'], zlib.crc32(raw))),
        ("Header padding", padding),
    ]
    if full and backup_ok:
        info.append(("Backup GPT", _verify_backup_gpt(ser, h, sectors, raw)))
    return {'kind': 'GPT', 'info': info, 'partitions': partitions, 'ebr_chain': [], 'notes': notes}


def _scan_layout(ser, full):
    notes = []
    mbr = _read_lba(ser, 0)
    valid = mbr[510:512] == _MBR_SIGNATURE
    entries = _parse_mbr_entries(mbr) if valid else []
    protective = any(e['type'] == _MBR_PROTECTIVE_TYPE for e in entries)

    table = None
    hdr = _read_lba(ser, 1)
    if hdr[:8] == _GPT_SIGNATURE:
        table = _scan_gpt(ser, hdr, notes, full)
        if valid and not protective:
            notes.append("GPT header found at sector 1, but the MBR at sector 0 has no protective (0xEE) entry")
    elif protective:
        notes.append("Protective MBR found, but GPT header is invalid")
    if table is None and valid:
        table = _scan_mbr(ser, entries, notes)
    table = table or {'kind': None, 'info': [], 'partitions': [], 'ebr_chain': [], 'notes': notes}
    table['mbr'] = _mbr_header(mbr, entries) if valid else None
    return table


def _add_gaps(table, total_sectors):
    partitions = table['partitions']
    extra, cursor = [], 0
    for p in sorted((p for p in partitions if not p.get('container')), key=lambda p: p['start']):
        if p['start'] > cursor:
            extra.append(_special_entry(f"GAP{len(extra) + 1}", cursor, p['start'] - cursor))
        cursor = max(cursor, p['start'] + p['count'])
    if total_sectors is None:
        table['notes'].append("Disk size unknown, Remainder is not shown")
    elif cursor < total_sectors:
        extra.append(_special_entry("Remainder", cursor, total_sectors - cursor))
    partitions += extra
    partitions.sort(key=lambda p: (p['start'], -p['count']))


def _scan_partition_table(ser, full=False):
    table = _scan_layout(ser, full)
    if table['kind'] is not None:
        _add_gaps(table, _get_total_sectors(ser))
    return table


def _print_table(cols, rows):
    fmt = lambda values: "  ".join(f"{v!s:{align}{width}}" for v, (_, width, align) in zip(values, cols)).rstrip()
    head = "  ".join(f"{name:{align}{width}}" for name, width, align in cols)
    print(head.rstrip())
    print("-" * len(head))
    for row in rows:
        print(fmt(row))


def _table(title, cols, rows):
    def show():
        if title:
            print(title)
        _print_table(cols, rows)
    return show


def _info(title, info):
    def show():
        print(title)
        for label, value in info:
            print(f"{label:<14} : {value}")
    return show


def _hexdump(title, data):
    def show():
        print(title)
        for i, line in enumerate(_hex_ascii_lines(data)):
            print(f"  {i * 16:04X}  {line}")
    return show


def _partition_end(part):
    return part['start'] + part['count'] - 1 if part['count'] else part['start']


_NUM = ("#", 3, '>')
_EBR = ("EBR LBA", 10, '>')
_CHS = [("Boot", 4, '>'), ("Start CHS", 11, '>'), ("Type", 4, '>'), ("End CHS", 11, '>')]


def _chs_values(e):
    return f"0x{e['boot']:02X}", _chs(e['chs_start']), f"0x{e['type']:02X}", _chs(e['chs_end'])


def _names_width(partitions):
    return max([4] + [len(p['name']) for p in partitions])


def _partitions_section(table, full):
    parts, gpt = table['partitions'], table['kind'] == 'GPT'
    cols = [_NUM, ("Name", _names_width(parts), '<')]
    cols += [("Boot", 4, '^')] * (full and not gpt)
    cols += [("Start LBA", 12, '>'), ("End LBA", 12, '>'), ("Sectors", 12, '>'), ("Size", 10, '>')]
    cols += [("Attributes", 18, '<')] * (full and gpt) + [("Type", 4, '<')] * (not gpt)
    rows = []
    for p in parts:
        row = ['-' if p['number'] is None else p['number'], p['name']]
        row += [p.get('flag', '')] * (full and not gpt)
        row += [p['start'], _partition_end(p), p['count'], _format_size(p['count'] * _SECTOR_SIZE)]
        row += [f"0x{p['attrs']:016X}" if p.get('attrs') is not None else ''] * (full and gpt) + [p['type']] * (not gpt)
        rows.append(row)
    return _table("Partitions:" if full else None, cols, rows)


def _mbr_sections(mbr):
    sections = [_info("MBR header:", mbr['info'])]
    if mbr['bootstrap']:
        sections.append(_hexdump("Bootstrap code:", mbr['bootstrap']))
    rows = [(i, *_chs_values(e), e['start'], e['count']) for i, e in enumerate(mbr['entries'], 1)]
    return sections + [_table("MBR entries:", [_NUM, *_CHS, ("Start LBA", 12, '>'), ("Sectors", 12, '>')], rows)]


def _ebr_sections(chain):
    numbered = list(enumerate(chain, 1))
    empty34 = lambda it: all(map(_is_empty_mbr_entry, it['entries'][2:]))
    dash = lambda v: '-' if v is None else v
    sections = [
        _table("EBR sectors:", [_NUM, _EBR, ("Signature", 9, '>'), ("Bytes 0-445", 15, '>'), ("Entries 3-4", 11, '>')],
               [(i, it['lba'], it['signature'], f"{it['unused']} non-zero" if it['unused'] else "empty",
                 "empty" if empty34(it) else "NOT empty") for i, it in numbered]),
        _table("EBR entry 1 (logical partition):",
               [_NUM, _EBR, ("Logical", 7, '>'), *_CHS, ("Rel Start", 10, '>'), ("Start LBA", 10, '>'), ("Sectors", 10, '>')],
               [(i, it['lba'], dash(it['logical']), *_chs_values(e), e['start'],
                 '-' if _is_empty_mbr_entry(e) else it['lba'] + e['start'], e['count'])
                for i, it in numbered for e in it['entries'][:1]]),
        _table("EBR entry 2 (link to the next EBR):",
               [_NUM, _EBR, *_CHS, ("Rel Start", 10, '>'), ("Next EBR", 10, '>'), ("Sectors", 10, '>')],
               [(i, it['lba'], *_chs_values(e), e['start'], dash(it['next']), e['count'])
                for i, it in numbered for e in it['entries'][1:2]]),
    ]
    extra = [(i, it['lba'], n, *_chs_values(e), e['start'], e['count'])
             for i, it in numbered for n, e in enumerate(it['entries'][2:], 3) if not _is_empty_mbr_entry(e)]
    if extra:
        sections.append(_table("EBR entries 3-4 (must be empty):",
                               [_NUM, _EBR, ("Entry", 5, '>'), *_CHS, ("Start LBA", 10, '>'), ("Sectors", 10, '>')], extra))
    return sections


def _gpt_sections(partitions):
    real = [p for p in partitions if p['number'] is not None]
    if not real:
        return []
    name = ("Name", _names_width(real), '<')
    attrs = [(p['number'], p['name'], a & 1, a >> 1 & 1, a >> 2 & 1,
              f"0x{a & _ATTR_RESERVED:012X}" if a & _ATTR_RESERVED else '-', f"0x{a >> 48:04X}" if a >> 48 else '-')
             for p in real for a in [p['attrs']]]
    return [
        _table("Partition attributes:",
               [_NUM, name, ("Required", 8, '>'), ("No BlockIO", 10, '>'), ("Legacy Boot", 11, '>'),
                ("Bits 3-47", 14, '>'), ("Bits 48-63", 10, '>')], attrs),
        _table("Partition GUIDs:", [_NUM, name, ("Type GUID", 36, '<'), ("Unique GUID", 36, '<')],
               [(p['number'], p['name'], p['type'], p['unique']) for p in real]),
    ]


def _print_partition_table(table, full=False):
    if table['kind'] is None:
        print("Device   > Reading Partition table failed (MBR/EBR and MBR/GPT not found)")
    else:
        print(f"Partition table: {table['kind']}\n")
        sections = [_partitions_section(table, False)]
        if full:
            sections = (_mbr_sections(table['mbr']) if table['mbr'] else []) + \
                       ([_info("GPT header:", table['info'])] if table['kind'] == 'GPT' else []) + \
                       (_ebr_sections(table['ebr_chain']) if table['ebr_chain'] else []) + \
                       [_partitions_section(table, True)] + \
                       (_gpt_sections(table['partitions']) if table['kind'] == 'GPT' else [])
        for i, show in enumerate(sections):
            if i:
                print()
            show()
        print()
    for note in table['notes']:
        print(f"Device   > {note}")


def _partition_label(part):
    name = f"'{part['name']}'" if part['name'] else ""
    return name if part['number'] is None else f"{part['number']} {name}".strip()


def _find_partition(table, ident):
    partitions = table['partitions']
    if ident.isdecimal():
        for p in partitions:
            if p['number'] == int(ident):
                return p

    named = [p for p in partitions if p['name']]
    matches = [p for p in named if p['name'] == ident] or [p for p in named if p['name'].lower() == ident.lower()]
    if len(matches) == 1:
        return matches[0]
    if matches:
        where = ", ".join(f"#{p['number']}" if p['number'] is not None else f"LBA {p['start']}" for p in matches)
        print(f"Device   > Partition name '{ident}' is ambiguous ({where}), use its number")
        return None

    hint = ("see readpartitiontable; regular MBR partitions can only be selected by number"
            if table['kind'] == 'MBR' and not ident.isdecimal() else "see readpartitiontable")
    print(f"Device   > Partition '{ident}' not found ({hint})")
    return None


def _resolve_partition(ser, ident):
    try:
        table = _scan_partition_table(ser)
    except _SectorReadError as e:
        print(f"Device   > Read Error at sector: {e.lba}")
        return None
    if table['kind'] is None:
        _print_partition_table(table)
        return None

    part = _find_partition(table, ident)
    if part is None:
        return None
    label = _partition_label(part)
    if part['count'] == 0:
        print(f"Device   > Partition {label} is empty (0 sectors)")
        return None
    print(
        f"Device   > Partition {label}: sectors {part['start']} - {_partition_end(part)} "
        f"({part['count']} sectors, {_format_size(part['count'] * _SECTOR_SIZE)})"
    )
    return part


def _resolve_range(ser, args):
    if 'partition' not in args:
        return args.get('start'), args.get('length')
    part = _resolve_partition(ser, args['partition'])
    if part is None:
        _close_flush_check(ser)
        return None
    length = part['count']
    if 'partition_length' in args:
        length = min(length, args['partition_length'])
    return part['start'], length


_RANGE = [('start', '-s', int), ('length', '-l', int)]


def _begin(ser, args):
    if not do_presequence(ser):
        return None
    return _resolve_range(ser, args)


def _run_stream(ser, start, length, args, label, done_msg, per_sector):
    if length == 0:
        print(f"Device   > {label}: nothing to do (0 sectors)")
        _close_flush_check(ser)
        return True
    if not _range_addressable(start, length):
        _report_unaddressable()
        _close_flush_check(ser)
        return False
    try:
        success, nl_needed, t0 = _stream_loop(ser, start, length, args['newline'], label, per_sector)
    except KeyboardInterrupt:
        nxt = _PROGRESS_STATE['next']
        detail = f", last confirmed sector: {nxt - 1}" if nxt is not None and nxt > start else ""
        print(f"\nDevice   > Interrupted{detail}")
        _close_flush_check(ser)
        return False
    _finish(success, length, nl_needed, t0, done_msg)
    _close_flush_check(ser)
    return success


def _chunk_within_block(chunk):
    max_block = _HELLO_STATE['max_block']
    if max_block and chunk > max_block:
        print(f"Device   > Error: -c {chunk} exceeds the max block size reported by the programmer "
              f"({max_block}), use a smaller -c")
        return False
    return True


def _cmd_read(ser, user_input):
    args = _parse_args(
        user_input, _RANGE + [('file', '-f', str)],
        "read (-s <start> -l <count> | -p <part>) -f <file> [-c <size>] [-n]",
        posix=False, allow_partition=True, allow_chunk=True,
    )
    ctx = args and _begin(ser, args)
    if not ctx:
        return
    if not _chunk_within_block(args['chunk']):
        _close_flush_check(ser)
        return
    path = args['file']
    part_path = path + '.part'
    try:
        f = open(part_path, 'wb')
    except OSError as e:
        print(f"Device   > Cannot open file: {e}")
        _close_flush_check(ser)
        return

    finished = False
    try:
        start, length = ctx
        end = start + length
        chunk_sectors = args['chunk'] // _SECTOR_SIZE

        def per_sector(ser, offset):
            count = min(chunk_sectors, end - offset)
            ok, data, resp = _read_sector(ser, offset, count)
            if ok:
                f.write(data)
            return (True, count, "", None) if ok else (False, 0, "Read Error", resp)

        finished = _run_stream(ser, start, length, args, "Reading", f"Reading Done Saved to {path}", per_sector)
    finally:
        f.close()
    if finished:
        try:
            os.replace(part_path, path)
        except OSError as e:
            print(f"Device   > Could not move {part_path} to {path}: {e}")
    else:
        print(f"Device   > Read did not finish: partial data is in {part_path}, {path} was not changed")


def _cmd_readhex(ser, user_input):
    args = _parse_args(
        user_input, _RANGE,
        "readhex (-s <start> -l <count> | -p <part> [-l <count>])",
        allow_partition=True, allow_partition_length=True,
    )
    ctx = args and _begin(ser, args)
    if not ctx:
        return
    start, length = ctx
    if not _range_addressable(start, length):
        _report_unaddressable()
        _close_flush_check(ser)
        return

    if length > _READHEX_CONFIRM_SECTORS and not _confirm(
            f"Device   > {length} sectors ({_format_size(length * _SECTOR_SIZE)}) will be printed to the console. "
            f"Type 'yes' to continue: "):
        print("Device   > readhex cancelled")
        _close_flush_check(ser)
        return

    offset = start
    for i in range(length):
        ok, data, resp = _read_sector(ser, offset)
        if not ok:
            print(f"Device   > Read Error at sector: {offset}")
            if resp:
                print_response(resp)
            break

        print(f"Device   > Sector {offset} ({len(data)} bytes)")
        for line in _hex_ascii_lines(data):
            print(line)
        print("-" * 68)

        offset += 1
    else:
        print(f"Device   > Reading Done ({length} sectors)")

    _close_flush_check(ser)


def _cmd_write(ser, user_input):
    args = _parse_args(
        user_input, [('start', '-s', int), ('file', '-f', str)],
        "write (-s <start> | -p <part>) -f <file> [-c <size>] [-n]",
        posix=False, allow_partition=True, allow_chunk=True,
    )
    if args is None:
        return
    try:
        f = open(args['file'], 'rb')
    except FileNotFoundError:
        print(f"Device   > File not found: '{args['file']}'")
        return
    except OSError as e:
        print(f"Device   > Cannot open file: {e}")
        return

    try:
        file_size = os.fstat(f.fileno()).st_size
        total_sectors = -(-file_size // _SECTOR_SIZE)
        ctx = _begin(ser, args)
        if not ctx:
            return
        start, part_sectors = ctx
        if 'partition' in args and total_sectors > part_sectors:
            print(f"Device   > File is larger than the partition ({total_sectors} > {part_sectors} sectors), nothing written")
            _close_flush_check(ser)
            return
        chunk = args['chunk']
        if not _chunk_within_block(chunk):
            _close_flush_check(ser)
            return

        def per_sector(ser, offset):
            data = f.read(chunk)
            if not data:
                return False, 0, "Unexpected end of file", _NO_DETAILS
            pad = -len(data) % _SECTOR_SIZE
            if pad:
                data += bytes(pad)
            ok, resp = _write_sector(ser, offset, data)
            count = len(data) // _SECTOR_SIZE
            return (True, count, "", None) if ok else (False, 0, "Write failed", resp)

        _run_stream(ser, start, total_sectors, args, "Writing", "Writing done", per_sector)
    finally:
        f.close()


def _cmd_erase(ser, user_input):
    begun = _begin_test(
        ser, user_input, "erase (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
    )
    if not begun:
        return
    args, (start, length) = begun
    end = start + length
    chunk_sectors = args['chunk'] // _SECTOR_SIZE

    def per_sector(ser, offset):
        count = min(chunk_sectors, end - offset)
        ok, resp = _write_sector(ser, offset, bytes(count * _SECTOR_SIZE))
        return (True, count, "", None) if ok else (False, 0, "Erasing failed", resp)

    _run_stream(ser, start, length, args, "Erasing", "Erasing done", per_sector)


_ERASEALL_TIMEOUT = 600.0


def _confirm(prompt):
    try:
        return input(prompt).strip().lower() == 'yes'
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def _cmd_eraseall(ser, user_input):
    if not _confirm("Device   > Erase the ENTIRE user area of the eMMC (boot/GPP partitions are not touched)? This cannot be undone. Type 'yes' to continue: "):
        print("Device   > Erase all cancelled")
        return
    if not do_presequence(ser):
        return
    check_response(send_sync(ser, bytearray([0x1D]), timeout=_ERASEALL_TIMEOUT), 0x1E, "Erase all")
    _close_flush_check(ser)


def _write_verify(ser, offset, pattern):
    ok, resp = _write_sector(ser, offset, pattern)
    if not ok:
        return "Write failed", resp
    ok, data, resp = _read_sector(ser, offset, len(pattern) // _SECTOR_SIZE)
    if not ok:
        return "Read failed", resp
    return None if data == pattern else ("EMMC verification failed", _NO_DETAILS)


def _restore_sector(ser, offset, original):
    ok, _ = _write_sector(ser, offset, original)
    if not ok:
        return False
    ok, data, _ = _read_sector(ser, offset, len(original) // _SECTOR_SIZE)
    return bool(ok and data == original)


def _save_original_sector(sector, original):
    path = f"safestoragetest_sector_{sector}.bin"
    if os.path.exists(path):
        path = f"safestoragetest_sector_{sector}_{int(time.time())}.bin"
    try:
        with open(path, 'wb') as f:
            f.write(original)
        return path
    except OSError:
        return "(could not save the file)"


def _begin_test(ser, user_input, usage):
    args = _parse_args(user_input, _RANGE, usage, allow_partition=True, allow_chunk=True)
    ctx = args and _begin(ser, args)
    if not ctx:
        return None
    if not _chunk_within_block(args['chunk']):
        _close_flush_check(ser)
        return None
    return args, ctx


def _cmd_storagetest(ser, user_input):
    begun = _begin_test(
        ser, user_input,
        "storagetest (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
    )
    if not begun:
        return
    args, ctx = begun
    end = ctx[0] + ctx[1]
    chunk_sectors = args['chunk'] // _SECTOR_SIZE

    def per_sector(ser, offset):
        count = min(chunk_sectors, end - offset)
        error = _write_verify(ser, offset, os.urandom(count * _SECTOR_SIZE))
        return (False, 0, *error) if error else (True, count, "", None)

    _run_stream(ser, *ctx, args, "Write & Verify", "Write & Verify done", per_sector)


def _cmd_safestoragetest(ser, user_input):
    begun = _begin_test(
        ser, user_input,
        "safestoragetest (-s <start> -l <count> | -p <part>) [-c <size>] [-n]",
    )
    if not begun:
        return
    args, ctx = begun
    end = ctx[0] + ctx[1]
    chunk_sectors = args['chunk'] // _SECTOR_SIZE

    def per_sector(ser, offset):
        count = min(chunk_sectors, end - offset)
        ok, original, resp = _read_sector(ser, offset, count)
        if not ok:
            return False, 0, "Read failed", resp
        original = bytes(original)
        try:
            error = _write_verify(ser, offset, os.urandom(count * _SECTOR_SIZE))
        except BaseException:
            _restore_sector(ser, offset, original)
            raise
        if not _restore_sector(ser, offset, original):
            saved = _save_original_sector(offset, original)
            return False, 0, f"RESTORE FAILED, original data ({count} sectors from here) saved to {saved}", _NO_DETAILS
        return (False, 0, f"{error[0]}, original data restored", error[1]) if error else (True, count, "", None)

    _run_stream(ser, *ctx, args, "Safe Write & Verify", "Safe Write & Verify done, original data restored", per_sector)


def _read_partition_table(ser, full):
    if not do_presequence(ser):
        return
    try:
        table = _scan_partition_table(ser, full=full)
        if table['kind'] is not None:
            print("Device   > Reading Partition table OK\n")
        _print_partition_table(table, full=full)
    except _SectorReadError as e:
        print(f"Device   > Read Error at sector: {e.lba}")
    _close_flush_check(ser)


def _cmd_readpartitiontable(ser, user_input):
    _read_partition_table(ser, full=False)


def _cmd_readfullpartitiontable(ser, user_input):
    _read_partition_table(ser, full=True)


EXACT_COMMANDS = {
    'nop':            _cmd_nop,
    'hello':          _cmd_hello,
    'bypass':         _cmd_bypass,
    'close':          _cmd_close,
    'reboot':         _cmd_reboot,
    'initstorage':    _cmd_initstorage,
    'getstorageinfo': _cmd_getstorageinfo,
    'readpartitiontable': _cmd_readpartitiontable,
    'readfullpartitiontable': _cmd_readfullpartitiontable,
    'eraseall':       _cmd_eraseall,
}

PREFIX_COMMANDS = [
    ('readhex',     _cmd_readhex),
    ('read',        _cmd_read),
    ('write',       _cmd_write),
    ('erase',       _cmd_erase),
    ('storagetest', _cmd_storagetest),
    ('safestoragetest', _cmd_safestoragetest),
    ('addrmode',    _cmd_addrmode),
]


def _resolve_handler(cmd_lower):
    words = cmd_lower.split(None, 1)
    cmd_word = words[0] if words else ''
    handler = EXACT_COMMANDS.get(cmd_word)
    if handler:
        return handler
    for prefix, fn in PREFIX_COMMANDS:
        if cmd_word == prefix:
            return fn
    return None


def _handle_load(port, ser, user_input):
    try:
        parts = shlex.split(user_input, posix=False)
    except ValueError as e:
        print(f"Device   > Error: {e}")
        return ser
    try:
        hex_path = parts[parts.index('-f') + 1].strip('"\'')
    except (ValueError, IndexError):
        print("Device   > Usage: load -f <file> [-n]")
        return ser
    bNewline = '-n' in parts
    ser.close()
    _reset_addr_mode()

    fmt, err = _detect_loader_format(hex_path)
    if fmt is None:
        print(f"Device   > {err}")
    else:
        load_programmer(port, hex_path, fmt, bNewline)

    return ser


def _handle_raw(ser, user_input):
    hex_str = user_input[4:].strip().replace(" ", "")
    try:
        cmd_body = bytearray(bytes.fromhex(hex_str))
    except ValueError:
        print("Device   > Error: Invalid HEX string after 'raw'")
        return
    resp = send_sync(ser, cmd_body)
    if resp:
        print_response(resp)
    else:
        print("Device   > Device Timeout (No Response)")


def _run_command(ser, handler, user_input):
    try:
        handler(ser, user_input)
    except KeyboardInterrupt:
        print("\nDevice   > Interrupted, closing the storage session")
        _quiet_close(ser)
    except Exception as e:
        print(f"Device   > Unexpected error: {e}")
        _quiet_close(ser)
    finally:
        ser.close()


def _run_load(port, ser, user_input):
    try:
        return _handle_load(port, ser, user_input)
    except Exception as e:
        print(f"Device   > Unexpected error: {e}")
        return ser
    finally:
        ser.close()


def terminal(port):
    print(HELP_TEXT)
    ser = LazySerial(port)

    try:
        while True:
            try:
                user_input = input("\nTerminal > ").strip()
                print()
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print()
                continue
            except (serial.SerialException, OSError):
                continue

            if not user_input:
                continue

            cmd_lower = user_input.lower()

            if cmd_lower == 'exit':
                break
            if cmd_lower == 'help':
                print(HELP_TEXT)
                continue

            try:
                words = user_input.split(None, 1)
                if words and words[0].lower() == 'load':
                    ser = _run_load(port, ser, user_input)
                    continue
                if cmd_lower.startswith('raw '):
                    _run_command(ser, _handle_raw, user_input)
                    continue

                handler = _resolve_handler(cmd_lower)
                if handler:
                    _run_command(ser, handler, user_input)
                else:
                    print("Device   > Unknown command. Type 'help' or use 'raw <hex>'")
            except KeyboardInterrupt:
                print("\nDevice   > Interrupted")
                ser.close()

    finally:
        ser.close()


if __name__ == "__main__":
    try:
        port = input("Enter Device Serial Port (e.g. COM1 or /dev/ttyUSB0): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)
    print()
    if not port:
        print("Device   > No serial port given")
        sys.exit(1)
    terminal(port)
