"""
capture: Wireshark on the command line. Routed from app.py ("capture", "cap", "pcap" or "shark").

    cap                          what can capture here: Wireshark's tshark, Npcap, USBPcap, pktmon
    cap ifaces                   interfaces that can be captured, numbered (network, loopback, USB)
    cap start <iface> [seconds]  capture to a file (default 10 s, Ctrl+C stops early)
    cap files                    saved captures, numbered oldest first ("last" is the newest)
    cap read <file> [n]          packets, one row each: time, source, destination, protocol, info
    cap packet <file> <n>        one packet in full: every layer, then the bytes
    cap stats <file>             conversations, protocols, endpoints, DNS names, TLS server names, HTTP requests, USB
    cap payloads <file>          the data inside each packet, as hex, for working out a protocol
    cap rm <file>                delete a saved capture (asks first)

<file> is a number from cap files, "last", or a path to any .pcap or .pcapng file.
Options: --filter "<capture filter>" (BPF, for start), --display "<display filter>" (read, stats, payloads),
--limit N (read, payloads), --unique and --diff (payloads), --out <path> (start), --json, --yes.

Everything goes through tshark, which comes with Wireshark (it needs Npcap for network interfaces and USBPcap
for USB). tshark reads every file with -n, so it never looks names up on the network itself. When tshark is
missing, cap start falls back to pktmon, which is part of Windows and needs an administrator terminal; it saves
a .pcapng that Wireshark can open, but reading it here still needs tshark.

Captures are saved in %LOCALAPPDATA%\\w11-cli-console\\captures, named by the time they started. trace.py uses
start_capture, stop_capture and filter_ports from this page to capture what one program sends and receives.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import psutil

import _core
import _net
import _win

# ======================================================================
# SETTING INFO — read by app.py to list and route this setting
# ======================================================================
NAME = "capture"
ALIASES = ["cap", "pcap", "shark"]
SUMMARY = "Capture and read packets with Wireshark's tshark"
USAGE = ("cap | cap ifaces | cap start <iface> [sec] | cap files | cap read <file> | cap packet <file> <n> | "
         "cap stats <file> | cap payloads <file> | cap rm <file>")
HELP = [
    ("cap ifaces", "interfaces you can capture on: Wi-Fi, Ethernet, loopback, USB"),
    ("cap start <iface> [seconds]", "capture to a file (default 10 s; Ctrl+C stops early)"),
    ("cap stats last", "who talked to whom: conversations, protocols, DNS names, TLS servers, USB devices"),
    ("cap read last", "packets, one row each, like Wireshark's packet list"),
    ("cap packet last <n>", "one packet in full: every layer, then its bytes"),
    ("cap payloads last --diff", "the data in each packet, and which bytes change (for working out a protocol)"),
    ("", "files and filters"),
    ("cap files", "saved captures, numbered; 'last' is the newest"),
    ("cap rm <file>", "delete a saved capture (asks first)"),
    ("--filter \"port 443\"", "capture filter for start (BPF: host, port, tcp, udp, not ...)"),
    ("--display \"dns\"", "display filter for read, stats and payloads (Wireshark's syntax)"),
]
TIP = ("Needs Wireshark (tshark) with Npcap; tick USBPcap in its installer for USB. "
       "To capture one program's traffic, use 'tr <program> --pcap'.")
RUN_ALONE = True  # 'cap' alone shows what can capture here, which changes nothing; 'cap help' shows this intro

CYAN, GREEN, YELLOW, MAGENTA, BLUE = "\033[96m", "\033[92m", "\033[93m", "\033[95m", "\033[94m"
GREY, RED, RESET = "\033[90m", "\033[91m", "\033[0m"
SECTION_COLORS = [CYAN, GREEN, YELLOW, MAGENTA, BLUE]

DEFAULT_SECONDS, MAX_SECONDS = 10, 3600
MAX_FILE_KB = 512 * 1024  # a capture stops at 512 MB, so a forgotten one cannot fill the disk
READ_DEFAULT, READ_MAX = 200, 100000  # packets cap read shows
PAYLOAD_DEFAULT = 100
TOP = 15  # rows per section in cap stats (--json has all of them)
HEX_SHOWN = 48  # bytes of a payload shown on one row
TSHARK_TIMEOUT = 600
LIST_WORDS = ("ls", "list")
CAPTURE_SUFFIXES = (".pcapng", ".pcap", ".cap", ".etl")

SEARCH_DIRS = [  # where Windows installers put the tools, when they are not on PATH
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Wireshark"),
    os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Wireshark"),
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "USBPcap"),
]


class CaptureError(Exception):
    """An error with an exit code: 1 for system errors, 2 for bad usage."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


# ======================================================================
# THE TOOLS — tshark, USBPcap and pktmon
# ======================================================================
def _find(program):
    """The full path of a program, from PATH or the usual install folders; None if it is not installed."""
    found = shutil.which(program)
    if found:
        return found
    for folder in SEARCH_DIRS:
        path = os.path.join(folder, program + ".exe")
        if os.path.isfile(path):
            return path
    return None


def _tshark():
    path = _find("tshark")
    if not path:
        raise CaptureError("Wireshark's tshark is not installed. Install Wireshark (wireshark.org) with Npcap, "
                           "and tick USBPcap for USB, then run 'cap' again.")
    return path


def _run(args, timeout=TSHARK_TIMEOUT):
    """(exit code, stdout, stderr) of a tool. tshark writes UTF-8."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise CaptureError(f"{Path(args[0]).stem} took longer than {timeout} s, so it was stopped")
    except OSError as e:
        raise CaptureError(f"could not run {Path(args[0]).stem}: {e}")
    return result.returncode, result.stdout, result.stderr


def _reason(text):
    """A short reason from tshark's error text, with the fix when it is a known one."""
    lowered = text.lower()
    if "permission" in lowered or "access is denied" in lowered or "administrator" in lowered:
        return ("Windows refused the capture. Run the terminal as administrator, or reinstall Npcap without "
                "'Restrict Npcap driver's access to Administrators only'.")
    if "no such device" in lowered or "there is no device named" in lowered or "doesn't exist" in lowered:
        return "that interface is not there any more. Run 'cap ifaces' and pick one from the list."
    if _filter_error(text):
        return "the filter is not valid: " + _first_line(text).replace("tshark: ", "")
    if "appears to be damaged" in lowered or "isn't a capture file" in lowered or "unknown format" in lowered:
        return "that file is not a capture tshark can read: " + _first_line(text)
    return _first_line(text) or "tshark failed with no message"


def _filter_error(text):
    lowered = text.lower()
    return any(mark in lowered for mark in ("filter", "isn't a valid", "is not a valid", "syntax error", "unexpected",
                                            "expression is invalid", "was unexpected", "neither a field nor"))


def _first_line(text):
    for line in text.splitlines():
        line = line.strip()
        if line and not line.lower().startswith(("capturing on", "running as user")):
            return line
    return ""


def _version(tshark):
    code, out, err = _run([tshark, "-v"], timeout=30)
    match = re.search(r"TShark \(Wireshark\) (\d+)\.(\d+)\.(\d+)", out + err)
    return tuple(int(n) for n in match.groups()) if match else None


# ======================================================================
# INTERFACES — one list, numbered the same way for every command
# ======================================================================
def _kind(device, label):
    text = (device + " " + label).lower()
    if "usbpcap" in text:
        return "usb"
    if "loopback" in text:
        return "loopback"
    if device.lower().startswith("\\device\\npf_"):
        return "network"
    return "other"  # extcap readers (etwdump, sshdump, ciscodump...)


def interfaces():
    """Every interface tshark can capture on, sorted by name and numbered from 1:
    [{"id", "name", "device", "kind"}]. "device" is what tshark is given; "name" is what people see."""
    code, out, err = _run([_tshark(), "-D"], timeout=60)
    if code != 0:
        raise CaptureError(_reason(err + out))
    found = []
    for line in out.splitlines():
        match = re.match(r"^\s*\d+\.\s+(\S+)(?:\s+\((.*)\))?\s*$", line)
        if not match:
            continue
        device, label = match.group(1), (match.group(2) or "").strip()
        found.append({"name": label or device, "device": device, "kind": _kind(device, label)})
    found.sort(key=lambda row: (row["name"].lower(), row["device"].lower()))
    for number, row in enumerate(found, 1):
        row["id"] = number
    return found


def _usb_short(row):
    """usb1 for \\\\.\\USBPcap1, so people can type 'cap start usb1'."""
    match = re.search(r"usbpcap(\d+)", row["device"].lower())
    return f"usb{match.group(1)}" if match else None


def _busy_adapters():
    """Adapter names that are up and have an address that is not self-assigned, Wi-Fi and Ethernet first."""
    names = []
    try:
        stats, addrs = psutil.net_if_stats(), psutil.net_if_addrs()
    except (psutil.Error, OSError):
        return names
    for name, stat in stats.items():
        if not stat.isup:
            continue
        ips = [a.address for a in addrs.get(name, []) if getattr(a.family, "name", "") == "AF_INET"]
        if any(ip and not ip.startswith(("169.254.", "127.")) for ip in ips):
            names.append(name)
    names.sort(key=lambda n: (not n.lower().startswith(("wi-fi", "wifi", "ethernet")), n.lower()))
    return names


def pick_interface(word=None):
    """The interface a word names: a number from cap ifaces, usbN, or (part of) a name. With no word, the adapter
    this PC uses for the internet now. Raises CaptureError (code 2) when nothing matches."""
    rows = interfaces()
    if not rows:
        raise CaptureError("tshark found no interfaces. Install Npcap (it comes with Wireshark), then try again.")
    if word is None:
        network = [r for r in rows if r["kind"] == "network"]
        for name in _busy_adapters():
            for row in network:
                if row["name"].lower() == name.lower():
                    return row
        if len(network) == 1:
            return network[0]
        raise CaptureError("could not tell which adapter you use for the internet. Run 'cap ifaces' and give "
                           "a number, such as 'cap start 3'.", 2)
    text = word.lower()
    if text.isdigit():
        for row in rows:
            if row["id"] == int(text):
                return row
        raise CaptureError(f"there is no interface {word}. Run 'cap ifaces' to see the numbers.", 2)
    for row in rows:
        if text in (row["name"].lower(), row["device"].lower(), (_usb_short(row) or "")):
            return row
    partial = [row for row in rows if text in row["name"].lower()]
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        names = ", ".join(f"{r['id']} {r['name']}" for r in partial)
        raise CaptureError(f"'{word}' matches more than one interface: {names}. Give the number.", 2)
    raise CaptureError(f"no interface is called '{word}'. Run 'cap ifaces' to see them.", 2)


# ======================================================================
# CAPTURING — also used by trace.py
# ======================================================================
def captures_dir():
    folder = _win.data_dir() / "captures"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise CaptureError(f"could not create {folder}: {e}")
    return folder


def new_capture_path(label):
    """A new file in the captures folder, named by the time: 20261204-153012-wi-fi.pcapng."""
    clean = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "capture"
    return captures_dir() / f"{datetime.now():%Y%m%d-%H%M%S}-{clean}.pcapng"


def start_capture(iface, path, bpf=None, seconds=None):
    """Starts tshark writing iface's packets to path, and returns the running process. tshark (not dumpcap) is used
    because USB interfaces are Wireshark 'extcap' interfaces, which only tshark and Wireshark can run."""
    args = [_tshark(), "-i", iface["device"], "-w", str(path), "-q", "-a", f"filesize:{MAX_FILE_KB}"]
    if seconds:
        args += ["-a", f"duration:{int(seconds)}"]
    if bpf:
        args += ["-f", bpf]
    # Its own process group, so stop_capture can send it Ctrl+Break, which makes tshark close the file properly.
    # (Ctrl+C in the console then reaches only this page, which calls stop_capture.)
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                                encoding="utf-8", errors="replace", creationflags=flags)
    except OSError as e:
        raise CaptureError(f"could not start tshark: {e}")
    time.sleep(1.0)  # a bad filter or a refused interface fails straight away
    if proc.poll() is not None and proc.returncode != 0:
        error = proc.stderr.read()
        raise CaptureError(_reason(error), 2 if (bpf and _filter_error(error)) else 1)
    return proc


def stop_capture(proc, timeout=15):
    """Stops a capture started by start_capture and waits for the file to be closed. Returns tshark's error text
    if it ended with an error, else ''."""
    if proc.poll() is None:
        try:
            if os.name == "nt":
                # tshark closes its file properly on Ctrl+Break; terminate() would cut it off mid-write
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
        except (OSError, ValueError):
            proc.terminate()
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
    error = proc.stderr.read() if proc.stderr else ""
    return "" if proc.returncode in (0, None) or not error.strip() else _reason(error)


def filter_ports(source, target, ports):
    """Writes the packets of source that use any of ports {("tcp"|"udp", number)} to target. Returns how many
    packets were kept. Used by trace.py to keep only one program's traffic."""
    if not ports:
        return 0
    # 'a == 1 or a == 2' rather than 'a in {1 2}': the set syntax changed between Wireshark 3 and 4
    parts = [f"{proto}.port == {int(port)}" for proto, port in sorted(ports) if proto in ("tcp", "udp")]
    code, out, err = _run([_tshark(), "-n", "-r", str(source), "-Y", " or ".join(parts), "-w", str(target)])
    if code != 0:
        raise CaptureError(_reason(err + out))
    return count_packets(target)


def count_packets(path):
    code, out, err = _run([_tshark(), "-n", "-r", str(path), "-T", "fields", "-e", "frame.number"])
    return len([line for line in out.splitlines() if line.strip()]) if code == 0 else 0


def _pktmon_capture(seconds, path, options):
    """Captures every network adapter with pktmon, which is part of Windows. Needs administrator rights."""
    pktmon = shutil.which("pktmon")
    if not pktmon:
        raise CaptureError("neither tshark (Wireshark) nor pktmon was found. Install Wireshark with Npcap.")
    if not _core.is_admin():
        raise CaptureError("tshark (Wireshark) is not installed, and pktmon, Windows' own capture tool, needs "
                           "administrator rights. Install Wireshark, or run the terminal as administrator.")
    etl = path.with_suffix(".etl")
    _note(options, f"tshark is not installed, so pktmon (part of Windows) captures every adapter for {seconds} s.")
    ok, text = _net.run_tool([pktmon, "start", "--capture", "--pkt-size", "0", "--file-name", str(etl)], timeout=60)
    if not ok:
        raise CaptureError(f"pktmon would not start: {_net.explain(text)}")
    try:
        _wait(seconds)
    finally:
        _net.run_tool([pktmon, "stop"], timeout=120)
    ok, text = _net.run_tool([pktmon, "etl2pcap", str(etl), "--out", str(path)], timeout=300)
    if not ok:
        raise CaptureError(f"pktmon captured to {etl} but could not convert it: {_net.explain(text)}")
    try:
        etl.unlink()
    except OSError:
        pass
    return path


def _wait(seconds):
    """Waits; Ctrl+C ends the wait early. Returns True if it did."""
    end = time.time() + seconds
    try:
        while time.time() < end:
            time.sleep(min(0.25, max(0.0, end - time.time())))
    except KeyboardInterrupt:
        return True
    return False


def _note(options, text):
    """A progress line. With --json it goes to stderr, so stdout stays pure data."""
    print(text, file=sys.stderr if options["json"] else sys.stdout, flush=True)


# ======================================================================
# SAVED CAPTURES — numbered oldest first, so "last" is always the newest
# ======================================================================
def _files():
    folder = captures_dir()
    rows = [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES]
    rows.sort(key=lambda p: p.name.lower())
    return rows


def _resolve_file(word):
    """A capture file from a number in cap files, 'last', or a path."""
    if word is None:
        raise CaptureError("say which capture: a number from 'cap files', 'last', or a path to a .pcapng file", 2)
    files = _files() if (word.isdigit() or word.lower() in ("last", "latest", "newest")) else None
    if files is not None:
        if not files:
            raise CaptureError("there are no saved captures yet. Make one with 'cap start <iface>'.", 2)
        if not word.isdigit():
            return files[-1]
        number = int(word)
        if 1 <= number <= len(files):
            return files[number - 1]
        raise CaptureError(f"there is no capture {word}. 'cap files' lists {len(files)}.", 2)
    path = Path(word).expanduser()
    if not path.is_file():
        raise CaptureError(f"no file at {path}", 2)
    if path.suffix.lower() == ".etl":
        raise CaptureError("that is a pktmon trace. Convert it first: pktmon etl2pcap <file.etl> --out <file.pcapng>", 2)
    return path


# ======================================================================
# READING — tshark's fields, one row per packet
# ======================================================================
_COLUMNS = {}  # which spelling of the column fields this tshark uses (Wireshark 4.2 made them lower case)


def _column(name):
    style = _COLUMNS.get("style", "lower")
    return f"_ws.col.{name.lower() if style == 'lower' else name}"


def _fields(path, fields, display=None, limit=None):
    """Rows of field values from a capture: one list per packet, in the order of fields. A field with several
    values (tunnels, several DNS answers) gives them joined by ','. Stops after limit packets."""
    def build():
        names = [_column(f[8:]) if f.startswith("_ws.col.") else f for f in fields]
        args = [_tshark(), "-n", "-r", str(path), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a",
                "-E", "aggregator=,", "-E", "quote=n", "-E", "header=n"]
        for name in names:
            args += ["-e", name]
        if display:
            args += ["-Y", display]
        return args

    for attempt in range(2):
        rows, error = _stream(build(), len(fields), limit)
        if error is None:
            return rows
        if attempt == 0 and "_ws.col" in error and ("aren't valid" in error or "isn't a valid" in error):
            _COLUMNS["style"] = "title" if _COLUMNS.get("style", "lower") == "lower" else "lower"
            continue
        raise CaptureError(_reason(error), 2 if (display and _filter_error(error)) else 1)
    return []


def _stream(args, width, limit):
    """Runs tshark and reads its rows as they come, so a limit stops a big file early. (rows, error text or None)."""
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                                errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as e:
        raise CaptureError(f"could not run tshark: {e}")
    rows, stopped = [], False
    for line in proc.stdout:
        cells = line.rstrip("\r\n").split("\t")
        rows.append((cells + [""] * width)[:width])
        if limit and len(rows) >= limit:
            stopped = True
            proc.kill()
            break
    try:
        _, error = proc.communicate(timeout=TSHARK_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise CaptureError("tshark took too long reading that file, so it was stopped")
    if proc.returncode not in (0, None) and not stopped and not rows:
        return rows, error or "tshark failed with no message"
    return rows, None


def _first(value):
    return value.split(",")[0] if value else ""


def _endpoint(row):
    """(source, destination, protocol) for a packet: IP addresses, else USB addresses, else hardware addresses."""
    src = _first(row["ip.src"]) or _first(row["ipv6.src"]) or row["usb.src"] or _first(row["eth.src"])
    dst = _first(row["ip.dst"]) or _first(row["ipv6.dst"]) or row["usb.dst"] or _first(row["eth.dst"])
    sport = _first(row["tcp.srcport"]) or _first(row["udp.srcport"])
    dport = _first(row["tcp.dstport"]) or _first(row["udp.dstport"])
    if sport and src:
        src = f"[{src}]:{sport}" if ":" in src and "." not in src else f"{src}:{sport}"
    if dport and dst:
        dst = f"[{dst}]:{dport}" if ":" in dst and "." not in dst else f"{dst}:{dport}"
    stack = (row["frame.protocols"] or "").split(":")
    proto = row.get("_ws.col.protocol") or (stack[-1] if stack else "")
    return src, dst, proto


ROW_FIELDS = ["frame.number", "frame.time_relative", "frame.len", "frame.protocols", "ip.src", "ip.dst", "ipv6.src",
              "ipv6.dst", "eth.src", "eth.dst", "usb.src", "usb.dst", "tcp.srcport", "tcp.dstport", "udp.srcport",
              "udp.dstport", "_ws.col.protocol", "_ws.col.info"]


def _packets(path, display, limit):
    rows = []
    for cells in _fields(path, ROW_FIELDS, display, limit):
        row = dict(zip(ROW_FIELDS, cells))
        src, dst, proto = _endpoint(row)
        rows.append({"n": int(row["frame.number"] or 0), "time": _float(row["frame.time_relative"]),
                     "length": int(row["frame.len"] or 0), "source": src, "destination": dst,
                     "protocol": proto, "info": row["_ws.col.info"]})
    return rows


def _float(text):
    try:
        return round(float(text), 6)
    except (TypeError, ValueError):
        return 0.0


# ======================================================================
# STATS — worked out from one pass of fields, so they do not depend on tshark's text reports
# ======================================================================
STAT_FIELDS = ["frame.number", "frame.time_epoch", "frame.len", "frame.protocols", "ip.src", "ip.dst", "ipv6.src",
               "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "dns.flags.response",
               "dns.qry.name", "dns.a", "dns.aaaa", "tls.handshake.extensions_server_name", "http.host",
               "http.request.method", "http.request.uri", "usb.src", "usb.dst", "usb.transfer_type",
               "usb.endpoint_address", "usb.data_len"]
USB_TRANSFERS = {"0x00": "isochronous", "0x01": "interrupt", "0x02": "control", "0x03": "bulk"}


def stats(path, display=None):
    """Plain data about a capture: totals, protocols, conversations, endpoints, names, USB devices."""
    totals = {"packets": 0, "bytes": 0, "first": None, "last": None}
    protocols, conversations, endpoints, usb = {}, {}, {}, {}
    names, queries, servers, requests = {}, {}, {}, []
    for cells in _fields(path, STAT_FIELDS, display):
        row = dict(zip(STAT_FIELDS, cells))
        size = int(row["frame.len"] or 0)
        when = _float(row["frame.time_epoch"])
        totals["packets"] += 1
        totals["bytes"] += size
        totals["first"] = when if totals["first"] is None else min(totals["first"], when)
        totals["last"] = when if totals["last"] is None else max(totals["last"], when)
        stack = [p for p in (row["frame.protocols"] or "").split(":") if p]
        top = stack[-1] if stack else "unknown"
        entry = protocols.setdefault(top, {"protocol": top, "packets": 0, "bytes": 0})
        entry["packets"] += 1
        entry["bytes"] += size
        src = _first(row["ip.src"]) or _first(row["ipv6.src"])
        dst = _first(row["ip.dst"]) or _first(row["ipv6.dst"])
        if src and dst:
            # An ICMP error carries a copy of the packet it is about, ports and all: count it as ICMP, not as that packet
            icmp = "icmp" in stack or "icmpv6" in stack
            proto = ("icmp" if icmp else "tcp" if row["tcp.srcport"] else "udp" if row["udp.srcport"]
                     else (stack[2] if len(stack) > 2 else "ip"))
            sport = "" if icmp else (_first(row["tcp.srcport"]) or _first(row["udp.srcport"]))
            dport = "" if icmp else (_first(row["tcp.dstport"]) or _first(row["udp.dstport"]))
            a, b = sorted([(src, sport), (dst, dport)])
            conv = conversations.setdefault((proto, a, b), {
                "proto": proto, "a": a[0], "a_port": a[1], "b": b[0], "b_port": b[1], "packets": 0, "bytes": 0,
                "a_to_b": 0, "b_to_a": 0, "first": when, "last": when})
            conv["packets"] += 1
            conv["bytes"] += size
            conv["a_to_b" if (src, sport) == a else "b_to_a"] += size
            conv["first"], conv["last"] = min(conv["first"], when), max(conv["last"], when)
            for address, direction in ((src, "sent"), (dst, "received")):
                point = endpoints.setdefault(address, {"address": address, "packets": 0, "sent": 0, "received": 0})
                point["packets"] += 1
                point[direction] += size
        for name in row["dns.qry.name"].split(",") if row["dns.qry.name"] else []:
            queries[name] = queries.get(name, 0) + 1
            if row["dns.flags.response"] in ("1", "True", "true"):
                for answer in (row["dns.a"] + "," + row["dns.aaaa"]).split(","):
                    if answer:
                        names.setdefault(answer, name)
        for server in row["tls.handshake.extensions_server_name"].split(",") if row["tls.handshake.extensions_server_name"] else []:
            servers.setdefault(server, {"server": server, "connections": 0, "address": dst})
            servers[server]["connections"] += 1
        if row["http.request.method"]:
            requests.append({"n": int(row["frame.number"] or 0), "method": row["http.request.method"],
                             "host": _first(row["http.host"]), "uri": _first(row["http.request.uri"]), "to": dst})
        if row["usb.src"] or row["usb.dst"]:
            device = row["usb.dst"] if row["usb.src"] == "host" else row["usb.src"]
            device = re.sub(r"\.\d+$", "", device or "")  # 1.5.1 is bus 1, device 5, endpoint 1
            kind = USB_TRANSFERS.get(row["usb.transfer_type"].lower(), row["usb.transfer_type"] or "?")
            dev = usb.setdefault(device, {"device": device, "packets": 0, "data_bytes": 0, "endpoints": {}})
            dev["packets"] += 1
            dev["data_bytes"] += int(row["usb.data_len"] or 0) if (row["usb.data_len"] or "0").isdigit() else 0
            ep = row["usb.endpoint_address"] or "?"
            dev["endpoints"].setdefault(ep, {"endpoint": ep, "transfer": kind, "packets": 0})["packets"] += 1
    for conv in conversations.values():
        conv["a_name"], conv["b_name"] = names.get(conv["a"], ""), names.get(conv["b"], "")
    for point in endpoints.values():
        point["name"] = names.get(point["address"], "")
    for dev in usb.values():
        dev["endpoints"] = sorted(dev["endpoints"].values(), key=lambda e: e["endpoint"])
    duration = (totals["last"] - totals["first"]) if totals["packets"] else 0.0
    return {
        "file": str(path), "display_filter": display or "",
        "packets": totals["packets"], "bytes": totals["bytes"], "seconds": round(duration, 3),
        "protocols": sorted(protocols.values(), key=lambda p: (-p["bytes"], p["protocol"])),
        "conversations": sorted(conversations.values(), key=lambda c: (-c["bytes"], c["a"], c["b"])),
        "endpoints": sorted(endpoints.values(), key=lambda e: (-(e["sent"] + e["received"]), e["address"])),
        "dns_queries": sorted(({"name": n, "packets": c} for n, c in queries.items()), key=lambda q: (-q["packets"], q["name"])),
        "dns_answers": [{"address": a, "name": n} for a, n in sorted(names.items())],
        "tls_servers": sorted(servers.values(), key=lambda s: (-s["connections"], s["server"])),
        "http_requests": requests,
        "usb_devices": sorted(usb.values(), key=lambda d: d["device"]),
    }


# ======================================================================
# PAYLOADS — the bytes inside each packet, for working out an unknown protocol
# ======================================================================
PAYLOAD_FIELDS = ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "eth.src",
                  "eth.dst", "usb.src", "usb.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
                  "frame.protocols", "usb.capdata", "usbhid.data", "tcp.payload", "udp.payload", "data.data"]
PAYLOAD_SOURCES = ("usb.capdata", "usbhid.data", "tcp.payload", "udp.payload", "data.data")


def _hex(text):
    """Payload text from tshark (with or without colons) as lower-case hex without separators."""
    return re.sub(r"[^0-9a-fA-F]", "", _first(text)).lower()


def payloads(path, display=None, limit=None):
    rows = []
    for cells in _fields(path, PAYLOAD_FIELDS, display):
        row = dict(zip(PAYLOAD_FIELDS, cells))
        data = next((_hex(row[f]) for f in PAYLOAD_SOURCES if _hex(row[f])), "")
        if not data:
            continue
        row.setdefault("_ws.col.protocol", "")
        src, dst, proto = _endpoint(row)
        rows.append({"n": int(row["frame.number"] or 0), "time": _float(row["frame.time_relative"]), "source": src,
                     "destination": dst, "protocol": proto, "length": len(data) // 2, "hex": data})
        if limit and len(rows) >= limit:
            break
    return rows


def unique_payloads(rows):
    """Identical payloads together, with how often each was seen and the first packet it was in."""
    groups = {}
    for row in rows:
        key = (row["source"], row["destination"], row["hex"])
        group = groups.setdefault(key, {"source": row["source"], "destination": row["destination"],
                                        "length": row["length"], "hex": row["hex"], "count": 0, "first": row["n"]})
        group["count"] += 1
    return sorted(groups.values(), key=lambda g: g["first"])


def diff_payloads(rows):
    """For each payload length, a template of the bytes: fixed bytes as hex, changing ones as '??', and for each
    changing position the values it took. That is usually where a command's arguments (a colour, a key) are."""
    by_length = {}
    for row in rows:
        by_length.setdefault((row["source"], row["destination"], row["length"]), []).append(row["hex"])
    result = []
    for (src, dst, length), items in sorted(by_length.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        columns = [{item[i * 2:i * 2 + 2] for item in items} for i in range(length)]
        template = " ".join(next(iter(c)) if len(c) == 1 else "??" for c in columns)
        changing = [{"offset": i, "values": sorted(c)[:16], "distinct": len(c)}
                    for i, c in enumerate(columns) if len(c) > 1]
        result.append({"source": src, "destination": dst, "length": length, "packets": len(items),
                       "distinct_payloads": len(set(items)), "template": template, "changing": changing})
    return result


def _spaced(hexed, limit=HEX_SHOWN):
    pairs = [hexed[i:i + 2] for i in range(0, len(hexed), 2)]
    shown = " ".join(pairs[:limit])
    return shown + (" …" if len(pairs) > limit else "")


# ======================================================================
# OUTPUT
# ======================================================================
def _size(num_bytes):
    for unit in ("B", "KB", "MB", "GB"):
        if num_bytes < 1024 or unit == "GB":
            return f"{num_bytes:.0f} {unit}" if unit == "B" else f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024
    return f"{num_bytes} B"


def _table(headers, rows, color=""):
    if not rows:
        return f"  {GREY}(none){RESET}"
    cells = [[str(c) for c in row] for row in rows]
    cells = [[c if len(c) <= 60 else c[:59] + "…" for c in row] for row in cells]
    widths = [max([len(h)] + [len(r[i]) for r in cells]) + 2 for i, h in enumerate(headers)]
    lines = ["  " + "".join(f"{h:<{widths[i]}}" for i, h in enumerate(headers)).rstrip()]
    for row in cells:
        lines.append(f"  {color}" + "".join(f"{c:<{widths[i]}}" for i, c in enumerate(row)).rstrip() + RESET)
    return "\n".join(lines)


def _heading(number, text):
    color = SECTION_COLORS[number % len(SECTION_COLORS)]
    return f"\n{color}{text}{RESET}"


def _named(address, port, name):
    where = f"{address}:{port}" if port else address
    return f"{name} ({where})" if name else where


# ======================================================================
# COMMANDS
# ======================================================================
def _status(options):
    tshark = _find("tshark")
    version = _version(tshark) if tshark else None
    usbpcap = _find("USBPcapCMD")
    pktmon = shutil.which("pktmon")
    found = {"tshark": tshark, "tshark_version": ".".join(map(str, version)) if version else None,
             "usbpcap": usbpcap, "pktmon": pktmon, "admin": _core.is_admin(),
             "captures_folder": str(captures_dir()), "saved_captures": len(_files())}
    if tshark:
        try:
            found["interfaces"] = interfaces()
        except CaptureError as e:
            found["interfaces_error"] = str(e)
    if options["json"]:
        _core.print_json(found)
        return 0
    yes, no = f"{GREEN}found{RESET}", f"{RED}not installed{RESET}"
    print(f"{CYAN}Packet capture on this PC{RESET}")
    print(f"  tshark (Wireshark)   {(yes + ' ' + (found['tshark_version'] or '')).strip() if tshark else no}")
    print(f"  USBPcap (USB)        {yes if usbpcap else no}")
    print(f"  pktmon (Windows)     {yes if pktmon else no}{'' if tshark else '  (used when tshark is missing; administrator)'}")
    print(f"  administrator        {'yes' if found['admin'] else 'no'}")
    print(f"  saved captures       {found['saved_captures']} in {found['captures_folder']}")
    if "interfaces" in found:
        kinds = {}
        for row in found["interfaces"]:
            kinds[row["kind"]] = kinds.get(row["kind"], 0) + 1
        print(f"  interfaces           " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))
    elif "interfaces_error" in found:
        print(f"  interfaces           {RED}{found['interfaces_error']}{RESET}")
    print()
    if not tshark:
        print("Install Wireshark (wireshark.org) with Npcap. Tick USBPcap in the installer to capture USB devices.")
    else:
        print("Next: 'cap ifaces', then 'cap start <id> 10', then 'cap stats last'.")
    return 0


def _ifaces(options):
    rows = interfaces()
    if options["json"]:
        _core.print_json([dict(row, short=_usb_short(row)) for row in rows])
        return 0
    busy = {n.lower() for n in _busy_adapters()}
    colors = {"network": GREEN, "usb": MAGENTA, "loopback": CYAN, "other": GREY}
    print(f"{'id':>3}  {'kind':<9} name")
    for row in rows:
        extra = f"  (also: {_usb_short(row)})" if _usb_short(row) else ""
        live = "  in use now" if row["name"].lower() in busy else ""
        print(f"{colors[row['kind']]}{row['id']:>3}  {row['kind']:<9} {row['name']}{extra}{live}{RESET}")
    print(f"\nIds are numbered by name, so they can shift when adapters change. Start with: cap start <id> 10")
    if any(r["kind"] == "usb" for r in rows):
        print("Each USB id is one USB root hub (controller): every device plugged into it is captured.")
    return 0


def _option(args, name):
    """(args without '--name value', value or None)."""
    lowered = [a.lower() for a in args]
    if name not in lowered:
        return args, None
    at = lowered.index(name)
    if at + 1 >= len(args):
        raise CaptureError(f"{name} needs a value, such as {name} \"port 443\"", 2)
    return args[:at] + args[at + 2:], args[at + 1]


def _number(word, low, high, what):
    try:
        value = int(word)
    except (TypeError, ValueError):
        raise CaptureError(f"{what} must be a whole number, not '{word}'", 2)
    if not low <= value <= high:
        raise CaptureError(f"{what} must be between {low} and {high}", 2)
    return value


def _start(args, options):
    args, bpf = _option(args, "--filter")
    args, out = _option(args, "--out")
    if len(args) > 2:
        raise CaptureError("usage: cap start <iface> [seconds] [--filter \"...\"] [--out file.pcapng]", 2)
    word = args[0] if args else None  # 'cap start 3' is interface 3, not 3 seconds
    seconds = args[1] if len(args) > 1 else None
    seconds = _number(seconds, 1, MAX_SECONDS, "seconds") if seconds else DEFAULT_SECONDS
    if not _find("tshark"):
        path = Path(out) if out else new_capture_path("pktmon")
        _pktmon_capture(seconds, path, options)
        return _report_capture(path, options, None)
    iface = pick_interface(word)
    path = Path(out).expanduser() if out else new_capture_path(_usb_short(iface) or iface["name"])
    _note(options, f"capturing on {iface['name']} for {seconds} s{' with filter: ' + bpf if bpf else ''}. "
                   f"Ctrl+C stops early.")
    proc = start_capture(iface, path, bpf, seconds)
    stopped_early = False
    try:
        while proc.poll() is None:
            time.sleep(0.25)
    except KeyboardInterrupt:
        stopped_early = True
    error = stop_capture(proc)
    if error and not path.exists():
        raise CaptureError(error)
    return _report_capture(path, options, iface, stopped_early)


def _report_capture(path, options, iface, stopped_early=False):
    if not path.exists():
        raise CaptureError("the capture ended without writing a file")
    data = {"file": str(path), "interface": iface["name"] if iface else "every adapter (pktmon)",
            "bytes_on_disk": path.stat().st_size, "stopped_early": stopped_early}
    if _find("tshark"):
        summary = stats(path)
        data.update(packets=summary["packets"], bytes=summary["bytes"], seconds=summary["seconds"])
    if options["json"]:
        _core.print_json(data)
        return 0
    print(f"{GREEN}saved: {path}{RESET}")
    if "packets" in data:
        print(f"{data['packets']} packets, {_size(data['bytes'])}, over {data['seconds']:.1f} s")
        if not data["packets"]:
            print("No packets: nothing crossed that interface, or the filter matched nothing.")
        print("Next: cap stats last, cap read last, or open it in Wireshark.")
    return 0


def _list_files(options):
    files = _files()
    rows = [{"id": i, "name": p.name, "file": str(p), "bytes": p.stat().st_size,
             "saved": datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds")}
            for i, p in enumerate(files, 1)]
    if options["json"]:
        _core.print_json(rows)
        return 0
    if not rows:
        print("No saved captures yet. Make one with: cap start <iface> 10")
        return 0
    for row in rows:
        when = _win.ago(datetime.fromisoformat(row["saved"]))
        print(f"{CYAN}{row['id']:>3}{RESET}  {row['name']:<44} {_size(row['bytes']):>10}  {GREY}{when}{RESET}")
    print(f"\nFolder: {captures_dir()}. 'last' means number {len(rows)}.")
    return 0


def _read(args, options):
    args, display = _option(args, "--display")
    args, limit = _option(args, "--limit")
    if not args or len(args) > 2:
        raise CaptureError("usage: cap read <file> [count] [--display \"filter\"]", 2)
    path = _resolve_file(args[0])
    count = _number(limit or (args[1] if len(args) > 1 else None) or READ_DEFAULT, 1, READ_MAX, "count")
    rows = _packets(path, display, count)
    if options["json"]:
        _core.print_json({"file": str(path), "display_filter": display or "", "packets": rows})
        return 0
    print(f"{GREY}{path.name}{' · ' + display if display else ''}{RESET}")
    colors = {"dns": CYAN, "tls": GREEN, "http": YELLOW, "tcp": BLUE, "udp": MAGENTA, "usb": MAGENTA}
    for row in rows:
        color = colors.get(row["protocol"].lower(), "")
        print(f"{color}{row['n']:>6} {row['time']:>10.4f}  {row['source']:<26} → {row['destination']:<26} "
              f"{row['protocol']:<8} {row['length']:>5}  {row['info'][:70]}{RESET}")
    if len(rows) == count:
        print(f"\n{GREY}First {count} packets. Show more with: cap read {args[0]} {count * 5}{RESET}")
    print(f"{GREY}One in full: cap packet {args[0]} <n>{RESET}")
    return 0


def _packet(args, options):
    if len(args) != 2:
        raise CaptureError("usage: cap packet <file> <packet number>", 2)
    path = _resolve_file(args[0])
    number = _number(args[1], 1, 10 ** 9, "packet number")
    if options["json"]:
        code, out, err = _run([_tshark(), "-n", "-r", str(path), "-Y", f"frame.number == {number}", "-T", "json", "-x"])
        if code != 0:
            raise CaptureError(_reason(err + out))
        try:
            data = json.loads(out or "[]")
        except ValueError:
            raise CaptureError("tshark gave output this page could not read")
        if not data:
            raise CaptureError(f"there is no packet {number} in {path.name}", 2)
        _core.print_json(data[0])
        return 0
    code, out, err = _run([_tshark(), "-n", "-r", str(path), "-Y", f"frame.number == {number}", "-V", "-x"])
    if code != 0:
        raise CaptureError(_reason(err + out))
    if not out.strip():
        raise CaptureError(f"there is no packet {number} in {path.name}", 2)
    layer = 0
    for line in out.splitlines():
        if line and not line.startswith(" ") and not re.match(r"^[0-9a-f]{4}\s", line):
            layer += 1
            print(f"{SECTION_COLORS[layer % len(SECTION_COLORS)]}{line}{RESET}")
        else:
            print(line)
    return 0


def _stats(args, options):
    args, display = _option(args, "--display")
    if len(args) != 1:
        raise CaptureError("usage: cap stats <file> [--display \"filter\"]", 2)
    data = stats(_resolve_file(args[0]), display)
    if options["json"]:
        _core.print_json(data)
        return 0
    print(f"{Path(data['file']).name}: {data['packets']} packets, {_size(data['bytes'])}, over {data['seconds']:.1f} s"
          f"{' · ' + display if display else ''}")
    blocks = [
        ("Protocols (by the top layer of each packet)", ["protocol", "packets", "bytes"],
         [[p["protocol"], p["packets"], _size(p["bytes"])] for p in data["protocols"][:TOP]]),
        ("Conversations (busiest first)", ["proto", "between", "and", "packets", "bytes", "a→b", "b→a"],
         [[c["proto"], _named(c["a"], c["a_port"], c["a_name"]), _named(c["b"], c["b_port"], c["b_name"]),
           c["packets"], _size(c["bytes"]), _size(c["a_to_b"]), _size(c["b_to_a"])] for c in data["conversations"][:TOP]]),
        ("Endpoints", ["address", "name", "packets", "sent", "received"],
         [[e["address"], e["name"], e["packets"], _size(e["sent"]), _size(e["received"])] for e in data["endpoints"][:TOP]]),
        ("DNS names looked up", ["name", "packets"], [[q["name"], q["packets"]] for q in data["dns_queries"][:TOP]]),
        ("TLS server names (the site a secure connection was for)", ["server", "connections", "address"],
         [[s["server"], s["connections"], s["address"]] for s in data["tls_servers"][:TOP]]),
        ("HTTP requests (unencrypted)", ["packet", "method", "host", "uri"],
         [[r["n"], r["method"], r["host"], r["uri"]] for r in data["http_requests"][:TOP]]),
        ("USB devices (bus.device)", ["device", "packets", "data", "endpoints"],
         [[d["device"], d["packets"], _size(d["data_bytes"]),
           ", ".join(f"{e['endpoint']} {e['transfer']} ×{e['packets']}" for e in d["endpoints"])] for d in data["usb_devices"]]),
    ]
    shown = 0
    for title, headers, rows in blocks:
        if not rows:
            continue
        print(_heading(shown, title))
        print(_table(headers, rows))
        shown += 1
    print(f"\n{GREY}Top {TOP} of each; --json has them all. Narrow with --display \"ip.addr == 1.2.3.4\".{RESET}")
    return 0


def _payloads(args, options):
    args, display = _option(args, "--display")
    args, limit = _option(args, "--limit")
    args, unique = [a for a in args if a.lower() != "--unique"], "--unique" in [a.lower() for a in args]
    args, diff = [a for a in args if a.lower() != "--diff"], "--diff" in [a.lower() for a in args]
    if len(args) != 1:
        raise CaptureError("usage: cap payloads <file> [--display \"filter\"] [--limit N] [--unique | --diff]", 2)
    path = _resolve_file(args[0])
    count = _number(limit, 1, READ_MAX, "limit") if limit else (None if (unique or diff) else PAYLOAD_DEFAULT)
    rows = payloads(path, display, count)
    if diff:
        data = diff_payloads(rows)
        if options["json"]:
            _core.print_json({"file": str(path), "display_filter": display or "", "groups": data})
            return 0
        for number, group in enumerate(data):
            print(_heading(number, f"{group['source']} → {group['destination']}: {group['length']} bytes, "
                                   f"{group['packets']} packets, {group['distinct_payloads']} different"))
            print(f"  {group['template']}")
            for change in group["changing"][:12]:
                more = "" if change["distinct"] <= len(change["values"]) else f" (+{change['distinct'] - len(change['values'])} more)"
                print(f"  {GREY}byte {change['offset']:>3}: {' '.join(change['values'])}{more}{RESET}")
        if not data:
            print("No packets with data. USB captures need USBPcap; try --display \"usb.capdata\".")
        else:
            print(f"\n{GREY}'??' bytes change between packets; fixed bytes are usually a command id or header.{RESET}")
        return 0
    if unique:
        groups = unique_payloads(rows)
        if options["json"]:
            _core.print_json({"file": str(path), "display_filter": display or "", "payloads": groups})
            return 0
        for g in groups:
            print(f"{CYAN}×{g['count']:<5}{RESET} first #{g['first']:<6} {g['source']} → {g['destination']}  "
                  f"{g['length']:>4} B  {_spaced(g['hex'])}")
        print(f"\n{GREY}{len(groups)} different payloads in {len(rows)} packets.{RESET}")
        return 0
    if options["json"]:
        _core.print_json({"file": str(path), "display_filter": display or "", "payloads": rows})
        return 0
    for row in rows:
        print(f"{row['n']:>6} {row['time']:>10.4f}  {row['source']} → {row['destination']}  {row['length']:>4} B  "
              f"{_spaced(row['hex'])}")
    if not rows:
        print("No packets with data in that file (or that filter).")
    return 0


def _remove(args, options):
    if len(args) != 1:
        raise CaptureError("usage: cap rm <file number | last>", 2)
    if not (args[0].isdigit() or args[0].lower() in ("last", "latest", "newest")):
        raise CaptureError("cap rm only deletes saved captures: give a number from 'cap files', or 'last'", 2)
    path = _resolve_file(args[0])
    if not _core.confirm(f"Delete {path.name} ({_size(path.stat().st_size)})? This can't be undone. [y/N] ",
                         options["yes"]):
        print("Nothing deleted.")
        return 0
    try:
        path.unlink()
    except OSError as e:
        raise CaptureError(f"could not delete {path}: {e}")
    if options["json"]:
        _core.print_json({"deleted": str(path)})
    else:
        print(f"Deleted {path.name}.")
    return 0


COMMANDS = {
    "ifaces": _ifaces, "interfaces": _ifaces, "if": _ifaces,
    "files": _list_files,
}
FILE_COMMANDS = {"start": _start, "read": _read, "packet": _packet, "pkt": _packet, "stats": _stats,
                 "payloads": _payloads, "payload": _payloads, "data": _payloads}


def run(args):
    os.system("")
    try:
        args, options = _core.split_flags(args)
        if args and args[0].lower() in _core.HELP_WORDS:
            print(_core.page_help(sys.modules[__name__]))
            return 0
        if not args:
            return _status(options)
        word, rest = args[0].lower(), args[1:]
        if word in COMMANDS and not rest:
            return COMMANDS[word](options)
        if word in LIST_WORDS and not rest:
            return _ifaces(options)
        if word in FILE_COMMANDS:
            return FILE_COMMANDS[word](rest, options)
        if word in _net.REMOVE_WORDS:
            return _remove(rest, options)
        raise CaptureError(f"unknown command '{args[0]}'. Usage: {USAGE}", 2)
    except (CaptureError, _net.NetError) as e:
        print(f"error: {e}", file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("\nstopped.")
        return 1


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
