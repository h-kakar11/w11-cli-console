"""
trace: point it at a program and see what it does. Routed from app.py ("trace", "tr" or "spy").

    tr <name|pid> [seconds]       watch a running program and everything it starts
    tr run <exe> [args...]        start a program and watch it from its first moment
    tr ls                         saved traces, numbered oldest first ("last" is the newest)
    tr show <id> [section]        a saved trace again: processes, files, modules, network, packets, deep, findings
    tr rm <id>                    delete a saved trace and its capture (asks first)

Options: --seconds N (or a number after the target), --every S (how often it looks, default 0.5 s),
--pcap (also capture its packets, needs Wireshark's tshark), --iface <id|name> (where --pcap captures),
--deep (every file and registry operation, through Sysinternals Process Monitor; administrator),
--kill (end what tr run started when the trace ends; asks first), --json, --yes.
Put -- before the program's own arguments if they look like these options: tr run app.exe -- --deep

What it records, without administrator rights (psutil, read every --every seconds):
  processes   the program and every process it starts, with command lines, CPU, memory, threads, handles,
              and disk bytes read and written while the trace ran
  files       files it has open
  modules     DLLs and other files mapped into it, with the ones outside Windows picked out
  network     every connection (local and remote address, port, state) and what the remote address is called
  signatures  who signed each program file and each DLL outside Windows (Get-AuthenticodeSignature)
A process or file that comes and goes between two looks is missed. --deep does not miss them: Process Monitor
records every operation, and this page keeps only those of the traced processes.

With --pcap, tshark captures the whole interface while the trace runs. Afterwards only the packets on the ports
the program used are kept, the rest is deleted, and the DNS answers from the whole capture name its addresses
(a program's DNS lookups are made by Windows' DNS service, not by the program).

Reports are saved as JSON in %LOCALAPPDATA%\\w11-cli-console\\traces, with the capture next to them.
"""

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import psutil

import _core
import _net
import _win
import capture as capture_page
import netmon as netmon_page
import process as process_page

# ======================================================================
# SETTING INFO — read by app.py to list and route this setting
# ======================================================================
NAME = "trace"
ALIASES = ["tr", "spy"]
SUMMARY = "Watch a program: processes, files, DLLs, network"
USAGE = ("tr <name|pid> [sec] | tr run <exe> [args] | tr ls | tr show <id> [section] | tr rm <id>  "
         "[--pcap] [--deep] [--seconds N]")
HELP = [
    ("tr <name|pid> [seconds]", "watch a running program and everything it starts (Ctrl+C stops)"),
    ("tr run <exe> [args...]", "start a program and watch it from its first moment"),
    ("tr <target> --pcap", "also capture its packets: who it talks to, DNS names, TLS servers (needs Wireshark)"),
    ("tr <target> --deep", "every file and registry operation, through Process Monitor (administrator)"),
    ("tr ls", "saved traces, numbered; 'last' is the newest"),
    ("tr show last [section]", "a saved trace: processes, files, modules, network, packets, deep, findings"),
    ("tr rm <id>", "delete a saved trace and its capture (asks first)"),
]
TIP = ("Example: tr run notepad.exe --seconds 20 --pcap. A name watches every process with that name, "
       "such as 'tr discord'. Agents: add --json and a number of seconds.")

CYAN, GREEN, YELLOW, MAGENTA, BLUE = "\033[96m", "\033[92m", "\033[93m", "\033[95m", "\033[94m"
GREY, RED, RESET = "\033[90m", "\033[91m", "\033[0m"
SECTION_COLORS = [CYAN, GREEN, YELLOW, MAGENTA, BLUE]

EVERY_DEFAULT, EVERY_MIN, EVERY_MAX = 0.5, 0.1, 10.0
MAX_SECONDS = 3600
AGENT_SECONDS = 30  # with --json or no terminal, nobody can press Ctrl+C, so a trace without a time runs this long
DEEP_MAX_SECONDS = 600  # Process Monitor's file grows fast: tens of MB a minute on a busy PC
FILES_EVERY = 4  # open files are read every 4th look (they cost the most)
MODULES_EVERY = 20  # DLLs every 20th look, and when a process is first seen
STATUS_EVERY = 5.0  # seconds between status lines
NET_EVERY = 0.1  # the connection list is read this often, in its own thread: most connections are short
SIGN_MAX = 80  # files whose signature is checked
SHOW = 25  # rows per section in text output (--json and the saved report have them all)
DEEP_KEEP = 400  # rows kept per list in a deep trace's report
LIST_WORDS = ("ls", "list")
SECTIONS = ("summary", "processes", "files", "modules", "network", "packets", "deep", "findings")

WINDOWS_DIR = os.environ.get("SystemRoot", r"C:\Windows").lower()
TEMP_MARKS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\local\\temp")
PROCMON_DIRS = [
    r"C:\Sysinternals", r"C:\Tools\Sysinternals", r"C:\SysinternalsSuite",
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Sysinternals"),
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "SysinternalsSuite"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps"),  # the Store version
    os.path.join(str(Path.home()), "Downloads", "ProcessMonitor"),
]


class TraceError(Exception):
    """An error with an exit code: 1 for system errors, 2 for bad usage."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def _note(options, text):
    """A progress line. With --json it goes to stderr, so stdout stays pure data."""
    print(text, file=sys.stderr if options["json"] else sys.stdout, flush=True)


def _safe(getter, default=None):
    try:
        return getter()
    except (psutil.Error, OSError):
        return default


def _from_temp(path):
    return bool(path) and any(mark in path.lower() for mark in TEMP_MARKS)


def _is_windows_file(path):
    return bool(path) and path.lower().startswith(WINDOWS_DIR)


# ======================================================================
# OPTIONS
# ======================================================================
def _options(args):
    """(words, options). Options after a bare -- belong to the program being started, not to this page."""
    tail = []
    if "--" in args:
        at = args.index("--")
        args, tail = args[:at], args[at + 1:]
    args, options = _core.split_flags(args, _core.AGENT_FLAGS + ("--pcap", "--deep", "--kill"))
    words, i = [], 0
    options.update(seconds=None, every=EVERY_DEFAULT, iface=None)
    while i < len(args):
        word = args[i].lower()
        if word in ("--seconds", "-t", "--every", "--iface"):
            if i + 1 >= len(args):
                raise TraceError(f"{args[i]} needs a value", 2)
            value = args[i + 1]
            if word == "--iface":
                options["iface"] = value
            else:
                key = "every" if word == "--every" else "seconds"
                options[key] = _number(value, key)
            i += 2
            continue
        words.append(args[i])
        i += 1
    return words, tail, options


def _number(text, what):
    try:
        value = float(text)
    except (TypeError, ValueError):
        raise TraceError(f"{what} must be a number, not '{text}'", 2)
    low, high = (EVERY_MIN, EVERY_MAX) if what == "every" else (1, MAX_SECONDS)
    if not low <= value <= high:
        raise TraceError(f"{what} must be between {low:g} and {high:g}", 2)
    return value


# ======================================================================
# TARGETS — what to watch
# ======================================================================
def _find_running(word):
    """The root processes a name or pid points at: for a name, every process with that name whose parent is not
    also one of them (so 'discord' gives the main Discord process, and the rest come in as its children)."""
    me = os.getpid()
    if word.isdigit():
        pid = int(word)
        if not psutil.pid_exists(pid):
            raise TraceError(f"no process has id {pid}. 'prc ls' lists them.", 2)
        return [pid]
    wanted = word.lower()
    if not wanted.endswith(".exe"):
        wanted += ".exe"
    found = {}
    for proc in psutil.process_iter(["pid", "ppid", "name"]):
        name = (proc.info.get("name") or "").lower()
        if proc.info["pid"] != me and (name == wanted or name == word.lower()):
            found[proc.info["pid"]] = proc.info.get("ppid")
    if not found:
        hint = " To start it, use: tr run <path to the .exe>" if os.path.isfile(word) or word.lower().endswith(".exe") else ""
        raise TraceError(f"no running program is called {word}.{hint}", 2)
    return sorted(pid for pid, parent in found.items() if parent not in found)


def _launch(words, tail):
    """Starts the program in its own console, so its output and Ctrl+C stay apart from this page's."""
    exe = words[0]
    path = shutil.which(exe) or (exe if os.path.isfile(exe) else None)
    if not path:
        raise TraceError(f"cannot find {exe}. Give the full path, such as \"C:\\Program Files\\App\\app.exe\".", 2)
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    try:
        return subprocess.Popen([path, *words[1:], *tail], creationflags=flags), path
    except OSError as e:
        raise TraceError(f"Windows would not start {path}: {e}")


# ======================================================================
# THE WATCH — one look every --every seconds
# ======================================================================
class Watch:
    """Everything seen about the traced processes. Each look adds to it; report() turns it into plain data."""

    def __init__(self, roots, started=None):
        self.began = time.time()
        self.cpus = psutil.cpu_count() or 1
        self.known = {}  # pid -> record (every process ever seen, alive or not)
        self.handles = {}  # pid -> psutil.Process, for the ones alive now
        self.files, self.modules, self.conns, self.listens = {}, {}, {}, {}
        self.ports = set()  # (proto, local port) the traced processes used, for --pcap
        self.events = []  # (seconds, kind, text), in the order they were seen
        self.looks = 0
        self.started = started  # the Popen of 'tr run', for the exit code
        self.dns = {}
        self.lock = threading.RLock()  # the network thread and the main loop share the lists
        self.stopping = threading.Event()
        for pid in roots:
            self._add(pid, root=True)
        self.thread = threading.Thread(target=self._network_loop, daemon=True)
        self.thread.start()

    def _network_loop(self):
        while not self.stopping.wait(NET_EVERY):
            self._read_network()

    def stop(self):
        self.stopping.set()
        self.thread.join(2)

    # -- processes ----------------------------------------------------------------------------------------------
    def _add(self, pid, root=False):
        try:
            proc = psutil.Process(pid)
            with proc.oneshot():
                info = {"name": _safe(proc.name, f"pid {pid}"), "exe": _safe(proc.exe), "ppid": _safe(proc.ppid),
                        "cmdline": _safe(proc.cmdline, []) or [], "user": _safe(proc.username),
                        "created": _safe(proc.create_time), "io": _safe(proc.io_counters)}
        except psutil.Error:
            return False
        record = {
            "pid": pid, "ppid": info["ppid"], "name": info["name"], "exe": info["exe"],
            "command": subprocess.list2cmdline(info["cmdline"]) if info["cmdline"] else "",
            "user": info["user"], "root": root,
            "created": datetime.fromtimestamp(info["created"]).isoformat(timespec="seconds") if info["created"] else None,
            "first_seen": round(time.time() - self.began, 2), "ended": None,
            "protected": process_page._is_protected(pid, info["name"], info["exe"], info["user"]),
            "cpu": [], "memory_peak": 0, "threads_peak": 0, "handles_peak": 0,
            "io_start": info["io"]._asdict() if info["io"] else None, "io_last": None,
            "_created": info["created"] or 0.0,
        }
        with self.lock:
            self.known[pid] = record
            self.handles[pid] = proc
        _safe(lambda: proc.cpu_percent(None))  # the first reading is always 0; this starts the clock
        if not root:
            parent = self.known.get(info["ppid"], {}).get("name", f"pid {info['ppid']}")
            self._event("process", f"started {info['name']} (pid {pid}) from {parent}: {record['command'] or '-'}")
        self._read_modules(pid, proc)
        return True

    def _new_children(self):
        """Processes whose parent is one we know, even one that has already ended: a launcher often starts the real
        program and exits at once. The creation time guards against a reused process id."""
        try:
            listing = list(psutil.process_iter(["pid", "ppid", "create_time"]))
        except psutil.Error:
            return
        for proc in listing:
            pid, ppid = proc.info["pid"], proc.info.get("ppid")
            if pid in self.known or ppid not in self.known:
                continue
            if (proc.info.get("create_time") or 0) + 1 < self.known[ppid]["_created"]:
                continue  # older than the 'parent': the parent's id was reused
            self._add(pid)

    def _measure(self):
        now = round(time.time() - self.began, 2)
        for pid, proc in list(self.handles.items()):
            record = self.known[pid]
            try:
                if self.started is not None and self.started.pid == pid and self.started.poll() is not None:
                    raise psutil.NoSuchProcess(pid)  # the program tr run started has exited
                with proc.oneshot():
                    if not proc.is_running() or _safe(proc.status) == psutil.STATUS_ZOMBIE:
                        raise psutil.NoSuchProcess(pid)
                    cpu = proc.cpu_percent(None) / self.cpus
                    mem = _safe(lambda: proc.memory_info().rss, 0)
                    threads = _safe(proc.num_threads, 0)
                    handles = _safe(getattr(proc, "num_handles", lambda: 0), 0)
                    io = _safe(proc.io_counters)
            except psutil.NoSuchProcess:
                record["ended"] = now
                if self.started is not None and self.started.pid == pid:
                    record["exit_code"] = self.started.poll()
                with self.lock:
                    del self.handles[pid]
                self._event("process", f"ended {record['name']} (pid {pid})")
                continue
            except psutil.Error:
                continue
            record["cpu"].append(round(cpu, 2))
            record["memory_peak"] = max(record["memory_peak"], mem or 0)
            record["threads_peak"] = max(record["threads_peak"], threads or 0)
            record["handles_peak"] = max(record["handles_peak"], handles or 0)
            if io:
                record["io_last"] = io._asdict()

    # -- files and modules --------------------------------------------------------------------------------------
    def _read_files(self):
        now = round(time.time() - self.began, 2)
        for pid, proc in list(self.handles.items()):
            for item in _safe(proc.open_files, []) or []:
                entry = self.files.get(item.path.lower())
                if entry is None:
                    entry = self.files[item.path.lower()] = {"path": item.path, "pids": [], "first": now, "last": now}
                    self._event("file", f"{item.path}  ({self.known[pid]['name']})")
                entry["last"] = now
                if pid not in entry["pids"]:
                    entry["pids"].append(pid)

    def _read_modules(self, pid, proc):
        now = round(time.time() - self.began, 2)
        for item in _safe(lambda: proc.memory_maps(grouped=True), []) or []:
            path = getattr(item, "path", "") or ""
            if not path or not os.path.splitext(path)[1]:
                continue  # anonymous memory and page-file sections
            entry = self.modules.get(path.lower())
            if entry is None:
                entry = self.modules[path.lower()] = {"path": path, "pids": [], "first": now,
                                                      "windows": _is_windows_file(path)}
                if not entry["windows"] and self.looks:
                    self._event("module", f"loaded {path}  ({self.known[pid]['name']})")
            if pid not in entry["pids"]:
                entry["pids"].append(pid)

    # -- network ------------------------------------------------------------------------------------------------
    def _read_network(self):
        now = round(time.time() - self.began, 2)
        try:
            found = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            return
        with self.lock:
            for c in found:
                if c.pid in self.handles:
                    self._connection(c, now)

    def _connection(self, c, now):
        """Records one connection or listening socket of a traced process (called with the lock held)."""
        proto = "tcp" if c.type == 1 else "udp"  # SOCK_STREAM is 1
        laddr = netmon_page._norm(c.laddr.ip) if c.laddr else None
        lport = c.laddr.port if c.laddr else None
        if lport:
            self.ports.add((proto, lport))
        raddr = netmon_page._norm(c.raddr.ip) if c.raddr else None
        rport = c.raddr.port if c.raddr else None
        name = self.known[c.pid]["name"]
        if raddr is None:
            if proto == "tcp" and c.status != "LISTEN":
                return
            key = (c.pid, proto, laddr, lport)
            if key not in self.listens:
                self.listens[key] = {"pid": c.pid, "program": name, "proto": proto, "address": laddr,
                                     "port": lport, "first": now, "any_address": laddr in netmon_page.ANY_ADDRESS}
                self._event("listen", f"{name} waits for {proto.upper()} on {laddr}:{lport}")
            return
        key = (c.pid, proto, laddr, lport, raddr, rport)
        entry = self.conns.get(key)
        if entry is None:
            entry = self.conns[key] = {"pid": c.pid, "program": name, "proto": proto, "laddr": laddr,
                                       "lport": lport, "raddr": raddr, "rport": rport, "states": [],
                                       "first": now, "last": now}
            label = self.dns.get(raddr, "")
            where = f"{label} ({raddr}:{rport})" if label else f"{raddr}:{rport}"
            self._event("network", f"{name} → {where} {proto.upper()}")
        entry["last"] = now
        if c.status and c.status != "NONE" and c.status not in entry["states"]:
            entry["states"].append(c.status)

    # -- one look -----------------------------------------------------------------------------------------------
    def look(self):
        self.looks += 1
        if self.looks % 60 == 1:
            self.dns = netmon_page._dns_names()
        self._new_children()
        self._measure()
        if self.looks % FILES_EVERY == 1:
            self._read_files()
        if self.looks % MODULES_EVERY == 0:
            for pid, proc in list(self.handles.items()):
                self._read_modules(pid, proc)

    def alive(self):
        return bool(self.handles)

    def _event(self, kind, text):
        with self.lock:
            self.events.append((round(time.time() - self.began, 2), kind, text))

    def totals(self):
        cpu = sum(r["cpu"][-1] for r in self.known.values() if r["cpu"] and r["ended"] is None)
        mem = 0
        for pid, proc in self.handles.items():
            mem += _safe(lambda: proc.memory_info().rss, 0) or 0
        read = written = 0
        for r in self.known.values():
            read += _io_delta(r, "read_bytes")
            written += _io_delta(r, "write_bytes")
        return {"cpu": cpu, "memory": mem, "read": read, "written": written}


def _io_delta(record, key):
    start, last = record.get("io_start"), record.get("io_last")
    if not start or not last:
        return 0
    return max(0, last.get(key, 0) - start.get(key, 0))


# ======================================================================
# SIGNATURES — who signed the program files and the DLLs outside Windows (one PowerShell call)
# ======================================================================
SIGN_SCRIPT = r"""
$paths = $env:W11_PATHS | ConvertFrom-Json
foreach ($p in $paths) {
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $p
        $signer = ''
        if ($s.SignerCertificate) { $signer = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
        [pscustomobject]@{ path = $p; status = $s.Status.ToString(); signer = [string]$signer }
    } catch { [pscustomobject]@{ path = $p; status = 'Unreadable'; signer = '' } }
}
"""


def _signatures(paths):
    """{path lower: {"status", "signer"}}; {} when PowerShell is not available."""
    paths = [p for p in dict.fromkeys(paths) if p][:SIGN_MAX]
    if not paths:
        return {}
    try:
        rows = _win.powershell_json(SIGN_SCRIPT, timeout=120, env={"W11_PATHS": json.dumps(paths)})
    except _net.NetError:
        return {}
    return {str(r.get("path", "")).lower(): {"status": r.get("status", ""), "signer": r.get("signer", "")} for r in rows}


# ======================================================================
# DEEP — Sysinternals Process Monitor, for every file, registry and network operation
# ======================================================================
def _procmon():
    for name in ("Procmon64", "Procmon", "Procmon64a"):
        found = shutil.which(name)
        if found:
            return found
        for folder in PROCMON_DIRS:
            path = os.path.join(folder, name + ".exe")
            if folder and os.path.isfile(path):
                return path
    return None


class Deep:
    """Process Monitor running in the background, writing to a temporary .pml file."""

    def __init__(self, folder):
        self.exe = _procmon()
        self.pml = os.path.join(folder, "deep.pml")
        self.csv = os.path.join(folder, "deep.csv")
        self.proc = None

    def check(self):
        if not self.exe:
            raise TraceError("--deep needs Sysinternals Process Monitor. Download it from "
                             "learn.microsoft.com/sysinternals/downloads/procmon and put Procmon64.exe in "
                             r"C:\Sysinternals or on PATH.", 1)
        if not _core.is_admin():
            raise TraceError("--deep " + _net.ADMIN_HINT.replace("this ", "", 1), 1)

    def start(self):
        try:
            self.proc = subprocess.Popen([self.exe, "/AcceptEula", "/Quiet", "/Minimized", "/BackingFile", self.pml])
        except OSError as e:
            raise TraceError(f"could not start Process Monitor: {e}")
        ok, text = _net.run_tool([self.exe, "/WaitForIdle"], timeout=60)
        if not ok and self.proc.poll() is not None:
            raise TraceError(f"Process Monitor did not start: {_net.explain(text)}")

    def stop(self):
        """Stops Process Monitor and turns its log into CSV. Returns the CSV path, or None if there is none."""
        _net.run_tool([self.exe, "/Terminate"], timeout=120)
        if self.proc is not None:
            try:
                self.proc.wait(60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if not os.path.isfile(self.pml):
            return None
        _net.run_tool([self.exe, "/AcceptEula", "/Quiet", "/Minimized", "/OpenLog", self.pml, "/SaveAs", self.csv],
                      timeout=1800)
        return self.csv if os.path.isfile(self.csv) else None


FILE_WRITES = ("WriteFile", "SetEndOfFileInformationFile", "SetAllocationInformationFile")
FILE_DELETES = ("SetDispositionInformationFile", "SetDispositionInformationEx")
REG_WRITES = ("RegSetValue", "RegCreateKey", "RegDeleteValue", "RegDeleteKey", "RegSetInfoKey", "RegRenameKey")
NOT_FOUND = ("NAME NOT FOUND", "PATH NOT FOUND", "NO SUCH FILE")


def _length(detail):
    match = re.search(r"Length:\s*([\d,]+)", detail or "")
    return int(match.group(1).replace(",", "")) if match else 0


def _detail_pid(detail, label):
    match = re.search(label + r":\s*(\d+)", detail or "")
    return int(match.group(1)) if match else None


def parse_procmon(path, pids):
    """The operations of the traced processes in a Process Monitor CSV, added up. pids grows as the processes
    they start appear in the log, so short-lived children are followed too."""
    pids = set(pids)
    files, registry, network, created, images = {}, {}, {}, [], {}
    counts = {"rows": 0, "kept": 0, "file": 0, "registry": 0, "network": 0, "process": 0}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        for row in csv.DictReader(handle):
            counts["rows"] += 1
            try:
                pid = int(row.get("PID") or -1)
            except ValueError:
                continue
            op, target = row.get("Operation") or "", row.get("Path") or ""
            result, detail = row.get("Result") or "", row.get("Detail") or ""
            if op == "Process Start" and _detail_pid(detail, "Parent PID") in pids:
                pids.add(pid)
            if pid not in pids:
                continue
            counts["kept"] += 1
            name = row.get("Process Name") or f"pid {pid}"
            if op == "Process Create":
                child = _detail_pid(detail, "PID")
                if child:
                    pids.add(child)
                command = detail.split("Command line:", 1)[1].strip() if "Command line:" in detail else ""
                created.append({"time": row.get("Time of Day"), "by": name, "pid": child, "path": target,
                                "command": command})
                counts["process"] += 1
            elif op == "Load Image":
                images.setdefault(target.lower(), {"path": target, "windows": _is_windows_file(target)})
                counts["process"] += 1
            elif op.startswith("Reg"):
                counts["registry"] += 1
                entry = registry.setdefault(target.lower(), {"path": target, "reads": 0, "writes": 0, "not_found": 0,
                                                             "denied": 0, "last_write": ""})
                if op in REG_WRITES:
                    entry["writes"] += 1
                    entry["last_write"] = f"{op}: {detail}"[:200]
                else:
                    entry["reads"] += 1
                entry["not_found"] += result in NOT_FOUND
                entry["denied"] += result == "ACCESS DENIED"
            elif op.startswith(("TCP ", "UDP ")):
                counts["network"] += 1
                remote = target.split("->", 1)[1].strip() if "->" in target else target
                entry = network.setdefault((op[:3], remote), {"proto": op[:3].lower(), "remote": remote, "sent": 0,
                                                             "received": 0, "connects": 0, "programs": []})
                if "Send" in op:
                    entry["sent"] += _length(detail)
                elif "Receive" in op:
                    entry["received"] += _length(detail)
                elif "Connect" in op:
                    entry["connects"] += 1
                if name not in entry["programs"]:
                    entry["programs"].append(name)
            elif target and ("File" in op or op in ("ReadFile", "WriteFile", "QueryDirectory", "CloseFile")):
                counts["file"] += 1
                entry = files.setdefault(target.lower(), {"path": target, "opens": 0, "reads": 0, "writes": 0,
                                                          "bytes_read": 0, "bytes_written": 0, "created": False,
                                                          "deleted": False, "renamed_to": "", "not_found": 0,
                                                          "denied": 0})
                if op == "CreateFile":
                    entry["opens"] += 1
                    entry["created"] = entry["created"] or "OpenResult: Created" in detail
                elif op == "ReadFile":
                    entry["reads"] += 1
                    entry["bytes_read"] += _length(detail)
                elif op in FILE_WRITES:
                    entry["writes"] += 1
                    entry["bytes_written"] += _length(detail) if op == "WriteFile" else 0
                elif op in FILE_DELETES and "Delete: True" in detail:
                    entry["deleted"] = True
                elif op == "SetRenameInformationFile":
                    match = re.search(r"FileName:\s*(.+)$", detail)
                    entry["renamed_to"] = match.group(1).strip() if match else "?"
                entry["not_found"] += result in NOT_FOUND
                entry["denied"] += result == "ACCESS DENIED"
    file_rows = sorted(files.values(), key=lambda f: (-(f["writes"] + f["created"] + f["deleted"]), -f["opens"], f["path"].lower()))
    reg_rows = sorted(registry.values(), key=lambda r: (-r["writes"], -(r["reads"]), r["path"].lower()))
    net_rows = sorted(network.values(), key=lambda n: (-(n["sent"] + n["received"]), n["remote"]))
    return {
        "counts": counts, "pids": sorted(pids),
        "files_changed": [f for f in file_rows if f["writes"] or f["created"] or f["deleted"] or f["renamed_to"]][:DEEP_KEEP],
        "files_read": [f for f in file_rows if (f["reads"] or f["opens"]) and not f["not_found"]][:DEEP_KEEP],
        "files_looked_for": [f["path"] for f in file_rows if f["not_found"] and not f["writes"]][:DEEP_KEEP],
        "registry_changed": [r for r in reg_rows if r["writes"]][:DEEP_KEEP],
        "registry_read": [r for r in reg_rows if r["reads"] and not r["writes"] and not r["not_found"]][:DEEP_KEEP],
        "registry_looked_for": [r["path"] for r in reg_rows if r["not_found"] and not r["writes"]][:DEEP_KEEP],
        "network": net_rows[:DEEP_KEEP],
        "processes_created": created[:DEEP_KEEP],
        "images": sorted(images.values(), key=lambda i: (i["windows"], i["path"].lower()))[:DEEP_KEEP],
        "denied": sorted({f["path"] for f in file_rows if f["denied"]} | {r["path"] for r in reg_rows if r["denied"]})[:DEEP_KEEP],
    }


# ======================================================================
# THE REPORT
# ======================================================================
def _avg(values):
    return round(sum(values) / len(values), 2) if values else 0.0


def _report(watch, target, reason, packets, deep, signatures):
    seconds = round(time.time() - watch.began, 1)
    processes = []
    for r in sorted(watch.known.values(), key=lambda r: (r["first_seen"], r["pid"])):
        sign = signatures.get((r["exe"] or "").lower(), {})
        processes.append({
            "pid": r["pid"], "ppid": r["ppid"], "name": r["name"], "exe": r["exe"], "command": r["command"],
            "user": r["user"], "root": r["root"], "created": r["created"], "first_seen": r["first_seen"],
            "ended": r["ended"], "exit_code": r.get("exit_code"), "protected": r["protected"],
            "cpu_average": _avg(r["cpu"]), "cpu_peak": max(r["cpu"], default=0.0),
            "memory_peak": r["memory_peak"], "threads_peak": r["threads_peak"], "handles_peak": r["handles_peak"],
            "read_bytes": _io_delta(r, "read_bytes"), "written_bytes": _io_delta(r, "write_bytes"),
            "read_ops": _io_delta(r, "read_count"), "write_ops": _io_delta(r, "write_count"),
            "signature": sign.get("status", ""), "signer": sign.get("signer", ""),
        })
    names = {pid: r["name"] for pid, r in watch.known.items()}
    files = [{"path": f["path"], "programs": sorted({names[p] for p in f["pids"]}), "first": f["first"], "last": f["last"]}
             for f in sorted(watch.files.values(), key=lambda f: f["path"].lower())]
    modules = []
    for m in sorted(watch.modules.values(), key=lambda m: (m["windows"], m["path"].lower())):
        sign = signatures.get(m["path"].lower(), {})
        modules.append({"path": m["path"], "windows": m["windows"], "programs": sorted({names[p] for p in m["pids"]}),
                        "first": m["first"], "from_temp": _from_temp(m["path"]),
                        "signature": sign.get("status", ""), "signer": sign.get("signer", "")})
    dns = dict(netmon_page._dns_names())  # a copy: netmon keeps its own for a minute
    dns.update((packets or {}).get("_names", {}))
    remote_ips = sorted({c["raddr"] for c in watch.conns.values() if netmon_page._scope(c["raddr"]) == "internet"})
    netmon_page._resolve(remote_ips, netmon_page.LOOKUP_BUDGET)
    remotes = {}
    connections = []
    for c in sorted(watch.conns.values(), key=lambda c: (c["first"], c["raddr"] or "")):
        scope = netmon_page._scope(c["raddr"])
        domain, source = ((packets or {}).get("_names", {}).get(c["raddr"]), "DNS answer in the capture")
        if not domain:
            domain, source = netmon_page._domain(c["raddr"], dns) if scope == "internet" else ("", "")
        row = dict(c, scope=scope, domain=domain or "", domain_source=source if domain else "",
                   meaning=netmon_page.PORT_MEANINGS.get(c["rport"], ""))
        connections.append(row)
        remote = remotes.setdefault(c["raddr"], {"address": c["raddr"], "domain": row["domain"], "scope": scope,
                                                 "ports": [], "programs": [], "connections": 0})
        remote["connections"] += 1
        if c["rport"] not in remote["ports"]:
            remote["ports"].append(c["rport"])
        if c["program"] not in remote["programs"]:
            remote["programs"].append(c["program"])
    listening = sorted(watch.listens.values(), key=lambda l: (l["port"] or 0, l["proto"]))
    report = {
        "version": 1,
        "target": target, "started": datetime.fromtimestamp(watch.began).isoformat(timespec="seconds"),
        "seconds": seconds, "ended_because": reason, "looks": watch.looks,
        "summary": {
            "processes": len(processes), "still_running": sum(1 for p in processes if p["ended"] is None),
            "files": len(files), "modules": len(modules), "modules_outside_windows": sum(1 for m in modules if not m["windows"]),
            "connections": len(connections), "remote_addresses": len(remotes), "listening": len(listening),
            "cpu_peak": round(max((p["cpu_peak"] for p in processes), default=0.0), 1),
            "memory_peak": sum(p["memory_peak"] for p in processes),
            "read_bytes": sum(p["read_bytes"] for p in processes),
            "written_bytes": sum(p["written_bytes"] for p in processes),
        },
        "processes": processes, "files": files, "modules": modules,
        "network": {"connections": connections,
                    "remotes": sorted(remotes.values(), key=lambda r: (-r["connections"], r["address"] or "")),
                    "listening": listening},
        "packets": {k: v for k, v in packets.items() if not k.startswith("_")} if packets else None,
        "deep": deep,
        "timeline": [{"t": t, "kind": k, "text": text} for t, k, text in watch.events],
        "limits": [
            f"psutil looked every {target.get('every', EVERY_DEFAULT)} s: a process, file or connection that came and "
            "went between two looks is not listed." + ("" if deep else " --deep does not miss them."),
            "Open files are only those held open at a look, read every "
            f"{FILES_EVERY} looks; files opened and closed quickly need --deep.",
            "Disk bytes are what Windows counts per process (all reads and writes, including the network on some "
            "drivers), from the first look to the last.",
        ],
    }
    report["findings"] = _findings(report)
    return report


def _findings(report):
    """Things worth a second look, in plain sentences."""
    found = []
    for p in report["processes"]:
        if _from_temp(p["exe"]):
            found.append(f"{p['name']} runs from a temporary or download folder ({p['exe']}).")
        if p["signature"] and p["signature"] != "Valid" and not p["protected"]:
            found.append(f"{p['name']} is not validly signed ({p['signature']}).")
    for m in report["modules"]:
        if m["from_temp"]:
            found.append(f"A DLL was loaded from a temporary or download folder: {m['path']}.")
        elif not m["windows"] and m["signature"] and m["signature"] != "Valid":
            found.append(f"A DLL outside Windows is not validly signed ({m['signature']}): {m['path']}.")
    for l in report["network"]["listening"]:
        if l["any_address"] and l["proto"] == "tcp":
            found.append(f"{l['program']} accepts connections from other devices on TCP port {l['port']}.")
    unnamed = [r["address"] for r in report["network"]["remotes"] if r["scope"] == "internet" and not r["domain"]]
    if unnamed:
        found.append(f"{len(unnamed)} internet address(es) have no name: {', '.join(unnamed[:5])}"
                     f"{' …' if len(unnamed) > 5 else ''}.")
    plain = [r for r in (report.get("packets") or {}).get("http_requests", [])]
    if plain:
        found.append(f"{len(plain)} unencrypted HTTP request(s) were sent (see the packets section).")
    deep = report.get("deep") or {}
    if deep.get("registry_changed"):
        found.append(f"It changed {len(deep['registry_changed'])} registry key(s) or value(s).")
    autoruns = [r["path"] for r in deep.get("registry_changed", []) if "\\currentversion\\run" in r["path"].lower()]
    temp_images = [i["path"] for i in deep.get("images", []) if _from_temp(i["path"])]
    if temp_images:
        found.append(f"It loaded {len(temp_images)} DLL(s) from a temporary or download folder: {temp_images[0]}")
    if deep.get("processes_created"):
        found.append(f"It started {len(deep['processes_created'])} process(es); see the deep section for their command lines.")
    if autoruns:
        found.append("It wrote to a Run key, which starts a program at sign-in: " + autoruns[0])
    return found


# ======================================================================
# SAVED TRACES
# ======================================================================
def traces_dir():
    folder = _win.data_dir() / "traces"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise TraceError(f"could not create {folder}: {e}")
    return folder


def _saved():
    return sorted((p for p in traces_dir().glob("*.json")), key=lambda p: p.name.lower())


def _pick_saved(word):
    files = _saved()
    if not files:
        raise TraceError("there are no saved traces yet. Make one with: tr <program> 20", 2)
    if word is None or word.lower() in ("last", "latest", "newest"):
        return files[-1]
    if word.isdigit() and 1 <= int(word) <= len(files):
        return files[int(word) - 1]
    raise TraceError(f"there is no trace {word}. 'tr ls' lists {len(files)}.", 2)


def _load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise TraceError(f"could not read {path.name}: {e}")


# ======================================================================
# OUTPUT
# ======================================================================
def _size(n):
    return capture_page._size(n or 0)


def _heading(number, text):
    return f"\n{SECTION_COLORS[number % len(SECTION_COLORS)]}{text}{RESET}"


def _render(report, section=None):
    s = report["summary"]
    shown = 0
    out = []

    def block(title, headers, rows, more=0):
        nonlocal shown
        out.append(_heading(shown, title))
        out.append(capture_page._table(headers, rows))
        if more > 0:
            out.append(f"  {GREY}…and {more} more (--json has them all){RESET}")
        shown += 1

    want = (lambda name: section in (None, name))
    if want("summary"):
        target = report["target"]
        out.append(f"{CYAN}{target.get('label', '?')}{RESET}: {report['seconds']} s from {report['started']}, "
                   f"ended because {report['ended_because']}")
        out.append(f"  {s['processes']} process(es), {s['still_running']} still running · CPU peak {s['cpu_peak']}% of the PC · "
                   f"memory peak {_size(s['memory_peak'])} · read {_size(s['read_bytes'])} · written {_size(s['written_bytes'])}")
        out.append(f"  {s['connections']} connection(s) to {s['remote_addresses']} address(es) · {s['listening']} listening · "
                   f"{s['files']} open file(s) · {s['modules']} module(s), {s['modules_outside_windows']} outside Windows")
    if want("processes"):
        rows = [[p["pid"], p["name"], f"{p['cpu_average']}/{p['cpu_peak']}%", _size(p["memory_peak"]),
                 _size(p["read_bytes"]), _size(p["written_bytes"]), p["signer"] or p["signature"] or "-",
                 "running" if p["ended"] is None else f"ended {p['ended']}s"]
                for p in report["processes"][:SHOW]]
        block("Processes (CPU average/peak, share of the whole PC)",
              ["pid", "name", "cpu", "memory", "read", "written", "signed by", "state"], rows,
              len(report["processes"]) - SHOW)
        if section == "processes":
            for p in report["processes"]:
                out.append(f"  {GREY}{p['pid']}: {p['command'] or p['exe'] or '-'}{RESET}")
    if want("network"):
        net = report["network"]
        rows = [[r["domain"] or "-", r["address"], ",".join(str(p) for p in r["ports"][:6]), r["connections"],
                 ", ".join(r["programs"][:3])] for r in net["remotes"][:SHOW]]
        block("Who it talked to", ["name", "address", "ports", "connections", "programs"], rows, len(net["remotes"]) - SHOW)
        if net["listening"]:
            rows = [[l["proto"], f"{l['address']}:{l['port']}", l["program"],
                     "other devices too" if l["any_address"] else "this PC only"] for l in net["listening"]]
            block("Listening (waiting for others to connect)", ["proto", "address", "program", "reachable from"], rows)
    if want("packets") and report.get("packets"):
        p = report["packets"]
        out.append(_heading(shown, f"Packets: {p['packets']} packets, {_size(p['bytes'])} on its ports · {p['file']}"))
        shown += 1
        rows = [[c["proto"], capture_page._named(c["a"], c["a_port"], c["a_name"]),
                 capture_page._named(c["b"], c["b_port"], c["b_name"]), c["packets"], _size(c["a_to_b"]), _size(c["b_to_a"])]
                for c in p["conversations"][:SHOW]]
        out.append(capture_page._table(["proto", "between", "and", "packets", "a→b", "b→a"], rows))
        if p.get("tls_servers"):
            out.append(f"  TLS servers: {', '.join(t['server'] for t in p['tls_servers'][:10])}")
        if p.get("http_requests"):
            out.append(f"  {YELLOW}Unencrypted HTTP: " + ", ".join(f"{r['method']} {r['host']}{r['uri']}" for r in p["http_requests"][:5]) + RESET)
    if want("files"):
        rows = [[f["path"], ", ".join(f["programs"][:2]), f"{f['first']}s"] for f in report["files"][:SHOW]]
        block("Files it had open", ["path", "program", "first seen"], rows, len(report["files"]) - SHOW)
    if want("modules"):
        outside = [m for m in report["modules"] if not m["windows"]]
        rows = [[m["path"], m["signer"] or m["signature"] or "-"] for m in outside[:SHOW]]
        block(f"DLLs outside Windows ({len(report['modules']) - len(outside)} from Windows not shown)",
              ["path", "signed by"], rows, len(outside) - SHOW)
    if want("deep") and report.get("deep"):
        d = report["deep"]
        out.append(_heading(shown, f"Deep (Process Monitor): {d['counts']['kept']} operations by {len(d['pids'])} process(es)"))
        shown += 1
        blocks = (
            ("Files changed", ["path", "writes", "written", "what"],
             [[f["path"], f["writes"], _size(f["bytes_written"]),
               "created" if f["created"] else "deleted" if f["deleted"] else
               ("renamed to " + f["renamed_to"]) if f["renamed_to"] else "written"] for f in d["files_changed"][:SHOW]]),
            ("Registry changed", ["key or value", "writes", "last change"],
             [[r["path"], r["writes"], r["last_write"][:60]] for r in d["registry_changed"][:SHOW]]),
            ("Processes started", ["pid", "started by", "command"],
             [[c["pid"], c["by"], c["command"] or c["path"]] for c in d["processes_created"][:SHOW]]),
            ("Network", ["proto", "remote", "sent", "received", "connects"],
             [[n["proto"], n["remote"], _size(n["sent"]), _size(n["received"]), n["connects"]] for n in d["network"][:SHOW]]),
        )
        for title, headers, rows in blocks:
            if rows:
                out.append(f"  {title}:")
                out.append(capture_page._table(headers, rows))
        out.append(f"  {GREY}Also: {len(d['files_read'])} files read, {len(d['files_looked_for'])} files looked for but "
                   f"missing, {len(d['registry_read'])} registry keys read, {len(d['registry_looked_for'])} looked for "
                   f"but missing. 'tr show <id> deep --json' lists them.{RESET}")
    if want("findings"):
        out.append(_heading(shown, "Findings"))
        out += [f"  - {line}" for line in report["findings"]] or ["  nothing stood out"]
    return "\n".join(out)


# ======================================================================
# COMMANDS
# ======================================================================
def _trace(words, tail, options, launch):
    seconds = options["seconds"]
    if words[1:] and not launch and len(words) == 2:
        seconds = _number(words[1], "seconds")
        words = words[:1]
    elif len(words) > 1 and not launch:
        raise TraceError(f"usage: {USAGE}", 2)
    if seconds is None and (options["json"] or not sys.stdin.isatty()):
        seconds = AGENT_SECONDS
    if options["deep"]:
        seconds = min(seconds or DEEP_MAX_SECONDS, DEEP_MAX_SECONDS)
    if options["kill"] and not launch:
        raise TraceError("--kill only ends a program that tr run started", 2)
    roots = None if launch else _find_running(words[0])  # bad names fail before anything starts
    deep = None
    stem = f"{datetime.now():%Y%m%d-%H%M%S}-" + re.sub(r"[^a-z0-9]+", "-", Path(words[0]).stem.lower()).strip("-")[:40]
    work = traces_dir() / (stem + "-work")
    if options["deep"]:
        deep = Deep(str(work))
        deep.check()
        work.mkdir(exist_ok=True)
    iface = capture_page.pick_interface(options["iface"]) if options["pcap"] else None

    try:
        return _run_trace(words, tail, options, launch, seconds, roots, deep, iface, stem)
    finally:
        if work.exists():  # Process Monitor's log and its CSV; also after an error
            shutil.rmtree(work, ignore_errors=True)


def _run_trace(words, tail, options, launch, seconds, roots, deep, iface, stem):
    raw = traces_dir() / (stem + "-all.pcapng")
    capturing = None
    started = path = None
    try:
        if deep:
            _note(options, f"starting Process Monitor ({deep.exe}); it records the whole PC, and only this "
                           "program's operations are kept.")
            deep.start()
        if iface:
            _note(options, f"capturing on {iface['name']}; only the packets on this program's ports are kept.")
            capturing = capture_page.start_capture(iface, raw)
        if launch:
            started, path = _launch(words, tail)
            roots = [started.pid]
        label = (path or words[0]) if launch else f"{words[0]} (pid {', '.join(map(str, roots))})"
        target = {"how": "run" if launch else "attach", "label": label, "words": words + tail, "roots": roots,
                  "every": options["every"], "seconds_asked": seconds, "pcap": bool(iface), "deep": bool(deep)}
        _note(options, f"watching {label}" + (f" for {seconds:g} s" if seconds else " until it ends or Ctrl+C") +
              f", looking every {options['every']:g} s.")
        watch = Watch(roots, started)
        try:
            reason = _loop(watch, seconds, options)
        finally:
            watch.stop()
    finally:
        if capturing is not None:
            capture_page.stop_capture(capturing)
        csv_path = deep.stop() if deep and deep.proc is not None else None
    packets = _packets(raw, stem, watch.ports, options) if capturing is not None else None
    deep_data = None
    if csv_path:
        _note(options, "reading Process Monitor's log…")
        deep_data = parse_procmon(csv_path, watch.known.keys())
    unsigned_check = [r["exe"] for r in watch.known.values() if r["exe"]]
    unsigned_check += [m["path"] for m in watch.modules.values() if not m["windows"]]
    report = _report(watch, target, reason, packets, deep_data, _signatures(unsigned_check))
    saved = traces_dir() / (stem + ".json")
    try:
        saved.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    except OSError as e:
        raise TraceError(f"could not save the trace to {saved}: {e}")
    report["saved"] = str(saved)
    if options["kill"] and started is not None:
        _kill(watch, options)
    if options["json"]:
        _core.print_json(report)
    else:
        print(_render(report))
        print(f"\n{GREY}Saved: {saved}. See it again with 'tr show last [section]'.{RESET}")
    return 0


def _loop(watch, seconds, options):
    """Looks until the time is up, every traced process has ended, or Ctrl+C. Returns why it stopped."""
    end = watch.began + seconds if seconds else watch.began + MAX_SECONDS
    printed, next_status = 0, watch.began + STATUS_EVERY
    try:
        while True:
            watch.look()
            if not options["json"]:
                for t, kind, text in watch.events[printed:]:
                    color = {"process": MAGENTA, "network": GREEN, "listen": YELLOW, "file": CYAN, "module": BLUE}[kind]
                    print(f"{GREY}{t:>7.1f}s{RESET} {color}{kind:<8}{RESET} {text}")
                printed = len(watch.events)
                if time.time() >= next_status:
                    t = watch.totals()
                    print(f"{GREY}{time.time() - watch.began:>7.1f}s status   {len(watch.handles)} running · "
                          f"CPU {t['cpu']:.1f}% · RAM {_size(t['memory'])} · read {_size(t['read'])} · "
                          f"written {_size(t['written'])} · {len(watch.conns)} connections{RESET}")
                    next_status = time.time() + STATUS_EVERY
            if not watch.alive():
                return "every traced process ended"
            if time.time() >= end:
                return "the time limit was reached" if seconds else f"the {MAX_SECONDS} s limit was reached"
            time.sleep(options["every"])
    except KeyboardInterrupt:
        return "it was stopped (Ctrl+C)"


def _packets(raw, stem, ports, options):
    """Keeps the program's packets, names its addresses from every DNS answer in the capture, and deletes the
    whole-interface capture (it holds other programs' traffic)."""
    if not raw.exists():
        return {"file": "", "packets": 0, "bytes": 0, "conversations": [], "note": "tshark wrote no capture"}
    kept = traces_dir() / (stem + ".pcapng")
    try:
        names = {a["address"]: a["name"] for a in capture_page.stats(raw, "dns")["dns_answers"]}
        capture_page.filter_ports(raw, kept, ports)
        data = capture_page.stats(kept) if kept.exists() else None
    except capture_page.CaptureError as e:
        _note(options, f"the capture could not be read: {e}. The whole capture is kept at {raw}.")
        return {"file": str(raw), "packets": 0, "bytes": 0, "conversations": [], "note": str(e)}
    try:
        raw.unlink()
    except OSError:
        pass
    if data is None:
        return {"file": "", "packets": 0, "bytes": 0, "conversations": [], "_names": names,
                "note": "the program used no ports while it was watched, so no packets were kept"}
    for conv in data["conversations"]:
        conv["a_name"] = conv["a_name"] or names.get(conv["a"], "")
        conv["b_name"] = conv["b_name"] or names.get(conv["b"], "")
    data["ports"] = sorted(f"{proto}/{port}" for proto, port in ports)
    data["_names"] = names
    return data


def _kill(watch, options):
    alive = [watch.handles[pid] for pid in watch.handles]
    if not alive:
        return
    names = ", ".join(sorted({watch.known[p.pid]["name"] for p in alive}))
    if not _core.confirm(f"End {len(alive)} process(es) the trace started ({names})? Unsaved work in them is lost. [y/N] ",
                         options["yes"]):
        _note(options, "Left running.")
        return
    for proc in alive:
        _safe(proc.terminate)
    _, still = psutil.wait_procs(alive, timeout=5)
    for proc in still:
        _safe(proc.kill)
    _note(options, f"Ended {len(alive)} process(es).")


def _list(options):
    rows = []
    for number, path in enumerate(_saved(), 1):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows.append({"id": number, "file": str(path), "target": data["target"].get("label"), "started": data["started"],
                     "seconds": data["seconds"], "processes": data["summary"]["processes"],
                     "connections": data["summary"]["connections"], "pcap": bool(data.get("packets")),
                     "deep": bool(data.get("deep"))})
    if options["json"]:
        _core.print_json(rows)
        return 0
    if not rows:
        print("No saved traces yet. Make one with: tr <program> 20")
        return 0
    for r in rows:
        extras = " ".join(x for x, on in (("pcap", r["pcap"]), ("deep", r["deep"])) if on)
        print(f"{CYAN}{r['id']:>3}{RESET}  {r['started']}  {r['seconds']:>6}s  {r['processes']:>3} proc  "
              f"{r['connections']:>4} conn  {GREY}{extras:<9}{RESET} {r['target']}")
    print(f"\n'last' means number {len(rows)}. See one with: tr show <id> [section]")
    return 0


def _show(words, options):
    which = words[0] if words else None
    section = words[1].lower() if len(words) > 1 else None
    if section and section not in SECTIONS:
        raise TraceError(f"sections are: {', '.join(SECTIONS)}", 2)
    if len(words) > 2:
        raise TraceError("usage: tr show <id|last> [section]", 2)
    path = _pick_saved(which)
    report = _load(path)
    if options["json"]:
        _core.print_json(report if not section or section == "summary" else report.get(section))
        return 0
    print(_render(report, section))
    return 0


def _remove(words, options):
    if len(words) != 1:
        raise TraceError("usage: tr rm <id|last>", 2)
    path = _pick_saved(words[0])
    capture = path.with_suffix(".pcapng")
    what = path.name + (f" and {capture.name}" if capture.exists() else "")
    if not _core.confirm(f"Delete {what}? This can't be undone. [y/N] ", options["yes"]):
        print("Nothing deleted.")
        return 0
    for item in (path, capture):
        try:
            if item.exists():
                item.unlink()
        except OSError as e:
            raise TraceError(f"could not delete {item}: {e}")
    if options["json"]:
        _core.print_json({"deleted": [str(path), str(capture)]})
    else:
        print(f"Deleted {what}.")
    return 0


def run(args):
    os.system("")
    try:
        words, tail, options = _options(args)
        if words and words[0].lower() in _core.HELP_WORDS or not words:
            print(_core.page_help(sys.modules[__name__]))
            return 0
        word, rest = words[0].lower(), words[1:]
        if word in LIST_WORDS:
            if rest:
                raise TraceError("usage: tr ls", 2)
            return _list(options)
        if word == "show":
            return _show(rest, options)
        if word in _net.REMOVE_WORDS:
            return _remove(rest, options)
        if word == "run":
            if not rest:
                raise TraceError("usage: tr run <exe> [args...]", 2)
            return _trace(rest, tail, options, launch=True)
        if tail:
            raise TraceError("arguments after -- are for a program that tr run starts", 2)
        return _trace(words, [], options, launch=False)
    except (TraceError, capture_page.CaptureError, _net.NetError) as e:
        print(f"error: {e}", file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("\nstopped.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
