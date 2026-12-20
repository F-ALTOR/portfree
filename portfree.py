#!/usr/bin/env python3
"""portfree - see what is listening on a port and free it up.

No third party dependencies. Works on Windows, macOS and Linux.
"""

import argparse
import csv
import io
import json
import os
import platform
import signal
import subprocess
import sys
import time


# ---------- scanning ----------

def run(args):
    """Run a command, return its stdout as text or None if it failed."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0 and not p.stdout:
        return None
    return p.stdout


def port_of(addr):
    """Extract the numeric port from an address like 0.0.0.0:8080 or [::]:80."""
    return addr.rsplit(":", 1)[-1]


def windows_listeners():
    out = run(["netstat", "-ano", "-p", "tcp"])
    if out is None:
        return []

    # one tasklist dump is cheaper than a lookup per pid
    names = {}
    tasklist = run(["tasklist", "/fo", "csv", "/nh"])
    if tasklist:
        try:
            for row in csv.reader(io.StringIO(tasklist)):
                if len(row) >= 2 and row[1].isdigit():
                    names[int(row[1])] = row[0]
        except csv.Error:
            pass

    rows = []
    for line in out.splitlines():
        parts = line.split()
        # TCP lines: proto local foreign state pid
        if len(parts) < 5 or parts[0] != "TCP":
            continue
        local, foreign, pid_s = parts[1], parts[2], parts[4]
        # listening sockets have a wildcard peer (port 0); this also works
        # when netstat localises the state column
        if port_of(foreign) != "0":
            continue
        port = port_of(local)
        if not port.isdigit():
            continue
        pid = int(pid_s)
        rows.append({
            "port": int(port),
            "address": local,
            "pid": pid,
            "process": names.get(pid, "?"),
        })
    return rows


def unix_listeners():
    out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if out is None:
        return []

    rows = []
    for line in out.splitlines()[1:]:  # first line is the header
        parts = line.split()
        if len(parts) < 2 or not parts[1].isdigit():
            continue
        pid = int(parts[1])
        command = parts[0]
        # find the address:port token in the NAME column
        port = address = None
        for token in parts:
            if ":" in token and token.rsplit(":", 1)[-1].isdigit():
                port = int(token.rsplit(":", 1)[-1])
                address = token
                break
        if port is None:
            continue
        rows.append({
            "port": port,
            "address": address,
            "pid": pid,
            "process": command,
        })
    return rows


def listeners():
    if platform.system() == "Windows":
        return windows_listeners()
    return unix_listeners()


def dedupe(rows):
    """Collapse entries that are the same port+pid (ipv4/ipv6 duplicates)."""
    seen = set()
    out = []
    for r in rows:
        key = (r["port"], r["pid"])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    out.sort(key=lambda r: (r["port"], r["pid"]))
    return out


# ---------- killing ----------

def kill_windows(pid):
    p = subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                       capture_output=True, text=True)
    if p.returncode == 0:
        return True, "terminated pid {}".format(pid)
    err = (p.stderr or p.stdout or "").strip()
    return False, err or "taskkill failed for pid {}".format(pid)


def kill_unix(pid):
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True, "process already gone"
    except PermissionError:
        return False, "no permission to signal pid {}".format(pid)
    time.sleep(0.4)
    try:
        os.kill(pid, 0)  # still alive? escalate
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        return False, "no permission to force-kill pid {}".format(pid)
    return True, "terminated pid {}".format(pid)


def kill_pid(pid):
    if pid is None or pid <= 0:
        return False, "refusing to signal pid {}".format(pid)
    if platform.system() == "Windows":
        return kill_windows(pid)
    return kill_unix(pid)


# ---------- output ----------

def list_all(rows):
    if not rows:
        print("No listening TCP ports found.")
        return
    print("Listening TCP ports:\n")
    print("  {:<7} {:<8} {}".format("PORT", "PID", "PROCESS"))
    print("  {:<7} {:<8} {}".format("----", "---", "-" * 24))
    for r in rows:
        print("  {:<7} {:<8} {}".format(r["port"], r["pid"], r["process"]))
    print("\nUse 'portfree <port>' for details or 'portfree <port> -k' to free it.")


def show_port(rows, port):
    matches = [r for r in rows if r["port"] == port]
    if not matches:
        print("Port {} is free.".format(port))
    elif len(matches) == 1:
        r = matches[0]
        print("Port {} is used by PID {} ({}) on {}".format(
            port, r["pid"], r["process"], r["address"]))
    else:
        print("Port {} is used by:".format(port))
        for r in matches:
            print("  PID {:<7} {:<24} {}".format(
                r["pid"], r["process"], r["address"]))
    return matches


def do_kill(matches, port, assume_yes):
    if not matches:
        print("Nothing to kill, port {} is free.".format(port))
        return
    if not assume_yes:
        try:
            ans = input("Kill {} process(es) on port {}? [y/N] ".format(
                len(matches), port))
        except EOFError:
            ans = ""
        if ans.strip().lower() not in ("y", "yes"):
            print("Aborted.")
            return
    for r in matches:
        ok, msg = kill_pid(r["pid"])
        mark = "ok " if ok else "ERR"
        print("[{}] {} - {}".format(mark, r["process"], msg))
    # confirm the port is actually free now
    still = [r for r in listeners() if r["port"] == port]
    if still:
        print("Port {} is still in use.".format(port))
    else:
        print("Port {} is free now.".format(port))


def output_json(rows, args):
    if args.port is None:
        print(json.dumps({"listeners": rows}, indent=2))
        return
    matches = [r for r in rows if r["port"] == args.port]
    result = {"port": args.port, "in_use": bool(matches), "processes": matches}
    if args.kill:
        killed, errors = [], []
        for r in matches:
            ok, msg = kill_pid(r["pid"])
            entry = {"pid": r["pid"], "process": r["process"], "message": msg}
            (killed if ok else errors).append(entry)
        result["killed"] = killed
        result["errors"] = errors
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(
        prog="portfree",
        description="See what is listening on a port and free it up.",
    )
    parser.add_argument("port", nargs="?", type=int,
                        help="port to inspect (omit to list everything)")
    parser.add_argument("-k", "--kill", action="store_true",
                        help="kill the process(es) using the port")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="do not ask for confirmation when killing")
    parser.add_argument("--json", action="store_true",
                        help="print machine readable JSON output")
    args = parser.parse_args()

    if args.kill and args.port is None:
        parser.error("--kill needs a port number")

    rows = dedupe(listeners())

    if args.json:
        output_json(rows, args)
        return

    if args.port is None:
        list_all(rows)
        return

    matches = show_port(rows, args.port)
    if args.kill:
        do_kill(matches, args.port, args.yes)


if __name__ == "__main__":
    main()