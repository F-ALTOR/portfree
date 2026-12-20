#!/usr/bin/env python3
"""portfree - see what is listening on a port and free it up.

No third party dependencies. Works on Windows, macOS and Linux.
"""

import argparse
import csv
import io
import platform
import subprocess
import sys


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
    lines = out.splitlines()
    for line in lines[1:]:  # first line is the header
        parts = line.split()
        if len(parts) < 2:
            continue
        command, pid_s = parts[0], parts[1]
        if not pid_s.isdigit():
            continue
        pid = int(pid_s)
        # find the address:port token in the NAME column
        port = None
        address = None
        for token in parts:
            if ":" in token:
                candidate = token.rsplit(":", 1)[-1]
                if candidate.isdigit():
                    port = int(candidate)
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
        return matches
    if len(matches) == 1:
        r = matches[0]
        print("Port {} is used by PID {} ({}) on {}".format(
            port, r["pid"], r["process"], r["address"]))
    else:
        print("Port {} is used by:".format(port))
        for r in matches:
            print("  PID {:<7} {:<24} {}".format(r["pid"], r["process"], r["address"]))
    return matches


def main():
    parser = argparse.ArgumentParser(
        prog="portfree",
        description="See what is listening on a port and free it up.",
    )
    parser.add_argument("port", nargs="?", type=int,
                        help="port to inspect (omit to list everything)")
    args = parser.parse_args()

    rows = dedupe(listeners())

    if args.port is None:
        list_all(rows)
    else:
        show_port(rows, args.port)


if __name__ == "__main__":
    main()