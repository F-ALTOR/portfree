# portfree

A small tool for when something tells you "address already in use":
find out which process is holding a TCP port and, if you want, kill it.

No dependencies. Just the standard library plus whatever the OS already
provides (netstat/tasklist on Windows, lsof elsewhere). Single file,
copy it anywhere and run it.

## usage

    python portfree.py              # list every listening tcp port
    python portfree.py 8080         # who is holding 8080?
    python portfree.py 8080 -k      # kill it (asks for confirmation)
    python portfree.py 8080 -k -y   # don't ask, just do it
    python portfree.py 8080 --json  # json output for scripts

listing everything:

    > python portfree.py
    PORT   PID     PROCESS              ADDRESS
    135    1148    svchost.exe          0.0.0.0:135
    445    4       System               0.0.0.0:445
    3000   19384   node.exe             127.0.0.1:3000
    5173   8116    python.exe           *:5173

querying a port and freeing it:

    > python portfree.py 3000 -k
    Port 3000 is used by PID 19384 (node.exe) on 127.0.0.1:3000
    Kill 1 process(es) on port 3000? [y/N] y
    [ok ] node.exe - terminated pid 19384
    Port 3000 is free now.

## how it works

- windows: `netstat -ano -p tcp` for the listening sockets, `tasklist`
  for the pid-to-name mapping. killing is done with `taskkill /F`.
- linux/macos: `lsof -nP -iTCP -sTCP:LISTEN`. killing sends SIGTERM and
  escalates to SIGKILL if the process is still alive after 0.4s.

instead of matching the "LISTENING" text (which gets localized on some
systems), it treats any socket whose foreign address has port 0 as a
listener, so it works the same regardless of language/locale settings.

## notes

- it cannot kill a process owned by another user; on Windows you may
  need to run it as administrator.
- `-k` always asks for confirmation first. only use `-y` if you are
  sure about what is running on that port.

## license

MIT