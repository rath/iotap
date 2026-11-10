# Why iotap needs root

iotap does not attach a debugger, inject code or change the program it watches; the program runs
exactly as it would otherwise. Instead iotap reads the kernel's own record of what the program
asks for. Every read, write, open and connect a program makes is a system call, and the kernel
can be told to log each one as it happens, with the process it came from, its arguments and its
result.

- On macOS that log is the kernel trace facility, kdebug, the same source Apple's `fs_usage`
  reads. Network measurements use the built-in NetworkStatistics framework; root also gives
  it access to Skywalk statistics. Nothing has to be installed.
- On Linux, iotap loads a small eBPF program of its own onto the kernel's syscall tracepoints.
  The kernel verifies the program before running it and unloads it when iotap exits.

Both are a view into every process on the machine, and that is what only root gets. A user who
could switch on kdebug or load an eBPF program could watch every other user's programs, so the
kernel allows neither to anyone else. That is why tracing needs `sudo`, exactly as `fs_usage`
does, and why iotap says so and stops before it touches anything when run without it. Replaying a
recording reads nothing from the kernel, so it needs no root.

## What iotap does with it

What iotap does with that access is deliberately narrow:

- **Metadata only.** It records the call, the descriptor, byte counts, latency, the path and the
  socket endpoint. It never reads or stores the data being transferred: a process reading your
  SSH key shows up as a read of that file and its size, never its contents. Recordings hold the
  same and nothing more.
- **Only the processes you name**, and with `-f` the processes they start. The kernel is asked to
  record their calls and no others.
- **Nothing left behind.** On macOS only one program can own kdebug at a time, so iotap releases
  it on every exit path, including errors, signals and panics. On Linux the kernel drops the
  eBPF program the moment iotap exits, however it exits. The terminal UI restores the terminal
  the same way.
- **One binary, no daemon.** iotap runs only while you run it, and makes no connections of its
  own; the optional host name lookups (`--resolve`) go through the system's resolver.
