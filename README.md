# iotap

**See what a process is really doing with your files and your network.**

Something on your machine is busy and you want to know with what. A process is chewing through
the disk, an app you just installed is talking to somewhere you never asked for, a build step is
slow and you suspect I/O, or a program keeps failing and you want to see which file or connection
it trips on.

iotap is a command-line tool for macOS and Linux that tells you. Name a process, and it reports
every read and write that process makes as it happens: the file or the remote address, how many
bytes were asked for and how many moved, how long the call took, and whether it failed. When you
stop, it sums the trace up per file and per endpoint.

[Website](https://iotap.told.me) · [Install](#install) · [Manual](manual/README.md) ·
[Changelog](CHANGELOG.md)

```
$ sudo iotap curl
iotap: tracing 4242 (curl); press Ctrl-C to stop
TIME                PID  OP               FD   REQUESTED      RESULT     LATENCY  TARGET
14:13:20.004541    4242  sendto            5         517         517    0.041 ms  tcp 192.168.1.20:61000 -> 93.184.216.34:443
14:13:20.104625    4242  recvfrom          5       16384        4096    0.041 ms  tcp 192.168.1.20:61000 -> 93.184.216.34:443
14:13:20.104708    4242  recvfrom          5       16384      EAGAIN    0.041 ms  tcp 192.168.1.20:61000 -> 93.184.216.34:443
14:13:20.104791    4242  write             4        4096        4096    0.041 ms  /Users/me/page.html
14:13:20.104875    4242  write             1          20          20    0.041 ms  /dev/ttys004
iotap: 4242 (curl) exited

iotap summary: 4242 (curl) traced for 0.1 s

Files (2 targets)
        READ    CALLS     WRITTEN    CALLS  FAILED  TARGET
         0 B        0     4.0 KiB        1       0  /Users/me/page.html
         0 B        0        20 B        1       0  /dev/ttys004

Network (1 target)
    RECEIVED    CALLS        SENT    CALLS  FAILED  TARGET
     4.0 KiB        2       517 B        1       1  tcp 93.184.216.34:443

Totals
  files    read 0 B (0 calls), written 4.0 KiB (2 calls)
  network  received 4.0 KiB (2 calls), sent 517 B (1 call)
    en0    received 4.0 KiB (2 calls), sent 517 B (1 call)
  5 calls, 1 failed
```

Read top to bottom, this is the whole life of one `curl`: it sent a 517-byte request to
93.184.216.34 on port 443, asked for 16 KiB back and got 4 KiB, asked again and found nothing
waiting yet (`EAGAIN`), wrote the 4 KiB to `page.html` and 20 bytes of progress to the terminal,
then exited. The summary is the same story per file and per endpoint.

## Why iotap

The usual tools each show a piece:

| Tool | Shows | Leaves out |
|---|---|---|
| `lsof`, `netstat` | What is open right now | What moves through it |
| Activity Monitor, `top` | How many bytes | Where they went |
| A packet capture | The traffic of the whole machine | Which process it belongs to |
| `strace`, `fs_usage` | Each call a process makes | The adding up, per file and per endpoint |
| **iotap** | Each read and write of the processes you name, with bytes, latency and target, summed per file and per endpoint | Memory-mapped I/O, and on Linux io_uring and libaio |

iotap puts the pieces together: the bytes, the process they belong to, and the file or endpoint
they went to. It works from the kernel's own record of the system calls a program makes, so no
debugger is attached to the program, no code is injected into it, and it runs exactly as it would
otherwise.

## Install

```sh
brew install rath/tap/iotap
```

[Homebrew](https://brew.sh) installs a prebuilt binary for Apple Silicon Macs and for Linux on
ARM64 or x86-64; Linux needs kernel 5.8 or later. [Installing](manual/install.md) covers release
archives, updating, and building from source, which Intel Macs need.

## Use

```sh
sudo iotap 1234                 # one process, by ID
sudo iotap Safari               # by name: every Safari process, and new ones
sudo iotap -f make              # make and every process it starts
sudo iotap -i wlan0 firefox     # only network I/O over wlan0
sudo iotap -q -d 10 Finder      # summary only, after 10 seconds
```

Tracing ends on Ctrl-C, when every traced process has exited, or when `-d` runs out, and the
summary follows. One trace reads four ways:

| Form | What you get |
|---|---|
| Event stream and summary | The default, as above: one line per call, then the totals |
| `--tui` | The same as live tables of files, endpoints and events, with details of any row |
| `--json` | One JSON object per line, for `jq` or a log |
| `--record FILE`, `--replay FILE` | A saved trace that replays later in any of these forms, without root |

On macOS, iotap also measures TCP and UDP traffic through the system's network statistics, which
takes in Skywalk traffic that makes no ordinary socket calls. [Usage](manual/usage.md) lists
every option.

## What it does with root

Tracing needs `sudo`, exactly as `fs_usage` does. The kernel's record of system calls (kdebug on
macOS, an eBPF program of iotap's own on Linux) is a view into every process on the machine, so
the kernel gives it only to root. What iotap does with that access is deliberately narrow:

- **Metadata only.** Paths, addresses, sizes and timings, never the data being transferred: a
  process reading your SSH key shows up as a read of that file and its size, never its contents.
- **Only the processes you name**, and with `-f` the processes they start.
- **Nothing left behind.** iotap releases kdebug on every exit path, and the kernel drops the
  eBPF program the moment iotap exits.
- **One binary, no daemon.** iotap runs only while you run it and makes no connections of its
  own.

Replaying a recording needs no root. [Why iotap needs root](manual/root.md) has the full account.

## Limitations

iotap sees system calls, so memory-mapped file I/O and I/O the kernel does on a process's behalf,
such as page-cache writeback, never appear; on Linux neither does I/O submitted through io_uring
or libaio. On macOS only one program can use kdebug at a time, so iotap cannot run alongside
`fs_usage`, `ktrace`, Instruments or `tailspin`. [Limitations](manual/limitations.md) lists the
rest.

## Documentation

| Page | What it covers |
|---|---|
| [Installing](manual/install.md) | Homebrew, release archives, building from source |
| [Usage](manual/usage.md) | Targets, child processes, every option |
| [Output](manual/output.md) | The event stream, the summary, the JSON Lines fields |
| [Terminal UI](manual/tui.md) | Tabs, keys, the details panel |
| [Network](manual/network.md) | Host names, network interfaces, the traffic macOS measures |
| [Recordings](manual/recordings.md) | Saving a trace and replaying it |
| [Why iotap needs root](manual/root.md) | What root gives, and what iotap does with it |
| [How it works](manual/how-it-works.md) | From kernel records to events |
| [Limitations](manual/limitations.md) | What iotap does not see |

The website has this introduction in [한국어](https://iotap.told.me/ko/),
[中文](https://iotap.told.me/zh/) and [日本語](https://iotap.told.me/ja/) as well.

## Development

See [AGENTS.md](https://github.com/rath/iotap/blob/main/AGENTS.md) for the module map, the rules
and the commands every change must pass, and [Checking against a live kernel](manual/live-checks.md)
for the root-only checks.

## License

[MIT](LICENSE)
