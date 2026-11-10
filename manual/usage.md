# Usage

```
iotap [OPTIONS] <TARGET>...
iotap --replay <FILE> [OPTIONS]
```

## Targets

A TARGET is a process ID or a process name. A name matches every running process whose name,
executable's file name or first argument's file name equals it, ignoring case, and iotap also
traces processes started later under that name. At least one process must match when iotap
starts. `-n` makes numeric targets names.

The first argument, `argv[0]`, holds the command a process was started by, and it is the name
`pgrep` and `killall` go by on macOS. The macOS kernel names a process after the file it runs,
links followed, so a program started through a link to a file named after its version, as some
installers set up, has the version for its name and still matches the name of the link. On Linux
a process's name is the one the kernel keeps, at most 15 characters, so a longer name matches
only the file names.

## Children

With `-f`, iotap also traces the processes that the traced ones start, and theirs in turn: every
descendant, those running when it starts and those started later. The descriptors a child has
from its parent show their files and endpoints like any others. iotap leaves out itself and the
processes it runs under, such as its `sudo`, so tracing the shell it was started from takes in
the shell's other children. On Linux a child is traced from its start, on macOS from a few
milliseconds after (see [Limitations](limitations.md)).

## Examples

```
sudo iotap 1234                        # one process
sudo iotap Safari                      # every Safari process, and new ones
sudo iotap -f make                     # make and every process it starts
sudo iotap --tui 1234                  # live terminal UI
sudo iotap --tui -q 1234               # the same without the Events tab
sudo iotap --tui --resolve curl        # host names in place of remote addresses
sudo iotap -i wlan0 firefox            # only network I/O over wlan0
sudo iotap --json curl | jq -c 'select(.type == "event")'
sudo iotap -q -d 10 Finder             # summary only, after 10 seconds
sudo iotap --net-only --record t.iotaprec 1234
iotap --replay t.iotaprec              # the same output again, without root
```

## Options

| Option | Effect |
|---|---|
| `-n`, `--name` | Treat every TARGET as a process name, even when it is numeric |
| `-f`, `--children` | Also trace every descendant of the traced processes, running or started later |
| `--tui` | [Live terminal UI](tui.md) instead of the event stream |
| `--json` | [JSON Lines](output.md#json-lines) instead of text |
| `-q`, `--quiet` | No event lines; notices and the summary remain. With `--tui`, no Events tab |
| `--files-only`, `--net-only` | Report one kind of I/O |
| `-i`, `--interface NAME` | Report only network I/O over this network interface; repeat for several (see [Network interfaces](network.md#network-interfaces)) |
| `--resolve` | Show remote addresses as host names in the summary, and in the terminal UI from the start (see [Host names](network.md#host-names)); not with `--json` |
| `-d`, `--duration SECS` | Stop after this many seconds |
| `--top N` | Rows per table in the text summary; default 30 |
| `--buffer RECORDS` | Kernel buffer size in 64-byte records; default 524288, which is 32 MiB. On Linux the ring buffer takes as many bytes, rounded up to a power of two |
| `--record FILE` | Also save the trace for `--replay` (see [Recordings](recordings.md)) |
| `--replay FILE` | Replay a saved trace through any output mode |

`--tui` and `--json` exclude each other, as do `--files-only` and `--net-only`, and
`--files-only` and `--interface`. A replay traces nothing, so it refuses what only a live trace
uses: targets, `-n`, `-f`, `--duration`, `--buffer` and `--record`.

## Stopping

Tracing ends on Ctrl-C, when every traced process has exited, or when `--duration` runs out. The
summary follows. A second Ctrl-C exits at once, without a summary. The exit status is 0 after a
normal stop, 1 after an error and 130 after a forced exit.
