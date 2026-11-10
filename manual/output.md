# Output

iotap prints an event stream and then a summary, as text or, with `--json`, as
[JSON Lines](#json-lines). The [terminal UI](tui.md) shows the same trace as live tables.

Here is iotap following one `curl` download:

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
then exited. The summary at the end is the same story per file and per endpoint, and the
network traffic went over en0, the interface that holds 192.168.1.20.

## Event stream

One line per call. OP is the operation with `_nocancel` and guarded variants folded into their
base call. RESULT is the byte count, a message count, the errno name of a failed call, or `?` when
the trace does not carry the size. REQUESTED and LATENCY show `-` when they are unknown, such as
for calls that take several buffers or calls that began before tracing did. TIME is local time.

Notices go to stderr, so stdout stays a clean event stream. They report processes that start,
exit or exec, children that iotap could not trace, and records the kernel dropped because its
buffer was full.

`-q` leaves the event lines out and keeps the notices and the summary.

## Summary

When tracing ends, iotap sums the trace up in tables, each with its largest targets first and at
most `--top` rows, 30 by default:

- **Files**, by path.
- **Network**, by the other end: the connections to one remote address and port share a row,
  which says how many it sums when there are several.
- **Other descriptors**, by kind, such as pipes, when the trace has any.

A row also says when it counts messages, or calls of unknown size (see
[Limitations](limitations.md)).

**Totals** follow, for each kind of I/O, with the network I/O over each
[network interface](network.md#network-interfaces) under the network line. After them the
summary says what the trace is missing, if anything: records the kernel dropped, calls that
began before tracing did, children that iotap could not trace, and calls that `--interface`
left out.

On macOS a live trace also measures traffic through the system's network statistics. The summary
then prints that above the table of socket calls, as `Network traffic (macOS statistics)`, and
titles the socket calls `Network syscalls`; the two are separate accounts of the same
communication (see [Traffic measured by macOS](network.md#traffic-measured-by-macos)).

With `--resolve`, the network rows show host names in place of remote addresses (see
[Host names](network.md#host-names)).

## JSON Lines

With `--json`, every line is one object with a `type` field. Times are nanoseconds since the Unix
epoch.

| `type` | Fields |
|---|---|
| `start` | `time_ns`, `processes` |
| `event` | `time_ns`, `pid`, `tid`, `op`, `dir`, `syscall`, `fd`, `requested`, `bytes`, `messages`, `errno`, `error`, `latency_ns`, `target`, `interface`, `resolved` |
| `network_sample` | macOS: `time_ns`, `interval_start_ns`, `source`, `process_id`, `pid`, `target`, `interface`, `received_bytes`, `sent_bytes` |
| `network_status` | macOS: `time_ns`, `state` (`active`, `partial`, `unavailable`), `reason` |
| `lost_events` | `time_ns` |
| `attached` | `pid`, `name`, `parent` |
| `untraced` | `pid`, `parent`, `reason` |
| `exec` | `pid`, `path` |
| `exited` | `pid`, `name` |
| `summary` | `duration_ns`, `processes`, `totals`, `interfaces`, `lost_events`, `unfinished_calls`, `calls_started_before_trace`, `untraced_children`, `unknown_interface_calls`, `files`, `network`, `other`, optional `network_traffic` |

This is one `event`:

```
{"type":"event","time_ns":1790259200104708333,"pid":4242,"tid":2,"op":"recvfrom","dir":"read","syscall":"recvfrom","fd":5,"requested":16384,"bytes":null,"messages":null,"errno":35,"error":"EAGAIN","latency_ns":41666,"target":{"kind":"socket","proto":"tcp","local":"192.168.1.20:61000","remote":"93.184.216.34:443"},"interface":"en0","resolved":"traced"}
```

### Targets and interfaces

A `target` is `{"kind":"file","path":…}`, `{"kind":"socket","proto":…,"local":…,"remote":…}`
with a `path` for Unix-domain sockets, `{"kind":"other","fd_type":…}` or `{"kind":"unknown"}`.
A file `path` that starts with `…` is only the end of a longer path (see
[Limitations](limitations.md)). An `errno` is the traced system's own number, which `error` names.

An event's `interface` is the name of the network interface its I/O went over, `"?"` when iotap
cannot tell it, or null for I/O that goes over none, such as a file's or a Unix-domain
socket's (see [Network interfaces](network.md#network-interfaces)). The summary's `interfaces`
sums the network I/O over each, in the same terms, and `unknown_interface_calls` counts the calls
that `--interface` left out for going over an interface iotap cannot tell.

`resolved` says how iotap learned the target:

- **`traced`** means iotap saw the call that created the descriptor.
- **`snapshot`** means the descriptor was already open when tracing of the process began.
- **`lazy`** means iotap looked the descriptor up when it was first used.
- **`none`** means the descriptor is unknown. Its target is `unknown`, or a bare `socket` when
  the call works only on sockets.

### Processes

The `parent` of an `attached` process is the traced process that started it, or null when iotap
does not know it, as for a process attached by its name. An `untraced` object tells of a child
that `-f` could not trace: its `reason` is `ended` when the child ended before iotap could trace
it, and `full` when iotap was tracing as many processes as it can. The summary's
`untraced_children` counts them by reason.

### Network traffic, on macOS

`event`, `totals`, `network` and `interfaces` retain their syscall meanings. Never add their
bytes to `network_traffic`: they can describe the same communication. A `network_sample`
contains the increase in OS counters over its interval, not one syscall. Its target is an
endpoint (`proto`, optional `local` and `remote`); `source` identifies the observed connection
and `process_id` distinguishes different processes that reused the same PID. `network_traffic`
contains `source`, `status`, `received_bytes`, `sent_bytes`, per-interface `interfaces` and
per-endpoint `targets`. Check its status before interpreting totals; unavailable statistics
do not mean that the application used no network. `-q` suppresses samples but keeps status.
[Traffic measured by macOS](network.md#traffic-measured-by-macos) says how the samples are taken.
