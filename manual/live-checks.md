# Checking against a live kernel

The automated tests need no root. They cover everything after the kernel with synthetic record
streams laid out the way XNU and iotap's eBPF program write them, but they cannot exercise the
kernel interface itself. After changing `src/sys/`, `src/reader.rs`, a syscall table, `csrc/` or
`bpf/`, run the checks for each system the change affects.

`scripts/live/run.py` runs them and judges every expectation, printing PASS or FAIL; given check
numbers, it runs only those. Build with `cargo build --release`, then start it in a terminal
where `sudo -v` has been answered: each root step uses `sudo -n`, and the run ends with
`sudo -k`. On macOS, `open -a Terminal scripts/live/macos.command` asks sudo and runs it in a
window of its own, where sudo can use Touch ID. Its outputs go to `target/live/`. The terminal UI
checks need Python's pyte package, the host-name checks a connection to the Internet, and the
interface checks a route to 192.0.2.1, such as a default route.

The scripts under `scripts/live/` go by the numbers the checks have here, so keep the two in
step.

## macOS

1. **Writes to a file.** Run `yes > /dev/null &` and then `sudo ./target/release/iotap $!`. Expect
   a stream of `write` lines to `/dev/null`, and after Ctrl-C a summary with one file row.
2. **Byte counts.** Run `dd if=/dev/zero of=/dev/null bs=1m &` and trace its pid. Every `read` of
   `/dev/zero` and every `write` to `/dev/null` should move 1048576 bytes.
3. **Network.** Start a slow download, such as `curl -o /dev/null --limit-rate 100k <URL>`, and run
   `sudo ./target/release/iotap curl`. Expect `tcp … -> <server>:443` rows, and a summary when
   curl exits.
4. **Dropped records.** The kernel buffer holds at least 8192 records per CPU, whatever `--buffer`
   asks for, so make iotap fall behind instead. While it traces the `yes` process and one waiting
   to write, stop it with `sudo kill -STOP <iotap pid>` and continue it two seconds later with
   `sudo kill -CONT`. Then kill `yes` and let the other process write a known number of times.
   Expect the dropped-records notice, and tracing to go on and count every one of those writes.
5. **Single owner.** While `sudo fs_usage` runs, iotap must fail with the "another tool … is using
   the kernel trace facility" error.
6. **Release.** After iotap exits by Ctrl-C, by `--duration` or because the target exited,
   `sudo fs_usage -t 1` must start normally.
7. **Replay.** Trace with `--json --record t.iotaprec`, then run
   `iotap --json --replay t.iotaprec`. The replayed output must be identical to the live output.
8. **Terminal UI.** Run `sudo ./target/release/iotap --tui $!` against the `yes` process. Try every
   key, then quit; the terminal must be restored and the summary printed.
9. **Names.** While iotap traces a name, start a process that takes it by exec a second after it
   starts, such as `sh -c 'sleep 1; exec ./mycat'` for a `cat` you built that waits for its input.
   A copy of `/bin/cat` will not do: macOS kills copies of its own programs as they start. Expect
   the "now tracing" notice for it. Then run `yes` through a link to `/usr/bin/yes` and trace the
   link's name; while that runs, start a second `yes` through the link, and a process that takes
   the name in `argv[0]` a second after it starts, as `perl -e 'sleep 1; $0 = "<name>"; …'` does.
   Expect `yes` as the first process's name, and the "now tracing" notice for the other two.
10. **Host names.** Repeat check 3 with `--resolve`, then with `--tui --resolve`. Expect the
    server's host name in place of its address in the summary and in the Network and Events tabs,
    the address and the name in the details panel, and `n` switching between names and
    addresses.
11. **Calls and targets.** Trace a program that opens files through links, along long paths and
    relative to other directories, and one that makes known calls on files, a pipe and TCP, UDP
    and Unix-domain sockets, such as `lab` and `workload` in `scripts/live/programs.py`. Expect
    every file under the path the kernel gives its descriptor (`F_GETPATH`), every call with its
    size, and no socket with a wrong end. A socket closed at once may lack its ends, as
    [Limitations](limitations.md) says.
12. **Children.** Trace with `-f` a process that has a child running, and that then starts a child
    that starts one of its own, a child that runs another program by exec, and twenty children
    that each write a little and end at once, such as `family` in `scripts/live/programs.py`.
    Expect the running child among the processes traced from the start, a "now tracing" notice
    naming its parent for each later child, and every write of the children that wait half a
    second before writing. Each child that ended at once must be traced or reported to have
    ended before iotap could trace it, and the summary must count the latter. Traced with `-f`,
    a process that iotap runs under, such as the shell that started it, must take in neither
    iotap nor its sudo, but must take in a process it starts meanwhile.
13. **Network interfaces.** Trace, with `--json` and `--record`, a program that receives on a UDP
    socket connected to an address the default route leads to, sends to 127.0.0.1, to `::1` and
    to the host's own address, sends over a socketpair and from a socket bound to every address,
    each with a size of its own, such as `interfaces` in `scripts/live/programs.py`. Expect the
    `interface` of the first to be the one `route -n get` names, the loopback interface for the
    next three, null for the socketpair and `?` for the last, the summary's `interfaces` to add
    up to its network totals, and the replay to match the live output. With `-i` and that
    interface, expect only its I/O and a count of the calls left out; with `-q -i lo0`, a
    Totals line for `lo0` and no Files table; with a name no interface has, a warning and the
    trace. In the terminal UI, `i` must show a row for each interface, its columns in line with
    the throughput's, and the details of the connected socket its interface.
14. **Network statistics.** Trace a Foundation HTTP client with `--json --record`. Expect
    `network_sample` records with its PID and endpoint, a separate `network_traffic` summary
    whose totals equal those samples, and a byte-identical replay. Compare received bytes
    with `nettop` while the connection is still open. The client reports whether macOS chose
    a Skywalk channel. In the TUI, `v` must switch between Traffic and Syscalls without changing
    either account.

## Linux

Run these on each processor the change affects. `bpftool prog show` lists the eBPF programs
loaded; iotap's are named `sys_enter`, `sys_exit`, from Linux 6.16 `process_exit`, and with `-f`
`task_newtask`.

1. **Root.** Without sudo, iotap must fail with "tracing with eBPF requires root".
2. **Writes to a file.** Run
   `sh -c 'sleep 1; exec dd if=/dev/zero of=/tmp/x bs=1M count=10 status=none' &` and trace `$!`
   at once. Expect ten `write` lines of 1048576 bytes to `/tmp/x`, and a summary when dd exits.
   dd is gone too soon for an exec notice; trace `sh -c 'sleep 1; exec sleep 1'` for one.
3. **Network.** Serve a file with `python3 -m http.server 8000 --bind 127.0.0.1` and trace a
   `curl -o /dev/null` of it. Expect `tcp 127.0.0.1:… -> 127.0.0.1:8000` rows whose received
   bytes add up to more than the file's size.
4. **Sockets and pipes.** Trace a program that talks over a Unix-domain socket with a path, one in
   the abstract namespace, a pipe and a UDP socket on `::1`, then keeps them open for a second.
   Expect `unix` rows with the path and with `@name`, a `udp [::1]:…` row, and a `pipe` row among
   the other descriptors.
5. **Dropped records.** Trace `yes > /dev/null &` and a process waiting to write with
   `--buffer 1024`, stop iotap with `kill -STOP` and continue it two seconds later. Then kill
   `yes` and let the other process write a known number of times. Expect the dropped-records
   notice, and tracing to go on and count every one of those writes: `yes` can make calls twice
   as fast in one run as in another, so its own count cannot show what iotap missed. Signal iotap
   from a root shell: where sudo runs commands in a pty, as Ubuntu's does, a stopped command
   makes sudo stop its own process group, the script that started it included.
6. **Release.** After iotap exits in any way, even by `sudo kill -KILL` while tracing with `-f`,
   `sudo bpftool prog show` must no longer list its programs.
7. **Several at once.** Two iotap runs tracing the same process must both report all its calls.
8. **A flood.** Record `yes > /dev/null` for three seconds and replay it with `--json`. No event
   may lack its latency but for calls truly under way when tracing began, and the summary must
   count none that were dropped.
9. **Names.** Trace a name, then start a new process with that name and one that takes it by exec,
   each blocked in a read for a second. Expect the "now tracing" notice for both, and their calls.
   Repeat with a name that only `argv[0]` holds, as `bash -c 'exec -a <name> cat'` gives, and
   with a process that takes the name in `argv[0]` a second after it starts, as
   `perl -e 'sleep 1; $0 = "<name>"; …'` does.
10. **Short-lived connections.** Trace a program that connects UDP sockets to a local server and
    closes each at once. Expect `udp -> 127.0.0.1:…` rows, not `udp ?`.
11. **Calls under way.** Trace a process whose read began before iotap started and ends while it
    runs, and one whose read begins while iotap runs and has not ended when it stops. The summary
    must note one call that began before tracing, and with `--json` count one unfinished call.
12. **Replay**, **terminal UI** and **host names**, as on macOS, the last with a download from a
    public server.
13. **Children**, as on macOS, except that every child is traced from its start: each of the
    children that end at once must be traced, with the write it makes.
14. **Network interfaces**, as on macOS, with the interface `ip route get` names and `lo`.

When scripting these checks, signal iotap itself, or send the signal from another process group.
sudo does not pass on a signal that comes from its own process group, which is where `kill -INT $!`
in the script that started `sudo iotap &` sends it from.
