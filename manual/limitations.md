# Limitations

iotap sees the read and write system calls of the processes it traces, and learns the rest by
asking the system about them a moment later. These are the places where that falls short.

- **One owner, on macOS.** Only one program can use kdebug at a time. iotap cannot run alongside
  fs_usage, ktrace, Instruments or tailspin. On Linux several iotap runs, and other eBPF tools,
  can trace at once.
- **Syscall coverage.** Memory-mapped file I/O and I/O the kernel does on a process's behalf,
  such as page-cache writeback, never appear. On Linux neither does I/O submitted through
  io_uring or libaio (`io_submit`), nor data that `splice`, `tee`, `vmsplice` or
  `copy_file_range` move.
- **Unknown sizes.** On macOS, `sendfile` returns its byte count through a pointer the trace does
  not carry, and `sendmsg_x` and `recvmsg_x` return message counts, so iotap counts those calls
  without bytes. On Linux, `sendmmsg` and `recvmmsg` return message counts, and `sendfile` counts
  as a write to its output descriptor.
- **Stale lookups.** iotap discards an answer of libproc or `/proc` when the trace shows the
  descriptor closed before the answer was given, unless the number was by then held by a
  descriptor on the same file, which only macOS lets iotap tell. A descriptor closed in a way the
  trace does not show, as by exec for a close-on-exec descriptor, can still leave a lookup naming
  a later descriptor.
- **Children.** Without `-f`, the processes a traced one starts are not traced. With it, on macOS
  a child is traced from when iotap reads the kernel's record of its creation, a few milliseconds
  after it starts: its first calls are missed, and so is a child that ends sooner, which iotap
  reports. On Linux a child is traced from its start. There `-f` needs the kernel's
  `task_newtask` tracepoint laid out as iotap's program reads it; iotap checks, and refuses `-f`
  where it is not.
- **New processes by name.** A name target picks up processes that start with that name, or take
  it by exec, within 250 ms and misses their first calls under it. On macOS, a process that gives
  itself the name in `argv[0]` later, as Node.js programs do through `process.title`, is picked
  up only if it does so within two seconds of starting or of its latest exec. On Linux such
  programs rename the process too, which iotap notices whenever it happens.
- **exec, on macOS.** exec gives a process a new kernel identity without the trace flag. iotap
  flags the process again once it reads the kernel's record of the exec, usually within 10 ms and
  at most 250 ms later, and misses the calls in between. On Linux tracing goes on through exec.
- **Short-lived sockets.** A socket closed before iotap could look it up shows only what the trace
  reveals: its protocol, such as `tcp ?`, the path of a Unix-domain connect, the protocol and
  bound address of the socket it was accepted on, or just `socket`. On Linux the trace also
  carries the address a connect named, so such a socket keeps its remote end, as in
  `udp -> 127.0.0.53:53`. On macOS, descriptors from `socketpair` reach the process through
  memory, so iotap learns them only through libproc.
- **Dropped records.** Under heavy load the kernel buffer can overflow. iotap reports it and the
  totals undercount; a larger `--buffer` helps. The reader queues at most four inputs for the
  output thread. If output stalls, the reader waits for room; this bounds the queue's memory,
  but the kernel can then drop records too.
- **Paths.** The macOS kernel reports a path as it resolved it, after following symbolic links,
  and before macOS 15.4 only its last 184 bytes. On Linux the program reads a path as the process
  passed it. iotap takes the full name from libproc or `/proc` when the new descriptor, or on
  macOS a later one on the same file, still holds its number by the time iotap asks. Otherwise a
  relative path is joined to the working directory or the directory descriptor. On macOS that is
  wrong after a link with a relative target other than `/etc`, `/tmp` and `/var`, and a truncated
  path is shown as `…` followed by its end. A name that is not valid UTF-8 is shown with U+FFFD
  in place of the invalid bytes, so two files whose names differ only in those bytes count as one.
  On Linux, a file made by `open` or `openat` with `O_TMPFILE` has no name for the trace to give,
  so iotap takes it from `/proc`, as `/tmp/#7301`, when it looks the descriptor up; one made by
  `openat2` shows as the directory it was made in.
- **32-bit processes, on Linux.** iotap knows the call numbers of 64-bit processes. A 32-bit
  program numbers its calls differently, so its trace is misread; do not trace one.
- **Exits, on Linux before 6.16.** Only from Linux 6.16 does the kernel tell the program when a
  process's last thread exits. On older kernels iotap learns of an exit from its poll of `/proc`,
  up to 250 ms later.
- **Containers, on Linux.** The program knows processes by their IDs outside any PID namespace,
  so run iotap on the host, where it traces processes in containers by those IDs.
- **Interfaces.** iotap names the interface that holds a socket's local address and does not
  look up routes, so for a bridge or a bond it names the bridge or the bond, never a member
  port, and it misses where policy routing sends traffic out another interface. Sockets that
  send from every address, and sockets whose ends iotap never learned, count as `?`. On Linux, a
  process in another network namespace than iotap's, as in a container, has other interfaces
  than the ones iotap lists, so its traffic counts as `?` too; run iotap in that namespace to
  tell them apart. A recording made before iotap listed interfaces knows none.
- **Host names.** A reverse lookup finds the name the owner of an address gave it, often one of a
  hosting or CDN provider rather than the name the program looked up, and often none. iotap
  cannot learn the name the program looked up, since it never reads the data programs send or
  receive. Each lookup is a query to the configured DNS servers, and while iotap traces the
  resolver itself, `mDNSResponder` on macOS or `systemd-resolved` on Linux, its own lookups show
  in the trace.
