# How it works

iotap reads the kernel's own record of the system calls the traced processes make, and turns it
into events in five steps. [Why iotap needs root](root.md) says what that record is and what
iotap leaves alone.

1. On macOS, iotap configures kdebug to record BSD syscalls, file-system path lookups and process
   exits, and only for the traced processes. On Linux, it loads its eBPF program onto the
   kernel's syscall entry and exit tracepoints and, from Linux 6.16, its process exit tracepoint.
   The program pairs the entry and return of each call of a traced process in the kernel, and
   writes one record per call to a ring buffer, with the path, socket address or pair of new
   descriptors the call took, read from the process's memory as the call returns. With `-f`,
   the Linux program also watches the kernel's task creation tracepoint, which fires in the
   parent before a child can run, and traces each child of a traced process from there.
   On macOS kdebug does not pass tracing on to a child, but it records the creation of every
   thread, whatever process it belongs to, and each exec; from these records iotap finds the
   processes that traced ones start, and flags each for tracing as soon as it reads the record.
2. While output keeps up, a reader thread drains the kernel buffer at least every 10 ms, so that
   descriptors can be looked up while they are still open. On Linux the program wakes it sooner
   once a quarter of the ring buffer is full; until then records wait, so that a busy process is
   read in batches. Every 250 ms it also checks the processes for exits, exec and new processes
   with a traced name; with `-f`, its first check also takes in any descendant started while
   tracing began. On Linux, calls that return on different processors reach the ring buffer
   slightly out of order, so the reader holds each record until 5 ms after its call returned
   and passes the records on in the order the calls returned.
3. The main thread pairs the entry and return record of each syscall on macOS, reassembles paths
   from the lookup records, and tracks what each descriptor refers to. When a process is attached,
   its open descriptors come from libproc on macOS and from `/proc` on Linux; after that, the
   traced open, socket, connect, accept, dup, fcntl and close calls keep the table current.
4. libproc and `/proc` describe a descriptor as it is when asked, a few milliseconds after the
   traced call. In between, the process may have closed it and received the same number for
   another one. So an event whose target comes from such an answer is held back until the trace
   has been read past the moment of the answer. If the trace shows the descriptor closed before
   then, the answer described whatever held the number at that moment. It still stands when that
   was the same file, which on macOS the kernel's lookups tell by the file's vnode; otherwise the
   event gets what the trace alone knows. An event waits about 10 ms for this, at most about
   100 ms, and longer only while iotap lags behind the kernel.
5. Processing after the reader depends only on the records, on the answers of libproc or
   `/proc` and on the lists of the host's network interfaces, never on the clock, which is why
   [recordings](recordings.md) replay exactly. Only the live terminal UI reads the clock, for
   its elapsed time and its current second, and host names, when asked for, are what the
   resolver answers at the time. Times of day in text and terminal output are in the time zone
   of the machine that shows them.
