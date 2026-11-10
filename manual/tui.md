# Terminal UI

`--tui` shows throughput for the last complete second and in total, then three tabs: files,
network endpoints, and the latest 10,000 events. `i` adds the network throughput of each
interface below the totals. With `-q` the Events tab is left out, and events are not kept for
it. This is the Files tab after replaying a recorded download:

```
 iotap  4242 curl (exited)                                                               0:00:12
                FILE READ  FILE WRITTEN  NET RECEIVED      NET SENT
 per second           0 B       1.2 MiB       1.2 MiB           0 B
 total                0 B      14.1 MiB      14.1 MiB         517 B
 End of the recording. Press q for the summary.
 1 Files (2)   2 Network (1)   3 Events (7,205)                                     sort: bytes
       READ   CALLS    WRITTEN   CALLS FAILED IDLE TARGET
        0 B       0   14.1 MiB    3601      0  <1s /Users/me/big.iso
        0 B       0       20 B       1      0  <1s /dev/ttys004

 4242 (curl) exited    q quit  s sort  p pause  i interfaces  r reset  ↑↓ select  enter details
```

The UI stays open after tracing stops and says why it stopped.

## Keys

| Key | Action |
|---|---|
| `1` `2` `3`, Tab, Left, Right | Switch tabs |
| `s` | Sort by bytes, read, write, calls or most recent |
| `p` or Space | Pause the view; tracing goes on |
| Enter | Show or hide the details of the selected row; with none selected, select the top row and show its details |
| `y` | Copy the selected row's path, or its socket's address |
| `r` | Reset the view: tables, totals and events start again from zero, and the clock shows the time since the reset. The summary still covers the whole trace |
| `n` | Show remote addresses as host names, or as addresses again (see [Host names](network.md#host-names)). The summary printed on quitting does as the UI did |
| `i` | Show the network throughput of each interface below the totals, or hide it again (see [Network interfaces](network.md#network-interfaces)) |
| `v` | On macOS, switch Network between OS-measured Traffic and socket Syscalls |
| Up, Down, Page Up, Page Down, Home, End, or `k` `j` `g` `G` | In the Files and Network tabs, select a row and move the selection; the first key selects the top row, or the last row for End. In the Events tab, scroll; End follows new events again |
| Esc | Back out a step: close the details, then let go of the selection, then quit |
| `q`, Ctrl-C | Quit and print the summary |

## Tables

Nothing is selected at first, and each table shows its top rows as they change. A selected row is
bold, with a mark in the left margin, and the selection stays with its target as the rows
re-sort.

Tables write the home directory of the user who ran sudo as `~`. A path too long for its column
loses directory names from the left, each cut to its first letter as in the fish shell's prompt,
so the file name and the directories nearest it stay whole the longest:
`~/L/A/G/C/Default/Cache/Cache_Data/data_1`. The details panel and `y` use the full path.

## Traffic and Syscalls, on macOS

On macOS, Network starts in **Traffic** view: received and sent bytes, interval-average rates,
connection counts and endpoints. **Syscalls** keeps the existing socket-call table, including
Unix-domain sockets, call counts, errors and latencies. The top network totals and interface
table follow the selected view. Pause and reset apply to both views; resetting does not change
the final summary. The text summary prints Traffic and Syscalls separately.

[Traffic measured by macOS](network.md#traffic-measured-by-macos) says what Traffic counts, and
what the UI shows when the statistics are unavailable or partial. Linux and older recordings
keep the syscall-only view.

## Details panel

The details panel opens below the Files or Network table and shows the selected target:

- its full path or endpoint
- while host names are shown, the name of its remote address, or why there is none
- bytes and calls in each direction, and the failed calls
- mean and longest latency
- when it was first and last used
- the processes that used it
- for a socket, the network interfaces its I/O went over
- for a connection, its local addresses
- its latest events, unless `-q` left out the Events tab

For a file or a Unix-domain socket with a path, the panel also shows what the path is now: kind,
size, time since modification, permissions and owner. It reads this metadata with `lstat` each time
it draws, never the contents, so a replay shows the file on the replaying machine.

## Copying

`y` copies in every way the system has:

- **The terminal's clipboard (OSC 52).** This reaches the machine you sit at, even over SSH, in
  terminals that allow it: iTerm2 (once "Applications in terminal may access clipboard" is on),
  kitty, WezTerm, Ghostty and Alacritty. tmux passes it on with `set-clipboard on`. Terminal.app
  ignores it.
- **The Mac's pasteboard, on macOS.** `pbcopy` runs as the user who ran sudo, so it works in any
  terminal on the Mac that iotap runs on.

On macOS the status line reports what `pbcopy` did. A terminal never says whether it honoured
OSC 52, so on Linux the status line says only that the terminal was asked.
