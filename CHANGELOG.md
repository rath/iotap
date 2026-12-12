# Changelog

## [0.2.3] - 2026-12-12

iotap now releases the kernel tracer as soon as tracing stops, even while the terminal UI
stays open. This release also fixes missed children on macOS, incorrect socket endpoints,
and delays when resolving host names in large summaries.

### Tracing and shutdown

- Release macOS kdebug and Linux eBPF links when the reader finishes, including on a read
  error. You can start another trace while reviewing the previous one in the terminal UI.
- Stop cleanly on CPU time and file size limit signals. Report reader and recording errors
  even when a downstream command closes the output pipe early.
- Reject an empty target list and attempts to trace iotap's own PID.
- With `--children` on macOS, wait for children discovered as the last parent exits.
  Avoid tracing a child twice if a name or ancestry check already found it, and cancel
  pending exec retries when a process exits.
- Apply pending exit notices before reusing a PID. Keep the original network namespace
  with queued events so a later process or exec cannot change their interface attribution.

### Files, sockets and recordings

- Discard stale descriptors and working directories when a fresh snapshot fails after
  an exec or a gap in the trace.
- Keep the peer address learned from a connect when a later lookup is incomplete.
  Reconnecting a datagram socket no longer assigns earlier I/O to the new peer.
- Preserve IPv6 scope IDs in Linux connect records and macOS network measurements.
  On Linux, show the peer of a connected Unix-domain socket even when the client has
  its own bound path.
- Warn when a recording ends before the stop marker, even at a complete frame boundary.
  Replay still recovers complete frames. Reject batches that conflict with the recorded
  operating system and oversized Linux path or socket address fields.

### Network statistics and terminal output

- Account for late traffic intervals in per-second interface totals and preserve the
  first and last activity times. Idle polls clear only the corresponding connection's
  rate and no longer inflate connection counts.
- Show connection counts and the number of rows omitted by `--top` in the macOS Traffic
  summary. Skip sorting by syscall count in the Traffic view.
- Limit reverse DNS queries to visible rows and fields. Large summaries respect the lookup
  deadline without scanning every address again for each reply.
- Replace control characters in paths, process names, interface names and status messages
  in the terminal UI so the rest of the text stays visible.

### Documentation, website and tests

- Include the manual with each release archive. The shorter README links to installation,
  options, output formats, the terminal UI, network accounting, recordings and live checks.
- Explain macOS traffic measurements and the `v` key in all four website languages.
  Keep tabs and trace targets visible on narrow screens, improve Chinese and Japanese
  line breaks, use Atkinson Hyperlegible Next for Latin text and compress the web fonts.
- Confirm a website copy only after it succeeds. If the browser blocks clipboard access,
  select the command for manual copying. Repeated clicks reset the confirmation timer.
- Isolate live test files, protect clipboard contents, check eBPF removal after a verified
  kill and test concurrent lookups with a host the local resolver can name.
- Add regression tests for tracing, replay, accounting and display. Cover numeric user IDs
  without an account and environments with a custom home directory.

### Upgrade

```sh
brew update
brew upgrade iotap
brew test rath/tap/iotap
"$(brew --prefix iotap)/bin/iotap" --version
```

The recording format is unchanged. Versions 1, 2 and 3 remain readable on the operating
system where they were recorded.

## [0.2.2] - 2026-10-29

Harden recordings and terminal output, bound runtime queues, and fix macOS shutdown races.

- Create recordings with owner-only permissions (0600), refuse existing files and symbolic
  links, and assign recordings made under sudo to the invoking user for unprivileged replay.
- Avoid allocating a recording frame's declared length before reading its contents. Skip
  unknown frames without retaining them, and reject duplicate headers and invalid timebases.
- Sanitize control characters in terminal messages and network metadata. JSON output preserves
  the original values with JSON escaping.
- Bound the reader's output queue and failed descriptor lookup cache. Slow output applies
  backpressure instead of accumulating an unlimited queue; kernel record loss is still reported.
- Serialize macOS kernel access with release, and let emergency cleanup finish before normal
  shutdown can print a summary or replace the intended exit status.
- Speed up process-name polling and large-table scrolling by sorting only the requested page.
- Discard a cached working directory when a successful directory change has an unknown target,
  so later relative paths are not attributed to the previous directory.
- Preserve byte counts and timestamps in throughput history, and include network observations
  when calculating replay time and summary duration.

### Upgrade

```sh
brew update
brew upgrade iotap
iotap --version
```

`--record FILE` now requires a new destination. Choose a new filename for each recording.

## [0.2.1] - 2026-10-09

Show short-lived connections in the macOS Traffic view again once the Mac has slept.

- Fix macOS Traffic measurements after the Mac had slept. NetworkStatistics gives connection
  start times in `mach_continuous_time`, which runs on during sleep, where iotap read them as
  trace time: every new connection then seemed to start in the future, lost its first interval,
  and a connection shorter than one sampling interval, such as an HTTP range request for a
  piece of audio, was missing from Traffic altogether. Start times are now converted to trace
  time.

### Upgrade

```sh
brew update
brew upgrade iotap
iotap --version
```

## [0.2.0] - 2026-10-02

Measure macOS network traffic even when an application uses Skywalk instead of
ordinary socket read/write syscalls. Radio streaming through AVPlayer, including
vtamp, now appears in the Network tab.

- Add OS-measured TCP/UDP byte counts, interval-average rates, endpoints and
  interfaces on macOS, collected separately from syscall accounting.
- Start the macOS Network tab in **Traffic** view. Press `v` to switch to
  **Syscalls** for call counts, errors, latency and Unix-domain socket I/O.
- Add `network_sample` and `network_status` JSON Lines records and an optional
  `network_traffic` summary. Existing event and syscall summary fields keep their
  meanings; do not add the two accounts together.
- Save network counter observations in version 3 recordings for deterministic
  replay. Versions 1 and 2 remain readable; older iotap versions cannot read
  version 3 recordings.
- Report unavailable or incomplete macOS statistics and keep syscall tracing
  running. Linux retains its syscall-based network accounting.
- Fix crowded TUI hints clipping the host-name status message.

### Upgrade

```sh
brew update
brew upgrade iotap
iotap --version
sudo iotap -q --tui vtamp
```

NetworkStatistics is a private macOS interface; its availability can vary with
the OS version. iotap records metadata only, never transferred data.

## [0.1.0] - 2026-10-02

First release of iotap: trace the file and network I/O of selected processes on
macOS and Linux, with the path or socket endpoint, byte counts, and latency of
each read and write. iotap records metadata only, never the transferred data.

- Select processes by PID or name, and follow their descendants with `--children`.
- Watch an event stream and per-target summary, JSON Lines, or an interactive
  terminal UI with file and network details.
- Filter file or network traffic and network interfaces, and optionally resolve
  remote host names.
- Record traces and replay them deterministically without root.
- Trace through macOS kdebug or an embedded Linux eBPF program; kernel tracing
  needs root and leaves no daemon behind.

### Install

```sh
brew install rath/tap/iotap
iotap --version
sudo iotap --tui 1234
```

Replace `1234` with the PID of a running process. Homebrew installs a prebuilt
binary; Rust is not required. The tap supports Apple Silicon Macs and Linux on
ARM64 or x86-64. Intel Mac users can build from source.

The release also includes `iotap-<target>.tar.gz` archives and `SHA256SUMS`.
Unpack the archive for your platform and put `iotap` on your `PATH`. Linux
binaries require glibc 2.28 or newer, libelf, and zlib (Debian/Ubuntu:
`sudo apt install libelf1 zlib1g`; RHEL/Fedora: `sudo dnf install elfutils-libelf zlib`).
Homebrew manages its own runtime dependencies and has its own OS requirements.

### Requirements and limitations

- Linux tracing needs kernel 5.8 or newer with BPF and syscall tracepoints.
- Only one tracer can own macOS kdebug at a time; stop `fs_usage` or another
  kdebug tracer before starting iotap.
- Memory-mapped I/O and kernel-initiated I/O are not captured. Linux `io_uring`
  and libaio are not captured either.
- See the README for build instructions, all options, and detailed limitations.
