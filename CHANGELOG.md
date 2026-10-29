# Changelog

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
