# Installing iotap

iotap runs on macOS, and on Linux 5.8 or later on 64-bit Arm or x86-64 with BPF and syscall
tracepoints, as distribution kernels have them. Tracing needs root, so run iotap with `sudo`
(see [Why iotap needs root](root.md)); replaying a recording does not.

## Homebrew

Install a prebuilt binary with [Homebrew](https://brew.sh):

```sh
brew install rath/tap/iotap
iotap --version
```

The [Homebrew tap](https://github.com/rath/homebrew-tap) supports Apple Silicon Macs and Linux on
ARM64 or x86-64. Rust is not needed. Homebrew manages runtime dependencies; its own
operating-system requirements also apply.

To update, and to check the installed binary:

```sh
brew update
brew upgrade iotap
brew test rath/tap/iotap
```

## Release archives

You can also download an archive for your platform from
[GitHub Releases](https://github.com/rath/iotap/releases/latest), verify it against `SHA256SUMS`,
unpack it, and put the `iotap` executable on your `PATH`.

Linux release binaries require glibc 2.28 or newer, libelf, and zlib. On Debian and Ubuntu,
install the runtime libraries with `sudo apt install libelf1 zlib1g`; on RHEL and Fedora, use
`sudo dnf install elfutils-libelf zlib`.

## Building from source

Source builds support macOS, Intel Macs included, and Linux on 64-bit Arm or x86-64. First
install the build tools in [Requirements](#requirements), then run:

```sh
git clone https://github.com/rath/iotap.git
cd iotap
cargo build --release --locked
sudo ./target/release/iotap 1234
```

### Requirements

To build you need Rust 1.98.1, which `rust-toolchain.toml` selects, and

- on macOS, the Xcode Command Line Tools, for the small C file that reads descriptor details
  from libproc;
- on Linux, clang for the eBPF program, and what the libbpf bundled with libbpf-rs needs to
  build: make, pkg-config, a C compiler, and the libelf and zlib development files. On Debian
  and Ubuntu that is `sudo apt install build-essential clang pkg-config libelf-dev zlib1g-dev`.
  The binary links libelf and zlib.
