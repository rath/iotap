# iotap manual

The [front page](../README.md) says what iotap is for and how to start. These pages hold the
details.

## Using iotap

| Page | What it covers |
|---|---|
| [Installing](install.md) | Homebrew, release archives, building from source, and what each needs |
| [Usage](usage.md) | Targets, following child processes, every option, how tracing stops |
| [Output](output.md) | The event stream, the summary, and the JSON Lines objects and their fields |
| [Terminal UI](tui.md) | The tabs, the keys, the details panel, and copying |
| [Network](network.md) | Host names, which network interface a call went over, and the traffic macOS measures |
| [Recordings](recordings.md) | Saving a trace and replaying it later, without root |

## Understanding iotap

| Page | What it covers |
|---|---|
| [Why iotap needs root](root.md) | What the kernel gives only to root, and what iotap does and does not do with it |
| [How it works](how-it-works.md) | From kernel records to events, on macOS and on Linux |
| [Limitations](limitations.md) | What iotap does not see, and where it can be late or wrong |

## Working on iotap

| Page | What it covers |
|---|---|
| [Checking against a live kernel](live-checks.md) | The root-only checks to run after changing what faces the kernel |
| [AGENTS.md](https://github.com/rath/iotap/blob/main/AGENTS.md) | The module map, the rules, and the commands every change must pass |
| [Changelog](../CHANGELOG.md) | What each release changed |
