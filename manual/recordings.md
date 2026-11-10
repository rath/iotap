# Recordings

```
sudo iotap --record t.iotaprec 1234
iotap --replay t.iotaprec              # the same output again, without root
iotap --replay t.iotaprec --tui        # or in any other output mode
```

`--record FILE` saves the raw kernel records together with every answer libproc or `/proc` gave and
when it gave it, and each list of the host's network interfaces, and `--replay FILE` feeds them
through the same processing, so a replay reproduces the output of the live run in any output mode,
except that the text and terminal output write times of day in the local time zone of the machine
that shows them, where JSON Lines give times as nanoseconds since the epoch. A recording holds paths
and addresses but no transferred data. It replays on the operating system it was made on, since its
calls use that system's numbers for errors, address families and flags. iotap writes the file out
each time it has read the trace up to a new point, so the recording of a run that was killed replays
up to about there, and says that it ends abruptly.

The destination must not exist: iotap refuses existing files and symbolic links. Recordings are
created with owner-only read/write permissions (0600) and, under sudo, belong to the invoking user
so they can replay them without root.

Version 3 recordings also save macOS network counter observations, their timestamps and status.
Their differences are calculated again during replay, without consulting the live system.
Version 1 and 2 recordings remain readable and have no OS traffic measurements.

A recording grows by about 64 bytes per kernel record on macOS, and by 96 bytes plus the path or
address it took per call on Linux.
