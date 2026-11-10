# Network

Every output names the socket a call went over by its addresses. This page covers what iotap adds
to them: [host names](#host-names) for remote addresses, the
[network interface](#network-interfaces) each call's data went over, and on macOS the
[traffic the system itself measured](#traffic-measured-by-macos).

## Host names

With `--resolve`, or `n` in the terminal UI, remote addresses show as host names:
`tcp www.example.com:443` in place of `tcp 93.184.216.34:443`. iotap asks the system's resolver
through `getnameinfo`, so the name comes from the hosts file, a reverse DNS lookup or multicast
DNS, as the system is set up to look. An answer can take half a minute, so up to 16 threads of
iotap's own wait for them, and an address shows as itself until its name arrives.

Only the addresses shown are looked up, each once: the rows on screen in the terminal UI, and
the rows of the summary, for which iotap waits at most two seconds. Event lines, JSON and
recordings keep the addresses, and replaying with `--resolve` looks the names up again.

## Network interfaces

The kernel's records do not say which network interface a call's data went over, so iotap tells
it from the socket's addresses and the host's interfaces, which it lists with `getifaddrs` as
tracing starts and again when a socket's local address is new to it, at most once a second of
the trace:

- Traffic to a loopback address or to one of the host's own addresses goes over the loopback
  interface, `lo` on Linux and `lo0` on macOS, whichever address it comes from: the kernel
  routes it there.
- Other traffic goes over the interface that holds the socket's local address. A link-local
  IPv6 address goes by the interface it is scoped to.
- A socket without a local address of its own, such as an unconnected UDP socket bound to every
  address, sends each datagram wherever the route to its destination leads, which iotap does
  not see. Its I/O, and that of a socket whose ends iotap never learned, goes over an interface
  iotap cannot tell, shown as `?`.
- Unix-domain, netlink and routing sockets, files and other descriptors go over no interface,
  shown as `none` where interfaces are listed.

`-i NAME` reports only the network I/O over the interface named `NAME`, exactly as
`ip link` or `ifconfig` names it, case included; repeat it for several. File and other I/O is
left out, and so is I/O over an interface iotap cannot tell, which the summary counts. iotap
warns when no interface has the name, but goes on, since the interface may come up later, as a
VPN's does. The text summary lists the network totals of each interface under the network line:

```
  network  received 14.1 MiB (3642 calls), sent 1.8 KiB (12 calls)
    wlan0  received 14.1 MiB (3601 calls), sent 517 B (1 call)
    lo     received 2.0 KiB (21 calls), sent 1.1 KiB (9 calls)
    ?      received 0 B (0 calls), sent 40 B (1 call)
    none   received 1.2 KiB (20 calls), sent 120 B (1 call)
```

In the terminal UI, `i` shows the same below the throughput, with the last complete second
beside the totals. The table's rows are the busiest interfaces first, then `?` and `none`; when
the screen is short, the last row sums the interfaces that did not fit.

```
                FILE READ  FILE WRITTEN  NET RECEIVED      NET SENT
 per second           0 B       1.2 MiB       1.2 MiB           0 B
 total                0 B      14.1 MiB      14.1 MiB       1.8 KiB
 INTERFACE     RECEIVED/S        SENT/S      RECEIVED          SENT
 wlan0            1.2 MiB           0 B      14.1 MiB         517 B
 lo                   0 B           0 B       2.0 KiB       1.1 KiB
 ?                    0 B           0 B           0 B          40 B
 none                 0 B           0 B       1.2 KiB         120 B
```

## Traffic measured by macOS

On macOS iotap also measures TCP/UDP traffic through the system's network statistics, including
Skywalk traffic that does not make ordinary socket read/write calls. These measurements are kept
separate from syscall byte counts: the two can describe the same communication, so never add
them up. The terminal UI shows them as its [Traffic view](tui.md#traffic-and-syscalls-on-macos),
the text summary as a table of their own, and JSON Lines as
[`network_sample` objects](output.md#network-traffic-on-macos).

Traffic is sampled about once a second. Existing connections start at a baseline so their
earlier traffic is excluded. New connections whose start is known to follow attachment include
their first counters. Rates distribute each measured interval over the seconds it covers;
they are estimates within that interval, not packet timestamps. An interface change whose
bytes cannot be attributed unambiguously is shown as `?`. Only processes selected by the usual
target rules are included; activity delegated to an unrelated system service is not reassigned.

NetworkStatistics is a private macOS interface. If it is unavailable, iotap says so and keeps
tracing syscalls. Lost samples, restarted counters or an unresponsive collector mark measurements
as partial, retaining the bytes already observed. The UI does not show partial data as a current
rate. Linux and older recordings keep the syscall-only view.
