//! Human-readable event lines and the end-of-session summary.

use std::borrow::Cow;
use std::io::{self, Write};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use unicode_width::UnicodeWidthStr;

use super::{bytes, count, duration, latency, printable};
use crate::hosts::Hosts;
use crate::model::{IoEvent, errno_name};
use crate::session::{Filter, Notice, Sink, Summary, UntracedReason};
use crate::stats::{Counter, SummaryRow};
use crate::sys::time::LocalClock;

/// Longest wait for the host names of the summary's network rows.
const HOST_NAMES_WAIT: Duration = Duration::from_secs(2);
/// Most processes the summary names; it counts the rest.
const SUMMARY_PROCESSES: usize = 10;

/// Writes one line per event; notices go to stderr so stdout stays a clean event stream.
#[derive(Debug)]
pub struct TextSink<W: Write> {
    out: W,
    clock: LocalClock,
    quiet: bool,
    header_written: bool,
}

impl<W: Write> TextSink<W> {
    pub fn new(out: W, quiet: bool) -> Self {
        Self {
            out,
            clock: LocalClock::default(),
            quiet,
            header_written: false,
        }
    }

    pub fn into_inner(self) -> W {
        self.out
    }
}

/// The columns of an event line: time, pid, op, fd, requested, result, latency and target.
pub fn event_fields(event: &IoEvent, clock: &mut LocalClock) -> [String; 8] {
    let fd = event.fd.map_or_else(|| "-".to_owned(), |fd| fd.to_string());
    let requested = event.requested.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let result = if !event.is_ok() {
        errno_name(event.errno).into_owned()
    } else if let Some(n) = event.bytes {
        n.to_string()
    } else if let Some(n) = event.messages {
        count(n, "msg")
    } else {
        "?".to_owned()
    };
    let latency = event.latency_ns.map_or_else(|| "-".to_owned(), latency);
    [
        clock.format(event.time_ns),
        event.pid.to_string(),
        event.op.name().to_owned(),
        fd,
        requested,
        result,
        latency,
        printable(&event.target.to_string()).into_owned(),
    ]
}

/// Formats one event line (without a trailing newline).
pub fn event_line(event: &IoEvent, clock: &mut LocalClock) -> String {
    let [time, pid, op, fd, requested, result, latency, target] = event_fields(event, clock);
    format!("{time}  {pid:>6}  {op:<13} {fd:>5} {requested:>11} {result:>11} {latency:>11}  {target}")
}

/// Header matching [`event_line`].
pub fn header_line() -> String {
    format!(
        "{:<15}  {:>6}  {:<13} {:>5} {:>11} {:>11} {:>11}  TARGET",
        "TIME", "PID", "OP", "FD", "REQUESTED", "RESULT", "LATENCY"
    )
}

/// Describes a notice as a sentence.
pub fn notice_text(notice: &Notice, clock: &mut LocalClock) -> String {
    match notice {
        Notice::LostEvents { time_ns } => format!(
            "{} the kernel dropped trace records because its buffer was full; totals are incomplete (try a larger --buffer)",
            clock.format(*time_ns)
        ),
        Notice::Attached {
            process,
            parent: None,
        } => format!("now tracing {} ({})", process.pid, printable(&process.name)),
        Notice::Attached {
            process,
            parent: Some(parent),
        } => format!(
            "now tracing {} ({}), a child of {parent}",
            process.pid,
            printable(&process.name)
        ),
        Notice::Untraced { pid, parent, reason } => {
            let child = match parent {
                Some(parent) => format!("{pid}, a child of {parent},"),
                None => format!("{pid}, a child process,"),
            };
            match reason {
                UntracedReason::Ended => format!("{child} ended before iotap could trace it"),
                UntracedReason::Full => {
                    format!("{child} is not traced: iotap is tracing as many processes as it can")
                }
            }
        }
        Notice::Exec { pid, path } => format!("{pid} is now running {}", printable(path)),
        Notice::Exited(process) => {
            format!("{} ({}) exited", process.pid, printable(&process.name))
        }
    }
}

impl<W: Write> Sink for TextSink<W> {
    fn network(&mut self, update: &crate::traffic::Update) -> io::Result<()> {
        match update {
            crate::traffic::Update::Sample(sample) if !self.quiet => writeln!(
                self.out,
                "{}  network  {}  received {}  sent {}  {}",
                self.clock.format(sample.time_ns),
                sample.pid,
                bytes(sample.received_bytes),
                bytes(sample.sent_bytes),
                printable(&sample.target.to_string())
            ),
            crate::traffic::Update::Status(status) => {
                if let Some(reason) = &status.reason {
                    self.out.flush()?;
                    let _ = writeln!(io::stderr(), "iotap: {}", printable(reason));
                }
                Ok(())
            }
            crate::traffic::Update::Sample(_) => Ok(()),
        }
    }

    fn event(&mut self, event: &IoEvent) -> io::Result<()> {
        if self.quiet {
            return Ok(());
        }
        if !self.header_written {
            writeln!(self.out, "{}", header_line())?;
            self.header_written = true;
        }
        writeln!(self.out, "{}", event_line(event, &mut self.clock))
    }

    fn notice(&mut self, notice: &Notice) -> io::Result<()> {
        // Keep stdout and stderr in order on a terminal.
        self.out.flush()?;
        let text = notice_text(notice, &mut self.clock);
        let _ = writeln!(io::stderr(), "iotap: {text}");
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Writes the end-of-session summary tables. With `hosts`, the network rows name the hosts of
/// their remote addresses, as far as the resolver answers within `HOST_NAMES_WAIT`.
pub fn write_summary(
    out: &mut dyn Write,
    summary: &Summary,
    top: usize,
    filter: &Filter,
    mut hosts: Option<&mut Hosts>,
) -> io::Result<()> {
    if let Some(hosts) = hosts.as_deref_mut()
        && filter.network
    {
        let mut shown: Vec<IpAddr> = summary
            .network
            .iter()
            .take(top)
            .filter_map(|row| row.key.remote())
            .map(|addr| addr.ip())
            .collect();
        if let Some(traffic) = &summary.network_traffic
            && traffic.status.state != crate::traffic::State::Unavailable
        {
            shown.extend(
                traffic
                    .targets
                    .iter()
                    .take(top)
                    .filter_map(|row| row.key.remote())
                    .map(|addr| addr.ip()),
            );
        }
        hosts.look_up(&shown, Instant::now() + HOST_NAMES_WAIT);
    }
    let mut processes: Vec<String> = summary
        .processes
        .iter()
        .take(SUMMARY_PROCESSES)
        .map(|p| format!("{} ({})", p.pid, printable(&p.name)))
        .collect();
    if summary.processes.len() > SUMMARY_PROCESSES {
        let more = summary.processes.len() - SUMMARY_PROCESSES;
        processes.push(format!("and {more} more"));
    }
    writeln!(out)?;
    writeln!(
        out,
        "iotap summary: {} traced for {}",
        processes.join(", "),
        duration(summary.duration_ns)
    )?;
    if filter.files {
        table(out, "Files", ["READ", "WRITTEN"], &summary.files, top, None)?;
    }
    if filter.network {
        if let Some(traffic) = &summary.network_traffic {
            traffic_table(out, traffic, top, hosts.as_deref_mut())?;
        }
        table(
            out,
            if summary.network_traffic.is_some() {
                "Network syscalls"
            } else {
                "Network"
            },
            ["RECEIVED", "SENT"],
            &summary.network,
            top,
            hosts,
        )?;
    }
    if filter.other && !summary.other.is_empty() {
        table(
            out,
            "Other descriptors",
            ["READ", "WRITTEN"],
            &summary.other,
            top,
            None,
        )?;
    }

    write_totals(out, summary, filter)?;
    write_gaps(out, summary)
}

fn traffic_table(
    out: &mut dyn Write,
    traffic: &crate::traffic::Report,
    top: usize,
    mut hosts: Option<&mut Hosts>,
) -> io::Result<()> {
    writeln!(out, "\nNetwork traffic (macOS statistics)")?;
    if let Some(reason) = &traffic.status.reason {
        writeln!(out, "  {}", printable(reason))?;
    }
    if traffic.status.state != crate::traffic::State::Unavailable {
        writeln!(out, "  {:>10}  {:>10}  TARGET", "RECEIVED", "SENT")?;
        for row in traffic.targets.iter().take(top) {
            let host = match (row.key.remote(), hosts.as_deref_mut()) {
                (Some(addr), Some(hosts)) => hosts.name(addr.ip()),
                _ => None,
            };
            write!(
                out,
                "  {:>10}  {:>10}  {}",
                bytes(row.received_bytes),
                bytes(row.sent_bytes),
                printable(&row.key.named(host).to_string())
            )?;
            if row.connections > 1 {
                write!(out, "  ({})", count(row.connections as u64, "connection"))?;
            }
            writeln!(out)?;
        }
        if traffic.targets.len() > top {
            writeln!(out, "  ... and {} more", traffic.targets.len() - top)?;
        }
        writeln!(
            out,
            "  total received {}, sent {}",
            bytes(traffic.received_bytes),
            bytes(traffic.sent_bytes)
        )?;
        for interface in &traffic.interfaces {
            writeln!(
                out,
                "    {}  received {}, sent {}",
                printable(&interface.interface.to_string()),
                bytes(interface.received_bytes),
                bytes(interface.sent_bytes)
            )?;
        }
    }
    Ok(())
}

/// Writes the totals by kind of I/O, and network I/O by interface.
fn write_totals(out: &mut dyn Write, summary: &Summary, filter: &Filter) -> io::Result<()> {
    let t = &summary.totals;
    writeln!(out)?;
    writeln!(out, "Totals")?;
    let line = |label: &str, read_word: &str, read: Counter, write_word: &str, write: Counter| {
        format!(
            "{label} {read_word} {} ({}), {write_word} {} ({})",
            bytes(read.bytes),
            count(read.calls, "call"),
            bytes(write.bytes),
            count(write.calls, "call")
        )
    };
    if filter.files {
        let files = line("  files   ", "read", t.file_read, "written", t.file_write);
        writeln!(out, "{files}")?;
    }
    if filter.network {
        let network = line(
            if summary.network_traffic.is_some() {
                "  network syscalls "
            } else {
                "  network "
            },
            "received",
            t.net_read,
            "sent",
            t.net_write,
        );
        writeln!(out, "{network}")?;
        let names: Vec<String> = summary
            .interfaces
            .iter()
            .map(|totals| printable(&totals.interface.to_string()).into_owned())
            .collect();
        // Under the network line, with names up to six columns wide in line with its words.
        let width = names.iter().map(|name| name.width()).max().unwrap_or(0).max(6);
        for (name, totals) in names.iter().zip(&summary.interfaces) {
            let read = Counter {
                bytes: totals.read_bytes,
                calls: totals.read_calls,
            };
            let write = Counter {
                bytes: totals.write_bytes,
                calls: totals.write_calls,
            };
            let label = format!("    {name}{}", " ".repeat(width - name.width()));
            writeln!(out, "{}", line(&label, "received", read, "sent", write))?;
        }
    }
    if filter.other && t.other_read.calls + t.other_write.calls > 0 {
        let other = line("  other   ", "read", t.other_read, "written", t.other_write);
        writeln!(out, "{other}")?;
    }
    writeln!(out, "  {}, {} failed", count(t.events, "call"), t.errors)
}

/// Says what the trace is missing, if anything.
fn write_gaps(out: &mut dyn Write, summary: &Summary) -> io::Result<()> {
    if summary.lost_events > 0 {
        writeln!(
            out,
            "Warning: the kernel dropped trace records {}; totals are incomplete. Try a larger --buffer.",
            count(summary.lost_events, "time")
        )?;
    }
    if summary.calls_started_before_trace > 0 {
        writeln!(
            out,
            "Note: {} began before tracing started; their descriptors are unknown.",
            count(summary.calls_started_before_trace, "call")
        )?;
    }
    let untraced = summary.untraced_children;
    if untraced.full > 0 {
        let (children, were) = children(untraced.full);
        writeln!(
            out,
            "Warning: {children} {were} not traced, as iotap was tracing as many processes as it can."
        )?;
    }
    if untraced.ended > 0 {
        let (children, _) = children(untraced.ended);
        let them = if untraced.ended == 1 { "it" } else { "them" };
        writeln!(out, "Note: {children} ended before iotap could trace {them}.")?;
    }
    if summary.unknown_interface_calls > 0 {
        writeln!(
            out,
            "Note: --interface left out {} on sockets whose interface iotap cannot tell.",
            count(summary.unknown_interface_calls, "call")
        )?;
    }
    Ok(())
}

/// `n child processes` and the verb that goes with it.
fn children(n: u64) -> (String, &'static str) {
    if n == 1 {
        ("1 child process".to_owned(), "was")
    } else {
        (format!("{n} child processes"), "were")
    }
}

/// Writes one table of targets; with `hosts`, sockets show the host names found for their
/// remote addresses.
fn table(
    out: &mut dyn Write,
    title: &str,
    words: [&str; 2],
    rows: &[SummaryRow],
    top: usize,
    mut hosts: Option<&mut Hosts>,
) -> io::Result<()> {
    writeln!(out)?;
    if rows.is_empty() {
        return writeln!(out, "{title}: none");
    }
    writeln!(out, "{title} ({})", count(rows.len() as u64, "target"))?;
    writeln!(
        out,
        "  {:>10} {:>8}  {:>10} {:>8}  {:>6}  TARGET",
        words[0], "CALLS", words[1], "CALLS", "FAILED"
    )?;
    for row in rows.iter().take(top) {
        let mut notes = Vec::new();
        if let Some(n) = row.connections.filter(|&n| n > 1) {
            notes.push(count(n as u64, "connection"));
        }
        if row.messages > 0 {
            notes.push(count(row.messages, "message"));
        }
        if row.unsized_calls > 0 {
            notes.push(format!("{} of unknown size", count(row.unsized_calls, "call")));
        }
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!("  ({})", notes.join(", "))
        };
        let target = match (row.key.remote(), hosts.as_deref_mut()) {
            (Some(addr), Some(hosts)) => Cow::Owned(row.key.named(hosts.name(addr.ip())).to_string()),
            _ => Cow::Borrowed(row.target.as_str()),
        };
        let target = printable(&target);
        writeln!(
            out,
            "  {:>10} {:>8}  {:>10} {:>8}  {:>6}  {target}{notes}",
            bytes(row.read_bytes),
            row.read_calls,
            bytes(row.write_bytes),
            row.write_calls,
            row.errors,
        )?;
    }
    if rows.len() > top {
        writeln!(out, "  ... and {} more", rows.len() - top)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::hosts::HostName;
    use crate::model::{Category, Endpoint, Op, Proto, Provenance, Target, Via};
    use crate::session::{Process, UntracedChildren};
    use crate::stats::{InterfaceTotals, Key, Stats};

    /// A summary of reads from three servers: two with names, one without.
    fn summary() -> Summary {
        let mut stats = Stats::default();
        for (remote, bytes) in [
            ("192.0.2.1:443", 3_000),
            ("[2001:db8::1]:8443", 2_000),
            ("198.51.100.7:80", 1_000),
        ] {
            stats.record(&IoEvent {
                time_ns: 1,
                pid: 7,
                tid: 1,
                op: Op::Read,
                syscall: "read",
                fd: Some(5),
                requested: Some(bytes),
                bytes: Some(bytes),
                messages: None,
                errno: 0,
                latency_ns: Some(1_000),
                target: Arc::new(Target::Socket(Endpoint {
                    proto: Proto::Tcp,
                    local: None,
                    remote: Some(remote.parse().unwrap()),
                    path: None,
                })),
                provenance: Provenance::Traced,
                interface: Via::Unknown,
            });
        }
        Summary {
            network_traffic: None,
            duration_ns: 1_000_000_000,
            processes: vec![Process {
                pid: 7,
                name: "curl".into(),
            }],
            totals: *stats.totals(),
            interfaces: stats.interface_totals(),
            lost_events: 0,
            unfinished_calls: 0,
            calls_started_before_trace: 0,
            untraced_children: UntracedChildren::default(),
            unknown_interface_calls: 0,
            files: Vec::new(),
            network: stats.summary_rows(Category::Network),
            other: Vec::new(),
        }
    }

    fn written(summary: &Summary, top: usize, hosts: Option<&mut Hosts>) -> String {
        let mut out = Vec::new();
        write_summary(&mut out, summary, top, &Filter::ALL, hosts).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// A file path, or a socket's path, that the traced program chose: it ends the line it is
    /// on, escapes the terminal's title, and starts another line that looks like an event.
    const HOSTILE: &str = "/tmp/a\x1b]0;pwned\x07\n12:00:00.000000    9999  write 4 1 1 0.001 ms /etc/shadow";

    #[test]
    fn what_a_program_names_cannot_act_on_the_terminal_or_forge_a_line() {
        let mut clock = LocalClock::default();
        let event = IoEvent {
            time_ns: 5,
            pid: 7,
            tid: 1,
            op: Op::Write,
            syscall: "write",
            fd: Some(4),
            requested: Some(1),
            bytes: Some(1),
            messages: None,
            errno: 0,
            latency_ns: Some(1_000),
            target: Arc::new(Target::File { path: HOSTILE.into() }),
            provenance: Provenance::Traced,
            interface: Via::NoInterface,
        };
        let line = event_line(&event, &mut clock);
        assert!(!line.contains(|c: char| c.is_control()), "{line:?}");
        assert!(
            line.ends_with("/tmp/a?]0;pwned??12:00:00.000000    9999  write 4 1 1 0.001 ms /etc/shadow"),
            "{line:?}"
        );

        let hostile = || Process {
            pid: 9,
            name: "cc\x1b[31m\nforged".into(),
        };
        for notice in [
            Notice::Attached {
                process: hostile(),
                parent: None,
            },
            Notice::Attached {
                process: hostile(),
                parent: Some(7),
            },
            Notice::Exited(hostile()),
            Notice::Exec {
                pid: 9,
                path: HOSTILE.into(),
            },
        ] {
            let text = notice_text(&notice, &mut clock);
            assert!(!text.contains(|c: char| c.is_control()), "{text:?}");
        }

        let mut summary = summary();
        summary.processes = vec![hostile()];
        summary.files = vec![SummaryRow {
            target: HOSTILE.to_owned(),
            key: Key::File(HOSTILE.into()),
            read_bytes: 0,
            read_calls: 0,
            write_bytes: 1,
            write_calls: 1,
            errors: 0,
            messages: 0,
            unsized_calls: 0,
            connections: None,
        }];
        let text = written(&summary, 30, None);
        assert!(
            !text.replace('\n', "").contains(|c: char| c.is_control()),
            "only the summary's own line feeds remain: {text:?}"
        );
        assert!(text.contains("/tmp/a?]0;pwned??12:00:00"), "{text}");
    }

    #[test]
    fn the_summary_names_ten_processes_and_counts_untraced_children() {
        let mut summary = summary();
        summary.processes = (1..=12)
            .map(|pid| Process {
                pid,
                name: "cc".into(),
            })
            .collect();
        summary.untraced_children = UntracedChildren { ended: 1, full: 2 };
        let text = written(&summary, 30, None);
        assert!(
            text.contains("iotap summary: 1 (cc), 2 (cc), ")
                && text.contains(", 10 (cc), and 2 more traced for 1.0 s\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "\nWarning: 2 child processes were not traced, as iotap was tracing as many processes as it can.\n"
            ),
            "{text}"
        );
        assert!(
            text.ends_with("\nNote: 1 child process ended before iotap could trace it.\n"),
            "{text}"
        );
        let mut clock = LocalClock::default();
        let untraced = Notice::Untraced {
            pid: 9,
            parent: Some(7),
            reason: UntracedReason::Ended,
        };
        assert_eq!(
            notice_text(&untraced, &mut clock),
            "9, a child of 7, ended before iotap could trace it"
        );
        let attached = Notice::Attached {
            process: Process {
                pid: 9,
                name: "cc".into(),
            },
            parent: Some(7),
        };
        assert_eq!(
            notice_text(&attached, &mut clock),
            "now tracing 9 (cc), a child of 7"
        );
    }

    fn over(interface: Via, read: (u64, u64), write: (u64, u64)) -> InterfaceTotals {
        InterfaceTotals {
            interface,
            read_bytes: read.0,
            read_calls: read.1,
            write_bytes: write.0,
            write_calls: write.1,
        }
    }

    #[test]
    fn the_totals_break_network_io_down_by_interface() {
        let mut summary = summary();
        summary.interfaces = vec![
            over(Via::Interface("wlP9s9".into()), (5_120, 2), (517, 1)),
            over(Via::Interface("lo".into()), (1_024, 1), (0, 0)),
            over(Via::Unknown, (0, 0), (40, 1)),
            over(Via::NoInterface, (0, 0), (120, 1)),
        ];
        let text = written(&summary, 30, None);
        let expected = "\
  network  received 5.9 KiB (3 calls), sent 0 B (0 calls)
    wlP9s9 received 5.0 KiB (2 calls), sent 517 B (1 call)
    lo     received 1.0 KiB (1 call), sent 0 B (0 calls)
    ?      received 0 B (0 calls), sent 40 B (1 call)
    none   received 0 B (0 calls), sent 120 B (1 call)
  3 calls, 0 failed
";
        assert!(text.ends_with(expected), "{text}");

        // A longer name moves the words along for every interface.
        summary
            .interfaces
            .push(over(Via::Interface("br-4f2a8c9d1e3b".into()), (1, 1), (0, 0)));
        summary.unknown_interface_calls = 12;
        let text = written(&summary, 30, None);
        assert!(
            text.contains("\n    lo              received 1.0 KiB (1 call), sent 0 B (0 calls)\n"),
            "{text}"
        );
        assert!(
            text.contains("\n    br-4f2a8c9d1e3b received 1 B (1 call), sent 0 B (0 calls)\n"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "\nNote: --interface left out 12 calls on sockets whose interface iotap cannot tell.\n"
            ),
            "{text}"
        );

        // Without network I/O traced, neither.
        let files_only = Filter {
            network: false,
            ..Filter::ALL
        };
        let mut out = Vec::new();
        write_summary(&mut out, &summary, 30, &files_only, None).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("network") && !text.contains(" lo "), "{text}");
    }

    #[test]
    fn the_summary_names_remote_hosts_when_asked() {
        let summary = summary();
        let plain = written(&summary, 30, None);
        assert!(
            plain.contains(" tcp 192.0.2.1:443\n") && plain.contains(" tcp [2001:db8::1]:8443\n"),
            "{plain}"
        );
        let mut hosts = Hosts::with_lookup(|addr| match addr.to_string().as_str() {
            "192.0.2.1" => HostName::Found("www.example.com".into()),
            "2001:db8::1" => HostName::Found("v6.example.com".into()),
            _ => HostName::None,
        });
        let named = written(&summary, 30, Some(&mut hosts));
        assert!(named.contains(" tcp www.example.com:443\n"), "{named}");
        assert!(named.contains(" tcp v6.example.com:8443\n"), "{named}");
        assert!(
            named.contains(" tcp 198.51.100.7:80\n"),
            "an address without a name stays: {named}"
        );
        assert_eq!(named.lines().count(), plain.lines().count());
    }

    #[test]
    fn only_the_rows_shown_are_looked_up() {
        let summary = summary();
        let mut hosts = Hosts::with_lookup(|_| HostName::Found("www.example.com".into()));
        let named = written(&summary, 1, Some(&mut hosts));
        assert!(named.contains(" tcp www.example.com:443\n"), "{named}");
        assert!(named.contains("  ... and 2 more\n"), "{named}");
        assert_eq!(hosts.asked(), 1, "the rows left out are not looked up");
    }

    #[test]
    fn traffic_summary_counts_omitted_rows_and_resolves_only_visible_hosts() {
        use crate::traffic::{Report, Row, State, Status};

        let mut summary = summary();
        let targets = summary
            .network
            .drain(..)
            .map(|row| Row {
                target: row.target,
                key: row.key,
                received_bytes: row.read_bytes,
                sent_bytes: row.write_bytes,
                connections: 2,
            })
            .collect();
        summary.network_traffic = Some(Report {
            source: "macos_network_statistics",
            status: Status {
                time_ns: 1,
                state: State::Active,
                reason: None,
            },
            targets,
            received_bytes: 6_000,
            sent_bytes: 0,
            interfaces: vec![],
        });
        let mut hosts = Hosts::with_lookup(|_| HostName::Found("www.example.com".into()));
        let text = written(&summary, 1, Some(&mut hosts));
        assert_eq!(hosts.asked(), 1);
        assert!(
            text.contains("tcp www.example.com:443  (2 connections)\n  ... and 2 more\n"),
            "{text}"
        );

        summary.network_traffic.as_mut().unwrap().status.state = State::Unavailable;
        let text = written(&summary, 30, Some(&mut hosts));
        assert!(!text.contains("www.example.com"), "{text}");
        assert_eq!(hosts.asked(), 1, "unavailable measurements are hidden");
    }
}
