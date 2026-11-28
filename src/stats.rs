//! The server's resource use, for the admin page's live widget: the host's
//! CPU (from `/proc/stat` deltas and `/proc/loadavg`), memory and swap
//! (`/proc/meminfo`), the disk holding the data directory (`statvfs`), and
//! lore's own process (`/proc/self`), plus its container's memory when a
//! cgroup v2 limit is readable.
//!
//! Inside a container `/proc/stat` and `/proc/meminfo` show the host's
//! totals, and the data volume's file system is the host's: the numbers are
//! the machine's, not the container's. The other containers' shares (the
//! agents') would need the Docker socket, which lore does not have, so they
//! are not shown.
//!
//! The sampler runs only while an admin page listens: with no subscriber it
//! waits on a notification and reads nothing.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::sync::{Notify, broadcast};

/// Time between two samples while a page listens.
pub const INTERVAL: Duration = Duration::from_secs(3);
/// The first sample after waking needs two readings; this is the gap.
const FIRST_GAP: Duration = Duration::from_secs(1);

/// The host CPU's counters from the `cpu` line of `/proc/stat`, in clock
/// ticks since boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
    pub cores: u32,
}

/// Reads the aggregate `cpu` line: total is user + nice + system + idle +
/// iowait + irq + softirq + steal (guest time is already in user and nice),
/// idle is idle + iowait.
pub fn parse_stat(text: &str) -> Option<CpuTimes> {
    let mut cpu = None;
    let mut cores = 0u32;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("cpu") => {
                let values: Vec<u64> = fields.take(8).map_while(|v| v.parse().ok()).collect();
                if values.len() < 4 {
                    return None;
                }
                let total = values.iter().fold(0u64, |sum, v| sum.saturating_add(*v));
                let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
                cpu = Some((total, idle));
            }
            Some(name)
                if name.len() > 3
                    && name.starts_with("cpu")
                    && name[3..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                cores += 1;
            }
            _ => {}
        }
    }
    let (total, idle) = cpu?;
    Some(CpuTimes {
        total,
        idle,
        cores: cores.max(1),
    })
}

/// Memory and swap from `/proc/meminfo`, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let field = |name: &str| -> Option<u64> {
        text.lines().find_map(|line| {
            let rest = line.strip_prefix(name)?.strip_prefix(':')?;
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            Some(kib.saturating_mul(1024))
        })
    };
    let total = field("MemTotal")?;
    // Kernels before 3.14 have no MemAvailable: free + buffers + cache is
    // the old estimate.
    let available = field("MemAvailable").unwrap_or_else(|| {
        field("MemFree")
            .unwrap_or(0)
            .saturating_add(field("Buffers").unwrap_or(0))
            .saturating_add(field("Cached").unwrap_or(0))
    });
    let swap_total = field("SwapTotal").unwrap_or(0);
    let swap_free = field("SwapFree").unwrap_or(swap_total);
    Some(MemInfo {
        total,
        available: available.min(total),
        swap_total,
        swap_free: swap_free.min(swap_total),
    })
}

/// The 1, 5 and 15 minute load averages from `/proc/loadavg`.
pub fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut fields = text.split_whitespace();
    let mut load = [0.0; 3];
    for slot in &mut load {
        let value: f64 = fields.next()?.parse().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        *slot = value;
    }
    Some(load)
}

/// The resident set size from `/proc/self/status`, in bytes.
pub fn parse_rss(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        Some(kib.saturating_mul(1024))
    })
}

/// The process's user + system time from `/proc/self/stat`, in clock
/// ticks (the unit of `/proc/stat`). The command name may hold spaces and
/// parentheses, so fields are counted after the last `)`.
pub fn parse_self_stat(text: &str) -> Option<u64> {
    let after = &text[text.rfind(')')? + 1..];
    let fields: Vec<&str> = after.split_whitespace().collect();
    // Field 3 (state) is fields[0]; utime is field 14, stime field 15.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// A cgroup v2 value: a number, or `max` for no limit.
fn parse_cgroup_value(text: &str) -> Option<Option<u64>> {
    let text = text.trim();
    if text == "max" {
        Some(None)
    } else {
        text.parse().ok().map(Some)
    }
}

/// Where the readings come from; the tests point it at fixtures.
#[derive(Clone, Debug)]
pub struct Source {
    pub proc_dir: PathBuf,
    pub cgroup_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl Source {
    pub fn host(data_dir: PathBuf) -> Self {
        Self {
            proc_dir: "/proc".into(),
            cgroup_dir: "/sys/fs/cgroup".into(),
            data_dir,
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.proc_dir.join(path)).ok()
    }

    /// One reading of everything; what cannot be read is `None`.
    pub fn reading(&self) -> Reading {
        let cgroup = |name: &str| {
            std::fs::read_to_string(self.cgroup_dir.join(name))
                .ok()
                .and_then(|text| parse_cgroup_value(&text))
        };
        Reading {
            cpu: self.read("stat").and_then(|text| parse_stat(&text)),
            load: self.read("loadavg").and_then(|text| parse_loadavg(&text)),
            memory: self.read("meminfo").and_then(|text| parse_meminfo(&text)),
            disk: disk(&self.data_dir),
            rss: self.read("self/status").and_then(|text| parse_rss(&text)),
            process_ticks: self
                .read("self/stat")
                .and_then(|text| parse_self_stat(&text)),
            // Only a number: the root cgroup of a host has no memory.current.
            cgroup_current: cgroup("memory.current").flatten(),
            cgroup_max: cgroup("memory.max").flatten(),
        }
    }
}

/// Total and free bytes of the file system holding `path`.
fn disk(path: &Path) -> Option<(u64, u64)> {
    let vfs = rustix::fs::statvfs(path).ok()?;
    let unit = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    let total = vfs.f_blocks.saturating_mul(unit);
    // Free for an unprivileged writer, as `df` shows it.
    let free = vfs.f_bavail.saturating_mul(unit).min(total);
    Some((total, free))
}

#[derive(Clone, Debug, Default)]
pub struct Reading {
    pub cpu: Option<CpuTimes>,
    pub load: Option<[f64; 3]>,
    pub memory: Option<MemInfo>,
    pub disk: Option<(u64, u64)>,
    pub rss: Option<u64>,
    pub process_ticks: Option<u64>,
    pub cgroup_current: Option<u64>,
    pub cgroup_max: Option<u64>,
}

/// What the page gets, as the `stats` event. Bytes are bytes, percentages
/// are 0–100 with one decimal.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Sample {
    /// Unix time in milliseconds.
    pub at: u64,
    /// Milliseconds until the next sample.
    pub interval_ms: u64,
    pub cpu: Option<Cpu>,
    pub memory: Option<Memory>,
    pub disk: Option<Disk>,
    pub lore: Lore,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Cpu {
    pub percent: f64,
    pub cores: u32,
    /// The 1, 5 and 15 minute load averages, when readable.
    pub load: Option<[f64; 3]>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Memory {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub percent: f64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub swap_percent: f64,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Disk {
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub percent: f64,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Lore {
    pub rss: Option<u64>,
    /// lore's share of the whole host's CPU time since the last sample.
    pub cpu_percent: Option<f64>,
    /// The container's memory use and limit (cgroup v2), when readable.
    pub container_memory: Option<u64>,
    pub container_limit: Option<u64>,
}

/// `part` of `whole` as a percentage in 0–100, one decimal.
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    let value = part.min(whole) as f64 * 100.0 / whole as f64;
    (value * 10.0).round() / 10.0
}

impl Sample {
    /// The sample for the time between two readings.
    pub fn between(before: &Reading, now: &Reading, interval: Duration, at: u64) -> Self {
        let cpu_delta = match (before.cpu, now.cpu) {
            (Some(a), Some(b)) => Some((
                b.total.saturating_sub(a.total),
                b.idle.saturating_sub(a.idle),
                b.cores,
            )),
            _ => None,
        };
        let cpu = cpu_delta.and_then(|(total, idle, cores)| {
            (total > 0).then(|| Cpu {
                percent: percent(total.saturating_sub(idle), total),
                cores,
                load: now.load,
            })
        });
        let memory = now.memory.map(|m| {
            let used = m.total.saturating_sub(m.available);
            let swap_used = m.swap_total.saturating_sub(m.swap_free);
            Memory {
                total: m.total,
                used,
                available: m.available,
                percent: percent(used, m.total),
                swap_total: m.swap_total,
                swap_used,
                swap_percent: percent(swap_used, m.swap_total),
            }
        });
        let disk = now.disk.map(|(total, free)| {
            let used = total.saturating_sub(free);
            Disk {
                total,
                used,
                free,
                percent: percent(used, total),
            }
        });
        let process = match (before.process_ticks, now.process_ticks, cpu_delta) {
            (Some(a), Some(b), Some((total, _, _))) if total > 0 => {
                Some(percent(b.saturating_sub(a), total))
            }
            _ => None,
        };
        Self {
            at,
            interval_ms: interval.as_millis() as u64,
            cpu,
            memory,
            disk,
            lore: Lore {
                rss: now.rss,
                cpu_percent: process,
                container_memory: now.cgroup_current,
                container_limit: now.cgroup_max,
            },
        }
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The sampler and its listeners. Cloning shares them.
#[derive(Clone)]
pub struct Stats {
    inner: Arc<Inner>,
}

struct Inner {
    sender: broadcast::Sender<Arc<Sample>>,
    wake: Notify,
    started: AtomicBool,
    source: Source,
    interval: Duration,
    /// Readings taken, for the tests.
    readings: AtomicU64,
    /// The last sample, handed to a new listener when it is recent.
    latest: Mutex<Option<(Instant, Arc<Sample>)>>,
}

impl Stats {
    pub fn new(data_dir: PathBuf) -> Self {
        Self::with(Source::host(data_dir), INTERVAL)
    }

    pub fn with(source: Source, interval: Duration) -> Self {
        let (sender, _) = broadcast::channel(4);
        Self {
            inner: Arc::new(Inner {
                sender,
                wake: Notify::new(),
                started: AtomicBool::new(false),
                source,
                interval,
                readings: AtomicU64::new(0),
                latest: Mutex::new(None),
            }),
        }
    }

    /// Listens to the samples: the last one when it is recent, and the
    /// ones to come. The sampler starts (or wakes) for it, and goes idle
    /// again once every receiver is dropped. Needs a Tokio runtime.
    pub fn subscribe(&self) -> (Option<Arc<Sample>>, broadcast::Receiver<Arc<Sample>>) {
        let receiver = self.inner.sender.subscribe();
        if !self.inner.started.swap(true, Ordering::SeqCst) {
            let inner = self.inner.clone();
            tokio::spawn(async move { inner.run().await });
        }
        self.inner.wake.notify_one();
        let latest = self
            .inner
            .latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(when, _)| when.elapsed() < self.inner.interval * 2)
            .map(|(_, sample)| sample.clone());
        (latest, receiver)
    }

    /// How many readings the sampler has taken.
    #[cfg(test)]
    pub fn readings(&self) -> u64 {
        self.inner.readings.load(Ordering::SeqCst)
    }
}

impl Inner {
    async fn run(self: Arc<Self>) {
        let mut before: Option<Reading> = None;
        loop {
            if self.sender.receiver_count() == 0 {
                // Idle: nothing is read until a page subscribes. A stale
                // baseline would average over the idle time.
                before = None;
                self.wake.notified().await;
                continue;
            }
            let source = self.source.clone();
            let Ok(now) = tokio::task::spawn_blocking(move || source.reading()).await else {
                tokio::time::sleep(self.interval).await;
                continue;
            };
            self.readings.fetch_add(1, Ordering::SeqCst);
            let gap = if let Some(before) = &before {
                let sample = Arc::new(Sample::between(before, &now, self.interval, unix_millis()));
                *self.latest.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), sample.clone()));
                let _ = self.sender.send(sample);
                self.interval
            } else {
                FIRST_GAP.min(self.interval)
            };
            before = Some(now);
            tokio::time::sleep(gap).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  118992 46 29442 442016 6193 4765 389 0 0 0
cpu0 7001 1 2429 32792 426 200 16 0 0 0
cpu1 7794 2 2400 32225 412 135 13 0 0 0
cpu2 7794 2 2400 32225 412 135 13 0 0 0
cpu3 7794 2 2400 32225 412 135 13 0 0 0
intr 123 0 0
ctxt 456
btime 1700000000
processes 1234
procs_running 2
";

    const MEMINFO: &str = "MemTotal:        8000000 kB
MemFree:          500000 kB
MemAvailable:    2000000 kB
Buffers:          100000 kB
Cached:          1000000 kB
SwapCached:            0 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
";

    #[test]
    fn parses_proc_stat() {
        let cpu = parse_stat(STAT).unwrap();
        assert_eq!(cpu.cores, 4);
        assert_eq!(cpu.total, 118992 + 46 + 29442 + 442016 + 6193 + 4765 + 389);
        assert_eq!(cpu.idle, 442016 + 6193);
        // Older kernels have fewer columns; garbage has no cpu line.
        let short = parse_stat("cpu 10 0 10 80\n").unwrap();
        assert_eq!((short.total, short.idle, short.cores), (100, 80, 1));
        assert_eq!(parse_stat("intr 1 2 3\n"), None);
        assert_eq!(parse_stat("cpu x y z\n"), None);
        // "cpufreq" or the like is not a core.
        assert_eq!(parse_stat("cpu 1 1 1 1\ncpux 1\n").unwrap().cores, 1);
    }

    #[test]
    fn parses_meminfo() {
        let m = parse_meminfo(MEMINFO).unwrap();
        assert_eq!(m.total, 8_000_000 * 1024);
        assert_eq!(m.available, 2_000_000 * 1024);
        assert_eq!(m.swap_total, 2_000_000 * 1024);
        assert_eq!(m.swap_free, 1_500_000 * 1024);
        // Without MemAvailable: free + buffers + cached.
        let old = MEMINFO.replace("MemAvailable:    2000000 kB\n", "");
        assert_eq!(parse_meminfo(&old).unwrap().available, 1_600_000 * 1024);
        // No swap at all.
        let m = parse_meminfo("MemTotal: 100 kB\nMemAvailable: 40 kB\n").unwrap();
        assert_eq!((m.swap_total, m.swap_free), (0, 0));
        assert_eq!(parse_meminfo("MemFree: 1 kB\n"), None);
        // An impossible available is held to the total.
        let m = parse_meminfo("MemTotal: 100 kB\nMemAvailable: 400 kB\n").unwrap();
        assert_eq!(m.available, m.total);
    }

    #[test]
    fn parses_loadavg_and_self() {
        assert_eq!(
            parse_loadavg("11.45 5.23 2.06 5/2220 18846\n"),
            Some([11.45, 5.23, 2.06])
        );
        assert_eq!(parse_loadavg("1.0 2.0\n"), None);
        assert_eq!(parse_loadavg("-1 2 3 1/1 1\n"), None);
        assert_eq!(parse_loadavg("NaN 2 3 1/1 1\n"), None);
        assert_eq!(
            parse_rss("Name:\tlore\nVmPeak:\t 9999 kB\nVmRSS:\t   5120 kB\n"),
            Some(5120 * 1024)
        );
        assert_eq!(parse_rss("Name:\tlore\n"), None);
        // A command name with spaces and a parenthesis.
        let stat =
            "18848 (lo re) x) R 18843 18848 18843 0 -1 4194304 96 0 0 0 70 30 0 0 20 0 1 0 42171";
        assert_eq!(parse_self_stat(stat), Some(100));
        assert_eq!(parse_self_stat("12 (lore) R 1 2"), None);
        assert_eq!(parse_cgroup_value("max\n"), Some(None));
        assert_eq!(parse_cgroup_value("2147483648\n"), Some(Some(2147483648)));
        assert_eq!(parse_cgroup_value("junk"), None);
    }

    #[test]
    fn samples_are_bounded_and_sane() {
        let before = Reading {
            cpu: Some(CpuTimes {
                total: 1000,
                idle: 800,
                cores: 4,
            }),
            process_ticks: Some(10),
            ..Reading::default()
        };
        let now = Reading {
            cpu: Some(CpuTimes {
                total: 1400,
                idle: 900,
                cores: 4,
            }),
            load: Some([1.5, 1.0, 0.5]),
            memory: parse_meminfo(MEMINFO),
            disk: Some((1000, 250)),
            rss: Some(42),
            process_ticks: Some(30),
            cgroup_current: Some(7),
            cgroup_max: None,
        };
        let sample = Sample::between(&before, &now, INTERVAL, 1);
        let cpu = sample.cpu.unwrap();
        assert_eq!(cpu.percent, 75.0);
        assert_eq!(cpu.cores, 4);
        assert_eq!(cpu.load, Some([1.5, 1.0, 0.5]));
        let memory = sample.memory.unwrap();
        assert_eq!(memory.used, 6_000_000 * 1024);
        assert_eq!(memory.percent, 75.0);
        assert_eq!(memory.swap_percent, 25.0);
        let disk = sample.disk.unwrap();
        assert_eq!((disk.used, disk.free, disk.percent), (750, 250, 75.0));
        assert_eq!(sample.lore.cpu_percent, Some(5.0));
        assert_eq!(sample.lore.rss, Some(42));
        assert_eq!(sample.interval_ms, 3000);

        // Counters that went backwards (a reset) or did not move never give
        // a negative or a divided-by-zero value.
        let sample = Sample::between(&now, &before, INTERVAL, 1);
        assert!(sample.cpu.is_none());
        assert_eq!(sample.lore.cpu_percent, None);
        let sample = Sample::between(&now, &now, INTERVAL, 1);
        assert!(sample.cpu.is_none());
        // Idle more than total (inconsistent counters) still stays in 0–100.
        let odd = Reading {
            cpu: Some(CpuTimes {
                total: 1100,
                idle: 1000,
                cores: 1,
            }),
            ..Reading::default()
        };
        let p = Sample::between(&before, &odd, INTERVAL, 1)
            .cpu
            .unwrap()
            .percent;
        assert!((0.0..=100.0).contains(&p), "{p}");
        assert_eq!(percent(5, 0), 0.0);
        assert_eq!(percent(500, 100), 100.0);
    }

    #[test]
    fn reads_this_machine() {
        // The real /proc of the test machine: every value is in range.
        let dir = std::env::temp_dir();
        let reading = Source::host(dir.clone()).reading();
        let later = {
            std::thread::sleep(Duration::from_millis(50));
            Source::host(dir).reading()
        };
        let sample = Sample::between(&reading, &later, INTERVAL, 1);
        let memory = sample.memory.expect("meminfo");
        assert!(memory.total > 0 && memory.used <= memory.total);
        assert!((0.0..=100.0).contains(&memory.percent));
        let disk = sample.disk.expect("statvfs");
        assert!(disk.total > 0 && disk.used + disk.free == disk.total);
        assert!(sample.lore.rss.unwrap() > 0);
        if let Some(cpu) = sample.cpu {
            assert!((0.0..=100.0).contains(&cpu.percent));
            assert!(cpu.cores >= 1);
        }
    }

    #[tokio::test]
    async fn the_sampler_idles_without_subscribers() {
        let stats = Stats::with(
            Source::host(std::env::temp_dir()),
            Duration::from_millis(40),
        );
        let (first, receiver) = stats.subscribe();
        assert!(first.is_none());
        drop(receiver);
        // Started, but nobody listens: it reads at most once, then waits.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let idle = stats.readings();
        assert!(idle <= 1, "{idle}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(stats.readings(), idle);

        // A listener wakes it and gets samples.
        let (_, mut receiver) = stats.subscribe();
        let sample = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(sample.memory.is_some());
        // A second listener gets the recent sample at once.
        let (latest, second) = stats.subscribe();
        assert!(latest.is_some());

        // Both gone: it stops again.
        drop(receiver);
        drop(second);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stopped = stats.readings();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(stats.readings(), stopped);
    }
}
