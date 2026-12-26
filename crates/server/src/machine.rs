//! The machine that the server runs on, for the admin API: how busy its
//! processor, memory, disk and network are, and what the server uses of them.
//! Linux says all of that in `/proc`. In a container, it is about the whole
//! machine, except for the network.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use async_trait::async_trait;
use jiff::Timestamp;
use nix::sys::resource::{Resource, getrlimit};
use nix::sys::statvfs::statvfs;
use rdns_core::Service;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use tracing::warn;

use crate::alerts::{Check, PER_MINUTE, Problem};
use crate::database;
use crate::history::{MAX_HOURS, periods, time};

const INTERVAL: Duration = Duration::from_secs(5);
/// The first numbers are there sooner.
const FIRST_INTERVAL: Duration = Duration::from_secs(1);
const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
/// The image has no name of a system. Containers can get that of the machine
/// here, as a volume.
const OS_RELEASE: [&str; 2] = ["/host/os-release", "/etc/os-release"];
/// The base of the image, which says nothing about the machine.
const NO_NAME: &str = "Distroless";

/// From when on the disk or the memory is too full, in percent. The panel
/// warns at the same time.
const FULL: f64 = 90.0;
/// A program can need a lot of memory for a moment.
const MEMORY_ROUNDS: u32 = 5 * PER_MINUTE;
/// How long lost packets count, and how many there have to be, also as a part
/// of all, in percent. A few of many don't matter, since clients ask again.
const LOST_WINDOW: Duration = Duration::from_secs(10 * 60);
const MIN_LOST: u64 = 100;
const MIN_LOST_PART: f64 = 1.0;

/// Time of a processor since the start, in ticks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Ticks {
    all: u64,
    busy: u64,
    /// What other virtual machines took
    stolen: u64,
}

impl Ticks {
    /// Percent since an earlier time.
    fn since(self, before: Self) -> (f64, f64) {
        let all = self.all.saturating_sub(before.all);
        let percent = |now: u64, before| percent(now.saturating_sub(before), all);
        (
            percent(self.busy, before.busy),
            percent(self.stolen, before.stolen),
        )
    }
}

fn percent(part: u64, all: u64) -> f64 {
    if all == 0 {
        return 0.0;
    }
    (100.0 * part as f64 / all as f64).min(100.0)
}

/// In bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Memory {
    total: u64,
    available: u64,
    free: u64,
    swap: u64,
    swap_free: u64,
}

impl Memory {
    /// By programs, which can't be freed for others
    fn used(self) -> u64 {
        self.total.saturating_sub(self.available)
    }
}

/// UDP packets since the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Packets {
    received: u64,
    /// There was no room for them, since nobody has read the others in time.
    lost: u64,
}

impl Packets {
    fn read() -> Self {
        // Without IPv6, or in some containers, a few files are missing.
        let optional = |path| read(path).unwrap_or_default();
        packets(&optional("/proc/net/snmp"), &optional("/proc/net/snmp6"))
    }
}

/// What the files in `/proc` say at one time.
struct Reading {
    at: Instant,
    cpu: Ticks,
    cores: Vec<Ticks>,
    /// Of this process
    ticks: u64,
    /// The memory of this process
    resident: u64,
    load: [f64; 3],
    memory: Memory,
    /// Received and sent bytes of each interface to the internet
    traffic: HashMap<String, (u64, u64)>,
    packets: Packets,
}

impl Reading {
    fn take() -> anyhow::Result<Self> {
        let (cpu, cores) = processors(&read("/proc/stat")?).context("/proc/stat")?;
        // As with packets
        let optional = |path| read(path).unwrap_or_default();
        let routes = routes(
            &optional("/proc/net/route"),
            &optional("/proc/net/ipv6_route"),
        );
        Ok(Self {
            at: Instant::now(),
            cpu,
            cores,
            ticks: process_ticks(&read("/proc/self/stat")?).context("/proc/self/stat")?,
            resident: kilobytes(&read("/proc/self/status")?, "VmRSS").context("no VmRSS")?,
            load: load(&read("/proc/loadavg")?).context("/proc/loadavg")?,
            memory: memory(&read("/proc/meminfo")?).context("/proc/meminfo")?,
            traffic: traffic(&optional("/proc/net/dev"), &routes),
            packets: Packets::read(),
        })
    }
}

fn read(path: &str) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| path.to_owned())
}

/// All processors together, and each one.
fn processors(stat: &str) -> Option<(Ticks, Vec<Ticks>)> {
    let mut lines = stat.lines().map_while(|line| {
        let numbers = line.strip_prefix("cpu")?.split_once(' ')?.1;
        let numbers = numbers.split_whitespace().map(str::parse);
        // The rest is part of the first two.
        let numbers: Vec<u64> = numbers.take(8).collect::<Result<_, _>>().ok()?;
        let [user, nice, system, idle, waiting, irq, soft_irq, stolen] = numbers.try_into().ok()?;
        let busy = user + nice + system + irq + soft_irq;
        Some(Ticks {
            all: busy + idle + waiting + stolen,
            busy,
            stolen,
        })
    });
    Some((lines.next()?, lines.collect()))
}

/// The time in the program and in the system for it.
fn process_ticks(stat: &str) -> Option<u64> {
    // The name before it can have spaces and brackets.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    Some(next()? + next()?)
}

fn load(loadavg: &str) -> Option<[f64; 3]> {
    let numbers = loadavg.split_whitespace().take(3).map(str::parse);
    numbers.collect::<Result<Vec<_>, _>>().ok()?.try_into().ok()
}

/// A line such as `MemTotal: 16473144 kB`, in bytes.
fn kilobytes(text: &str, name: &str) -> Option<u64> {
    let mut lines = text.lines();
    let value = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
    let number: u64 = value.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(number * 1024)
}

fn memory(meminfo: &str) -> Option<Memory> {
    let bytes = |name| kilobytes(meminfo, name);
    Some(Memory {
        total: bytes("MemTotal")?,
        available: bytes("MemAvailable")?,
        free: bytes("MemFree")?,
        swap: bytes("SwapTotal").unwrap_or_default(),
        swap_free: bytes("SwapFree").unwrap_or_default(),
    })
}

/// The interfaces that lead to everywhere else. What goes through a tunnel or
/// to a container also goes through one of them, and would count twice.
fn routes(v4: &str, v6: &str) -> Vec<String> {
    let v4 = v4.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let (interface, destination) = (fields.next()?, fields.next()?);
        let mask = fields.nth(5)?;
        (destination == "00000000" && mask == "00000000").then_some(interface)
    });
    let v6 = v6.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let (destination, length) = (fields.next()?, fields.next()?);
        let is_default = length == "00" && destination.bytes().all(|byte| byte == b'0');
        fields.last().filter(|_| is_default)
    });
    let all = v4.chain(v6).filter(|interface| *interface != "lo");
    all.map(str::to_owned).collect()
}

fn traffic(dev: &str, routes: &[String]) -> HashMap<String, (u64, u64)> {
    let interfaces = dev.lines().filter_map(|line| {
        let (name, numbers) = line.split_once(':')?;
        let mut numbers = numbers.split_whitespace().map(str::parse);
        let bytes = (numbers.next()?.ok()?, numbers.nth(7)?.ok()?);
        Some((name.trim(), bytes))
    });
    let wanted = interfaces.filter(|(name, _)| routes.iter().any(|route| route == name));
    wanted
        .map(|(name, bytes)| (name.to_owned(), bytes))
        .collect()
}

fn packets(snmp: &str, snmp6: &str) -> Packets {
    // A line with names, and then one with the numbers
    let mut lines = snmp.lines().filter_map(|line| line.strip_prefix("Udp:"));
    let mut next = || lines.next().unwrap_or_default().split_whitespace();
    let v4: HashMap<_, _> = next().zip(next()).collect();
    let v6 = snmp6.lines().filter_map(|line| {
        let (name, number) = line.strip_prefix("Udp6")?.split_once(char::is_whitespace)?;
        Some((name, number.trim()))
    });
    let v6: HashMap<_, _> = v6.collect();
    let sum = |name| {
        let numbers = [&v4, &v6].map(|numbers| numbers.get(name)?.parse::<u64>().ok());
        numbers.into_iter().flatten().sum()
    };
    Packets {
        received: sum("InDatagrams"),
        lost: sum("RcvbufErrors"),
    }
}

/// What changes all the time, as an average of some time.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Usage {
    /// In percent of all processors
    cpu: f64,
    /// In percent
    memory: f64,
    /// Of the last minute
    load: f64,
    /// Bytes per second
    received: f64,
    sent: f64,
}

impl Usage {
    fn add(&mut self, other: Self, count: f64) {
        self.cpu += other.cpu * count;
        self.memory += other.memory * count;
        self.load += other.load * count;
        self.received += other.received * count;
        self.sent += other.sent * count;
    }

    fn divide(self, count: f64) -> Self {
        let mut result = Self::default();
        result.add(self, 1.0 / count);
        result
    }

    fn to_json(self) -> Value {
        json!({
            "cpu": round(self.cpu),
            "memory": round(self.memory),
            "load": round(self.load),
            "received": self.received.round(),
            "sent": self.sent.round(),
        })
    }
}

fn round(number: f64) -> f64 {
    (number * 100.0).round() / 100.0
}

/// What two readings say together.
struct Sample {
    usage: Usage,
    cores: Vec<f64>,
    stolen: f64,
    /// The part of all processors that this process uses, in percent
    process: f64,
    lost: u64,
}

impl Sample {
    fn new(before: &Reading, now: &Reading) -> Self {
        let (cpu, stolen) = now.cpu.since(before.cpu);
        let cores = now.cores.iter().zip(&before.cores);
        let seconds = (now.at - before.at).as_secs_f64().max(0.001);
        let (mut received, mut sent) = (0, 0);
        for (name, bytes) in &now.traffic {
            // It may be new.
            let before = before.traffic.get(name).unwrap_or(bytes);
            received += bytes.0.saturating_sub(before.0);
            sent += bytes.1.saturating_sub(before.1);
        }
        Self {
            usage: Usage {
                cpu,
                memory: percent(now.memory.used(), now.memory.total),
                load: now.load[0],
                received: received as f64 / seconds,
                sent: sent as f64 / seconds,
            },
            cores: cores.map(|(now, before)| now.since(*before).0).collect(),
            stolen,
            process: percent(
                now.ticks.saturating_sub(before.ticks),
                now.cpu.all.saturating_sub(before.cpu.all),
            ),
            lost: now.packets.lost.saturating_sub(before.packets.lost),
        }
    }
}

/// The samples of a minute, which aren't in the file yet.
#[derive(Debug, Clone, Copy, Default)]
struct Minute {
    /// In seconds since 1970
    start: i64,
    sum: Usage,
    count: f64,
    lost: u64,
}

struct State {
    reading: Reading,
    /// There is none right after the start.
    sample: Option<Sample>,
    minute: Minute,
}

pub struct Machine {
    /// Of the panel, with the usage of each minute.
    file: PathBuf,
    /// Whoever needs both locks this one first.
    database: Mutex<Connection>,
    /// `None` before the start
    state: Mutex<Option<State>>,
    started: Timestamp,
}

impl Machine {
    pub fn open(file: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            file: file.to_owned(),
            database: Mutex::new(database::open(file)?),
            state: Mutex::default(),
            started: Timestamp::now(),
        })
    }

    fn measure(&self) -> anyhow::Result<()> {
        self.add(Reading::take()?, Timestamp::now())
    }

    fn add(&self, reading: Reading, now: Timestamp) -> anyhow::Result<()> {
        let start = now.as_second().div_euclid(MINUTE) * MINUTE;
        let finished = {
            let mut state = self.state.lock().unwrap();
            let Some(state) = state.as_mut() else {
                let minute = Minute {
                    start,
                    ..Minute::default()
                };
                *state = Some(State {
                    reading,
                    sample: None,
                    minute,
                });
                return Ok(());
            };
            let sample = Sample::new(&state.reading, &reading);
            let mut finished = None;
            if state.minute.start != start {
                finished = Some(std::mem::take(&mut state.minute));
                state.minute.start = start;
            }
            state.minute.sum.add(sample.usage, 1.0);
            state.minute.count += 1.0;
            state.minute.lost += sample.lost;
            state.sample = Some(sample);
            state.reading = reading;
            finished
        };
        finished.map_or(Ok(()), |minute| self.save(minute))
    }

    fn save(&self, minute: Minute) -> anyhow::Result<()> {
        if minute.count == 0.0 {
            return Ok(());
        }
        let usage = minute.sum.divide(minute.count);
        let mut database = self.database.lock().unwrap();
        let transaction = database.transaction()?;
        // It is there already if the server has started again, or the clock was
        // set back.
        transaction.execute(
            "INSERT OR REPLACE INTO machine VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                minute.start,
                usage.cpu,
                usage.memory,
                usage.load,
                usage.received,
                usage.sent,
                minute.lost as i64
            ],
        )?;
        // Answers start with a whole period, so they need one more.
        let oldest = minute.start - (MAX_HOURS as i64 + 6) * HOUR;
        transaction.execute("DELETE FROM machine WHERE start < ?1", [oldest])?;
        transaction.commit()?;
        Ok(())
    }

    /// What the machine does now, and did in the last hours. `None` right after
    /// the start.
    pub(crate) fn report(&self, hours: usize, connections: usize) -> anyhow::Result<Option<Value>> {
        self.report_at(Timestamp::now(), hours, connections)
    }

    fn report_at(
        &self,
        now: Timestamp,
        hours: usize,
        connections: usize,
    ) -> anyhow::Result<Option<Value>> {
        let now = now.as_second();
        let (from, step) = periods(now, hours);
        let database = self.database.lock().unwrap();
        let state = self.state.lock().unwrap();
        let Some(state) = state.as_ref() else {
            return Ok(None);
        };
        let Some(sample) = &state.sample else {
            return Ok(None);
        };

        let mut series = vec![(Usage::default(), 0.0); ((now - from) / step + 1) as usize];
        let mut select = database.prepare_cached(
            "SELECT (start - ?1) / ?2, avg(cpu), avg(memory), avg(load), avg(received), avg(sent),
                count(*)
            FROM machine WHERE start >= ?1 GROUP BY 1",
        )?;
        let mut rows = select.query([from, step])?;
        while let Some(row) = rows.next()? {
            let usage = Usage {
                cpu: row.get(1)?,
                memory: row.get(2)?,
                load: row.get(3)?,
                received: row.get(4)?,
                sent: row.get(5)?,
            };
            // Later than now if the clock was set back.
            if let Some((sum, minutes)) = series.get_mut(row.get::<_, i64>(0)? as usize) {
                let count = row.get(6)?;
                sum.add(usage, count);
                *minutes += count;
            }
        }
        let minute = &state.minute;
        let index = usize::try_from((minute.start - from).div_euclid(step));
        if minute.count > 0.0
            && let Some((sum, minutes)) = index.ok().and_then(|index| series.get_mut(index))
        {
            sum.add(minute.sum.divide(minute.count), 1.0);
            *minutes += 1.0;
        }
        let series = (from..).step_by(step as usize).zip(series);
        let series = series.map(|(start, (sum, minutes))| {
            // Nothing is known if the server was off.
            let usage = (minutes > 0.0).then(|| sum.divide(minutes));
            let mut point = usage.map_or_else(|| json!({}), Usage::to_json);
            point["time"] = time(start);
            point
        });
        let first = "SELECT start FROM machine ORDER BY start LIMIT 1";
        let first = database.query_row(first, [], |row| row.get(0)).optional()?;
        let lost: i64 = database.query_row(
            "SELECT coalesce(sum(lost), 0) FROM machine WHERE start > ?1",
            [now - HOUR],
            |row| row.get(0),
        )?;

        let Reading {
            memory,
            resident,
            load,
            ..
        } = state.reading;
        let used = memory.used();
        let (files, most_files) = files();
        Ok(Some(json!({
            "os": system(),
            "cpu": {
                "cores": sample.cores.iter().copied().map(round).collect::<Vec<_>>(),
                "steal": round(sample.stolen),
            },
            "load": load,
            "memory": {
                "total": memory.total,
                "server": resident.min(used),
                "others": used.saturating_sub(resident),
                // Given to programs when they need it
                "cache": memory.available.saturating_sub(memory.free),
            },
            "swap": { "total": memory.swap, "used": memory.swap.saturating_sub(memory.swap_free) },
            "disks": Disk::of(folder(&self.file)).iter().map(Disk::to_json).collect::<Vec<_>>(),
            "network": {
                "connections": connections,
                // In the last hour
                "lost": lost.unsigned_abs() + minute.lost,
            },
            "server": {
                "started_at": self.started,
                "cpu": round(sample.process),
                "files": files,
                "most_files": most_files,
                "history": size(&self.file),
            },
            "now": sample.usage.to_json(),
            "from": time(from),
            "to": time(now),
            "first": time(first.unwrap_or(minute.start)),
            "step_seconds": step,
            "series": series.collect::<Vec<_>>(),
        })))
    }
}

/// Where the file is.
pub fn folder(file: &Path) -> &Path {
    // Of a path such as `panel.db`, it is empty.
    let folder = file.parent().filter(|folder| *folder != Path::new(""));
    folder.unwrap_or(Path::new("."))
}

/// The one with a folder, in bytes. What only root could still write counts as
/// used, as in `df`, but the size is without it.
struct Disk<'a> {
    folder: &'a Path,
    used: u64,
    total: u64,
}

impl<'a> Disk<'a> {
    fn of(folder: &'a Path) -> Option<Self> {
        let disk = statvfs(folder).ok()?;
        let used = disk.blocks().saturating_sub(disk.blocks_free());
        let bytes = |blocks: u64| blocks * disk.fragment_size();
        Some(Self {
            folder,
            used: bytes(used),
            total: bytes(used + disk.blocks_available()),
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "path": self.folder.display().to_string(),
            "used": self.used,
            "total": self.total,
        })
    }

    fn problem(&self) -> Option<Problem> {
        let part = percent(self.used, self.total);
        let left = bytes(self.total - self.used);
        let folder = self.folder.display();
        (part >= FULL).then(|| Problem {
            id: format!("disk:{folder}"),
            text: format!(
                "The disk with {folder} is {}% full, and {left} are left. Without any, bans, \
                 lists and statistics can't be saved.",
                part.floor()
            ),
        })
    }
}

/// With what isn't in the main file yet.
fn size(file: &Path) -> u64 {
    let sizes = ["", "-wal"].map(|end| {
        let mut path = file.as_os_str().to_owned();
        path.push(end);
        std::fs::metadata(path).map_or(0, |file| file.len())
    });
    sizes.iter().sum()
}

/// Such as `1.5 GB`.
fn bytes(number: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let (mut number, mut unit) = (number as f64, 0);
    while number >= 1024.0 && unit + 1 < units.len() {
        number /= 1024.0;
        unit += 1;
    }
    let digits = usize::from(number < 10.0 && unit > 0);
    format!("{number:.digits$} {}", units[unit])
}

/// Open files and connections of this process, and how many it can have.
fn files() -> (usize, Option<u64>) {
    let files = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
    let limit = getrlimit(Resource::RLIMIT_NOFILE).ok();
    // Reading the folder needs one.
    (files.saturating_sub(1), limit.map(|(limit, _)| limit))
}

fn system() -> Value {
    let optional = |path| read(path).unwrap_or_default();
    let stat = optional("/proc/stat");
    let started = stat.lines().find_map(|line| line.strip_prefix("btime "));
    let kernel = optional("/proc/sys/kernel/osrelease");
    json!({
        "name": OS_RELEASE.iter().find_map(|path| os_name(&read(path).ok()?)),
        "kernel": kernel.trim(),
        "architecture": std::env::consts::ARCH,
        "processor": processor(&optional("/proc/cpuinfo")),
        "started_at": started.and_then(|second| second.trim().parse().ok()).map(time),
    })
}

fn os_name(os_release: &str) -> Option<String> {
    let mut lines = os_release.lines();
    let name = lines.find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
    let name = name.trim().trim_matches(['"', '\'']);
    (!name.is_empty() && name != NO_NAME).then(|| name.to_owned())
}

/// Many of those with ARM have no name there.
fn processor(cpuinfo: &str) -> Option<&str> {
    let mut lines = cpuinfo.lines().filter_map(|line| line.split_once(':'));
    let (_, name) = lines.find(|(field, _)| field.trim() == "model name")?;
    Some(name.trim())
}

#[async_trait]
impl Service for Machine {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let this = Arc::downgrade(&self);
        tokio::spawn(async move {
            let mut failed = false;
            let mut pause = FIRST_INTERVAL;
            loop {
                let Some(this) = this.upgrade() else {
                    return;
                };
                let result = tokio::task::spawn_blocking(move || this.measure()).await;
                let result = result.map_err(anyhow::Error::from).flatten();
                // Not every time.
                if let Err(error) = &result
                    && !failed
                {
                    warn!("can't measure what the machine does: {error:#}");
                }
                failed = result.is_err();
                tokio::time::sleep(pause).await;
                pause = INTERVAL;
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        let last = self.state.lock().unwrap().take();
        // Nothing else is left to do, so this may block.
        if let Some(Err(error)) = last.map(|state| self.save(state.minute)) {
            warn!("can't save what the machine did last: {error:#}");
        }
    }
}

// --- Alerts, which also work without the panel ---

/// Whether there is room on the disk with a folder.
pub struct DiskCheck(pub PathBuf);

impl Check for DiskCheck {
    fn problems(&self) -> Vec<Problem> {
        let disk = Disk::of(&self.0);
        disk.and_then(|disk| disk.problem()).into_iter().collect()
    }
}

/// Whether the machine has memory left.
pub struct MemoryCheck;

impl MemoryCheck {
    fn problem(memory: Memory, resident: u64) -> Option<Problem> {
        let part = percent(memory.used(), memory.total);
        (part >= FULL).then(|| Problem {
            id: "memory".into(),
            text: format!(
                "{}% of the memory is in use, {} of it by this server, and {} are left. Without \
                 any, Linux ends programs, which can be this one.",
                part.floor(),
                bytes(resident),
                bytes(memory.available)
            ),
        })
    }
}

impl Check for MemoryCheck {
    fn problems(&self) -> Vec<Problem> {
        let memory = read("/proc/meminfo").ok().and_then(|text| memory(&text));
        let status = read("/proc/self/status").unwrap_or_default();
        let resident = kilobytes(&status, "VmRSS").unwrap_or_default();
        let problem = memory.and_then(|memory| Self::problem(memory, resident));
        problem.into_iter().collect()
    }

    fn rounds(&self) -> u32 {
        MEMORY_ROUNDS
    }
}

/// Whether UDP packets are read in time.
#[derive(Default)]
pub struct PacketCheck(Mutex<VecDeque<(Instant, Packets)>>);

impl PacketCheck {
    fn note(&self, at: Instant, now: Packets) -> Option<Problem> {
        let mut past = self.0.lock().unwrap();
        while past
            .front()
            .is_some_and(|(time, _)| at - *time > LOST_WINDOW)
        {
            past.pop_front();
        }
        past.push_back((at, now));
        let (_, before) = past.front()?;
        let lost = now.lost.saturating_sub(before.lost);
        let received = now.received.saturating_sub(before.received);
        let part = percent(lost, lost + received);
        (lost >= MIN_LOST && part >= MIN_LOST_PART).then(|| Problem {
            id: "packets".into(),
            text: format!(
                "{lost} UDP packets were lost within 10 minutes, {}% of all, since they came \
                 faster than the server could read them.",
                part.floor()
            ),
        })
    }
}

impl Check for PacketCheck {
    fn problems(&self) -> Vec<Problem> {
        let problem = self.note(Instant::now(), Packets::read());
        problem.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 1_800_000_000;
    const MB: u64 = 1 << 20;

    #[test]
    fn reads_what_linux_says() {
        let stat = "cpu  100 5 50 800 20 3 2 20 9 0\ncpu0 60 5 25 400 10 0 0 0 9 0\n\
            cpu1 40 0 25 400 10 3 2 20 0 0\nintr 1 2 3\nbtime 1800000000\n";
        let (all, cores) = processors(stat).unwrap();
        let expected = Ticks {
            all: 1000,
            busy: 160,
            stolen: 20,
        };
        assert_eq!((all, cores.len()), (expected, 2));
        assert_eq!(all.since(Ticks::default()), (16.0, 2.0));
        assert_eq!(all.since(all), (0.0, 0.0));
        assert!(processors("intr 1").is_none());

        let stat = "7 (a (b) c) S 1 7 7 0 -1 4 87 0 0 0 30 12 0 0 20 0 1 0 3253";
        assert_eq!(process_ticks(stat), Some(42));
        assert_eq!(
            load("0.07 1.50 12.00 1/148 16170\n"),
            Some([0.07, 1.5, 12.0])
        );

        let meminfo = "MemTotal:       2048 kB\nMemFree:         512 kB\n\
            MemAvailable:   1024 kB\nSwapCached: 7 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n";
        let expected = Memory {
            total: 2 * MB,
            available: MB,
            free: MB / 2,
            swap: 100 << 10,
            swap_free: 40 << 10,
        };
        assert_eq!(memory(meminfo), Some(expected));

        // A tunnel for some addresses and all of 0.0.0.0/1 isn't counted.
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\n\
            wg0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\n\
            eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n";
        let zeros = "0".repeat(32);
        let v6 = format!(
            "{zeros} 00 {zeros} 00 fe80 00000400 1 0 3 eth1\n\
            {zeros} 00 {zeros} 00 {zeros} ffffffff 1 0 200200 lo\n\
            fe80{} 40 {zeros} 00 {zeros} 00000100 1 0 1 eth2\n",
            "0".repeat(28)
        );
        let routes = routes(v4, &v6);
        assert_eq!(routes, ["eth0", "eth1"]);
        let dev = "Inter-|   Receive\n face |bytes    packets errs\n    \
            lo:  9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0\n  \
            eth0:597518 607 0 0 0 0 0 0 4000285 613 0 0 0 0 0 0\n   \
            wg0: 5 1 0 0 0 0 0 0 6 1 0 0 0 0 0 0\n";
        let expected = HashMap::from([("eth0".to_owned(), (597_518, 4_000_285))]);
        assert_eq!(traffic(dev, &routes), expected);

        let snmp = "Tcp: RtoAlgorithm\nTcp: 1\n\
            Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n\
            Udp: 100 2 30 90 28 0\nUdpLite: RcvbufErrors\nUdpLite: 5\n";
        let snmp6 = "Udp6InDatagrams \t7\nUdp6InErrors 4\nUdp6RcvbufErrors                \t3\n";
        let expected = Packets {
            received: 107,
            lost: 31,
        };
        assert_eq!(packets(snmp, snmp6), expected);
        assert_eq!(packets("", ""), Packets::default());

        let names = [
            (
                "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n",
                Some("Ubuntu 24.04.3 LTS"),
            ),
            ("PRETTY_NAME=Alpine\n", Some("Alpine")),
            (
                "PRETTY_NAME=\"Distroless\"\nNAME=\"Debian GNU/Linux\"\n",
                None,
            ),
            ("", None),
        ];
        for (text, expected) in names {
            assert_eq!(os_name(text).as_deref(), expected);
        }
        let cpuinfo = "processor\t: 0\nmodel\t\t: 1\nmodel name\t: AMD EPYC 7763\n";
        assert_eq!(processor(cpuinfo), Some("AMD EPYC 7763"));
        assert_eq!(processor("processor\t: 0\nBogoMIPS\t: 50.00\n"), None);
    }

    /// Has used a quarter of the time since the start, and some of everything.
    fn reading(seconds: u64, at: Instant) -> Reading {
        let ticks = |cores| Ticks {
            all: 100 * seconds * cores,
            busy: 25 * seconds * cores,
            stolen: seconds * cores,
        };
        Reading {
            at: at + Duration::from_secs(seconds),
            cpu: ticks(2),
            cores: vec![ticks(1); 2],
            ticks: 20 * seconds,
            resident: 100 * MB,
            load: [0.5, 0.25, 0.125],
            memory: Memory {
                total: 1000 * MB,
                available: 600 * MB,
                free: 200 * MB,
                swap: 0,
                swap_free: 0,
            },
            traffic: HashMap::from([("eth0".to_owned(), (1000 * seconds, 3000 * seconds))]),
            packets: Packets {
                received: 1000 * seconds,
                lost: seconds / 60,
            },
        }
    }

    #[test]
    fn minutes_are_kept() {
        let name = format!("rdns-machine-{}.db", std::process::id());
        let file = std::env::temp_dir().join(name);
        let at = |second: i64| Timestamp::from_second(START + second).unwrap();
        let begin = Instant::now();
        let machine = Machine::open(&file).unwrap();
        assert!(machine.report_at(at(0), 1, 0).unwrap().is_none());
        machine.add(reading(0, begin), at(0)).unwrap();
        assert!(machine.report_at(at(0), 1, 0).unwrap().is_none());
        for second in (5..=300).step_by(5) {
            machine
                .add(reading(second, begin), at(second as i64))
                .unwrap();
        }

        let report = machine.report_at(at(300), 1, 7).unwrap().unwrap();
        let usage = json!({
            "cpu": 25.0, "memory": 40.0, "load": 0.5, "received": 1000.0, "sent": 3000.0,
        });
        assert_eq!(report["now"], usage);
        assert_eq!(
            report["cpu"],
            json!({ "cores": [25.0, 25.0], "steal": 1.0 })
        );
        assert_eq!(report["server"]["cpu"], 10.0);
        let memory = json!({
            "total": 1000 * MB, "server": 100 * MB, "others": 300 * MB, "cache": 400 * MB,
        });
        assert_eq!(report["memory"], memory);
        assert_eq!(report["network"], json!({ "connections": 7, "lost": 5 }));
        assert_eq!(report["first"], time(START));
        let disk = &report["disks"][0];
        assert!(disk["used"].as_u64() < disk["total"].as_u64(), "{disk}");
        assert!(report["server"]["history"].as_u64() > Some(0));

        let known = |report: &Value| {
            let series = report["series"].as_array().unwrap();
            let known = series.iter().filter(|point| point["cpu"] == 25.0).count();
            let unknown = series.iter().filter(|point| point.get("cpu").is_none());
            assert_eq!(known + unknown.count(), series.len());
            known
        };
        // The last one has only begun.
        assert_eq!(known(&report), 6);
        for hours in [6, 24, 72, 168, 720] {
            let report = machine.report_at(at(300), hours, 0).unwrap().unwrap();
            assert_eq!(known(&report), 1, "{hours}");
        }

        // After a restart, only the minute at the end is new.
        machine
            .save(machine.state.lock().unwrap().take().unwrap().minute)
            .unwrap();
        drop(machine);
        let machine = Machine::open(&file).unwrap();
        machine.add(reading(0, begin), at(3000)).unwrap();
        machine.add(reading(5, begin), at(3005)).unwrap();
        let report = machine.report_at(at(3005), 1, 0).unwrap().unwrap();
        assert_eq!(known(&report), 7);
        assert_eq!(report["network"]["lost"], 5);
        // What is too old goes.
        let later = 31 * 24 * HOUR;
        machine.add(reading(10, begin), at(later)).unwrap();
        machine.add(reading(15, begin), at(later + 60)).unwrap();
        let report = machine.report_at(at(later + 60), 720, 0).unwrap().unwrap();
        assert_eq!(report["first"], time(START + later));

        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", file.display()));
        }
    }

    #[test]
    fn warns_when_something_is_full() {
        let text = |problem: Option<Problem>| problem.map(|problem| problem.text);
        let disk = |used| Disk {
            folder: Path::new("/data"),
            used: used * MB,
            total: 40_000 * MB,
        };
        assert_eq!(disk(35_999).problem(), None);
        let expected = "The disk with /data is 90% full, and 3.9 GB are left. Without any, bans, \
                        lists and statistics can't be saved.";
        assert_eq!(text(disk(36_000).problem()).as_deref(), Some(expected));
        let expected = "disk:/data";
        assert_eq!(disk(40_000).problem().unwrap().id, expected);
        assert!(
            text(disk(39_999).problem())
                .unwrap()
                .contains("99% full, and 1.0 MB")
        );

        let memory = |available| Memory {
            total: 2000 * MB,
            available: available * MB,
            ..Memory::default()
        };
        assert_eq!(MemoryCheck::problem(memory(201), 0), None);
        let expected = "92% of the memory is in use, 300 MB of it by this server, and 150 MB are \
                        left. Without any, Linux ends programs, which can be this one.";
        let problem = MemoryCheck::problem(memory(150), 300 * MB);
        assert_eq!(text(problem).as_deref(), Some(expected));

        assert_eq!(folder(Path::new("/data/panel.db")), Path::new("/data"));
        assert_eq!(folder(Path::new("panel.db")), Path::new("."));
        let numbers = [0, 1023, 1024, 15 * MB, 3 << 40].map(bytes);
        assert_eq!(numbers, ["0 B", "1023 B", "1.0 KB", "15 MB", "3.0 TB"]);
    }

    #[test]
    fn warns_when_many_packets_are_lost() {
        let check = PacketCheck::default();
        let begin = Instant::now();
        let note = |minute: u64, received, lost| {
            let at = begin + Duration::from_secs(60 * minute);
            check.note(at, Packets { received, lost })
        };
        // What was before the start doesn't count.
        assert_eq!(note(0, 1_000_000, 5000), None);
        assert_eq!(note(1, 1_000_100, 5099), None, "too few");
        assert_eq!(note(2, 1_020_000, 5150), None, "a small part");
        let problem = note(3, 1_020_000, 5600).unwrap();
        let expected = "600 UDP packets were lost within 10 minutes, 2% of all, since they came \
                        faster than the server could read them.";
        assert_eq!((&*problem.id, &*problem.text), ("packets", expected));
        assert!(note(12, 1_030_000, 5600).is_some());
        assert_eq!(note(14, 1_030_000, 5600), None, "too long ago");
        // As if the counters had started again.
        assert_eq!(note(15, 0, 0), None);
    }

    #[test]
    fn this_machine_can_be_measured() {
        let before = Reading::take().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let now = Reading::take().unwrap();
        let sample = Sample::new(&before, &now);
        assert_eq!(sample.cores.len(), now.cores.len());
        assert!((1.0..100.0).contains(&sample.usage.memory));
        assert!(now.resident > MB && now.memory.total > now.resident);
        let (files, most) = files();
        assert!(files > 2 && most >= Some(files as u64));
        let system = system();
        assert!(
            system["kernel"]
                .as_str()
                .is_some_and(|kernel| !kernel.is_empty())
        );
        assert!(system["started_at"].is_string());
    }
}
