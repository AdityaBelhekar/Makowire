//! Finds, freezes, continues and ends processes on this computer.
//!
//! A process ID is reused after its process ends. So a process is always named by
//! its ID *and* start time, and the time is checked again right before acting.

use serde::{Deserialize, Serialize};
use std::io;
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    /// Windows: 100 ns steps since 1601, exact. Elsewhere as `now` counts, which `ps` can
    /// only give to within a second or two.
    pub start: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Gone,
    Running,
    Frozen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Freeze,
    Continue,
    End,
}

/// Seconds since the computer started on Linux, and since 1970 on macOS. Linux only knows how
/// long a program has been running. Counted back from the clock, that would change when the
/// clock is corrected, and a frozen program would not be found again.
pub fn now() -> io::Result<u64> {
    if cfg!(target_os = "linux") {
        let up = std::fs::read_to_string("/proc/uptime")?;
        let seconds = up.split('.').next().and_then(|s| s.parse().ok());
        return seconds.ok_or_else(|| io::Error::other("can't read /proc/uptime"));
    }
    clock()
}

/// Seconds since 1970.
pub fn clock() -> io::Result<u64> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    Ok(now.map_err(io::Error::other)?.as_secs())
}

/// Two readings of one start time are always closer than this.
const NEAR: u64 = if cfg!(windows) { 1 } else { 3 };

impl Proc {
    pub fn is(&self, other: &Proc) -> bool {
        self.pid == other.pid && self.start.abs_diff(other.start) < NEAR
    }
}

/// `roots` and everything they started, parents first. A process whose parent has
/// ended can't be traced this way.
pub fn family(roots: &[Proc], all: &[Proc]) -> Vec<Proc> {
    let mut found = roots.to_vec();
    let mut next = 0;
    while next < found.len() {
        let parent = found[next].clone();
        next += 1;
        for p in all {
            // If it is older than its "parent", that ID was reused.
            let child = p.parent == parent.pid && p.start + NEAR > parent.start;
            if child && !found.iter().any(|f| f.pid == p.pid) {
                found.push(p.clone());
            }
        }
    }
    found
}

pub use os::{act, list, states};

#[cfg(windows)]
mod os {
    use super::*;
    use std::collections::HashMap;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;

    // Not in the official headers, but unchanged since Windows XP, and what debuggers
    // and Process Explorer use. The documented way, thread by thread, can miss one.
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(process: HANDLE) -> i32;
        fn NtResumeProcess(process: HANDLE) -> i32;
        fn NtQueryInformationThread(
            thread: HANDLE,
            class: i32,
            out: *mut u32,
            size: u32,
            written: *mut u32,
        ) -> i32;
    }
    const THREAD_SUSPEND_COUNT: i32 = 35;

    fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a valid handle that nothing else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    fn open(pid: u32, access: u32) -> io::Result<OwnedHandle> {
        // SAFETY: takes no pointers.
        owned(unsafe { OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
    }

    fn start(process: &OwnedHandle) -> io::Result<u64> {
        let mut t = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut t;
        // SAFETY: the handle is open and all four pointers are valid.
        let ok = unsafe { GetProcessTimes(process.as_raw_handle(), created, exited, kernel, user) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    pub fn list() -> io::Result<Vec<Proc>> {
        let mut found = vec![];
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            // SAFETY: plain numbers, for which zero is valid.
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: the snapshot stays open, and `entry` is valid and states its size.
        unsafe {
            let all = owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0))?;
            let mut more = Process32FirstW(all.as_raw_handle(), &mut entry);
            while more != 0 {
                let pid = entry.th32ProcessID;
                // Windows' own protected processes can't be opened. None belongs to a session.
                if let Ok(start) = open(pid, 0).and_then(|p| start(&p)) {
                    let name = &entry.szExeFile;
                    let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
                    found.push(Proc {
                        pid,
                        parent: entry.th32ParentProcessID,
                        start,
                        name: String::from_utf16_lossy(&name[..end]),
                    });
                }
                more = Process32NextW(all.as_raw_handle(), &mut entry);
            }
        }
        Ok(found)
    }

    pub fn states(procs: &[Proc]) -> io::Result<Vec<State>> {
        let running = list()?;
        // Per process: does it have a thread that isn't suspended?
        let mut active: HashMap<u32, bool> = HashMap::new();
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        // SAFETY: as in `list`.
        unsafe {
            let all = owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0))?;
            let mut more = Thread32First(all.as_raw_handle(), &mut entry);
            while more != 0 {
                let pid = entry.th32OwnerProcessID;
                if procs.iter().any(|p| p.pid == pid) {
                    *active.entry(pid).or_default() |= !suspended(entry.th32ThreadID);
                }
                more = Thread32Next(all.as_raw_handle(), &mut entry);
            }
        }
        Ok(procs
            .iter()
            .map(|p| match active.get(&p.pid) {
                _ if !running.iter().any(|r| r.is(p)) => State::Gone,
                // It has ended, but something still holds a handle to it.
                None => State::Gone,
                Some(true) => State::Running,
                Some(false) => State::Frozen,
            })
            .collect())
    }

    fn suspended(thread: u32) -> bool {
        let mut count = 0;
        // SAFETY: the handle is open, and `count` is as large as stated.
        unsafe {
            let Ok(thread) = owned(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, thread)) else {
                return false;
            };
            NtQueryInformationThread(
                thread.as_raw_handle(),
                THREAD_SUSPEND_COUNT,
                &mut count,
                4,
                std::ptr::null_mut(),
            ) == 0
                && count > 0
        }
    }

    pub fn act(p: &Proc, act: Act) -> io::Result<()> {
        let access = match act {
            Act::End => PROCESS_TERMINATE,
            _ => PROCESS_SUSPEND_RESUME,
        };
        // While this handle is open, the ID can't be given to another process.
        let process = open(p.pid, access)?;
        if start(&process)? != p.start {
            return Err(io::Error::other(
                "the process ID now belongs to another program",
            ));
        }
        let handle = process.as_raw_handle();
        // SAFETY: the handle is open with the access these need.
        let ok = unsafe {
            match act {
                Act::Freeze => NtSuspendProcess(handle) >= 0,
                Act::Continue => NtResumeProcess(handle) >= 0,
                Act::End => TerminateProcess(handle, 1) != 0,
            }
        };
        if ok {
            return Ok(());
        }
        Err(match act {
            Act::End => io::Error::last_os_error(),
            _ => io::Error::other("Windows refused"),
        })
    }
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::process::Command;

    /// Every process, and whether it is stopped. Ended ones that wait for their parent
    /// to notice are left out.
    fn all() -> io::Result<Vec<(Proc, bool)>> {
        // A fixed path, so that a session can't put its own `ps` in front.
        let out = Command::new("/bin/ps")
            // One -o each: a Mac takes all that follows a "=" as the heading.
            .args(["-A", "-o", "pid=", "-o", "ppid=", "-o", "etime="])
            .args(["-o", "stat=", "-o", "comm="])
            .env("LC_ALL", "C")
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other("ps failed"));
        }
        let now = now()?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| parse(l, now))
            .collect())
    }

    fn parse(line: &str, now: u64) -> Option<(Proc, bool)> {
        let mut words = line.split_whitespace();
        let pid = words.next()?.parse().ok()?;
        let parent = words.next()?.parse().ok()?;
        let age = seconds(words.next()?)?;
        let stat = words.next()?;
        let name = words.collect::<Vec<_>>().join(" ");
        let name = name.rsplit('/').next().unwrap_or_default().to_owned();
        let start = now.saturating_sub(age);
        let p = Proc {
            pid,
            parent,
            start,
            name,
        };
        (!stat.starts_with('Z')).then(|| (p, stat.starts_with(['T', 't'])))
    }

    /// `[[days-]hours:]minutes:seconds`
    fn seconds(etime: &str) -> Option<u64> {
        let (days, rest) = etime.split_once('-').unwrap_or(("0", etime));
        let clock = rest.split(':').try_fold(0, |sum: u64, part| {
            Some(sum * 60 + part.parse::<u64>().ok()?)
        })?;
        Some(days.parse::<u64>().ok()? * 86_400 + clock)
    }

    pub fn list() -> io::Result<Vec<Proc>> {
        Ok(all()?.into_iter().map(|(p, _)| p).collect())
    }

    pub fn states(procs: &[Proc]) -> io::Result<Vec<State>> {
        let all = all()?;
        Ok(procs
            .iter()
            .map(|p| match all.iter().find(|(other, _)| other.is(p)) {
                None => State::Gone,
                Some((_, true)) => State::Frozen,
                Some((_, false)) => State::Running,
            })
            .collect())
    }

    // ponytail: the process could end, and its ID be reused, between the check and the
    // signal. IDs are handed out in order, so that takes thousands of new processes in
    // a few milliseconds. Linux's pidfd closes the gap, but macOS has nothing like it.
    pub fn act(p: &Proc, act: Act) -> io::Result<()> {
        if states(std::slice::from_ref(p))? == [State::Gone] {
            return Err(io::Error::other("the process has ended"));
        }
        let signal = match act {
            Act::Freeze => "-STOP",
            Act::Continue => "-CONT",
            Act::End => "-KILL",
        };
        let out = Command::new("/bin/kill")
            .args([signal, &p.pid.to_string()])
            .output()?;
        if out.status.success() {
            return Ok(());
        }
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }

    #[test]
    fn reads_ps() {
        assert_eq!(seconds("00:07"), Some(7));
        assert_eq!(seconds("02:03:04"), Some(7384));
        assert_eq!(seconds("1-00:00:01"), Some(86_401));
        assert_eq!(seconds("-"), None);
        let (p, frozen) = parse("  12  1  01:00 T+ /opt/My App/claude", 100).unwrap();
        assert_eq!((p.pid, p.parent, p.start), (12, 1, 40));
        assert_eq!((p.name.as_str(), frozen), ("claude", true));
        assert!(parse("12 1 01:00 Z (claude)", 100).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_family_is_only_what_the_session_started() {
        let p = |pid, parent, start| Proc {
            pid,
            parent,
            start,
            name: String::new(),
        };
        let all = [
            p(1, 0, 10),
            p(5, 1, 100), // the session
            p(6, 5, 110),
            p(7, 6, 120),
            p(8, 5, 50), // older than its "parent": 5 is a reused ID
            p(9, 1, 130),
            p(0, 0, 0), // its own parent
        ];
        let pids: Vec<_> = family(&all[1..2], &all).iter().map(|p| p.pid).collect();
        assert_eq!(pids, [5, 6, 7]);
        assert_eq!(family(&all[6..], &all[6..]).len(), 1);
    }
}
