//! Windows slows windowless background processes (power throttling, "efficiency
//! mode"): every one of hc's. A program that repaints with thousands of small
//! console writes then draws several times slower than in a terminal window.
//! The setting is per process and not inherited, so each one is opted out:
//! the core and holder at startup, a terminal's console host when it is
//! made, and everything the terminal runs as its job reports it.

use super::windows::check;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::IO::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::SystemServices::*;
use windows_sys::Win32::System::Threading::*;

/// Runs `process` at full speed. Best effort: a Windows without the setting
/// has no throttling to opt out of.
fn full_speed(process: HANDLE) {
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: 0,
    };
    let size = size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32;
    unsafe { SetProcessInformation(process, ProcessPowerThrottling, (&raw const state).cast(), size) };
}

fn full_speed_pid(pid: u32) {
    unsafe {
        let raw = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if !raw.is_null() {
            let process = OwnedHandle::from_raw_handle(raw as RawHandle);
            full_speed(process.as_raw_handle() as HANDLE);
        }
    }
}

/// The core or the holder itself.
pub fn this_process() {
    full_speed(unsafe { GetCurrentProcess() });
}

/// The console hosts this process started for its pseudo consoles. They are
/// not in a terminal's job.
pub fn console_hosts() {
    unsafe {
        let me = GetCurrentProcessId();
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return;
        }
        let snap = OwnedHandle::from_raw_handle(snap as RawHandle);
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.as_raw_handle() as HANDLE, &mut entry);
        while ok != 0 {
            let name = String::from_utf16_lossy(&entry.szExeFile);
            let name = name.trim_end_matches('\0');
            if entry.th32ParentProcessID == me
                && ["conhost.exe", "OpenConsole.exe"].iter().any(|h| name.eq_ignore_ascii_case(h))
            {
                full_speed_pid(entry.th32ProcessID);
            }
            ok = Process32NextW(snap.as_raw_handle() as HANDLE, &mut entry);
        }
    }
}

/// Opts out every process that joins `job`, as the job reports it. One port
/// and one thread serve every terminal's job for the life of the process, so
/// nothing is left behind when a terminal's job is closed while busy.
pub fn job(job: HANDLE) -> io::Result<()> {
    // A raw HANDLE isn't Send, so the port is kept as a usize.
    static PORT: OnceLock<Option<usize>> = OnceLock::new();
    let port = *PORT.get_or_init(|| unsafe {
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
        if port.is_null() {
            return None;
        }
        let raw = port as usize;
        let watch = move || {
            loop {
                let (mut message, mut key, mut overlapped) = (0u32, 0usize, null_mut());
                if GetQueuedCompletionStatus(raw as HANDLE, &mut message, &mut key, &mut overlapped, INFINITE) == 0 {
                    break;
                }
                // The process id comes in the overlapped pointer's place.
                if message == JOB_OBJECT_MSG_NEW_PROCESS {
                    full_speed_pid(overlapped as usize as u32);
                }
            }
        };
        if std::thread::Builder::new().name("hc-full-speed".into()).spawn(watch).is_err() {
            CloseHandle(port);
            return None;
        }
        Some(raw)
    });
    let Some(port) = port else {
        return Err(io::Error::other("no completion port for power throttling"));
    };
    let link = JOBOBJECT_ASSOCIATE_COMPLETION_PORT { CompletionKey: null_mut(), CompletionPort: port as HANDLE };
    unsafe {
        check(SetInformationJobObject(
            job,
            JobObjectAssociateCompletionPortInformation,
            (&raw const link).cast(),
            size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
        ))
    }
}
