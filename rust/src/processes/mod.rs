use std::io;
use std::mem::size_of;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
};

use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

#[derive(Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

struct Snapshot(HANDLE);

impl Drop for Snapshot {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn get_processes() -> io::Result<Vec<ProcessInfo>> {
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };

    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    let snapshot = Snapshot(handle);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut processes = Vec::new();

    let mut result = unsafe { Process32FirstW(snapshot.0, &mut entry) };

    loop {
        if result == 0 {
            let error = io::Error::last_os_error();

            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }

            return Err(error);
        }

        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());

        processes.push(ProcessInfo {
            pid: entry.th32ProcessID,
            name: String::from_utf16_lossy(&entry.szExeFile[..end]),
        });

        result = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }

    processes.sort_unstable_by_key(|p| p.pid);

    Ok(processes)
}
