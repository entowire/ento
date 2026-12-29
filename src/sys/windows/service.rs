//! ento as a Windows service.

use std::io;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR,
};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
use windows_sys::Win32::System::Services::*;

use super::{check_bool, files, set_stop, wide};

const NAME: &str = "ento";

/// A handle of the service manager or of a service.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl Handle {
    fn new(h: SC_HANDLE) -> io::Result<Self> {
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }

    fn manager(access: u32) -> io::Result<Self> {
        Self::new(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    fn service(name: &str, access: u32) -> io::Result<Self> {
        let manager = Self::manager(SC_MANAGER_CONNECT)?;
        Self::new(unsafe { OpenServiceW(manager.0, wide(name).as_ptr(), access) })
    }

    fn control(&self, code: u32) -> io::Result<()> {
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        check_bool(unsafe { ControlService(self.0, code, &mut status) })
    }

    /// Stops the service and waits until it did.
    fn stop(&self) -> io::Result<()> {
        match self.control(SERVICE_CONTROL_STOP) {
            Err(e) if is(&e, ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
            r => r?,
        }
        for _ in 0..100 {
            let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            check_bool(unsafe { QueryServiceStatus(self.0, &mut status) })?;
            if status.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

/// Sends a control code to a service.
pub(super) fn control(name: &str, code: u32) -> io::Result<()> {
    Handle::service(name, SERVICE_PAUSE_CONTINUE)?.control(code)
}

/// Our program, if only administrators can change it: the service has all rights, so whoever could replace
/// its program would have them too.
fn program() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let safe = std::env::var_os("ProgramFiles").is_some_and(|dir| exe.starts_with(dir));
    if !safe {
        return Err(format!(
            "{} is not in 'Program Files', where only administrators can change it; use ento's installer",
            exe.display()
        ));
    }
    Ok(exe)
}

/// Makes the service, if it is not there, and starts it again.
pub fn install_service() -> Result<(), String> {
    let exe = program()?;
    let failed = |e: io::Error| match e.kind() {
        io::ErrorKind::PermissionDenied => "permission denied (run it as administrator)".to_string(),
        _ => format!("service: {e}"),
    };
    let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE).map_err(failed)?;
    let command = wide(format!("\"{}\" service run", exe.display()));
    let made = Handle::new(unsafe {
        CreateServiceW(
            manager.0,
            wide(NAME).as_ptr(),
            wide("ento network").as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    });
    let service = match made {
        Err(e) if is(&e, ERROR_SERVICE_EXISTS) => Handle::service(NAME, SERVICE_ALL_ACCESS),
        s => s,
    }
    .map_err(failed)?;
    describe(&service);
    service.stop().map_err(failed)?;
    match check_bool(unsafe { StartServiceW(service.0, 0, null()) }) {
        Err(e) if is(&e, ERROR_SERVICE_ALREADY_RUNNING) => Ok(()),
        r => r.map_err(failed),
    }
}

/// A text for people, and a new start 2 s after a failure.
fn describe(service: &Handle) {
    let mut text = wide("Connects this computer to its ento network.");
    let description = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    let mut again = SC_ACTION { Type: SC_ACTION_RESTART, Delay: 2000 };
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 60,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: 1,
        lpsaActions: &mut again,
    };
    // Also after an error that ento reported itself, not only after a crash.
    let always = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    unsafe {
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&raw const description).cast());
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const failure).cast());
        ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const always).cast());
    }
}

pub fn uninstall_service() -> Result<(), String> {
    let service = match Handle::service(NAME, SERVICE_ALL_ACCESS) {
        Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err("permission denied (run it as administrator)".into());
        }
        s => s.map_err(|e| format!("service: {e}"))?,
    };
    service.stop().map_err(|e| format!("stop the service: {e}"))?;
    check_bool(unsafe { DeleteService(service.0) }).map_err(|e| format!("remove the service: {e}"))
}

type Work = Box<dyn FnOnce() -> Result<(), String> + Send>;
/// What the service does, and the file for its output.
static WORK: Mutex<Option<(PathBuf, Work)>> = Mutex::new(None);
static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static STATE: AtomicU32 = AtomicU32::new(SERVICE_START_PENDING);

fn report(state: u32, failed: bool) {
    STATE.store(state, Ordering::SeqCst);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: if failed { ERROR_SERVICE_SPECIFIC_ERROR } else { 0 },
        dwServiceSpecificExitCode: u32::from(failed),
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_STOP_PENDING { 10_000 } else { 0 },
    };
    unsafe { SetServiceStatus(STATUS.load(Ordering::SeqCst) as _, &status) };
}

unsafe extern "system" fn on_control(
    code: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    _: *mut core::ffi::c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, false);
            set_stop(true);
        }
        SERVICE_CONTROL_INTERROGATE => report(STATE.load(Ordering::SeqCst), false),
        _ => return 120, // not implemented
    }
    0
}

fn write_output_to(log: &Path) {
    // Without a log it still works.
    if let Ok(file) = files::open_log(log) {
        let h = file.as_raw_handle();
        unsafe {
            SetStdHandle(STD_OUTPUT_HANDLE, h);
            SetStdHandle(STD_ERROR_HANDLE, h);
        }
        let _ = file.into_raw_handle(); // stays open until the end
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let status = unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(on_control), null()) };
    STATUS.store(status as _, Ordering::SeqCst);
    // An installer may have made the service without these.
    if let Ok(service) = Handle::service(NAME, SERVICE_ALL_ACCESS) {
        describe(&service);
    }
    let work = WORK.lock().unwrap_or_else(|e| e.into_inner()).take();
    report(SERVICE_RUNNING, false);
    if let Some((log, _)) = &work {
        write_output_to(log);
    }
    let failed = match work.map(|(_, work)| work()) {
        Some(Err(e)) => {
            eprintln!("ento: {e}");
            true
        }
        _ => false,
    };
    report(SERVICE_STOPPED, failed);
}

/// Runs `work` as the service, with its output in the file `log`. Only Windows' service manager can start it.
pub fn run_service(log: &Path, work: Work) -> Result<(), String> {
    *WORK.lock().unwrap_or_else(|e| e.into_inner()) = Some((log.to_path_buf(), work));
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
    ];
    check_bool(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }).map_err(|e| {
        if is(&e, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            "only Windows starts this; use 'ento service install'".to_string()
        } else {
            format!("service: {e}")
        }
    })
}
