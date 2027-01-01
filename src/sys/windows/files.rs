//! Files that only administrators, the system and their owner can read.

use std::fs::File;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{DEFAULT_DIR, check, check_bool, normalize_path, wide};

pub(super) const MAX_LOG_BYTES: u64 = 5 << 20;

/// Full access for the system, administrators and the owner, and for nobody else.
const PRIVATE_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
/// The same, also for what is created in the directory.
const PRIVATE_DIR: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

/// A security descriptor that Windows allocated.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    fn parse(text: &str) -> io::Result<Self> {
        let mut sd = null_mut();
        check_bool(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(text).as_ptr(), 1, &mut sd, null_mut())
        })?;
        Ok(Self(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

/// Lets only administrators, the system and the owner use a file or directory that exists.
pub(super) fn protect(path: &Path, dir: bool) -> io::Result<()> {
    let sd = Descriptor::parse(if dir { PRIVATE_DIR } else { PRIVATE_FILE })?;
    let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
    check_bool(unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) })?;
    check(unsafe {
        SetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    })
}

/// Creates the directory for the state, if it is not there. Everybody may create directories in
/// `C:\ProgramData`, so one that somebody else put there is not used.
pub fn create_state_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let sd = Descriptor::parse(PRIVATE_DIR)?;
    if unsafe { CreateDirectoryW(wide(dir).as_ptr(), &sd.attributes()) } != 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() != io::ErrorKind::AlreadyExists && !dir.is_dir() => return Err(e),
        _ => {}
    }
    if normalize_path(dir) != normalize_path(Path::new(DEFAULT_DIR)) {
        return Ok(());
    }
    let owner = owner_of(dir)?;
    if !owner.is_trusted()? {
        return Err(io::Error::other(
            "it belongs to another user; remove it as administrator if it is not needed",
        ));
    }
    match readable_by_others(dir) {
        Some(_) => protect(dir, true),
        None => Ok(()),
    }
}

/// Creates a new file that only administrators, the system and this user can read.
pub fn create_private(path: &Path) -> io::Result<File> {
    let sd = Descriptor::parse(PRIVATE_FILE)?;
    let h = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sd.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(h) })
}

/// If other users can read the file, says so and what to do.
pub fn readable_by_others(path: &Path) -> Option<String> {
    let owner = owner_of(path).ok()?;
    let mut dacl: *mut ACL = null_mut();
    let mut sd = null_mut();
    check(unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    })
    .ok()?;
    let _free = Descriptor(sd);
    let others = match unsafe { dacl.as_ref() } {
        // No list means that everybody may do everything.
        None => true,
        Some(list) => (0..u32::from(list.AceCount)).any(|i| {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                return false;
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            // Type 0 is the one that allows; the others refuse, audit or are not used for files.
            if unsafe { (*ace).Header.AceType } != 0 {
                return false;
            }
            let sid: PSID = unsafe { &raw mut (*ace).SidStart }.cast();
            let known = [WinLocalSystemSid, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid]
                .iter()
                .any(|&kind| unsafe { IsWellKnownSid(sid, kind) } != 0);
            !known && unsafe { EqualSid(sid, owner.sid) } == 0
        }),
    };
    others.then(|| {
        format!(
            "other users can read it; use 'icacls \"{}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F *S-1-3-4:F'",
            path.display()
        )
    })
}

/// Who owns a file.
pub struct Owner {
    sid: PSID,
    /// Holds the memory of `sid`.
    _sd: Descriptor,
}

impl Owner {
    /// Whether it is the system, the administrators or this user.
    fn is_trusted(&self) -> io::Result<bool> {
        let system = [WinLocalSystemSid, WinBuiltinAdministratorsSid]
            .iter()
            .any(|&kind| unsafe { IsWellKnownSid(self.sid, kind) } != 0);
        if system {
            return Ok(true);
        }
        let token = process_token(TOKEN_QUERY)?;
        // The user's name in Windows' form takes at most 68 bytes after the structure.
        let mut buf = [0u64; 16];
        let mut len = 0;
        check_bool(unsafe {
            GetTokenInformation(raw(&token), TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len)
        })?;
        let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        Ok(unsafe { EqualSid(self.sid, user.User.Sid) } != 0)
    }
}

pub fn owner_of(path: &Path) -> io::Result<Owner> {
    let (mut sid, mut sd) = (null_mut(), null_mut());
    check(unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    })?;
    Ok(Owner { sid, _sd: Descriptor(sd) })
}

pub fn set_owner(path: &Path, owner: &Owner) -> io::Result<()> {
    if unsafe { EqualSid(owner_of(path)?.sid, owner.sid) } != 0 {
        return Ok(());
    }
    // Administrators may give files to others, but must say that they want to.
    let token = process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: unsafe { std::mem::zeroed() },
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    check_bool(unsafe {
        LookupPrivilegeValueW(null(), wide("SeRestorePrivilege").as_ptr(), &mut privileges.Privileges[0].Luid)
    })?;
    check_bool(unsafe { AdjustTokenPrivileges(raw(&token), 0, &privileges, 0, null_mut(), null_mut()) })?;
    check(unsafe {
        SetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner.sid,
            null_mut(),
            null(),
            null(),
        )
    })
}

fn raw(h: &OwnedHandle) -> HANDLE {
    use std::os::windows::io::AsRawHandle;
    h.as_raw_handle()
}

fn process_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    check_bool(unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) })?;
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Replaces `to` with `from`, retrying briefly if antivirus or a concurrent reader holds a transient lock.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    for attempt in 0..10 {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e)
                if attempt < 9
                    && matches!(
                        e.raw_os_error().map(|c| c as u32),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                    ) =>
            {
                std::thread::sleep(Duration::from_millis(10 + attempt * 5));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Opens the service's log to add to it; only administrators and the system can read it.
pub(super) fn open_log(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        create_state_dir(dir)?;
    }
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = replace_file(path, &path.with_extension("log.1"));
    }
    match create_private(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    File::options()
        .append(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
}

/// Windows has no socket files that ento talks to other programs with.
pub fn is_socket(_: &std::fs::Metadata) -> bool {
    false
}
