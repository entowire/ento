//! ento for its Android app: the native methods of `com.entowire.app.Native`, and calls back to a
//! `com.entowire.app.Host`. Methods that can fail return the error as a string, or null.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex, Once};

use ento::host::Host;
use ento::keys::KeyProtection;
use ento::runtime::{network_changed, request_stop, run_join, run_provided, status};
use ento::tun::TunRequest;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::refs::Global;
use jni::strings::JNIStr;
use jni::sys::jint;
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};

type JniResult<T> = Result<T, jni::errors::Error>;

/// The Java object that ento asks for tunnels, key encryption and DNS servers.
struct AppHost(Global<JObject<'static>>);

impl AppHost {
    fn new(env: &mut Env, host: &JObject) -> JniResult<Arc<dyn Host>> {
        Ok(Arc::new(Self(env.new_global_ref(host)?)))
    }

    /// Calls Java on whichever thread this is; an exception becomes an error with its message.
    fn call<T>(&self, f: impl FnOnce(&mut Env, &JObject) -> JniResult<T>) -> Result<T, String> {
        let vm = JavaVM::singleton().map_err(|e| e.to_string())?;
        vm.attach_current_thread(|env| -> JniResult<Result<T, String>> {
            Ok(match f(env, &self.0) {
                Ok(v) => Ok(v),
                Err(e) => Err(match env.exception_catch() {
                    Err(jni::errors::Error::CaughtJavaException { msg, .. }) => msg,
                    _ => e.to_string(),
                }),
            })
        })
        .map_err(|e| e.to_string())?
    }

    fn bytes(&self, method: &'static JNIStr, input: &[u8]) -> Result<Vec<u8>, String> {
        self.call(|env, host| {
            let input = env.byte_array_from_slice(input)?;
            let out = env
                .call_method(host, method, jni_sig!("([B)[B"), &[JValue::Object(&input)])?
                .l()?;
            let out = env.cast_local::<JByteArray>(out)?;
            env.convert_byte_array(&out)
        })
    }
}

impl Host for AppHost {
    fn create_tunnel(&self, r: &TunRequest) -> io::Result<OwnedFd> {
        let mut routes: Vec<String> = r.routes.iter().map(|(cidr, _)| cidr.clone()).collect();
        if r.default_route {
            routes.extend(["0.0.0.0/0".into(), "::/0".into()]);
        }
        let request = serde_json::json!({
            "addresses": [format!("{}/{}", r.v4, r.v4_prefix), format!("{}/{}", r.v6, r.v6_prefix)],
            "routes": routes,
            "mtu": r.mtu,
            "dns": r.dns,
        })
        .to_string();
        let fd = self
            .call(|env, host| {
                let request = JString::from_str(env, &request)?;
                env.call_method(
                    host,
                    jni_str!("createTunnel"),
                    jni_sig!("(Ljava/lang/String;)I"),
                    &[JValue::Object(&request)],
                )?
                .i()
            })
            .map_err(io::Error::other)?;
        // The Java side detached it, so it is ours to close.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, String> {
        self.bytes(jni_str!("seal"), secret)
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        self.bytes(jni_str!("unseal"), sealed)
    }

    fn dns_servers(&self) -> Vec<SocketAddr> {
        let list = self.call(|env, host| {
            let list = env
                .call_method(host, jni_str!("dnsServers"), jni_sig!("()Ljava/lang/String;"), &[])?
                .l()?;
            Ok(env.cast_local::<JString>(list)?.to_string())
        });
        list.unwrap_or_default().split_whitespace().filter_map(|s| s.parse().ok()).collect()
    }

    fn external_power(&self) -> bool {
        self.call(|env, host| env.call_method(host, jni_str!("externalPower"), jni_sig!("()Z"), &[])?.z())
            .unwrap_or(false)
    }
}

const LOG_LINES: usize = 500;
static LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// ento prints what it does; in an app that goes nowhere, so keep the last lines for the screen.
fn capture_output() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return;
        }
        let mut output = unsafe {
            libc::dup2(fds[1], 1);
            libc::dup2(fds[1], 2);
            libc::close(fds[1]);
            File::from_raw_fd(fds[0])
        };
        std::thread::spawn(move || {
            let (mut buf, mut rest) = ([0u8; 4096], Vec::new());
            while let Ok(n @ 1..) = output.read(&mut buf) {
                rest.extend_from_slice(&buf[..n]);
                while let Some(end) = rest.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = rest.drain(..=end).collect();
                    let mut log = LOG.lock().unwrap_or_else(|e| e.into_inner());
                    log.push_back(String::from_utf8_lossy(&line[..end]).into_owned());
                    if log.len() > LOG_LINES {
                        log.pop_front();
                    }
                }
            }
        });
    });
}

/// Runs a native method that returns a string or null.
fn string_method<'a>(
    mut env: EnvUnowned<'a>,
    f: impl FnOnce(&mut Env<'a>) -> JniResult<Option<String>>,
) -> JString<'a> {
    env.with_env(|env| match f(env)? {
        Some(s) => JString::from_str(env, s),
        None => Ok(JString::null()),
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_join<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'a>,
    dir: JString<'a>,
    name: JString<'a>,
    invite: JString<'a>,
    host: JObject<'a>,
) -> JString<'a> {
    capture_output();
    string_method(env, |env| {
        let protection = KeyProtection::App(AppHost::new(env, &host)?);
        let (dir, name, invite) = (dir.to_string(), name.to_string(), invite.to_string());
        Ok(run_join(Path::new(&dir), &name, &invite, &protection).err())
    })
}

/// Runs until `stop`. `exit` is a device number, or 0; `network` names the network, or is empty.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_run<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'a>,
    dir: JString<'a>,
    exit: jint,
    network: JString<'a>,
    host: JObject<'a>,
) -> JString<'a> {
    capture_output();
    string_method(env, |env| {
        let host = AppHost::new(env, &host)?;
        let (dir, network) = (dir.to_string(), network.to_string());
        let exit = u32::try_from(exit).ok().filter(|&n| n != 0);
        let network = Some(network.as_str()).filter(|n| !n.is_empty());
        Ok(run_provided(Path::new(&dir), exit, network, host).err())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_stop(_: EnvUnowned, _: JClass) {
    request_stop();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_networkChanged(_: EnvUnowned, _: JClass) {
    network_changed();
}

/// The status as JSON, or null when ento is not running.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_status<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'a>,
    dir: JString<'a>,
) -> JString<'a> {
    string_method(env, |_| {
        let status = status(Path::new(&dir.to_string())).ok();
        Ok(status.and_then(|s| serde_json::to_string(&s).ok()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_entowire_app_Native_log<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'a>,
) -> JString<'a> {
    string_method(env, |_| {
        let log = LOG.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Some(log.iter().map(|l| format!("{l}\n")).collect()))
    })
}
