//! Same-user control channel for the process holding the dirty-cache lock.
use super::NativeMount;
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SOCKET: &str = "mount-control.sock";
const TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST: &[u8; 4] = b"SYN1";
const OK: &[u8; 4] = b"OK01";
const FAILED: &[u8; 4] = b"ERR1";

fn anchored(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), name))
}

fn peer_is_owner(stream: &UnixStream) -> io::Result<()> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != unsafe { libc::geteuid() }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control peer has a different user",
        ));
    }
    Ok(())
}

fn private_dir(path: &Path) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = dir.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache directory is not private to this user",
        ));
    }
    Ok(dir)
}

/// Request a mount-wide barrier from the live mount holding this cache's lock.
/// Success covers writes serialized before the barrier, not later writes. A
/// timeout is an uncertain outcome and must never be interpreted as success.
pub fn sync_mount(
    cache_directory: impl AsRef<Path>,
    mountpoint: impl AsRef<Path>,
) -> io::Result<()> {
    let dir = private_dir(cache_directory.as_ref())?;
    let target = Sha256::digest(fs::canonicalize(mountpoint)?.as_os_str().as_bytes());
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(anchored(&dir, "lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cache lock",
        ));
    }
    match lock.try_lock_exclusive() {
        Ok(()) => {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "cache has no active owner",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    let mut stream = UnixStream::connect(anchored(&dir, SOCKET))?;
    peer_is_owner(&stream)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(REQUEST)?;
    stream.write_all(&target)?;
    let mut response = [0; 4];
    stream.read_exact(&mut response)?;
    match &response {
        OK => Ok(()),
        FAILED => Err(io::Error::other(
            "mount sync failed; preserve the dirty cache",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid mount control response",
        )),
    }
}

pub(super) struct ControlServer {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: File,
}

impl ControlServer {
    pub(super) fn start(mount: Arc<Mutex<NativeMount>>, mountpoint: &Path) -> io::Result<Self> {
        let dir = mount
            .lock()
            .map_err(|_| io::Error::other("mount lock poisoned"))?
            .cache
            .directory()
            .try_clone()?;
        let path = anchored(&dir, SOCKET);
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_socket()
                    && metadata.uid() == unsafe { libc::geteuid() } =>
            {
                fs::remove_file(&path)?
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "unexpected control socket path",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let target = Sha256::digest(mountpoint.as_os_str().as_bytes());
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if peer_is_owner(&stream).is_err() {
                            continue;
                        }
                        if stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .is_err()
                            || stream
                                .set_write_timeout(Some(Duration::from_secs(2)))
                                .is_err()
                        {
                            continue;
                        }
                        let mut request = [0; 4];
                        let mut supplied_target = [0; 32];
                        if stream.read_exact(&mut request).is_err()
                            || &request != REQUEST
                            || stream.read_exact(&mut supplied_target).is_err()
                            || supplied_target != target.as_slice()
                        {
                            continue;
                        }
                        let response = match mount.lock() {
                            Ok(mut mount) => {
                                if mount.sync_all().is_ok() {
                                    OK
                                } else {
                                    FAILED
                                }
                            }
                            Err(_) => FAILED,
                        };
                        let _ = stream.write_all(response);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            stop,
            thread: Some(thread),
            dir,
        })
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // A remote request may still be blocked in Drive. Do not make FUSE
        // teardown wait for it; the worker retains the mount and cache lock.
        if self
            .thread
            .as_ref()
            .is_some_and(|thread| thread.is_finished())
        {
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
        let _ = fs::remove_file(anchored(&self.dir, SOCKET));
    }
}
