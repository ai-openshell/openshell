// SPDX-License-Identifier: Apache-2.0

//! One-shot record queries through the macOS system DNS service.
#![allow(unsafe_code, reason = "Darwin's dns_sd.h exposes a C callback API")]

use std::cell::UnsafeCell;
use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr::{self, NonNull};
use tokio::sync::{Semaphore, mpsc};

// DNS-SD registration and frame reads can block on the system daemon. A stuck
// native call keeps its permit even after the waiting caller has timed out.
static WORKERS: Semaphore = Semaphore::const_new(64);

// DNSServiceFlags from the macOS SDK's dns_sd.h.
const MORE_COMING: u32 = 0x1;
const ADD: u32 = 0x2;
const RETURN_INTERMEDIATES: u32 = 0x1000;
const ANSWERED_FROM_CACHE: u32 = 0x4000_0000;

type ServiceRef = *mut c_void;
type Callback = unsafe extern "C" fn(
    ServiceRef,
    u32,
    u32,
    i32,
    *const c_char,
    u16,
    u16,
    u16,
    *const c_void,
    u32,
    *mut c_void,
);

// Exported by libSystem on macOS.
unsafe extern "C" {
    fn DNSServiceQueryRecord(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        rrtype: u16,
        class: u16,
        callback: Callback,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: ServiceRef) -> RawFd;
    fn DNSServiceProcessResult(service: ServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service: ServiceRef);
}

// Presentation-format conversion only; never use libresolv for lookups.
#[link(name = "resolv")]
unsafe extern "C" {
    fn res_9_ns_name_pton2(
        src: *const c_char,
        dst: *mut u8,
        capacity: usize,
        len: *mut usize,
    ) -> i32;
}

fn wire_name(owner: &CStr) -> Result<Vec<u8>, Error> {
    let mut wire = [0; 255];
    let mut len = 0;
    // SAFETY: the source is terminated and the output capacity matches the buffer.
    if unsafe { res_9_ns_name_pton2(owner.as_ptr(), wire.as_mut_ptr(), wire.len(), &raw mut len) }
        != 1
    {
        return Err(Error::Malformed);
    }
    Ok(wire[..len].to_vec())
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no such DNS record")]
    NoRecord,
    #[error("no such DNS name")]
    NoName,
    #[error("DNS query timed out")]
    Timeout,
    #[error("DNS-SD service error {0}")]
    Service(i32),
    #[error("malformed DNS-SD record")]
    Malformed,
    #[error("DNS-SD reply exceeds the query budget")]
    Oversized,
    #[error(transparent)]
    Io(#[from] io::Error),
}

fn check_status(status: i32) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        -65_538 => Err(Error::NoName),
        -65_554 => Err(Error::NoRecord),
        -65_568 => Err(Error::Timeout),
        code => Err(Error::Service(code)),
    }
}

/// A change to the records for a query. RDATA is uncompressed DNS wire data.
pub struct Record {
    pub owner: Vec<u8>,
    pub rrtype: u16,
    pub data: Vec<u8>,
    pub ttl: u32,
    pub interface: u32,
    pub added: bool,
    pub more_coming: bool,
}

struct Batch {
    remaining: usize,
    records: Vec<Record>,
    error: Option<Error>,
}

unsafe extern "C" fn callback(
    _: ServiceRef,
    flags: u32,
    interface: u32,
    status: i32,
    owner: *const c_char,
    rrtype: u16,
    class: u16,
    len: u16,
    data: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    // SAFETY: the dedicated operation is driven synchronously by one task and
    // the callback context outlives the service, including cancellation.
    let batch = unsafe { &mut *context.cast::<Batch>() };
    if batch.error.is_some() {
        return;
    }
    if let Err(error) = check_status(status) {
        // All record parameters are undefined on error.
        batch.error = Some(error);
        return;
    }
    if owner.is_null() || data.is_null() || class != 1 {
        batch.error = Some(Error::Malformed);
        return;
    }
    // SAFETY: on success DNS-SD supplies a terminated name and len bytes of RDATA.
    let Ok(owner) = wire_name(unsafe { CStr::from_ptr(owner) }) else {
        batch.error = Some(Error::Malformed);
        return;
    };
    let len = usize::from(len);
    let Some(remaining) = batch.remaining.checked_sub(owner.len() + 10 + len) else {
        batch.error = Some(Error::Oversized);
        return;
    };
    batch.remaining = remaining;
    batch.records.push(Record {
        owner,
        rrtype,
        data: unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) }.to_vec(),
        // DNS-SD returns the original TTL, not remaining lifetime, for cached records.
        ttl: if flags & ANSWERED_FROM_CACHE == 0 {
            ttl
        } else {
            0
        },
        interface,
        added: flags & ADD != 0,
        more_coming: flags & MORE_COMING != 0,
    });
}

struct Service(NonNull<c_void>);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner of a successfully initialized ref.
        unsafe { DNSServiceRefDeallocate(self.0.as_ptr()) };
    }
}

/// A cancellable stream of batches for a single unshared DNS-SD operation.
pub struct Query {
    batches: mpsc::UnboundedReceiver<Result<Vec<Record>, Error>>,
    // Closing this socket wakes the worker even when no DNS response arrives.
    _cancel: UnixStream,
}

impl Query {
    pub async fn start(
        absolute_name: &str,
        rrtype: u16,
        byte_budget: usize,
    ) -> Result<Self, Error> {
        if !absolute_name.ends_with('.') {
            return Err(Error::Malformed);
        }
        let name = CString::new(absolute_name).map_err(|_| Error::Malformed)?;
        let permit = WORKERS
            .acquire()
            .await
            .expect("DNS worker semaphore is never closed");
        let (cancel, watch) = UnixStream::pair()?;
        let (sender, batches) = mpsc::unbounded_channel();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if !sender.is_closed()
                && let Err(error) = drive(&name, rrtype, byte_budget, &watch, &sender)
            {
                let _ = sender.send(Err(error));
            }
        });
        Ok(Self {
            batches,
            _cancel: cancel,
        })
    }

    pub async fn next_batch(&mut self) -> Result<Vec<Record>, Error> {
        self.batches
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS worker stopped"))?
    }
}

fn drive(
    name: &CStr,
    rrtype: u16,
    byte_budget: usize,
    watch: &UnixStream,
    sender: &mpsc::UnboundedSender<Result<Vec<Record>, Error>>,
) -> Result<(), Error> {
    let context = UnsafeCell::new(Batch {
        remaining: byte_budget,
        records: Vec::new(),
        error: None,
    });
    let mut handle = ptr::null_mut();
    // SAFETY: no dispatch queue: only ProcessResult can invoke the callback,
    // synchronously on this worker. The context is not moved or accessed while
    // callbacks run and outlives the service. Interface 0 selects system scope.
    check_status(unsafe {
        DNSServiceQueryRecord(
            &raw mut handle,
            RETURN_INTERMEDIATES,
            0,
            name.as_ptr(),
            rrtype,
            1,
            callback,
            context.get().cast(),
        )
    })?;
    let service = Service(NonNull::new(handle).ok_or(Error::Malformed)?);
    // SAFETY: the newly opened service owns the fd until it is dropped below.
    let fd = unsafe { DNSServiceRefSockFD(service.0.as_ptr()) };
    if fd < 0 {
        return Err(Error::Malformed);
    }

    while wait_for_reply(fd, watch.as_raw_fd())? {
        // SAFETY: handle and context are exclusively driven on this worker.
        check_status(unsafe { DNSServiceProcessResult(service.0.as_ptr()) })?;
        // SAFETY: ProcessResult has returned; no callback can run until the next call.
        let batch = unsafe { &mut *context.get() };
        if let Some(error) = batch.error.take() {
            return Err(error);
        }
        if !batch.records.is_empty() && sender.send(Ok(std::mem::take(&mut batch.records))).is_err()
        {
            break;
        }
    }
    Ok(())
}

fn wait_for_reply(service: RawFd, cancellation: RawFd) -> io::Result<bool> {
    let mut fds = [service, cancellation].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        // SAFETY: both descriptors remain owned by the worker throughout poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
            return Ok(fds[1].revents == 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_callbacks_respect_total_budget_and_cached_ttls() {
        let mut batch = Batch {
            remaining: 2 * (3 + 10 + 4),
            records: vec![],
            error: None,
        };
        let address = [192_u8, 0, 2, 1];
        for flags in [2, 0x4000_0002, 2] {
            // SAFETY: a synchronous callback with the same ownership as drive.
            unsafe {
                callback(
                    ptr::null_mut(),
                    flags,
                    1,
                    0,
                    c"a.".as_ptr(),
                    1,
                    1,
                    4,
                    address.as_ptr().cast(),
                    7,
                    (&raw mut batch).cast(),
                );
            }
        }
        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.records[0].ttl, 7);
        assert_eq!(batch.records[1].ttl, 0);
        assert!(matches!(batch.error, Some(Error::Oversized)));
        assert_eq!(wire_name(c"a\\046b.test.").unwrap(), b"\x03a.b\x04test\x00");
    }

    #[test]
    fn cancellation_wakes_a_worker_without_any_dns_reply() {
        let (service, _daemon) = UnixStream::pair().unwrap();
        let (cancel, watch) = UnixStream::pair().unwrap();
        let worker =
            std::thread::spawn(move || wait_for_reply(service.as_raw_fd(), watch.as_raw_fd()));
        drop(cancel);
        assert!(!worker.join().unwrap().unwrap());
    }
}
