// SPDX-License-Identifier: Apache-2.0

//! Absolute-deadline helpers for mediated DNS queue sends and relay replies.

#[cfg(unix)]
use rustix::event::{PollFd, PollFlags, Timespec, poll};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::net::{SendFlags, send, sendto};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::net::{SocketAddr, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsFd as _, BorrowedFd};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// Enqueue `item` on `sender` only if the send completes before `deadline`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub async fn send_before_deadline<T>(
    sender: &tokio::sync::mpsc::Sender<T>,
    item: T,
    deadline: tokio::time::Instant,
) -> bool {
    if tokio::time::Instant::now() >= deadline {
        return false;
    }
    matches!(
        tokio::time::timeout_at(deadline, sender.send(item)).await,
        Ok(Ok(()))
    )
}

#[cfg(unix)]
fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "DNS response write exceeded relay deadline",
    )
}

#[cfg(unix)]
fn remaining_before_deadline(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(timed_out)
}

#[cfg(unix)]
fn poll_writable_until(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = remaining_before_deadline(deadline)?;
        let timeout = Timespec::try_from(remaining).unwrap_or(Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        });
        let mut fds = [PollFd::new(&fd, PollFlags::OUT)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => {
                if Instant::now() >= deadline {
                    return Err(timed_out());
                }
                std::thread::yield_now();
            }
            Ok(_) => {
                let _ = remaining_before_deadline(deadline)?;
                return Ok(());
            }
            Err(Errno::INTR) => {}
            Err(errno) => return Err(io::Error::from(errno)),
        }
    }
}

#[cfg(unix)]
const fn tcp_send_flags() -> SendFlags {
    #[cfg(target_os = "linux")]
    {
        SendFlags::DONTWAIT.union(SendFlags::NOSIGNAL)
    }
    #[cfg(not(target_os = "linux"))]
    {
        SendFlags::DONTWAIT
    }
}

/// Send a UDP DNS response datagram without mutating shared socket flags or
/// timeouts and without blocking past `deadline`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn send_udp_before_deadline(
    socket: &UdpSocket,
    response: &[u8],
    peer: SocketAddr,
    deadline: Instant,
) -> io::Result<()> {
    loop {
        let _ = remaining_before_deadline(deadline)?;
        match sendto(socket, response, SendFlags::DONTWAIT, &peer) {
            Ok(written) if written == response.len() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "truncated UDP DNS response datagram",
                ));
            }
            Err(Errno::INTR) => {}
            Err(errno)
                if errno == Errno::AGAIN
                    || errno == Errno::WOULDBLOCK
                    || errno == Errno::NOBUFS =>
            {
                poll_writable_until(socket.as_fd(), deadline)?;
                if errno == Errno::NOBUFS {
                    std::thread::yield_now();
                }
            }
            Err(errno) => return Err(io::Error::from(errno)),
        }
    }
}

/// RAII guard that restores blocking mode on a dedicated `TcpStream` after a
/// deadline-bounded nonblocking write loop.
#[cfg(unix)]
struct RestoreBlockingGuard<'a>(&'a TcpStream);

#[cfg(unix)]
impl Drop for RestoreBlockingGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.set_nonblocking(false);
    }
}

/// Write a complete TCP DNS response before the absolute `deadline`, bounding
/// cumulative time across partial writes and kernel buffer backpressure.
///
/// Uses nonblocking `send` + `poll` rather than `SO_SNDTIMEO` so repeated
/// partial writes cannot reset the timeout past `deadline`, and restores
/// blocking mode on return for subsequent `read_exact` calls on the same
/// stream.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn write_tcp_all_before_deadline(
    stream: &TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let _ = remaining_before_deadline(deadline)?;
    // macOS/XNU ignores MSG_DONTWAIT on blocking SOCK_STREAM writes when buffers
    // fill, so switch temporarily to nonblocking mode and restore on exit.
    stream.set_nonblocking(true)?;
    let _restore_blocking = RestoreBlockingGuard(stream);
    let flags = tcp_send_flags();
    while !bytes.is_empty() {
        let _ = remaining_before_deadline(deadline)?;
        match send(stream, bytes, flags) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write complete TCP DNS response",
                ));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(errno) if errno == Errno::AGAIN || errno == Errno::WOULDBLOCK => {
                poll_writable_until(stream.as_fd(), deadline)?;
            }
            Err(errno) => return Err(io::Error::from(errno)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn send_before_deadline_accepts_timely_send_and_rejects_expired_or_closed() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u32>(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(
            send_before_deadline(&tx, 1, deadline).await,
            "send completing before deadline must succeed"
        );
        assert_eq!(rx.recv().await, Some(1));

        // Fill the channel and drain one slot before the deadline expires.
        assert!(send_before_deadline(&tx, 2, deadline).await);
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let first = rx.recv().await;
            let second = rx.recv().await;
            (first, second)
        });
        let waiter_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(
            send_before_deadline(&tx, 3, waiter_deadline).await,
            "blocked send unblocked before deadline must succeed"
        );
        assert_eq!(drain.await.unwrap(), (Some(2), Some(3)));

        // Already-expired deadline must be rejected even when capacity exists.
        let (expired_tx, _expired_rx) = tokio::sync::mpsc::channel::<u32>(1);
        let expired = tokio::time::Instant::now();
        assert!(!send_before_deadline(&expired_tx, 4, expired).await);

        // Full channel timing out past deadline returns false.
        let (full_tx, _full_rx) = tokio::sync::mpsc::channel::<u32>(1);
        full_tx.try_send(5).unwrap();
        let short_deadline = tokio::time::Instant::now() + Duration::from_millis(25);
        assert!(!send_before_deadline(&full_tx, 6, short_deadline).await);

        // Closed receiver returns false.
        let (closed_tx, closed_rx) = tokio::sync::mpsc::channel::<u32>(1);
        drop(closed_rx);
        let open_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(!send_before_deadline(&closed_tx, 7, open_deadline).await);
    }

    #[cfg(unix)]
    #[test]
    fn send_udp_before_deadline_delivers_timely_reply_and_respects_expired_deadline() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = receiver.local_addr().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();

        let expired = Instant::now();
        let err = send_udp_before_deadline(&sender, b"expired", peer, expired)
            .expect_err("expired UDP deadline must fail without sending");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let deadline = Instant::now() + Duration::from_secs(1);
        send_udp_before_deadline(&sender, b"dns-reply", peer, deadline).unwrap();
        let mut buf = [0_u8; 32];
        let (len, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"dns-reply");
        assert_eq!(
            sender.write_timeout().unwrap(),
            None,
            "UDP helper must not mutate shared socket write timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_tcp_all_before_deadline_delivers_complete_reply_and_bounds_partial_writes() {
        use rustix::net::sockopt;
        use std::io::Read as _;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // 1. Happy path: complete write before deadline, and blocking mode is
        // restored for subsequent reads on a persistent TCP DNS stream.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = vec![0x5A_u8; 64 * 1024];
        let expected_len = payload.len();
        let reader = std::thread::spawn(move || {
            use std::io::Write as _;
            let (mut server, _) = listener.accept().unwrap();
            let mut received = vec![0_u8; expected_len];
            server.read_exact(&mut received).unwrap();
            std::thread::sleep(Duration::from_millis(25));
            server.write_all(b"pong").unwrap();
            received
        });
        let mut client = openshell_core::net::connect_std_tcp_nodelay_best_effort(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write_tcp_all_before_deadline(&client, &payload, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut echo = [0_u8; 4];
        client
            .read_exact(&mut echo)
            .expect("blocking mode must be restored for subsequent reads on the TCP stream");
        assert_eq!(&echo, b"pong");
        assert_eq!(reader.join().unwrap(), payload);

        // 2. Expired deadline fails immediately without writing.
        let err = write_tcp_all_before_deadline(&client, b"late", Instant::now())
            .expect_err("expired TCP deadline must fail immediately");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // 3. Slow-draining peer forcing repeated partial writes must still fail
        // at the single absolute deadline rather than resetting per write.
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let bytes_read_reader = Arc::clone(&bytes_read);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let slow_reader = std::thread::spawn(move || {
            let (mut server, _) = slow_listener.accept().unwrap();
            let _ = sockopt::set_socket_recv_buffer_size(&server, 16_384);
            let _ = server.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = ready_tx.send(());
            let mut chunk = [0_u8; 1024];
            while !stop_reader.load(Ordering::Acquire) {
                match server.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        bytes_read_reader.fetch_add(n, Ordering::AcqRel);
                        std::thread::sleep(Duration::from_millis(35));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });

        let slow_client =
            openshell_core::net::connect_std_tcp_nodelay_best_effort(slow_addr).unwrap();
        let _ = sockopt::set_socket_send_buffer_size(&slow_client, 16_384);
        ready_rx.recv().unwrap();
        let large_payload = vec![0xAB_u8; 4 * 1024 * 1024];
        let started = Instant::now();
        let absolute_deadline = started + Duration::from_millis(120);
        let timeout_err =
            write_tcp_all_before_deadline(&slow_client, &large_payload, absolute_deadline)
                .expect_err("slow partial TCP writes must abort at the absolute deadline");
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Release);
        drop(slow_client);
        slow_reader.join().unwrap();

        assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed >= Duration::from_millis(100),
            "write aborted too early ({elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "partial TCP writes stretched past the 120ms absolute deadline ({elapsed:?})"
        );
        let observed = bytes_read.load(Ordering::Acquire);
        assert!(
            observed > 0 && observed < large_payload.len(),
            "expected partial progress before deadline, observed {observed} bytes"
        );
    }
}
