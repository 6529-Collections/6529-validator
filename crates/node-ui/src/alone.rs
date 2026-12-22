//! A port the page shares with no other program (B130).
//!
//! On Windows a socket bound to 127.0.0.1:PORT, even with
//! `SO_EXCLUSIVEADDRUSE`, does not stop another program from binding
//! 0.0.0.0:PORT or [::]:PORT beside it, and then the two share the port's
//! traffic in ways that depend on the address used. On macOS, Node's
//! servers set `SO_REUSEADDR`, which lets a wildcard bind sit beside the
//! page too: a tester's 6529 Desktop passed its free-port test with the
//! validator on 127.0.0.1:6529, its own server could not listen, and its
//! window, which loads http://localhost:6529, showed the validator's page.
//! The port of this install's own, drawn at random, is the fix everywhere.
//!
//! On Windows the page also keeps the rest of its port: the listening
//! socket takes 127.0.0.1:PORT with `SO_EXCLUSIVEADDRUSE`, so no program
//! can share that address, and, for a page on 127.0.0.1, the same port on
//! 0.0.0.0, [::] and [::1] is held too: bound, never listening, so nothing
//! answers there (a browser that tries `localhost` on [::1] first is
//! refused and goes on to 127.0.0.1) and nothing on the network can
//! connect. Another program's bind on that port then fails, and it picks
//! another. Right after a restart the port's last connections can still be
//! closing (TIME_WAIT), which an exclusive bind refuses; the page then
//! takes 127.0.0.1:PORT without the option rather than move to another
//! port, and the holds still stop a wildcard bind.
//!
//! Elsewhere the socket is std's: Linux refuses another bind on a port
//! with a listening socket, and macOS gives 127.0.0.1's traffic to the most
//! specific bind, the page's. The app and `validator` check the page's
//! identity before they trust it (crate::identity).

use std::net::{SocketAddr, TcpListener};

/// What is held beside the listener for as long as the page runs.
#[derive(Debug, Default)]
pub struct Held {
    /// The same port on 0.0.0.0, [::] and [::1] (Windows).
    #[cfg(windows)]
    _others: Vec<socket2::Socket>,
}

/// Listens on `addr` alone. `whole_port`: a page on 127.0.0.1 whose port
/// another program holds on 0.0.0.0, [::] or [::1] counts as refused (this
/// install's own port moves on); otherwise those are held when they can be.
///
/// # Errors
///
/// The system's, as `TcpListener::bind` gives them.
pub fn listen(addr: SocketAddr, whole_port: bool) -> std::io::Result<(TcpListener, Held)> {
    #[cfg(windows)]
    {
        windows::listen(addr, whole_port)
    }
    #[cfg(not(windows))]
    {
        let _ = whole_port;
        Ok((TcpListener::bind(addr)?, Held::default()))
    }
}

#[cfg(windows)]
mod windows {
    use super::Held;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};

    /// std's backlog.
    const BACKLOG: i32 = 128;

    /// A TCP socket for `addr`'s family, not bound yet.
    fn socket(addr: SocketAddr) -> std::io::Result<Socket> {
        Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
    }

    /// `s` with `SO_EXCLUSIVEADDRUSE` on.
    #[allow(unsafe_code)]
    fn exclusive(s: Socket) -> std::io::Result<Socket> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, SOCKET, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
        };
        let on: i32 = 1;
        // SAFETY: `s` is an open socket for the whole call; the option's
        // value is a live i32 and its length is an i32's; setsockopt only
        // reads it.
        let r = unsafe {
            setsockopt(
                s.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const on).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if r == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(s)
    }

    fn bound(s: Socket, addr: SocketAddr) -> std::io::Result<Socket> {
        s.bind(&addr.into())?;
        Ok(s)
    }

    pub(super) fn listen(addr: SocketAddr, whole_port: bool) -> std::io::Result<(TcpListener, Held)> {
        let s = match exclusive(socket(addr)?).and_then(|s| bound(s, addr)) {
            Ok(s) => s,
            // The port's last connections still closing after a restart,
            // or another program on it: without the option, the first
            // binds and the second is refused again.
            Err(e) if e.kind() == ErrorKind::AddrInUse => bound(socket(addr)?, addr)?,
            Err(e) => return Err(e),
        };
        s.listen(BACKLOG)?;
        let port = s.local_addr()?.as_socket().map_or(addr.port(), |a| a.port());
        let mut held = Held::default();
        if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
            let refused = |e: &std::io::Error| matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied);
            // Every interface first: 0.0.0.0, then [::] twice, as a
            // dual-stack socket (as Node binds it) and as an IPv6-only one
            // (as std and most programs do; Windows lets either sit beside
            // the other). Then [::1]: a wildcard bind is refused beside a
            // more specific one only when that one is exclusive, and a
            // specific one beside a wildcard is not.
            let any4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
            let any6 = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port);
            let loop6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
            let v6 = |only: bool| {
                socket(any6).and_then(|g| {
                    g.set_only_v6(only)?;
                    bound(g, any6)
                })
            };
            let holds = [
                socket(any4).and_then(|g| bound(g, any4)),
                v6(false),
                v6(true),
                socket(loop6).and_then(|g| bound(g, loop6)),
            ];
            for hold in holds {
                // Bound and never listening: it answers nothing.
                match hold {
                    Ok(g) => held._others.push(g),
                    Err(e) if whole_port && refused(&e) => return Err(e),
                    // No IPv6 on this computer, or the holder's own address:
                    // 127.0.0.1 alone.
                    Err(_) => {}
                }
            }
        }
        Ok((s.into(), held))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B130, the tester's case: with the page on 127.0.0.1:PORT, another
    /// program's bind on 0.0.0.0:PORT, [::]:PORT (dual-stack, as Node's
    /// server binds, and IPv6 only) or [::1]:PORT fails on Windows, so it
    /// sees the port as taken.
    #[cfg(windows)]
    #[test]
    fn no_other_program_binds_the_pages_port() {
        use socket2::{Domain, Protocol, Socket, Type};
        let (l, _held) = listen("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let port = l.local_addr().unwrap().port();
        for other in
            [format!("0.0.0.0:{port}"), format!("127.0.0.1:{port}"), format!("[::1]:{port}"), format!("[::]:{port}")]
        {
            let e = TcpListener::bind(other.as_str()).unwrap_err();
            assert!(
                matches!(e.kind(), std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied),
                "{other}: {e}"
            );
        }
        let dual = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
        dual.set_only_v6(false).unwrap();
        let any: SocketAddr = format!("[::]:{port}").parse().unwrap();
        assert!(dual.bind(&any.into()).is_err(), "a dual-stack wildcard bind fails too");
        // Nothing answers on [::1], so a browser goes on to 127.0.0.1.
        assert!(std::net::TcpStream::connect(("::1", port)).is_err());
        drop(l);
        drop(_held);
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok(), "free again once the page stops");
    }

    /// A port another program holds on every interface is refused for this
    /// install's own port, and kept for the holder's own address.
    #[cfg(windows)]
    #[test]
    fn a_port_held_on_every_interface() {
        let other = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = other.local_addr().unwrap().port();
        let at: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        assert!(listen(at, true).is_err());
        assert!(listen(at, false).is_ok());
    }

    /// A restart takes the same port again at once, though the page closed
    /// its last connections itself (they wait in TIME_WAIT): the port stays
    /// this install's across restarts.
    #[test]
    fn a_restart_takes_the_same_port_again() {
        use std::io::{Read, Write};
        // The first run, its listener and holds gone at the block's end.
        let addr = {
            let (l, _held) = listen("127.0.0.1:0".parse().unwrap(), true).unwrap();
            let addr = l.local_addr().unwrap();
            for _ in 0..3 {
                let mut c = std::net::TcpStream::connect(addr).unwrap();
                let (mut s, _) = l.accept().unwrap();
                s.write_all(b"bye").unwrap();
                drop(s);
                let mut out = Vec::new();
                let _ = c.read_to_end(&mut out);
            }
            addr
        };
        let again = listen(addr, true);
        assert!(again.is_ok(), "{addr}: {:?}", again.err());
    }

    #[test]
    fn it_listens() {
        let (l, _held) = listen("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let addr = l.local_addr().unwrap();
        assert!(std::net::TcpStream::connect(addr).is_ok());
    }
}
