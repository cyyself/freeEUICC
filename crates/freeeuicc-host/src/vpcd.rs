//! The card on vsmartcard's virtual reader protocol, either way round:
//!
//! * [`Mode::Connect`]: the card connects to vpcd (`vsmartcard-vpcd`, a reader
//!   driver of pcscd that waits for a virtual card on TCP port 35963). PC/SC
//!   applications (an LPA such as lpac) then see the card in the reader
//!   "Virtual PCD 00 00".
//! * [`Mode::Listen`]: the card waits for a reader to connect, as vsmartcard's
//!   virtual cards do in their reversed mode: vpcd configured to connect to a
//!   card, or another reader that speaks the protocol (an esp32-euicc board,
//!   whose phone then uses this card).  Only the readers allowed may connect,
//!   and one at a time: a new connection replaces the one before.
//!
//! The protocol: messages of a length (2 bytes, big-endian) and that many
//! bytes.  The reader sends a control byte (0 power off, 1 power on, 2 reset,
//! 4 the ATR wanted) or a command APDU; the card answers the ATR and each APDU.
//! A reader that connects again starts the card's session anew (it powers the
//! card on or resets it); the protocol cannot tell it the card's session
//! survived.  The connection is neither encrypted nor authenticated.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

use freeeuicc::transport::Interface;

use crate::{stop_requested, Card};

/// vpcd's port for its first reader.
pub const PORT: u16 = 35963;

const POWER_OFF: u8 = 0;
const POWER_ON: u8 = 1;
const RESET: u8 = 2;
const GET_ATR: u8 = 4;

/// How long a wait lasts before the card's background work and a look at
/// [`stop_requested`].
const POLL: Duration = Duration::from_millis(500);
/// How long a connection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the rest of a started message may take.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(10);

/// The readers that may connect to a listening card.
#[derive(Clone, Debug)]
pub enum Allow {
    /// Any.
    Any,
    /// These addresses only.
    Only(Vec<IpAddr>),
}

impl Allow {
    fn admits(&self, ip: IpAddr) -> bool {
        match self {
            Allow::Any => true,
            // (an IPv4 reader on an IPv6 socket shows as ::ffff:a.b.c.d)
            Allow::Only(ips) => ips.iter().any(|a| a.to_canonical() == ip.to_canonical()),
        }
    }
}

/// Which way round.
#[derive(Clone, Debug)]
pub enum Mode {
    /// Connect to vpcd at this address ("host:port").
    Connect(String),
    /// Wait for readers at this address.
    Listen { addr: SocketAddr, allow: Allow },
}

/// Serve the readers until [`stop_requested`].
pub fn run(card: &mut Card, mode: &Mode, log: impl FnMut(&str)) -> io::Result<()> {
    match mode {
        Mode::Connect(addr) => connect(card, addr, log),
        Mode::Listen { addr, allow } => listen(card, *addr, allow, log),
    }
}

/// Connect to vpcd, again whenever the connection drops (pcscd restarted).
fn connect(card: &mut Card, addr: &str, mut log: impl FnMut(&str)) -> io::Result<()> {
    let mut announced = false;
    while !stop_requested() {
        match open(addr) {
            Ok(stream) => {
                log(&format!("connected to vpcd at {addr}"));
                announced = false;
                let ended = serve(card, stream, None);
                end(card, ended, &mut log);
            }
            Err(e) if !announced => {
                log(&format!("no vpcd at {addr} ({e}); trying again every second"));
                announced = true;
            }
            Err(_) => {}
        }
        idle(card, Duration::from_secs(1));
    }
    Ok(())
}

/// A connection to `addr`, its first address that answers in time.
fn open(addr: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Wait for readers at `addr`.
fn listen(card: &mut Card, addr: SocketAddr, allow: &Allow, mut log: impl FnMut(&str)) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    log(&format!("waiting for a reader on {addr}"));
    let mut next: Option<TcpStream> = None;
    while !stop_requested() {
        if let Some(stream) = next.take() {
            match serve(card, stream, Some((&listener, allow))) {
                Ok(Ended::Replaced(stream, peer)) => {
                    log(&format!("{peer} connected (the reader before is dropped)"));
                    card.power_off();
                    next = Some(stream);
                }
                other => end(card, other, &mut log),
            }
            continue;
        }
        match accept(&listener, allow, &mut log)? {
            Some((stream, peer)) => {
                log(&format!("{peer} connected"));
                next = Some(stream);
            }
            None => idle(card, POLL),
        }
    }
    Ok(())
}

/// A reader that connected and is allowed; None if none waits.
fn accept(
    listener: &TcpListener,
    allow: &Allow,
    log: &mut impl FnMut(&str),
) -> io::Result<Option<(TcpStream, IpAddr)>> {
    loop {
        match listener.accept() {
            Ok((stream, peer)) if allow.admits(peer.ip()) => {
                stream.set_nonblocking(false)?; // (inherited from the listener on some systems)
                return Ok(Some((stream, peer.ip())));
            }
            Ok((_, peer)) => log(&format!("{} refused (not allowed)", peer.ip())),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
    }
}

/// How a connection ended.
enum Ended {
    /// The reader closed it, or the card stops.
    Closed,
    /// Another reader connected (a listening card): it is the reader now.
    Replaced(TcpStream, IpAddr),
}

/// The end of a connection: the terminal's session is over.
fn end(card: &mut Card, r: io::Result<Ended>, log: &mut impl FnMut(&str)) {
    match r {
        Ok(_) => log("the reader closed the connection"),
        Err(e) => log(&format!("the reader's connection: {e}")),
    }
    card.power_off();
    card.flush();
}

/// The card's background work for `d`, waking for [`stop_requested`].
fn idle(card: &mut Card, d: Duration) {
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    while waited < d && !stop_requested() {
        std::thread::sleep(step);
        waited += step;
    }
    card.tick();
}

/// One connection, until it ends.  `listener`: a listening card, which takes
/// a new reader that connects while it waits for this one's next message.
fn serve(card: &mut Card, mut stream: TcpStream, listener: Option<(&TcpListener, &Allow)>) -> io::Result<Ended> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(MESSAGE_TIMEOUT))?;
    let mut ignored = |_: &str| {};
    loop {
        let message = match receive(&mut stream)? {
            Received::Message(m) => m,
            Received::Closed => return Ok(Ended::Closed),
            Received::Idle => {
                card.tick();
                if stop_requested() {
                    return Ok(Ended::Closed);
                }
                if let Some((l, allow)) = listener {
                    if let Some((s, peer)) = accept(l, allow, &mut ignored)? {
                        return Ok(Ended::Replaced(s, peer));
                    }
                }
                continue;
            }
        };
        match message.as_slice() {
            [POWER_OFF] => card.power_off(),
            [POWER_ON] | [RESET] => card.reset(Interface::Terminal),
            [GET_ATR] => send(&mut stream, &card.atr())?,
            [_] => {} // (another control byte: nothing to do)
            capdu => {
                let response = card.transceive(Interface::Terminal, capdu);
                send(&mut stream, &response)?;
            }
        }
        card.tick();
    }
}

enum Received {
    Message(Vec<u8>),
    /// Nothing came for a while.
    Idle,
    /// The reader closed the connection.
    Closed,
}

/// The next message, or a while without one.
fn receive(stream: &mut TcpStream) -> io::Result<Received> {
    stream.set_read_timeout(Some(POLL))?;
    let mut len = [0u8; 2];
    match stream.read(&mut len[..1]) {
        Ok(0) => return Ok(Received::Closed),
        Ok(_) => {}
        Err(e)
            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) =>
        {
            return Ok(Received::Idle)
        }
        Err(e) => return Err(e),
    }
    // the rest of a message that started
    stream.set_read_timeout(Some(MESSAGE_TIMEOUT))?;
    stream.read_exact(&mut len[1..])?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut message)?;
    Ok(Received::Message(message))
}

fn send(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too long"))?;
    let mut message = Vec::with_capacity(2 + data.len());
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(data);
    stream.write_all(&message)
}
