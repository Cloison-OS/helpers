// SPDX-License-Identifier: BSD-2-Clause
//
// Mode serveur MINIMAL : il sert aux essais du mode client. Le relais de la
// passerelle, durci (sans privilège, Capsicum, limites par origine, journal), est
// l'objet de helpers#5.
//
// Une connexion TCP = une socket UDP locale vers charon, avec son propre port source :
// charon distingue ainsi les sessions.
//
// Adresse source vers charon (`source`) : elle doit DIFFÉRER de celle de charon.
// Sinon les deux SA ESP d'un client ont les mêmes adresses (127.0.0.1 -> 127.0.0.1)
// et la SAD du noyau ne distingue plus le sens entrant du sens sortant : constaté
// sous FreeBSD 15, les réponses partent chiffrées avec le SA entrant et le client
// les rejette. Sur la passerelle : alias 127.0.0.2/32 sur lo0, et
// `--source 127.0.0.2`.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::{read_frame, read_preamble, write_frame};

/// Délai de réception du préambule.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Intervalle auquel le fil charon -> client vérifie la fin de session.
const STOP_POLL: Duration = Duration::from_millis(250);

/// Vérifie l'adresse source vers charon : même famille, adresse distincte, et
/// utilisable (un alias absent échoue ici, au démarrage, et non à la première session).
pub fn check_source(source: IpAddr, charon: SocketAddr) -> io::Result<()> {
    let invalid = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m.to_string()));
    if source.is_ipv4() != charon.is_ipv4() {
        return invalid("la source et charon doivent être de la même famille d'adresses");
    }
    if source == charon.ip() {
        return invalid(
            "la source doit différer de l'adresse de charon (sinon les SA entrant et sortant sont indiscernables)",
        );
    }
    UdpSocket::bind(SocketAddr::new(source, 0)).map(drop)
}

/// Accepte les connexions et les relaie vers `charon` depuis `source` ; au plus
/// `max_conns` à la fois.
pub fn serve(
    listener: TcpListener,
    charon: SocketAddr,
    source: IpAddr,
    max_conns: usize,
) -> io::Result<()> {
    check_source(source, charon)?;
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let tcp = match conn {
            Ok(t) => t,
            Err(_) => continue,
        };
        if active.fetch_add(1, Ordering::SeqCst) >= max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            continue; // la connexion est fermée en sortant de portée
        }
        let active = Arc::clone(&active);
        thread::spawn(move || {
            if let Err(e) = session(tcp, charon, source) {
                eprintln!("cloison-ikev2-tcpd: session terminée : {e}");
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn session(mut tcp: TcpStream, charon: SocketAddr, source: IpAddr) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(PREAMBLE_TIMEOUT))?;
    read_preamble(&mut tcp)?;
    tcp.set_read_timeout(None)?;

    let udp = UdpSocket::bind(SocketAddr::new(source, 0))?;
    udp.connect(charon)?;

    // charon → client. La socket étant connectée à charon, le noyau écarte tout
    // datagramme d'une autre origine : le fil se termine sur `stop`, vérifié à
    // chaque expiration du délai de lecture.
    let stop = Arc::new(AtomicBool::new(false));
    let up_udp = udp.try_clone()?;
    up_udp.set_read_timeout(Some(STOP_POLL))?;
    let mut up_tcp = tcp.try_clone()?;
    let up_stop = Arc::clone(&stop);
    let upstream = thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while !up_stop.load(Ordering::SeqCst) {
            match up_udp.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => {
                    if write_frame(&mut up_tcp, &buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
        // client parti ou charon injoignable : la lecture TCP de l'autre fil cesse
        let _ = up_tcp.shutdown(std::net::Shutdown::Both);
    });

    // client → charon
    let result = loop {
        match read_frame(&mut tcp) {
            Ok(Some(frame)) => {
                if let Err(e) = udp.send(&frame) {
                    break Err(e);
                }
            }
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    let _ = tcp.shutdown(std::net::Shutdown::Both);
    stop.store(true, Ordering::SeqCst);
    let _ = upstream.join();
    result
}
