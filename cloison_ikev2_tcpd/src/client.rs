// SPDX-License-Identifier: BSD-2-Clause
//
// Mode client (client-windows lot 3) : un flux UDP local avec charon, une connexion
// TCP vers la passerelle, ouverte à la demande et rouverte après une coupure (charon
// retransmet). Seuls les datagrammes venus de la boucle locale sont acceptés.

use std::io::{self, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::{is_nat_keepalive, read_frame, write_frame, PREAMBLE};

/// Délai d'établissement de la connexion TCP.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// État partagé entre le fil montant (charon → passerelle) et le fil descendant.
/// Aucun verrou n'est tenu pendant un envoi : un sens ne retarde jamais l'autre.
struct Shared {
    /// Adresse de charon, apprise au fil des datagrammes.
    charon: Mutex<Option<SocketAddr>>,
    /// Numéro de version de `charon` : le fil descendant ne prend le verrou que
    /// lorsqu'il change.
    charon_version: AtomicU64,
    /// Plus grand numéro de connexion dont le fil descendant a constaté la fin.
    closed: AtomicU64,
}

/// Relaie entre `udp` (déjà liée en boucle locale) et la passerelle `gateway`.
/// Ne rend la main qu'en cas d'erreur sur la socket UDP.
pub fn serve(udp: UdpSocket, gateway: SocketAddr) -> io::Result<()> {
    let shared = Arc::new(Shared {
        charon: Mutex::new(None),
        charon_version: AtomicU64::new(0),
        closed: AtomicU64::new(0),
    });
    // Connexion vers la passerelle, si ouverte, et son numéro (à partir de 1).
    let mut conn: Option<(u64, TcpStream)> = None;
    let mut last_id: u64 = 0;
    let mut charon: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, from) = udp.recv_from(&mut buf)?;
        if !from.ip().is_loopback() {
            eprintln!("cloison-ikev2-tcpd: datagramme refusé de {from} (boucle locale seulement)");
            continue;
        }
        let datagram = &buf[..n];
        if n == 0 || is_nat_keepalive(datagram) {
            continue;
        }
        if charon != Some(from) {
            charon = Some(from);
            *shared.charon.lock().unwrap_or_else(|e| e.into_inner()) = charon;
            shared.charon_version.fetch_add(1, Ordering::Release);
        }
        // connexion dont le fil descendant a constaté la fin : elle est fermée ici
        if conn
            .as_ref()
            .is_some_and(|(id, _)| shared.closed.load(Ordering::Acquire) >= *id)
        {
            conn = None;
        }
        if conn.is_none() {
            match connect(gateway) {
                Ok(tcp) => {
                    let reader = tcp.try_clone()?;
                    last_id += 1;
                    conn = Some((last_id, tcp));
                    let udp = udp.try_clone()?;
                    let shared = Arc::clone(&shared);
                    let id = last_id;
                    thread::spawn(move || downstream(id, reader, udp, shared));
                }
                Err(e) => {
                    eprintln!("cloison-ikev2-tcpd: connexion à {gateway} impossible : {e}");
                    continue;
                }
            }
        }
        let Some((_, tcp)) = conn.as_mut() else {
            continue;
        };
        if let Err(e) = write_frame(tcp, datagram) {
            eprintln!("cloison-ikev2-tcpd: envoi vers {gateway} : {e}");
            let _ = tcp.shutdown(Shutdown::Both);
            conn = None;
        }
    }
}

fn connect(gateway: SocketAddr) -> io::Result<TcpStream> {
    let mut tcp = TcpStream::connect_timeout(&gateway, CONNECT_TIMEOUT)?;
    tcp.set_nodelay(true)?;
    tcp.write_all(PREAMBLE)?;
    eprintln!("cloison-ikev2-tcpd: connecté à {gateway}");
    Ok(tcp)
}

/// Passerelle → charon : chaque trame redevient un datagramme.
fn downstream(id: u64, tcp: TcpStream, udp: UdpSocket, shared: Arc<Shared>) {
    // lecture tamponnée : une trame demande sinon deux appels système
    let mut reader = io::BufReader::with_capacity(64 * 1024, &tcp);
    // adresse de charon et sa version, relues seulement quand la version change
    let mut charon: (u64, Option<SocketAddr>) = (0, None);
    loop {
        match read_frame(&mut reader) {
            Ok(Some(frame)) => {
                let version = shared.charon_version.load(Ordering::Acquire);
                if version != charon.0 {
                    charon = (
                        version,
                        *shared.charon.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                }
                if let Some(addr) = charon.1 {
                    if let Err(e) = udp.send_to(&frame, addr) {
                        eprintln!("cloison-ikev2-tcpd: envoi vers charon : {e}");
                    }
                }
            }
            Ok(None) => {
                eprintln!("cloison-ikev2-tcpd: connexion fermée par la passerelle");
                break;
            }
            Err(e) => {
                eprintln!("cloison-ikev2-tcpd: flux invalide ou coupé : {e}");
                break;
            }
        }
    }
    // Fin de cette connexion, et d'elle seule (une nouvelle a pu être ouverte) : la
    // passerelle est prévenue aussitôt, et le fil montant la fermera de son côté
    // avant d'en ouvrir une autre.
    let _ = tcp.shutdown(Shutdown::Both);
    shared.closed.fetch_max(id, Ordering::Release);
}
