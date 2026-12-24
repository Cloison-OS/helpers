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

use crate::{is_nat_keepalive, send_retrying, Burst, FrameBatch, FrameReader, PREAMBLE};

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
/// L'adresse de charon est apprise au fil des datagrammes reçus.
/// Ne rend la main qu'en cas d'erreur sur la socket UDP.
pub fn serve(udp: UdpSocket, gateway: SocketAddr) -> io::Result<()> {
    run(udp, gateway, None)
}

/// Comme [`serve`], charon étant à l'adresse `charon` et nulle part ailleurs : la
/// socket lui est connectée. Le noyau écarte alors tout datagramme d'une autre
/// origine, et les envois vers charon ne refont pas la recherche de route. Un
/// datagramme reçu avant `connect`, encore en file, est écarté par le relais.
pub fn serve_pinned(udp: UdpSocket, gateway: SocketAddr, charon: SocketAddr) -> io::Result<()> {
    if !charon.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "l'adresse de charon doit être en boucle locale",
        ));
    }
    udp.connect(charon)?;
    run(udp, gateway, Some(charon))
}

/// `pinned` : adresse de charon, à laquelle la socket est connectée.
fn run(udp: UdpSocket, gateway: SocketAddr, pinned: Option<SocketAddr>) -> io::Result<()> {
    let shared = Arc::new(Shared {
        charon: Mutex::new(None),
        charon_version: AtomicU64::new(0),
        closed: AtomicU64::new(0),
    });
    // Connexion vers la passerelle, si ouverte, et son numéro (à partir de 1).
    let mut conn: Option<(u64, TcpStream)> = None;
    let mut last_id: u64 = 0;
    let mut charon: Option<SocketAddr> = None;
    // Les datagrammes déjà reçus par le noyau partent en une seule écriture TCP : le
    // lot ne retient rien, il ne prend que ce qui est là (voir `Burst`).
    let mut batch = FrameBatch::new();
    let mut burst = Burst::new();
    loop {
        // en rafale, tant que le noyau rend des datagrammes, le lot grossit
        let mut more = burst.active();
        match udp.recv_from(batch.slot()) {
            Ok((_, from)) if !from.ip().is_loopback() => {
                eprintln!(
                    "cloison-ikev2-tcpd: datagramme refusé de {from} (boucle locale seulement)"
                );
            }
            // `connect` n'écarte que les datagrammes à venir : un datagramme d'un
            // autre émetteur, reçu entre `bind` et `connect`, est encore en file
            // (constaté sous FreeBSD)
            Ok((_, from)) if pinned.is_some_and(|c| c != from) => {
                eprintln!("cloison-ikev2-tcpd: datagramme refusé de {from} (charon seulement)");
            }
            Ok((n, _)) if n == 0 || is_nat_keepalive(batch.pending(n)) => {}
            Ok((n, from)) => {
                if charon != Some(from) {
                    charon = Some(from);
                    *shared.charon.lock().unwrap_or_else(|e| e.into_inner()) = charon;
                    shared.charon_version.fetch_add(1, Ordering::Release);
                }
                if let Err(e) = batch.push(n) {
                    // datagramme qu'aucune trame ne peut porter : comme pour un
                    // échec d'envoi, la connexion est fermée
                    eprintln!("cloison-ikev2-tcpd: envoi vers {gateway} : {e}");
                    if let Some((_, tcp)) = conn.take() {
                        let _ = tcp.shutdown(Shutdown::Both);
                    }
                    batch.clear();
                    burst.leave(&udp)?;
                    continue;
                }
                if !burst.active() {
                    burst.arrival(&udp)?;
                    more = burst.active();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && burst.active() => {
                // plus rien en attente : le lot part ; vide, retour à l'attente bloquante
                more = false;
                if batch.is_empty() {
                    burst.leave(&udp)?;
                }
            }
            // charon absent lors d'un envoi précédent (ICMP « port injoignable ») :
            // l'erreur est relevée ici, et le relais continue
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) =>
            {
                more = false;
            }
            Err(e) => return Err(e),
        }
        if batch.is_empty() || (more && !batch.is_full()) {
            continue; // rien à envoyer, ou d'autres datagrammes sont peut-être déjà là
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
                    let pinned = pinned.is_some();
                    thread::spawn(move || downstream(id, reader, udp, shared, pinned));
                }
                Err(e) => {
                    eprintln!("cloison-ikev2-tcpd: connexion à {gateway} impossible : {e}");
                }
            }
        }
        if let Some((_, tcp)) = conn.as_mut() {
            if let Err(e) = tcp.write_all(batch.bytes()) {
                eprintln!("cloison-ikev2-tcpd: envoi vers {gateway} : {e}");
                let _ = tcp.shutdown(Shutdown::Both);
                conn = None;
            }
        }
        // un seul datagramme : la rafale est finie
        if batch.frames() == 1 {
            burst.leave(&udp)?;
        }
        batch.clear();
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
fn downstream(id: u64, tcp: TcpStream, udp: UdpSocket, shared: Arc<Shared>, pinned: bool) {
    // Une lecture du flux apporte toutes les trames que le noyau tient ; chacune
    // redevient un datagramme, sans allocation ni copie.
    let mut reader = FrameReader::new();
    // adresse de charon et sa version, relues seulement quand la version change
    let mut charon: (u64, Option<SocketAddr>) = (0, None);
    'stream: loop {
        match reader.fill(&mut &tcp) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("cloison-ikev2-tcpd: connexion fermée par la passerelle");
                break;
            }
            Err(e) => {
                eprintln!("cloison-ikev2-tcpd: flux invalide ou coupé : {e}");
                break;
            }
        }
        let version = shared.charon_version.load(Ordering::Acquire);
        if version != charon.0 {
            charon = (
                version,
                *shared.charon.lock().unwrap_or_else(|e| e.into_inner()),
            );
        }
        loop {
            match reader.buffered() {
                Ok(Some(frame)) => {
                    let Some(addr) = charon.1 else { continue };
                    // la socket peut être en rafale dans l'autre sens (mode non
                    // bloquant partagé) : l'envoi attend comme en mode bloquant
                    let sent = send_retrying(|| {
                        if pinned {
                            udp.send(frame)
                        } else {
                            udp.send_to(frame, addr)
                        }
                    });
                    match sent {
                        Ok(_) => {}
                        // tampon d'envoi plein au-delà de SEND_RETRY_LIMIT : perdu
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => eprintln!("cloison-ikev2-tcpd: envoi vers charon : {e}"),
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    eprintln!("cloison-ikev2-tcpd: flux invalide ou coupé : {e}");
                    break 'stream;
                }
            }
        }
    }
    // Fin de cette connexion, et d'elle seule (une nouvelle a pu être ouverte) : la
    // passerelle est prévenue aussitôt, et le fil montant la fermera de son côté
    // avant d'en ouvrir une autre.
    let _ = tcp.shutdown(Shutdown::Both);
    shared.closed.fetch_max(id, Ordering::Release);
}
