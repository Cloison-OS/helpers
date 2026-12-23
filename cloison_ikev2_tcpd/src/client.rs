// SPDX-License-Identifier: BSD-2-Clause
//
// Mode client (client-windows lot 3) : un flux UDP local avec charon, une connexion
// TCP vers la passerelle, ouverte à la demande et rouverte après une coupure (charon
// retransmet). Seuls les datagrammes venus de la boucle locale sont acceptés.

use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::{is_nat_keepalive, read_frame, write_frame, PREAMBLE};

/// Délai d'établissement de la connexion TCP.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

struct Shared {
    /// Connexion vers la passerelle, si ouverte.
    tcp: Option<TcpStream>,
    /// Adresse de charon, apprise au premier datagramme.
    charon: Option<SocketAddr>,
}

/// Relaie entre `udp` (déjà liée en boucle locale) et la passerelle `gateway`.
/// Ne rend la main qu'en cas d'erreur sur la socket UDP.
pub fn serve(udp: UdpSocket, gateway: SocketAddr) -> io::Result<()> {
    let shared = Arc::new(Mutex::new(Shared {
        tcp: None,
        charon: None,
    }));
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
        let mut st = shared.lock().unwrap();
        st.charon = Some(from);
        if st.tcp.is_none() {
            match connect(gateway) {
                Ok(tcp) => {
                    let reader = tcp.try_clone()?;
                    st.tcp = Some(tcp);
                    let udp = udp.try_clone()?;
                    let shared = Arc::clone(&shared);
                    thread::spawn(move || downstream(reader, udp, shared));
                }
                Err(e) => {
                    eprintln!("cloison-ikev2-tcpd: connexion à {gateway} impossible : {e}");
                    continue;
                }
            }
        }
        let tcp = st.tcp.as_mut().unwrap();
        if let Err(e) = write_frame(tcp, datagram) {
            eprintln!("cloison-ikev2-tcpd: envoi vers {gateway} : {e}");
            let _ = tcp.shutdown(std::net::Shutdown::Both);
            st.tcp = None;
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
fn downstream(tcp: TcpStream, udp: UdpSocket, shared: Arc<Mutex<Shared>>) {
    // lecture tamponnée : une trame demande sinon deux appels système
    let mut tcp = io::BufReader::with_capacity(64 * 1024, tcp);
    loop {
        match read_frame(&mut tcp) {
            Ok(Some(frame)) => {
                let charon = shared.lock().unwrap().charon;
                if let Some(addr) = charon {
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
    let mut st = shared.lock().unwrap();
    // Ne libère que si c'est encore cette connexion (une nouvelle a pu être ouverte).
    if let Some(cur) = &st.tcp {
        if cur.peer_addr().ok() == tcp.get_ref().peer_addr().ok()
            && cur.local_addr().ok() == tcp.get_ref().local_addr().ok()
        {
            st.tcp = None;
        }
    }
}
