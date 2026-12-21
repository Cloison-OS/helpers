// SPDX-License-Identifier: BSD-2-Clause
//
// Mode serveur MINIMAL : il sert aux essais du mode client. Le relais de la
// passerelle, durci (sans privilège, Capsicum, limites par origine, journal), est
// l'objet de helpers#5.
//
// Une connexion TCP = une socket UDP locale vers charon, avec son propre port source :
// charon distingue ainsi les sessions.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::{read_frame, read_preamble, write_frame};

/// Délai de réception du préambule.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Accepte les connexions et les relaie vers `charon` ; au plus `max_conns` à la fois.
pub fn serve(listener: TcpListener, charon: SocketAddr, max_conns: usize) -> io::Result<()> {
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
            if let Err(e) = session(tcp, charon) {
                eprintln!("cloison-ikev2-tcpd: session terminée : {e}");
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn session(mut tcp: TcpStream, charon: SocketAddr) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(PREAMBLE_TIMEOUT))?;
    read_preamble(&mut tcp)?;
    tcp.set_read_timeout(None)?;

    let bind: SocketAddr = if charon.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    }
    .parse()
    .unwrap();
    let udp = UdpSocket::bind(bind)?;
    udp.connect(charon)?;

    // charon → client
    let up_udp = udp.try_clone()?;
    let mut up_tcp = tcp.try_clone()?;
    let upstream = thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = up_udp.recv(&mut buf) {
            if n == 0 || write_frame(&mut up_tcp, &buf[..n]).is_err() {
                break;
            }
        }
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
    // débloque le fil charon → client : un datagramme vide vers sa propre socket
    if let Ok(me) = udp.local_addr() {
        let _ = UdpSocket::bind(bind).and_then(|s| s.send_to(&[], me));
    }
    let _ = upstream.join();
    result
}
