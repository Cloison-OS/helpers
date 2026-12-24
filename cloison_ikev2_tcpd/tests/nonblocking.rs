// SPDX-License-Identifier: BSD-2-Clause
//
// Mode non bloquant partagé entre les clones d'une socket. `Burst` bascule la socket
// UDP en mode non bloquant pendant une rafale ; ce mode appartient à la description
// de fichier, commune à tous les clones (`try_clone`, soit `dup`). L'autre fil du
// relais, qui envoie sur un clone en se croyant en mode bloquant, reçoit alors
// `WouldBlock` dès que le tampon d'envoi est plein : sans reprise, le datagramme est
// perdu. Ces tests établissent le partage, puis vérifient que `send_retrying` ne
// perd rien.

use std::io;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use cloison_ikev2_tcpd::Burst;

/// Un `Burst` actif sur une socket rend non bloquants tous ses clones : une lecture
/// sur un clone, réglé pour attendre 500 ms, rend `WouldBlock` aussitôt. Au retour du
/// mode bloquant, la même lecture attend de nouveau.
#[test]
fn clones_share_nonblocking_mode() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let clone = udp.try_clone().unwrap();
    clone
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut buf = [0u8; 16];

    // deux datagrammes coup sur coup : le second ouvre une rafale
    let mut burst = Burst::new();
    for k in 0..2u8 {
        peer.send_to(&[k], addr).unwrap();
        udp.recv(&mut buf).unwrap();
        burst.arrival(&udp).unwrap();
    }
    assert!(burst.active(), "rafale non détectée");

    let t = Instant::now();
    let e = clone.recv(&mut buf).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
    assert!(
        t.elapsed() < Duration::from_millis(200),
        "le clone a attendu : le mode n'est pas partagé"
    );

    burst.leave(&udp).unwrap();
    let t = Instant::now();
    assert!(clone.recv(&mut buf).is_err());
    assert!(
        t.elapsed() >= Duration::from_millis(400),
        "le clone n'attend plus après la rafale"
    );
}

/// Le même partage, provoqué sur une socket dont le tampon d'envoi se remplit (une
/// paire de sockets locales en datagrammes, que la boucle locale UDP ne permet pas
/// de saturer) : le clone resté « bloquant » rend `WouldBlock` à l'envoi, ce que le
/// relais traitait comme une perte. Par `send_retrying`, chaque datagramme passe dès
/// que le lecteur fait de la place, et arrive une fois.
///
/// Sous Linux seulement : sous FreeBSD, une socket locale en datagrammes pleine rend
/// `ENOBUFS` quel que soit le mode, et l'envoi UDP en boucle locale n'y attend jamais
/// (le datagramme est écarté à l'arrivée si le tampon de réception est plein).
#[cfg(target_os = "linux")]
#[test]
fn send_on_clone_during_burst_is_not_lost() {
    use cloison_ikev2_tcpd::send_retrying;
    use std::os::unix::net::UnixDatagram;
    use std::thread;

    let (tx, rx) = UnixDatagram::pair().unwrap();
    let sender = tx.try_clone().unwrap();
    // l'autre fil entre en rafale sur `tx`
    tx.set_nonblocking(true).unwrap();

    // envoi ordinaire sur le clone : il ne bloque pas, il échoue une fois plein
    let datagram = [7u8; 1400];
    let mut queued = 0u32;
    let refused = loop {
        match sender.send(&datagram) {
            Ok(_) => queued += 1,
            Err(e) => break e,
        }
        assert!(queued < 1_000_000, "tampon d'envoi jamais plein");
    };
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);

    // un lecteur lent fait de la place peu à peu
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let extra = 64u32;
    let total = queued + extra;
    let reader = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut got = 0u32;
        while got < total {
            if got.is_multiple_of(16) {
                thread::sleep(Duration::from_millis(1));
            }
            match rx.recv(&mut buf) {
                Ok(n) => {
                    assert_eq!(n, 1400);
                    got += 1;
                }
                Err(_) => break,
            }
        }
        got
    });
    for _ in 0..extra {
        send_retrying(|| sender.send(&datagram)).expect("datagramme perdu");
    }
    assert_eq!(
        reader.join().unwrap(),
        total,
        "datagrammes perdus ou en trop"
    );
}
