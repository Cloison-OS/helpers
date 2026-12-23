// SPDX-License-Identifier: BSD-2-Clause
//
// Bout en bout en local : faux charon client (UDP) -> relais client -> TCP ->
// relais serveur -> faux charon passerelle (UDP, écho). Vérifie que les datagrammes
// IKE (marqueur non-ESP) et ESP traversent intacts, dans les deux sens, et que les
// keepalives NAT-T ne sont pas relayés.

use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::thread;
use std::time::Duration;

/// Source du relais serveur, distincte du faux charon (127.0.0.1). Sous Linux, tout
/// 127.0.0.0/8 est local ; sous FreeBSD, il faut l'alias 127.0.0.2 sur lo0.
const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

#[test]
fn client_server_round_trip() {
    // faux charon de la passerelle : renvoie chaque datagramme, préfixé de « R »
    let gw_charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_charon.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok((n, from)) = gw_charon.recv_from(&mut buf) {
            let mut reply = vec![b'R'];
            reply.extend_from_slice(&buf[..n]);
            let _ = gw_charon.send_to(&reply, from);
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, gw_addr, SOURCE, 8));

    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::client::serve(relay_udp, tcp_addr));

    // faux charon du client
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 65536];

    charon.send_to(&[0xFF], relay_addr).unwrap(); // keepalive : jamais relayé
    let ike = [0u8, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x21, 0x20];
    let esp = [0xC0u8, 0xFF, 0xEE, 0x01, 0, 0, 0, 1, 0xAB, 0xCD];
    for datagram in [&ike[..], &esp[..]] {
        charon.send_to(datagram, relay_addr).unwrap();
        let (n, _) = charon.recv_from(&mut buf).unwrap();
        assert_eq!(buf[0], b'R');
        assert_eq!(&buf[1..n], datagram);
    }
}

#[test]
fn source_must_differ_from_charon() {
    let charon = "127.0.0.1:4500".parse().unwrap();
    let same = cloison_ikev2_tcpd::server::check_source("127.0.0.1".parse().unwrap(), charon);
    assert_eq!(same.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    let family = cloison_ikev2_tcpd::server::check_source("::1".parse().unwrap(), charon);
    assert_eq!(family.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    assert!(cloison_ikev2_tcpd::server::check_source(SOURCE, charon).is_ok());
}

/// Une session fermée libère sa place : avec un plafond de 1, la seconde passe.
/// Le faux charon vérifie aussi l'adresse source des datagrammes relayés.
#[test]
fn session_slot_released_after_close() {
    use std::io::Write;
    let gw_charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_charon.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, gw_addr, SOURCE, 1));
    gw_charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 64];
    for i in 0..2u8 {
        let mut t = std::net::TcpStream::connect(tcp_addr).unwrap();
        t.write_all(b"IKETCP").unwrap();
        t.write_all(&[0, 3, i]).unwrap();
        let (n, from) = gw_charon
            .recv_from(&mut buf)
            .unwrap_or_else(|e| panic!("session {i} non relayée : {e}"));
        assert_eq!(&buf[..n], &[i]);
        assert_eq!(from.ip(), SOURCE);
        drop(t);
        thread::sleep(Duration::from_millis(300));
    }
}
