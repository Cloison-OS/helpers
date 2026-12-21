// SPDX-License-Identifier: BSD-2-Clause
//
// Bout en bout en local : faux charon client (UDP) -> relais client -> TCP ->
// relais serveur -> faux charon passerelle (UDP, écho). Vérifie que les datagrammes
// IKE (marqueur non-ESP) et ESP traversent intacts, dans les deux sens, et que les
// keepalives NAT-T ne sont pas relayés.

use std::net::{TcpListener, UdpSocket};
use std::thread;
use std::time::Duration;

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
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, gw_addr, 8));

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
