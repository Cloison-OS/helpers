// SPDX-License-Identifier: BSD-2-Clause
//
// Bout en bout en local : faux charon client (UDP) -> relais client -> TCP ->
// relais serveur -> faux charon passerelle (UDP, écho). Vérifie que les datagrammes
// IKE (marqueur non-ESP) et ESP traversent intacts, dans les deux sens, et que les
// keepalives NAT-T ne sont pas relayés.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};

use cloison_ikev2_tcpd::server::Config;
use std::thread;
use std::time::Duration;

/// Source du relais serveur, distincte du faux charon (127.0.0.1). Sous Linux, tout
/// 127.0.0.0/8 est local ; sous FreeBSD, il faut l'alias 127.0.0.2 sur lo0.
const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

/// Paramètres des tests : peu de places, donc une petite réserve de sockets (son
/// ouverture est lente sous certains noyaux Linux, environ 10 ms par socket sous WSL).
fn small(charon: SocketAddr) -> Config {
    let mut cfg = Config::new(charon, SOURCE);
    cfg.max_conns = 8;
    cfg
}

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
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, small(gw_addr)));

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
    let gw_charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_charon.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let mut cfg = small(gw_addr);
    cfg.max_conns = 1;
    cfg.max_per_origin = 1;
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, cfg));
    gw_charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 64];
    for i in 0..2u8 {
        let mut t = TcpStream::connect(tcp_addr).unwrap();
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

/// Démarre un relais serveur vers un faux charon muet ; rend l'adresse TCP et le faux charon.
fn start(cfg: impl FnOnce(SocketAddr) -> Config) -> (SocketAddr, UdpSocket) {
    let gw_charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    gw_charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let cfg = cfg(gw_charon.local_addr().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, cfg));
    (tcp_addr, gw_charon)
}

/// Ouvre une session et y envoie une trame d'un octet. Une connexion refusée par un
/// plafond peut être fermée par le relais avant l'écriture (« broken pipe ») : l'échec
/// d'écriture est donc ignoré, et c'est au test de vérifier la suite.
fn open(tcp_addr: SocketAddr, byte: u8) -> TcpStream {
    let mut t = TcpStream::connect(tcp_addr).unwrap();
    let _ = t
        .write_all(b"IKETCP")
        .and_then(|_| t.write_all(&[0, 3, byte]));
    t
}

/// La connexion est-elle fermée par le relais dans le délai ?
fn closed_within(t: &mut TcpStream, d: Duration) -> bool {
    t.set_read_timeout(Some(d)).unwrap();
    let mut b = [0u8; 16];
    match t.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// Plafond par origine : la deuxième session simultanée de la même adresse est refusée,
/// alors qu'il reste des places au total.
#[test]
fn per_origin_limit() {
    let (tcp_addr, gw_charon) = start(|c| {
        let mut cfg = small(c);
        cfg.max_conns = 8;
        cfg.max_per_origin = 1;
        cfg
    });
    let mut buf = [0u8; 64];
    let _first = open(tcp_addr, 1);
    let (n, _) = gw_charon.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[1]);
    let mut second = open(tcp_addr, 2);
    assert!(closed_within(&mut second, Duration::from_secs(2)));
    gw_charon
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    assert!(
        gw_charon.recv_from(&mut buf).is_err(),
        "seconde session relayée"
    );
}

/// Une session sans trame dans un sens ni dans l'autre est close après le délai.
#[test]
fn idle_session_closed() {
    let (tcp_addr, gw_charon) = start(|c| {
        let mut cfg = small(c);
        cfg.idle = Duration::from_secs(1);
        cfg
    });
    let mut buf = [0u8; 64];
    let mut t = open(tcp_addr, 7);
    gw_charon.recv_from(&mut buf).unwrap();
    let opened = std::time::Instant::now();
    assert!(closed_within(&mut t, Duration::from_secs(4)));
    assert!(
        opened.elapsed() >= Duration::from_millis(700),
        "close trop tôt"
    );
}

/// Une connexion qui n'envoie pas de préambule ne garde pas sa place.
#[test]
fn silent_connection_released() {
    let (tcp_addr, gw_charon) = start(|c| {
        let mut cfg = small(c);
        cfg.max_conns = 1;
        cfg.max_per_origin = 1;
        cfg
    });
    let mut silent = TcpStream::connect(tcp_addr).unwrap();
    let start = std::time::Instant::now();
    assert!(closed_within(&mut silent, Duration::from_secs(15)));
    assert!(start.elapsed() >= Duration::from_secs(9));
    let mut buf = [0u8; 64];
    let _t = open(tcp_addr, 9);
    let (n, _) = gw_charon.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[9]);
}

#[test]
fn origin_key_groups_ipv6_by_64() {
    use cloison_ikev2_tcpd::server::origin_key;
    let k = |a: &str| origin_key(a.parse().unwrap());
    assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
    assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    assert_eq!(k("::ffff:192.0.2.7"), k("192.0.2.7"));
    assert_ne!(k("192.0.2.7"), k("192.0.2.8"));
}

/// Un datagramme envoyé par charon vers une socket rendue à la réserve (reste de la
/// session précédente) n'atteint pas le client suivant qui hérite de cette socket.
#[test]
fn stale_datagram_not_delivered_to_next_client() {
    let (tcp_addr, gw_charon) = start(|c| {
        let mut cfg = small(c);
        cfg.max_conns = 1;
        cfg.max_per_origin = 1;
        cfg
    });
    let mut buf = [0u8; 64];
    let mut ports = Vec::new();
    // réserve de 2 sockets : la 1re session et la 3e partagent la même
    for i in 0..3u8 {
        let mut t = open(tcp_addr, i);
        let (_, from) = gw_charon.recv_from(&mut buf).unwrap();
        ports.push(from);
        if i == 2 {
            assert_eq!(from, ports[0], "réserve non circulaire");
            // la session 3 ne doit recevoir que la réponse qui lui est destinée
            gw_charon.send_to(&[0x33], from).unwrap();
            let mut frame = [0u8; 3];
            t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            t.read_exact(&mut frame).unwrap();
            assert_eq!(frame, [0, 3, 0x33], "reste d'une session précédente reçu");
        }
        drop(t);
        thread::sleep(Duration::from_millis(400));
        if i == 0 {
            // reste de la session 1, arrivé pendant que sa socket attend dans la réserve
            gw_charon.send_to(&[0x11], from).unwrap();
        }
    }
}

/// Monte la chaîne complète (relais client, relais serveur, faux charon de la passerelle
/// qui renvoie chaque datagramme préfixé de « R ») ; rend le faux charon du client et
/// l'adresse UDP du relais client.
fn chain() -> (UdpSocket, SocketAddr) {
    let gw_charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gw_addr = gw_charon.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 65536];
        let mut reply = Vec::new();
        while let Ok((n, from)) = gw_charon.recv_from(&mut buf) {
            reply.clear();
            reply.push(b'R');
            reply.extend_from_slice(&buf[..n]);
            let _ = gw_charon.send_to(&reply, from);
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, small(gw_addr)));
    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::client::serve(relay_udp, tcp_addr));
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (charon, relay_addr)
}

/// Datagramme d'essai numéro `seq` : taille et contenu en dépendent.
fn numbered(seq: u32) -> Vec<u8> {
    let mut d = vec![(seq % 251) as u8; 8 + (seq as usize * 131) % 1100];
    d[..4].copy_from_slice(&(seq + 1).to_be_bytes());
    d
}

/// Des rafales dans les deux sens, par les deux relais : les datagrammes envoyés coup
/// sur coup sont regroupés en une écriture TCP, mais chacun reste une trame et arrive
/// intact, une fois, dans l'ordre. Les keepalives glissés dans une rafale ne sont pas
/// relayés. Un datagramme isolé après une rafale n'attend pas le suivant.
#[test]
fn bursts_round_trip_in_order() {
    let (charon, relay_addr) = chain();
    let mut buf = [0u8; 65536];
    let mut seq = 0u32;
    for burst in [1usize, 12, 2, 12, 12, 7, 1, 1] {
        let first = seq;
        for k in 0..burst {
            if k % 5 == 2 {
                charon.send_to(&[0xFF], relay_addr).unwrap();
            }
            charon.send_to(&numbered(seq), relay_addr).unwrap();
            seq += 1;
        }
        for s in first..seq {
            let (n, _) = charon
                .recv_from(&mut buf)
                .unwrap_or_else(|e| panic!("datagramme {s} non revenu : {e}"));
            assert_eq!(buf[0], b'R');
            assert_eq!(&buf[1..n], &numbered(s)[..], "datagramme {s}");
        }
    }
    // rien d'autre : ni keepalive relayé, ni doublon
    charon
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(charon.recv_from(&mut buf).is_err(), "datagramme en trop");
}

/// Une rafale de charon vers un client, de tailles très diverses : le flux TCP porte
/// une trame par datagramme, intactes et dans l'ordre, même regroupées en une écriture.
#[test]
fn charon_burst_is_one_frame_per_datagram() {
    let (tcp_addr, gw_charon) = start(small);
    let mut buf = [0u8; 64];
    let mut t = open(tcp_addr, 1);
    let (_, session) = gw_charon.recv_from(&mut buf).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let sizes = [1usize, 1400, 1400, 3, 9000, 1400, 2, 1400, 700, 1];
    for round in 0..4u8 {
        let datagram = |k: usize| vec![round * 16 + k as u8 + 1; sizes[k]];
        for k in 0..sizes.len() {
            gw_charon.send_to(&datagram(k), session).unwrap();
        }
        for k in 0..sizes.len() {
            let frame = cloison_ikev2_tcpd::read_frame(&mut t)
                .unwrap_or_else(|e| panic!("série {round}, trame {k} : {e}"))
                .expect("flux fermé");
            assert_eq!(frame, datagram(k), "série {round}, trame {k}");
        }
    }
}

/// Les keepalives NAT-T de charon (un octet 0xFF), y compris au milieu d'une rafale,
/// n'atteignent jamais le flux TCP du client : seules les autres trames y passent.
#[test]
fn charon_keepalives_not_relayed() {
    let (tcp_addr, gw_charon) = start(small);
    let mut buf = [0u8; 64];
    let mut t = open(tcp_addr, 1);
    let (_, session) = gw_charon.recv_from(&mut buf).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // isolé, puis glissé dans des rafales
    gw_charon.send_to(&[0xFF], session).unwrap();
    thread::sleep(Duration::from_millis(50));
    for round in 0..3u8 {
        for k in 0..8u8 {
            if k % 3 == 1 {
                gw_charon.send_to(&[0xFF], session).unwrap();
            }
            gw_charon.send_to(&[0xE0 + round, k], session).unwrap();
        }
        for k in 0..8u8 {
            let frame = cloison_ikev2_tcpd::read_frame(&mut t).unwrap().unwrap();
            assert_eq!(frame, [0xE0 + round, k], "série {round}");
        }
    }
    // rien d'autre dans le flux
    t.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut rest = [0u8; 16];
    assert!(t.read(&mut rest).is_err(), "trame en trop");
}

/// Le relais client rouvre une connexion quand la passerelle a fermé la précédente, et
/// les réponses reviennent par la nouvelle (charon retransmet ce qui s'est perdu entre-temps).
#[test]
fn client_reconnects_after_gateway_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let (tx, accepted) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for conn in listener.incoming().map_while(Result::ok) {
            if tx.send(conn).is_err() {
                break;
            }
        }
    });
    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::client::serve(relay_udp, tcp_addr));
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 64];
    for i in 0..3u8 {
        // retransmission, comme charon, jusqu'à l'ouverture d'une connexion
        let mut t = (0..20)
            .find_map(|_| {
                charon.send_to(&[0x10 + i, i], relay_addr).unwrap();
                accepted.recv_timeout(Duration::from_millis(300)).ok()
            })
            .unwrap_or_else(|| panic!("connexion {i} non ouverte"));
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut preamble = [0u8; 6];
        t.read_exact(&mut preamble).unwrap();
        assert_eq!(&preamble, b"IKETCP");
        let frame = cloison_ikev2_tcpd::read_frame(&mut t).unwrap().unwrap();
        assert_eq!(frame, [0x10 + i, i]);
        // la réponse revient par cette connexion
        t.write_all(&[0, 4, 0xB0, i]).unwrap();
        let reply = loop {
            let (n, _) = charon.recv_from(&mut buf).unwrap();
            if buf[0] == 0xB0 {
                break buf[..n].to_vec();
            }
        };
        assert_eq!(reply, [0xB0, i]);
        drop(t); // la passerelle ferme : la prochaine émission doit rouvrir
    }
}

/// Fausse passerelle : rend les connexions TCP acceptées, préambule déjà lu.
fn fake_gateway() -> (SocketAddr, std::sync::mpsc::Receiver<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let (tx, accepted) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for mut conn in listener.incoming().map_while(Result::ok) {
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut preamble = [0u8; 6];
            if conn.read_exact(&mut preamble).is_err() || &preamble != b"IKETCP" {
                continue;
            }
            if tx.send(conn).is_err() {
                break;
            }
        }
    });
    (tcp_addr, accepted)
}

/// Avec `--charon`, la socket du relais client est connectée à charon : un autre
/// processus local ne peut ni injecter un datagramme vers la passerelle, ni détourner
/// vers lui les réponses. Un datagramme reçu avant la connexion de la socket, encore
/// en file, est écarté lui aussi.
#[test]
fn pinned_client_ignores_other_sources() {
    let (tcp_addr, accepted) = fake_gateway();
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    let charon_addr = charon.local_addr().unwrap();
    let intruder = UdpSocket::bind("127.0.0.1:0").unwrap();
    intruder
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    // avant `connect` : le datagramme reste en file
    intruder.send_to(&[0xEE, 0], relay_addr).unwrap();
    thread::spawn(move || {
        cloison_ikev2_tcpd::client::serve_pinned(relay_udp, tcp_addr, charon_addr)
    });
    thread::sleep(Duration::from_millis(100));
    intruder.send_to(&[0xEE, 1], relay_addr).unwrap();
    thread::sleep(Duration::from_millis(100));
    charon.send_to(&[0xC0, 1], relay_addr).unwrap();
    let mut t = accepted
        .recv_timeout(Duration::from_secs(5))
        .expect("connexion non ouverte");
    intruder.send_to(&[0xEE, 2], relay_addr).unwrap();
    thread::sleep(Duration::from_millis(100));
    charon.send_to(&[0xC0, 2], relay_addr).unwrap();
    // seuls les datagrammes de charon atteignent la passerelle
    for k in 1..=2u8 {
        let frame = cloison_ikev2_tcpd::read_frame(&mut t).unwrap().unwrap();
        assert_eq!(frame, [0xC0, k]);
    }
    // la réponse va à charon, pas au dernier émetteur
    t.write_all(&[0, 4, 0xD0, 7]).unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = charon.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], from), (&[0xD0, 7][..], relay_addr));
    assert!(intruder.recv_from(&mut buf).is_err(), "réponse détournée");
}

/// `--charon` n'accepte qu'une adresse de boucle locale.
#[test]
fn pinned_client_requires_loopback() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gateway = "127.0.0.1:9".parse().unwrap();
    let charon = "192.0.2.1:14601".parse().unwrap();
    let err = cloison_ikev2_tcpd::client::serve_pinned(udp, gateway, charon).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// Charon absent quand une trame arrive de la passerelle : l'erreur que le système
/// signale ensuite sur la socket (ICMP « port injoignable ») n'arrête pas le relais,
/// qui sert charon à son retour.
#[test]
fn pinned_client_survives_charon_restart() {
    let (tcp_addr, accepted) = fake_gateway();
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let charon_addr = charon.local_addr().unwrap();
    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    thread::spawn(move || {
        cloison_ikev2_tcpd::client::serve_pinned(relay_udp, tcp_addr, charon_addr)
    });
    // retransmission, comme charon : sous FreeBSD, un datagramme arrivé pendant le
    // `connect` du relais peut se perdre
    let mut t = (0..20)
        .find_map(|_| {
            charon.send_to(&[0xC0, 1], relay_addr).unwrap();
            accepted.recv_timeout(Duration::from_millis(300)).ok()
        })
        .expect("connexion non ouverte");
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(
        cloison_ikev2_tcpd::read_frame(&mut t).unwrap().unwrap(),
        [0xC0, 1]
    );
    // charon s'arrête ; deux trames lui sont destinées entre-temps
    drop(charon);
    for k in 0..2u8 {
        t.write_all(&[0, 4, 0xD0, k]).unwrap();
        thread::sleep(Duration::from_millis(100));
    }
    // charon revient sur le même port
    let charon = UdpSocket::bind(charon_addr).unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    charon.send_to(&[0xC0, 2], relay_addr).unwrap();
    // les retransmissions de la première trame ont pu partir aussi
    let frame = loop {
        let f = cloison_ikev2_tcpd::read_frame(&mut t).unwrap().unwrap();
        if f != [0xC0, 1] {
            break f;
        }
    };
    assert_eq!(frame, [0xC0, 2]);
    t.write_all(&[0, 4, 0xD0, 9]).unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = charon.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0xD0, 9]);
}
