// SPDX-License-Identifier: BSD-2-Clause
//
// Le binaire serveur de bout en bout : démarrage, mode capacité Capsicum sous
// FreeBSD, puis sessions successives (sockets de la réserve, ouvertes avant
// cap_enter, prêtées puis rendues).

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[test]
fn server_binary_sessions() {
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cloison-ikev2-tcpd"))
        .args(["server", "--listen", &format!("127.0.0.1:{port}")])
        .args(["--charon", &charon.local_addr().unwrap().to_string()])
        .args(["--source", "127.0.0.2", "--max-conns", "2"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut lines = Vec::new();
    let ready = if cfg!(target_os = "freebsd") {
        "mode capacité Capsicum actif"
    } else {
        "réserve de 4 sockets"
    };
    while !lines.iter().any(|l: &String| l.contains(ready)) {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(l) => lines.push(l),
            Err(_) => {
                let _ = child.kill();
                panic!("binaire non prêt : {lines:?}");
            }
        }
    }

    // plus de sessions successives que de places : la réserve est bien réutilisée
    let mut buf = [0u8; 64];
    for i in 0..3u8 {
        let mut t = TcpStream::connect(("127.0.0.1", port)).unwrap();
        t.write_all(b"IKETCP").unwrap();
        t.write_all(&[0, 3, i]).unwrap();
        let (n, from) = charon.recv_from(&mut buf).unwrap_or_else(|e| {
            let _ = child.kill();
            panic!("session {i} non relayée : {e}")
        });
        assert_eq!(&buf[..n], &[i]);
        assert_eq!(from.ip().to_string(), "127.0.0.2");
        // réponse de charon vers le client, par la socket prêtée
        charon.send_to(&[0xA0 + i], from).unwrap();
        let mut frame = [0u8; 3];
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        std::io::Read::read_exact(&mut t, &mut frame).unwrap();
        assert_eq!(frame, [0, 3, 0xA0 + i]);
        drop(t);
        thread::sleep(Duration::from_millis(400));
    }
    let _ = child.kill();
    let _ = child.wait();
}
