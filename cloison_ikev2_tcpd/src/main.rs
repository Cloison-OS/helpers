// SPDX-License-Identifier: BSD-2-Clause
//
//   cloison-ikev2-tcpd client --listen 127.0.0.1:14500 --gateway 192.0.2.1:443
//   cloison-ikev2-tcpd server --listen 0.0.0.0:443 --charon 127.0.0.1:4500 [--max-conns 256]

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn addr(args: &[String], name: &str) -> Result<SocketAddr, String> {
    let v = arg(args, name).ok_or(format!("{name} manquant"))?;
    v.parse().map_err(|_| format!("{name} : adresse invalide « {v} »"))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("client") => {
            let listen = addr(args, "--listen")?;
            if !listen.ip().is_loopback() {
                return Err("--listen doit être une adresse de boucle locale".into());
            }
            let gateway = addr(args, "--gateway")?;
            let udp = UdpSocket::bind(listen).map_err(|e| format!("écoute {listen} : {e}"))?;
            eprintln!("cloison-ikev2-tcpd: client, UDP {listen} -> TCP {gateway}");
            cloison_ikev2_tcpd::client::serve(udp, gateway).map_err(|e| e.to_string())
        }
        Some("server") => {
            let listen = addr(args, "--listen")?;
            let charon = addr(args, "--charon")?;
            let max = arg(args, "--max-conns").map(|v| v.parse().unwrap_or(0)).unwrap_or(256);
            if max == 0 || max > 4096 {
                return Err("--max-conns hors de [1, 4096]".into());
            }
            let l = TcpListener::bind(listen).map_err(|e| format!("écoute {listen} : {e}"))?;
            eprintln!("cloison-ikev2-tcpd: serveur, TCP {listen} -> UDP {charon}");
            cloison_ikev2_tcpd::server::serve(l, charon, max).map_err(|e| e.to_string())
        }
        _ => Err("usage : cloison-ikev2-tcpd client|server ...".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloison-ikev2-tcpd: {e}");
            ExitCode::FAILURE
        }
    }
}
