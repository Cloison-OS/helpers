// SPDX-License-Identifier: BSD-2-Clause
//
//   cloison-ikev2-tcpd client --listen 127.0.0.1:14500 --gateway vpn.example.org
//   cloison-ikev2-tcpd server --listen 0.0.0.0 --charon 127.0.0.1:4500 [--max-conns 256]
//
// Port TCP par défaut : 443, le plus utilisé pour IKEv2 sur TCP (traverse les
// réseaux qui ne laissent passer que HTTPS). La passerelle peut être un nom.

use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

/// Port TCP par défaut d'IKEv2 sur TCP.
const DEFAULT_TCP_PORT: u16 = 443;

fn addr(args: &[String], name: &str) -> Result<SocketAddr, String> {
    let v = arg(args, name).ok_or(format!("{name} manquant"))?;
    v.parse()
        .map_err(|_| format!("{name} : adresse invalide « {v} »"))
}

/// Adresse TCP : « IP:port », « IP » (port 443), « [IPv6] », « nom » ou « nom:port ».
fn tcp_addr(args: &[String], name: &str) -> Result<SocketAddr, String> {
    let v = arg(args, name).ok_or(format!("{name} manquant"))?;
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let bare = v.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, DEFAULT_TCP_PORT));
    }
    let with_port = if v.contains(':') {
        v.clone()
    } else {
        format!("{v}:{DEFAULT_TCP_PORT}")
    };
    with_port
        .to_socket_addrs()
        .map_err(|e| format!("{name} : résolution de « {v} » impossible : {e}"))?
        .next()
        .ok_or(format!("{name} : aucune adresse pour « {v} »"))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("client") => {
            let listen = addr(args, "--listen")?;
            if !listen.ip().is_loopback() {
                return Err("--listen doit être une adresse de boucle locale".into());
            }
            let gateway = tcp_addr(args, "--gateway")?;
            let udp = UdpSocket::bind(listen).map_err(|e| format!("écoute {listen} : {e}"))?;
            eprintln!("cloison-ikev2-tcpd: client, UDP {listen} -> TCP {gateway}");
            cloison_ikev2_tcpd::client::serve(udp, gateway).map_err(|e| e.to_string())
        }
        Some("server") => {
            let listen = tcp_addr(args, "--listen")?;
            let charon = addr(args, "--charon")?;
            let max = arg(args, "--max-conns")
                .map(|v| v.parse().unwrap_or(0))
                .unwrap_or(256);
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
