// SPDX-License-Identifier: BSD-2-Clause
//
//   cloison-ikev2-tcpd client --listen 127.0.0.1:14500 --gateway vpn.example.org [--charon 127.0.0.1:14601]
//   cloison-ikev2-tcpd server --listen 0.0.0.0 --charon 127.0.0.1:4500 --source 127.0.0.2 [--max-conns 256] [--max-per-origin 8] [--idle 120]
//
// --source : adresse d'où le serveur parle à charon, distincte de celle de charon
// (voir server.rs) ; sur la passerelle, un alias de lo0.
// --charon (client, facultatif) : adresse UDP de charon, en boucle locale. La socket
// du relais lui est alors connectée : tout autre émetteur local est écarté par le
// noyau. Sans cette option, l'adresse de charon est apprise des datagrammes reçus.
//
// Ports TCP par défaut : le client vise 443, le plus utilisé pour IKEv2 sur TCP (il
// traverse les réseaux qui ne laissent passer que HTTPS) ; le serveur écoute sur 4500,
// la passerelle redirigeant 443 vers 4500 (pf rdr). Port non privilégié : le relais
// de la passerelle tourne sans aucun privilège. La passerelle peut être un nom.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

/// Port TCP visé par défaut par le client.
const CLIENT_TCP_PORT: u16 = 443;
/// Port TCP d'écoute par défaut du serveur (443 redirigé vers 4500 par pf).
const SERVER_TCP_PORT: u16 = 4500;

fn addr(args: &[String], name: &str) -> Result<SocketAddr, String> {
    let v = arg(args, name).ok_or(format!("{name} manquant"))?;
    v.parse()
        .map_err(|_| format!("{name} : adresse invalide « {v} »"))
}

/// Adresse TCP : « IP:port », « IP » ou « [IPv6] » (port par défaut), « nom » ou « nom:port ».
fn tcp_addr(args: &[String], name: &str, default_port: u16) -> Result<SocketAddr, String> {
    let v = arg(args, name).ok_or(format!("{name} manquant"))?;
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let bare = v.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    let with_port = if v.contains(':') {
        v.clone()
    } else {
        format!("{v}:{default_port}")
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
            let gateway = tcp_addr(args, "--gateway", CLIENT_TCP_PORT)?;
            let udp = UdpSocket::bind(listen).map_err(|e| format!("écoute {listen} : {e}"))?;
            match arg(args, "--charon") {
                Some(_) => {
                    let charon = addr(args, "--charon")?;
                    if !charon.ip().is_loopback() {
                        return Err("--charon doit être une adresse de boucle locale".into());
                    }
                    eprintln!(
                        "cloison-ikev2-tcpd: client, UDP {listen} -> TCP {gateway}, charon à {charon} seulement"
                    );
                    cloison_ikev2_tcpd::client::serve_pinned(udp, gateway, charon)
                        .map_err(|e| e.to_string())
                }
                None => {
                    eprintln!("cloison-ikev2-tcpd: client, UDP {listen} -> TCP {gateway}");
                    cloison_ikev2_tcpd::client::serve(udp, gateway).map_err(|e| e.to_string())
                }
            }
        }
        Some("server") => {
            let listen = tcp_addr(args, "--listen", SERVER_TCP_PORT)?;
            let charon = addr(args, "--charon")?;
            let source: IpAddr = arg(args, "--source")
                .ok_or("--source manquant (adresse distincte de celle de charon)")?
                .parse()
                .map_err(|_| "--source : adresse IP invalide".to_string())?;
            cloison_ikev2_tcpd::server::check_source(source, charon)
                .map_err(|e| format!("--source {source} : {e}"))?;
            let mut cfg = cloison_ikev2_tcpd::server::Config::new(charon, source);
            let num = |name: &str, default: u64| -> Result<u64, String> {
                arg(args, name).map_or(Ok(default), |v| {
                    v.parse()
                        .map_err(|_| format!("{name} : nombre invalide « {v} »"))
                })
            };
            cfg.max_conns = num("--max-conns", cfg.max_conns as u64)? as usize;
            // par défaut, jamais au-delà du plafond global
            let per_origin_default = cfg.max_per_origin.min(cfg.max_conns) as u64;
            cfg.max_per_origin = num("--max-per-origin", per_origin_default)? as usize;
            cfg.idle = std::time::Duration::from_secs(num("--idle", cfg.idle.as_secs())?);
            cfg.check().map_err(|e| e.to_string())?;
            let l = TcpListener::bind(listen).map_err(|e| format!("écoute {listen} : {e}"))?;
            eprintln!(
                "cloison-ikev2-tcpd: serveur, TCP {listen} -> UDP {charon} depuis {source}, {} sessions dont {} par origine, inactivité {} s",
                cfg.max_conns, cfg.max_per_origin, cfg.idle.as_secs()
            );
            let opening = std::time::Instant::now();
            let pool = 2 * cfg.max_conns;
            let server = cloison_ikev2_tcpd::server::Server::new(l, cfg)
                .map_err(|e| format!("sockets vers charon : {e}"))?;
            let ready = format!(
                "cloison-ikev2-tcpd: réserve de {pool} sockets vers charon ouverte en {} ms",
                opening.elapsed().as_millis()
            );
            // Tout est ouvert : plus aucun accès nouveau au système (Capsicum). Une
            // seule ligne : daemon(8) peut fusionner deux écritures rapprochées.
            match cloison_ikev2_tcpd::sandbox::enter() {
                Ok(true) => eprintln!("{ready} ; mode capacité Capsicum actif"),
                Ok(false) if cfg!(target_os = "freebsd") => {
                    return Err("mode capacité Capsicum non confirmé".into())
                }
                Ok(false) => eprintln!("{ready}"),
                Err(e) => return Err(format!("mode capacité Capsicum : {e}")),
            }
            server.run().map_err(|e| e.to_string())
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
