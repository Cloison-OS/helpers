// SPDX-License-Identifier: BSD-2-Clause
//
// Banc de mesure local du relais, sans dépendance : faux charon client (UDP) ->
// relais client -> TCP -> relais serveur -> faux charon passerelle (UDP), avec les
// deux binaires réels, sur la boucle locale. Datagrammes de la taille d'un paquet
// ESP (1400 octets par défaut).
//
// Le test est ignoré par défaut (il dure et ne vérifie rien) :
//   cargo test --release --test banc -- --ignored --nocapture
//
// Réglages par variables d'environnement :
//   CLOISON_BANC_SECS    durée de chaque phase, en secondes (3)
//   CLOISON_BANC_SIZE    taille des datagrammes, en octets (1400)
//   CLOISON_BANC_WINDOW  datagrammes en vol au plus, par sens (64)
//   CLOISON_BANC_BURST   datagrammes envoyés coup sur coup dès que la fenêtre le
//                        permet (16), comme les trains de segments d'un flux TCP
//   CLOISON_BANC_RATE    débit de la phase à charge modérée, en paquets/s (10000)
//   CLOISON_BANC_RUNS    nombre de passes (3)
//   CLOISON_BANC_BIN     autre binaire à mesurer (comparaison avec une référence)
//   CLOISON_BANC_PIN     1 : le relais client reçoit --charon (socket connectée au
//                        faux charon) ; 0 par défaut
//   CLOISON_BANC_HOST    adresse de boucle locale du banc (127.0.0.1), autre que
//                        127.0.0.2, d'où le relais serveur parle au faux charon
//
// Sous WSL2 en mode réseau « miroir », 127.0.0.1 passe par l'hôte Windows (environ
// 180 µs par datagramme) : mesurer avec CLOISON_BANC_HOST=127.0.0.3, que le noyau
// Linux traite lui-même.
//
// Méthode :
// - débit : l'émetteur garde au plus WINDOW datagrammes en vol (envoyés moins
//   reçus à l'autre bout), ce qui mesure la capacité du relais sans perte, comme
//   un flux TCP dans le tunnel dont la fenêtre s'ajuste ;
// - latence : des sondes font l'aller-retour (faux charon client -> faux charon
//   passerelle -> retour), au repos, puis sous une charge modérée cadencée, puis
//   pendant les phases de débit ;
// - CPU (Linux seulement) : temps utilisateur et système de chaque relais, lus dans
//   /proc, rapportés au nombre de datagrammes relayés.

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn param(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Types de datagrammes du banc (premier octet).
const DATA_UP: u8 = b'D';
const DATA_DOWN: u8 = b'd';
const PROBE: u8 = b'P';
const PROBE_REPLY: u8 = b'p';

/// Compteurs partagés entre les fils du banc.
#[derive(Default)]
struct Shared {
    stop: AtomicBool,
    /// Datagrammes de charge reçus par le faux charon de la passerelle.
    up_received: AtomicU64,
    /// Datagrammes de charge reçus par le faux charon du client.
    down_received: AtomicU64,
    /// Allers-retours des sondes, en nanosecondes.
    rtts: Mutex<Vec<u64>>,
}

/// Temps CPU d'un processus (utilisateur, système), en secondes.
#[cfg(target_os = "linux")]
fn cpu(pid: u32) -> Option<(f64, f64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // les champs suivent le nom entre parenthèses, qui peut contenir des espaces
    let rest = &stat[stat.rfind(')')? + 2..];
    let mut f = rest.split(' ');
    // utime et stime : champs 14 et 15, soit les 12e et 13e après le nom ; en
    // tops d'horloge, 100 par seconde sous Linux
    let utime: f64 = f.nth(11)?.parse().ok()?;
    let stime: f64 = f.next()?.parse().ok()?;
    Some((utime / 100.0, stime / 100.0))
}

#[cfg(not(target_os = "linux"))]
fn cpu(_pid: u32) -> Option<(f64, f64)> {
    None
}

/// Changements de contexte (volontaires, involontaires) de tous les fils d'un processus.
#[cfg(target_os = "linux")]
fn switches(pid: u32) -> Option<(u64, u64)> {
    let mut total = (0, 0);
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).ok()? {
        let status = std::fs::read_to_string(task.ok()?.path().join("status")).ok()?;
        for line in status.lines() {
            let value = |l: &str| l.split_whitespace().nth(1).and_then(|v| v.parse().ok());
            if line.starts_with("voluntary_ctxt_switches") {
                total.0 += value(line).unwrap_or(0);
            } else if line.starts_with("nonvoluntary_ctxt_switches") {
                total.1 += value(line).unwrap_or(0);
            }
        }
    }
    Some(total)
}

#[cfg(not(target_os = "linux"))]
fn switches(_pid: u32) -> Option<(u64, u64)> {
    None
}

/// Un relais lancé ; tué en sortant de portée.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Lance le binaire et attend la ligne `ready` sur sa sortie d'erreur.
fn spawn(bin: &str, args: &[&str], ready: &str) -> Relay {
    let mut child = Command::new(bin)
        .args(args)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("lancement de {bin} : {e}"));
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let ready = ready.to_string();
    thread::spawn(move || {
        let mut seen = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if !seen && line.contains(&ready) {
                seen = true;
                let _ = tx.send(());
            }
        }
    });
    let relay = Relay(child);
    rx.recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{bin} {args:?} : pas prêt"));
    relay
}

/// Mesure d'un relais pendant une phase.
struct Usage {
    pid: u32,
    cpu: Option<(f64, f64)>,
    switches: Option<(u64, u64)>,
}

impl Usage {
    fn start(relay: &Relay) -> Usage {
        let pid = relay.0.id();
        Usage {
            pid,
            cpu: cpu(pid),
            switches: switches(pid),
        }
    }

    /// « CPU u+s s (µs/paquet), changements de contexte par paquet ».
    fn report(&self, packets: u64) -> String {
        let (Some((u0, s0)), Some((u1, s1))) = (self.cpu, cpu(self.pid)) else {
            return "CPU non mesuré".to_string();
        };
        let (user, sys) = (u1 - u0, s1 - s0);
        let per = |v: f64| v * 1e6 / packets.max(1) as f64;
        let mut out = format!(
            "{:.2} s util. + {:.2} s syst. ({:.2} µs/paquet)",
            user,
            sys,
            per(user + sys)
        );
        if let (Some((v0, n0)), Some((v1, n1))) = (self.switches, switches(self.pid)) {
            out += &format!(
                ", {:.3} chgt de contexte/paquet",
                ((v1 - v0) + (n1 - n0)) as f64 / packets.max(1) as f64
            );
        }
        out
    }
}

/// Résumé d'une série d'allers-retours : (médiane, moyenne, 99e centile, maximum), en µs.
fn latency(rtts: &mut [u64]) -> Option<(f64, f64, f64, f64)> {
    if rtts.is_empty() {
        return None;
    }
    rtts.sort_unstable();
    let us = |ns: u64| ns as f64 / 1000.0;
    let mean = rtts.iter().sum::<u64>() as f64 / rtts.len() as f64 / 1000.0;
    Some((
        us(rtts[rtts.len() / 2]),
        mean,
        us(rtts[rtts.len() * 99 / 100]),
        us(rtts[rtts.len() - 1]),
    ))
}

fn show_latency(label: &str, shared: &Shared) -> Option<f64> {
    let mut rtts = std::mem::take(&mut *shared.rtts.lock().unwrap());
    match latency(&mut rtts) {
        Some((median, mean, p99, max)) => {
            println!(
                "    latence {label} : médiane {median:.0} µs, moyenne {mean:.0} µs, 99e centile {p99:.0} µs, max {max:.0} µs ({} sondes)",
                rtts.len()
            );
            Some(median)
        }
        None => {
            println!("    latence {label} : aucune sonde revenue");
            None
        }
    }
}

/// Le banc monté : les deux relais et les deux faux charon.
struct Bench {
    shared: Arc<Shared>,
    /// Faux charon du client.
    client: UdpSocket,
    /// Faux charon de la passerelle.
    gateway: UdpSocket,
    client_relay: Relay,
    server_relay: Relay,
    epoch: Instant,
    size: usize,
    window: u64,
    burst: u64,
    secs: u64,
}

impl Bench {
    fn setup(bin: &str) -> Bench {
        let host = std::env::var("CLOISON_BANC_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let any = format!("{host}:0");
        let gateway = UdpSocket::bind(&any).unwrap();
        let client = UdpSocket::bind(&any).unwrap();
        let free_tcp = TcpListener::bind(&any).unwrap();
        let tcp_addr = free_tcp.local_addr().unwrap();
        drop(free_tcp);
        let free_udp = UdpSocket::bind(&any).unwrap();
        let relay_addr = free_udp.local_addr().unwrap();
        drop(free_udp);

        let server_relay = spawn(
            bin,
            &[
                "server",
                "--listen",
                &tcp_addr.to_string(),
                "--charon",
                &gateway.local_addr().unwrap().to_string(),
                "--source",
                "127.0.0.2",
                "--max-conns",
                "2",
            ],
            "réserve de 4 sockets",
        );
        let mut args = vec![
            "client".to_string(),
            "--listen".to_string(),
            relay_addr.to_string(),
            "--gateway".to_string(),
            tcp_addr.to_string(),
        ];
        if param("CLOISON_BANC_PIN", 0) == 1 {
            args.extend([
                "--charon".to_string(),
                client.local_addr().unwrap().to_string(),
            ]);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let client_relay = spawn(bin, &args, "client, UDP");

        // premier datagramme : ouvre la session, donne l'adresse vue par la passerelle
        gateway
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.send_to(&[PROBE_REPLY, 0], relay_addr).unwrap();
        let mut buf = [0u8; 64];
        let (_, session) = gateway.recv_from(&mut buf).expect("session non ouverte");
        // Comme charon, chaque faux charon n'a qu'un interlocuteur : sockets connectées,
        // dont les envois sont les moins coûteux (le banc doit être plus rapide que
        // ce qu'il mesure).
        gateway.connect(session).unwrap();
        client.connect(relay_addr).unwrap();

        let bench = Bench {
            shared: Arc::new(Shared::default()),
            client,
            gateway,
            client_relay,
            server_relay,
            epoch: Instant::now(),
            size: param("CLOISON_BANC_SIZE", 1400) as usize,
            window: param("CLOISON_BANC_WINDOW", 64),
            burst: param("CLOISON_BANC_BURST", 16).max(1),
            secs: param("CLOISON_BANC_SECS", 3),
        };
        bench.start_receivers();
        bench
    }

    /// Fils de réception des deux faux charon : comptent la charge, renvoient les
    /// sondes (passerelle), relèvent les allers-retours (client).
    fn start_receivers(&self) {
        for sock in [&self.client, &self.gateway] {
            sock.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
        }
        let (gateway, shared) = (self.gateway.try_clone().unwrap(), Arc::clone(&self.shared));
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !shared.stop.load(Ordering::Relaxed) {
                let Ok(n) = gateway.recv(&mut buf) else {
                    continue;
                };
                match buf[0] {
                    DATA_UP => {
                        shared.up_received.fetch_add(1, Ordering::Relaxed);
                    }
                    PROBE => {
                        buf[0] = PROBE_REPLY;
                        let _ = gateway.send(&buf[..n]);
                    }
                    _ => {}
                }
            }
        });
        let (client, shared, epoch) = (
            self.client.try_clone().unwrap(),
            Arc::clone(&self.shared),
            self.epoch,
        );
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !shared.stop.load(Ordering::Relaxed) {
                let Ok(n) = client.recv(&mut buf) else {
                    continue;
                };
                match buf[0] {
                    DATA_DOWN => {
                        shared.down_received.fetch_add(1, Ordering::Relaxed);
                    }
                    PROBE_REPLY if n >= 9 => {
                        let sent = u64::from_be_bytes(buf[1..9].try_into().unwrap());
                        let now = epoch.elapsed().as_nanos() as u64;
                        shared.rtts.lock().unwrap().push(now.saturating_sub(sent));
                    }
                    _ => {}
                }
            }
        });
    }

    /// Envoie une sonde depuis le faux charon du client.
    fn probe(&self) {
        let mut p = [0u8; 64];
        p[0] = PROBE;
        p[1..9].copy_from_slice(&(self.epoch.elapsed().as_nanos() as u64).to_be_bytes());
        let _ = self.client.send(&p);
    }

    /// Sondes pendant `d`, une toutes les `every`.
    fn probes(&self, d: Duration, every: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.probe();
            thread::sleep(every);
        }
    }

    /// Lance un émetteur de charge : `up` du client vers la passerelle, sinon
    /// l'inverse. Avec `rate`, cadence fixe en paquets/s ; sinon fenêtre glissante.
    /// Rend le nombre de datagrammes envoyés.
    fn load(&self, up: bool, rate: Option<u64>, d: Duration) -> thread::JoinHandle<u64> {
        let shared = Arc::clone(&self.shared);
        let (sock, kind) = if up {
            (self.client.try_clone().unwrap(), DATA_UP)
        } else {
            (self.gateway.try_clone().unwrap(), DATA_DOWN)
        };
        let (size, window, burst) = (self.size, self.window, self.burst);
        thread::spawn(move || {
            let received = if up {
                &shared.up_received
            } else {
                &shared.down_received
            };
            let mut datagram = vec![0xA5u8; size];
            datagram[0] = kind;
            let base = received.load(Ordering::Relaxed);
            let start = Instant::now();
            let mut sent = 0u64;
            let mut last_progress = (Instant::now(), base);
            while start.elapsed() < d {
                match rate {
                    Some(rate) => {
                        // cadence : le datagramme n part à n / rate secondes
                        let due = Duration::from_nanos(sent * 1_000_000_000 / rate);
                        while start.elapsed() < due {
                            std::hint::spin_loop();
                        }
                    }
                    None => {
                        let got = received.load(Ordering::Relaxed);
                        if sent.is_multiple_of(burst)
                            && sent.saturating_sub(got - base) + burst > window
                        {
                            // pas la place d'une rafale ; sans progrès depuis 50 ms,
                            // des datagrammes sont perdus : la fenêtre repart
                            if got != last_progress.1 {
                                last_progress = (Instant::now(), got);
                            } else if last_progress.0.elapsed() > Duration::from_millis(50) {
                                sent = (got - base).next_multiple_of(burst);
                                last_progress = (Instant::now(), got);
                            }
                            std::hint::spin_loop();
                            continue;
                        }
                    }
                }
                datagram[1..9].copy_from_slice(&sent.to_be_bytes());
                if sock.send(&datagram).is_ok() {
                    sent += 1;
                }
            }
            sent
        })
    }

    /// Une phase de charge avec sondes ; rend (paquets/s montants, descendants, latence médiane).
    fn phase(&self, label: &str, up: bool, down: bool, rate: Option<u64>) -> (f64, f64, f64) {
        let d = Duration::from_secs(self.secs);
        let shared = &self.shared;
        thread::sleep(Duration::from_millis(200)); // la phase précédente se vide
        shared.rtts.lock().unwrap().clear();
        let before = (
            shared.up_received.load(Ordering::Relaxed),
            shared.down_received.load(Ordering::Relaxed),
        );
        let usage = (
            Usage::start(&self.client_relay),
            Usage::start(&self.server_relay),
        );
        let start = Instant::now();
        let senders: Vec<_> = [(up, true), (down, false)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, dir)| (dir, self.load(dir, rate, d)))
            .collect();
        self.probes(d, Duration::from_millis(1));
        let sent: Vec<(bool, u64)> = senders
            .into_iter()
            .map(|(dir, h)| (dir, h.join().unwrap()))
            .collect();
        let elapsed = start.elapsed().as_secs_f64();
        thread::sleep(Duration::from_millis(100)); // derniers datagrammes en vol
        let got = (
            shared.up_received.load(Ordering::Relaxed) - before.0,
            shared.down_received.load(Ordering::Relaxed) - before.1,
        );
        println!("  {label}");
        let mut rates = (0.0, 0.0);
        for (dir, sent) in sent {
            let (name, received) = if dir {
                ("client -> passerelle", got.0)
            } else {
                ("passerelle -> client", got.1)
            };
            let pps = received as f64 / elapsed;
            println!(
                "    {name} : {:.0} Mbit/s, {:.0} paquets/s, {} perdus sur {sent}",
                pps * self.size as f64 * 8.0 / 1e6,
                pps,
                sent.saturating_sub(received),
            );
            if dir {
                rates.0 = pps;
            } else {
                rates.1 = pps;
            }
        }
        let packets = got.0 + got.1;
        println!("    relais client  : {}", usage.0.report(packets));
        println!("    relais serveur : {}", usage.1.report(packets));
        let median = show_latency("sous cette charge", shared).unwrap_or(f64::NAN);
        (rates.0, rates.1, median)
    }
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.total_cmp(b));
    values[values.len() / 2]
}

#[test]
#[ignore = "banc de mesure : cargo test --release --test banc -- --ignored --nocapture"]
fn banc() {
    let bin = std::env::var("CLOISON_BANC_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_cloison-ikev2-tcpd").to_string());
    let runs = param("CLOISON_BANC_RUNS", 3) as usize;
    let rate = param("CLOISON_BANC_RATE", 10_000);
    let bench = Bench::setup(&bin);
    println!(
        "banc : {bin}\n  datagrammes de {} octets, fenêtre de {} datagrammes, rafales de {}, phases de {} s, {runs} passes",
        bench.size, bench.window, bench.burst, bench.secs
    );

    // latence au repos : allers-retours successifs
    thread::sleep(Duration::from_millis(200));
    bench.shared.rtts.lock().unwrap().clear();
    bench.probes(Duration::from_secs(1), Duration::from_micros(200));
    thread::sleep(Duration::from_millis(100));
    println!("  repos");
    show_latency("au repos", &bench.shared);

    // (montant seul, descendant seul, montant et descendant ensemble, latences)
    let mut results: [Vec<f64>; 8] = Default::default();
    for run in 1..=runs {
        println!("passe {run}");
        let label = format!("charge modérée, {rate} paquets/s dans chaque sens");
        let (_, _, moderate) = bench.phase(&label, true, true, Some(rate));
        let (up, _, lat_up) = bench.phase("débit montant", true, false, None);
        let (_, down, lat_down) = bench.phase("débit descendant", false, true, None);
        let (both_up, both_down, lat_both) =
            bench.phase("débit dans les deux sens", true, true, None);
        for (k, v) in [
            up, down, both_up, both_down, moderate, lat_up, lat_down, lat_both,
        ]
        .into_iter()
        .enumerate()
        {
            results[k].push(v);
        }
    }
    bench.shared.stop.store(true, Ordering::Relaxed);

    let mbit = |pps: f64| pps * bench.size as f64 * 8.0 / 1e6;
    let m: Vec<f64> = results.iter_mut().map(|v| median(v)).collect();
    println!("médianes sur {runs} passes");
    println!(
        "  montant seul      : {:.0} Mbit/s, {:.0} paquets/s, latence {:.0} µs",
        mbit(m[0]),
        m[0],
        m[5]
    );
    println!(
        "  descendant seul   : {:.0} Mbit/s, {:.0} paquets/s, latence {:.0} µs",
        mbit(m[1]),
        m[1],
        m[6]
    );
    println!(
        "  deux sens         : {:.0} + {:.0} Mbit/s, {:.0} + {:.0} paquets/s, latence {:.0} µs",
        mbit(m[2]),
        mbit(m[3]),
        m[2],
        m[3],
        m[7]
    );
    println!("  charge modérée    : latence {:.0} µs", m[4]);
}
