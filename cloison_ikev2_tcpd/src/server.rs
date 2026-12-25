// SPDX-License-Identifier: BSD-2-Clause
//
// Mode serveur : relais de la passerelle (helpers#5).
//
// Une connexion TCP = une socket UDP locale vers charon, avec son propre port source :
// charon distingue ainsi les sessions. Le journal relie chaque session à ce port, ce
// qui rattache les lignes de charon (« 127.0.0.2[port] ») à l'adresse réelle du client.
//
// Adresse source vers charon (`source`) : elle doit DIFFÉRER de celle de charon.
// Sinon les deux SA ESP d'un client ont les mêmes adresses (127.0.0.1 -> 127.0.0.1)
// et la SAD du noyau ne distingue plus le sens entrant du sens sortant : constaté
// sous FreeBSD 15, les réponses partent chiffrées avec le SA entrant et le client
// les rejette. Sur la passerelle : alias 127.0.0.2/32 sur lo0, et
// `--source 127.0.0.2`.
//
// Capsicum (FreeBSD) : le mode capacité interdit d'ouvrir ou de connecter une socket.
// Toutes les sockets UDP vers charon sont donc ouvertes et connectées AVANT
// `cap_enter` (`Server::new`), puis prêtées aux sessions : une réserve de
// 2 × `max_conns`, rendue en fin de file, si bien qu'une socket rendue ne resert
// qu'après toutes les autres. Ainsi un reste de la session précédente (ESP de SA
// pas encore supprimés par charon) n'atteint pas aussitôt un nouveau client ; la
// socket est en outre vidée avant d'être reprêtée.
//
// Limites : plafond global de sessions, plafond par adresse d'origine, délai du
// préambule, délai d'inactivité (aucune trame complète dans un sens ni dans l'autre),
// délai d'écriture vers un client qui ne lit plus.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{is_nat_keepalive, read_preamble, send_retrying, Burst, FrameBatch, FrameReader};

/// Délai de réception du préambule.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Délai d'écriture vers le client : au-delà, la session est close.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Délai d'inactivité par défaut : quatre fois la DPD (30 s) des profils CloisonOS.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(120);
/// Plafond par défaut de sessions simultanées d'une même adresse d'origine.
pub const DEFAULT_PER_ORIGIN: usize = 8;
/// Intervalle auquel le fil charon -> client vérifie la fin de session et l'inactivité.
const STOP_POLL: Duration = Duration::from_millis(250);
/// Intervalle minimal entre deux lignes de journal sur les connexions refusées.
const REFUSAL_LOG_EVERY: Duration = Duration::from_secs(10);

/// Paramètres du relais serveur.
#[derive(Clone, Debug)]
pub struct Config {
    /// Adresse UDP de charon.
    pub charon: SocketAddr,
    /// Adresse d'où le relais parle à charon, distincte de celle de charon.
    pub source: IpAddr,
    /// Sessions simultanées, toutes origines confondues.
    pub max_conns: usize,
    /// Sessions simultanées d'une même origine (adresse IPv4, préfixe IPv6 /64).
    pub max_per_origin: usize,
    /// Durée sans trame complète, dans un sens ni dans l'autre, avant fermeture.
    pub idle: Duration,
}

impl Config {
    /// Paramètres par défaut, hors adresses.
    pub fn new(charon: SocketAddr, source: IpAddr) -> Self {
        Config {
            charon,
            source,
            max_conns: 256,
            max_per_origin: DEFAULT_PER_ORIGIN,
            idle: DEFAULT_IDLE,
        }
    }

    /// Vérifie les paramètres (voir aussi [`check_source`]).
    pub fn check(&self) -> io::Result<()> {
        let invalid = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m.to_string()));
        if self.max_conns == 0 || self.max_conns > 4096 {
            return invalid("plafond de sessions hors de [1, 4096]");
        }
        if self.max_per_origin == 0 || self.max_per_origin > self.max_conns {
            return invalid("plafond par origine hors de [1, plafond de sessions]");
        }
        if self.idle < Duration::from_secs(1) {
            return invalid("délai d'inactivité inférieur à 1 s");
        }
        check_source(self.source, self.charon)
    }
}

/// Vérifie l'adresse source vers charon : même famille, adresse distincte, et
/// utilisable (un alias absent échoue ici, au démarrage, et non à la première session).
pub fn check_source(source: IpAddr, charon: SocketAddr) -> io::Result<()> {
    let invalid = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m.to_string()));
    if source.is_ipv4() != charon.is_ipv4() {
        return invalid("la source et charon doivent être de la même famille d'adresses");
    }
    if source == charon.ip() {
        return invalid(
            "la source doit différer de l'adresse de charon (sinon les SA entrant et sortant sont indiscernables)",
        );
    }
    UdpSocket::bind(SocketAddr::new(source, 0)).map(drop)
}

/// Clé d'origine pour le plafond : l'adresse IPv4, ou le préfixe /64 d'une adresse
/// IPv6 (un poste dispose couramment d'un /64 entier ; une IPv4 mappée compte comme IPv4).
pub fn origin_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Places occupées, au total et par origine.
struct Slots {
    total: usize,
    per_origin: BTreeMap<IpAddr, usize>,
}

/// Une place réservée ; rendue en sortant de portée.
struct Slot {
    slots: Arc<Mutex<Slots>>,
    origin: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        s.total -= 1;
        if let Some(n) = s.per_origin.get_mut(&self.origin) {
            *n -= 1;
            if *n == 0 {
                s.per_origin.remove(&self.origin);
            }
        }
    }
}

/// Pourquoi une connexion est refusée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Total,
    Origin,
}

fn reserve(slots: &Arc<Mutex<Slots>>, origin: IpAddr, cfg: &Config) -> Result<Slot, Refusal> {
    let mut s = slots.lock().unwrap_or_else(|e| e.into_inner());
    if s.total >= cfg.max_conns {
        return Err(Refusal::Total);
    }
    let n = s.per_origin.entry(origin).or_insert(0);
    if *n >= cfg.max_per_origin {
        return Err(Refusal::Origin);
    }
    *n += 1;
    s.total += 1;
    Ok(Slot {
        slots: Arc::clone(slots),
        origin,
    })
}

/// Journal des refus, résumé au plus une fois toutes les `REFUSAL_LOG_EVERY` : une
/// avalanche de connexions ne doit pas noyer syslog.
struct RefusalLog {
    last: Option<Instant>,
    total: u64,
    origin: u64,
}

impl RefusalLog {
    fn note(&mut self, why: Refusal, from: SocketAddr) {
        match why {
            Refusal::Total => self.total += 1,
            Refusal::Origin => self.origin += 1,
        }
        let now = Instant::now();
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < REFUSAL_LOG_EVERY)
        {
            return;
        }
        eprintln!(
            "cloison-ikev2-tcpd: connexions refusées : {} (plafond global), {} (plafond par origine) ; dernière de {from}",
            self.total, self.origin
        );
        self.last = Some(now);
        self.total = 0;
        self.origin = 0;
    }
}

/// Réserve de sockets UDP ouvertes et connectées à charon.
struct Pool {
    free: Mutex<VecDeque<UdpSocket>>,
}

impl Pool {
    fn open(cfg: &Config) -> io::Result<Pool> {
        let mut free = VecDeque::with_capacity(2 * cfg.max_conns);
        for _ in 0..2 * cfg.max_conns {
            let udp = UdpSocket::bind(SocketAddr::new(cfg.source, 0))?;
            udp.connect(cfg.charon)?;
            udp.set_read_timeout(Some(STOP_POLL))?;
            free.push_back(udp);
        }
        Ok(Pool {
            free: Mutex::new(free),
        })
    }

    /// Prête la socket la plus anciennement rendue, vidée de tout datagramme reçu
    /// depuis (reste d'une session précédente).
    fn take(&self) -> Option<UdpSocket> {
        loop {
            let udp = self
                .free
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()?;
            if drain(&udp).is_ok() {
                return Some(udp);
            }
            // socket inutilisable : écartée, la suivante est essayée
        }
    }

    /// Rend une socket en fin de file.
    fn give(&self, udp: UdpSocket) {
        self.free
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(udp);
    }
}

/// Vide une socket des datagrammes en attente, et de son erreur éventuelle
/// (ECONNREFUSED après un ICMP « port injoignable »).
fn drain(udp: &UdpSocket) -> io::Result<()> {
    udp.set_nonblocking(true)?;
    let mut buf = [0u8; 2048];
    let mut errors = 0;
    loop {
        match udp.recv(&mut buf) {
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // erreur en attente, relevée et effacée ; persistante, la socket est écartée
            Err(e) => {
                errors += 1;
                if errors > 4 {
                    return Err(e);
                }
            }
        }
    }
    udp.set_nonblocking(false)
}

/// Relais serveur prêt : écoute et sockets vers charon ouvertes. Entre `new` et
/// `run`, le processus peut entrer en mode capacité (`sandbox::enter`).
pub struct Server {
    listener: TcpListener,
    cfg: Arc<Config>,
    pool: Arc<Pool>,
}

impl Server {
    /// Vérifie `cfg` et ouvre la réserve de sockets vers charon.
    pub fn new(listener: TcpListener, cfg: Config) -> io::Result<Server> {
        cfg.check()?;
        let pool = Arc::new(Pool::open(&cfg)?);
        Ok(Server {
            listener,
            cfg: Arc::new(cfg),
            pool,
        })
    }

    /// Accepte les connexions et les relaie ; ne rend la main qu'en cas d'erreur.
    pub fn run(self) -> io::Result<()> {
        run(self.listener, self.cfg, self.pool)
    }
}

/// Accepte les connexions et les relaie vers charon selon `cfg` (sans Capsicum).
pub fn serve(listener: TcpListener, cfg: Config) -> io::Result<()> {
    Server::new(listener, cfg)?.run()
}

fn run(listener: TcpListener, cfg: Arc<Config>, pool: Arc<Pool>) -> io::Result<()> {
    let slots = Arc::new(Mutex::new(Slots {
        total: 0,
        per_origin: BTreeMap::new(),
    }));
    let mut refusals = RefusalLog {
        last: None,
        total: 0,
        origin: 0,
    };
    let mut next_id: u64 = 0;
    for conn in listener.incoming() {
        let tcp = match conn {
            Ok(t) => t,
            Err(_) => continue,
        };
        let peer = match tcp.peer_addr() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let slot = match reserve(&slots, origin_key(peer.ip()), &cfg) {
            Ok(s) => s,
            Err(why) => {
                refusals.note(why, peer);
                continue; // la connexion est fermée en sortant de portée
            }
        };
        next_id += 1;
        let id = next_id;
        let (cfg, pool) = (Arc::clone(&cfg), Arc::clone(&pool));
        thread::spawn(move || {
            let _slot = slot;
            session(id, tcp, peer, &cfg, &pool);
        });
    }
    Ok(())
}

/// Bilan d'une session, pour le journal.
#[derive(Default)]
struct Counters {
    to_charon: AtomicU64,
    to_client: AtomicU64,
    bytes_to_charon: AtomicU64,
    bytes_to_client: AtomicU64,
}

/// Instant de la dernière trame complète, en millisecondes depuis `start`.
struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn touch(&self) {
        let ms = self.start.elapsed().as_millis() as u64;
        self.last_ms.store(ms, Ordering::Relaxed);
    }
    fn idle_for(&self) -> Duration {
        let now = self.start.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(self.last_ms.load(Ordering::Relaxed)))
    }
}

fn session(id: u64, tcp: TcpStream, peer: SocketAddr, cfg: &Config, pool: &Pool) {
    let start = Instant::now();
    let counters = Arc::new(Counters::default());
    let (local, end) = match relay(id, &tcp, cfg, pool, &counters) {
        Ok((local, end)) => (local, end),
        Err((local, e)) => (local, format!("erreur : {e}")),
    };
    let local = local.map_or_else(|| "-".to_string(), |a| a.to_string());
    eprintln!(
        "cloison-ikev2-tcpd: session {id} close : client {peer}, charon vu depuis {local}, {:.0} s, {} trames ({} o) vers charon, {} trames ({} o) vers le client, {end}",
        start.elapsed().as_secs_f64(),
        counters.to_charon.load(Ordering::Relaxed),
        counters.bytes_to_charon.load(Ordering::Relaxed),
        counters.to_client.load(Ordering::Relaxed),
        counters.bytes_to_client.load(Ordering::Relaxed),
    );
}

type RelayResult = Result<(Option<SocketAddr>, String), (Option<SocketAddr>, io::Error)>;

fn relay(
    id: u64,
    tcp: &TcpStream,
    cfg: &Config,
    pool: &Pool,
    counters: &Arc<Counters>,
) -> RelayResult {
    let mut tcp = tcp.try_clone().map_err(|e| (None, e))?;
    let setup = |tcp: &TcpStream| -> io::Result<()> {
        tcp.set_nodelay(true)?;
        tcp.set_write_timeout(Some(WRITE_TIMEOUT))?;
        tcp.set_read_timeout(Some(PREAMBLE_TIMEOUT))
    };
    setup(&tcp).map_err(|e| (None, e))?;
    read_preamble(&mut tcp).map_err(|e| (None, e))?;
    tcp.set_read_timeout(None).map_err(|e| (None, e))?;

    let udp = pool.take().ok_or_else(|| {
        (
            None,
            io::Error::new(io::ErrorKind::OutOfMemory, "réserve de sockets épuisée"),
        )
    })?;
    let local = udp.local_addr().ok();
    let result = relay_with(id, tcp, &udp, local, cfg, counters);
    pool.give(udp);
    result
}

fn relay_with(
    id: u64,
    tcp: TcpStream,
    udp: &UdpSocket,
    local: Option<SocketAddr>,
    cfg: &Config,
    counters: &Arc<Counters>,
) -> RelayResult {
    if let (Some(l), Ok(p)) = (local, tcp.peer_addr()) {
        eprintln!("cloison-ikev2-tcpd: session {id} ouverte : client {p}, charon vu depuis {l}");
    }

    // charon → client. La socket étant connectée à charon, le noyau écarte tout
    // datagramme d'une autre origine : le fil se termine sur `stop`, ou ferme la
    // session au-delà du délai d'inactivité ; il vérifie l'un et l'autre à chaque
    // expiration du délai de lecture.
    let stop = Arc::new(AtomicBool::new(false));
    let idle_hit = Arc::new(AtomicBool::new(false));
    let activity = Arc::new(Activity {
        start: Instant::now(),
        last_ms: AtomicU64::new(0),
    });
    let up_udp = udp.try_clone().map_err(|e| (local, e))?;
    let mut up_tcp = tcp.try_clone().map_err(|e| (local, e))?;
    let (up_stop, up_idle, up_act, up_cnt) = (
        Arc::clone(&stop),
        Arc::clone(&idle_hit),
        Arc::clone(&activity),
        Arc::clone(counters),
    );
    let idle = cfg.idle;
    let upstream = thread::spawn(move || {
        // Les datagrammes déjà reçus par le noyau partent en une seule écriture TCP :
        // le lot ne retient rien, il ne prend que ce qui est là (voir `Burst`).
        let mut batch = FrameBatch::new();
        let mut burst = Burst::new();
        while !up_stop.load(Ordering::SeqCst) {
            match up_udp.recv(batch.slot()) {
                // keepalive NAT-T de charon : inutile sur TCP, jamais relayé ; en
                // rafale, le lot continue de grossir
                Ok(n) if n == 0 || is_nat_keepalive(batch.pending(n)) => continue,
                Ok(n) => {
                    if batch.push(n).is_err() {
                        break;
                    }
                    if !burst.active() && burst.arrival(&up_udp).is_err() {
                        break;
                    }
                    if burst.active() && !batch.is_full() {
                        continue; // d'autres datagrammes sont peut-être déjà là
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if !burst.active() {
                        // délai de lecture écoulé sans datagramme
                        if up_act.idle_for() >= idle {
                            up_idle.store(true, Ordering::SeqCst);
                            break;
                        }
                        continue;
                    }
                    if batch.is_empty() {
                        // plus rien en attente : retour à l'attente bloquante
                        if burst.leave(&up_udp).is_err() {
                            break;
                        }
                        continue;
                    }
                }
                Err(_) => break,
            }
            if batch.is_empty() {
                continue;
            }
            if up_tcp.write_all(batch.bytes()).is_err() {
                break;
            }
            up_act.touch();
            up_cnt
                .to_client
                .fetch_add(batch.frames() as u64, Ordering::Relaxed);
            up_cnt
                .bytes_to_client
                .fetch_add(batch.payload_len() as u64, Ordering::Relaxed);
            // un seul datagramme : la rafale est finie
            if batch.frames() == 1 && burst.leave(&up_udp).is_err() {
                break;
            }
            batch.clear();
        }
        // la socket retourne à la réserve en mode bloquant
        let _ = burst.leave(&up_udp);
        // client parti, inactivité ou charon injoignable : la lecture TCP de
        // l'autre fil cesse
        let _ = up_tcp.shutdown(std::net::Shutdown::Both);
    });

    // client → charon. Une lecture du flux apporte toutes les trames que le noyau
    // tient ; chacune redevient un datagramme, sans allocation ni copie.
    let mut reader = FrameReader::new();
    let result = loop {
        match reader.fill(&mut &tcp) {
            Ok(true) => {}
            Ok(false) => break Ok("fermée par le client".to_string()),
            Err(e) => break Err(e),
        }
        let (mut frames, mut bytes) = (0u64, 0u64);
        let outcome = loop {
            match reader.buffered() {
                Ok(Some(frame)) => {
                    // la socket peut être en rafale dans l'autre sens (mode non
                    // bloquant partagé) : l'envoi attend comme en mode bloquant
                    match send_retrying(|| udp.send(frame)) {
                        Ok(_) => {}
                        // tampon d'envoi plein au-delà de SEND_RETRY_LIMIT : perdu,
                        // comme sur UDP
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => break Err(e),
                    }
                    frames += 1;
                    bytes += frame.len() as u64;
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        if frames > 0 {
            activity.touch();
            counters.to_charon.fetch_add(frames, Ordering::Relaxed);
            counters.bytes_to_charon.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Err(e) = outcome {
            break Err(e);
        }
    };
    let _ = tcp.shutdown(std::net::Shutdown::Both);
    stop.store(true, Ordering::SeqCst);
    let _ = upstream.join();
    if idle_hit.load(Ordering::SeqCst) {
        return Ok((local, format!("inactive depuis {} s", idle.as_secs())));
    }
    result.map(|end| (local, end)).map_err(|e| (local, e))
}
