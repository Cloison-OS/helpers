// SPDX-License-Identifier: BSD-2-Clause
//
// Tests aléatoires du cadrage RFC 9329 et du relais serveur, sans dépendance : un
// générateur xorshift64* à graine fixe, donc des essais reproductibles à chaque CI.
//
// Pour un essai plus long ou une autre graine :
//   CLOISON_RANDOM_SEED=1234 CLOISON_RANDOM_ITERS=200000 cargo test --release --test random
// En cas d'échec, le message donne la graine et le numéro de l'essai.

use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use cloison_ikev2_tcpd::server::Config;
use cloison_ikev2_tcpd::{
    encode, read_frame, read_preamble, FrameBatch, FrameReader, MAX_PAYLOAD, PREAMBLE,
};

/// Générateur xorshift64* : suffisant pour des essais, sans dépendance.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Entier dans [lo, hi].
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    /// Taille de contenu : surtout petite, parfois aux bornes.
    fn payload_len(&mut self) -> usize {
        match self.range(0, 9) {
            0 => 1,
            1 => MAX_PAYLOAD,
            2 => self.range(1, MAX_PAYLOAD),
            _ => self.range(1, 1500),
        }
    }
}

fn param(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn seed() -> u64 {
    param("CLOISON_RANDOM_SEED", 0x00C1_0150_9329)
}

fn iters(default: u64) -> u64 {
    param("CLOISON_RANDOM_ITERS", default)
}

/// Lecteur qui rend les données par morceaux de taille aléatoire, comme un flux TCP
/// découpé en segments.
struct Chunked<'a> {
    data: &'a [u8],
    pos: usize,
    rng: Rng,
}

impl Read for Chunked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = self
            .rng
            .range(1, 64)
            .min(buf.len())
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Des trames aléatoires mises bout à bout, relues par morceaux : on retrouve
/// exactement les contenus, puis une fin de flux propre.
#[test]
fn random_frames_round_trip() {
    let seed = seed();
    let mut rng = Rng::new(seed);
    for i in 0..iters(300) {
        let payloads: Vec<Vec<u8>> = (0..rng.range(1, 8))
            .map(|_| {
                let n = rng.payload_len();
                rng.bytes(n)
            })
            .collect();
        let stream: Vec<u8> = payloads.iter().flat_map(|p| encode(p).unwrap()).collect();
        let mut r = Chunked {
            data: &stream,
            pos: 0,
            rng: Rng::new(rng.next()),
        };
        for (k, p) in payloads.iter().enumerate() {
            let got = read_frame(&mut r)
                .unwrap_or_else(|e| panic!("graine {seed}, essai {i}, trame {k} : {e}"));
            assert_eq!(got.as_ref(), Some(p), "graine {seed}, essai {i}, trame {k}");
        }
        assert!(
            read_frame(&mut r).unwrap().is_none(),
            "graine {seed}, essai {i} : fin de flux"
        );
    }
}

/// Des octets quelconques : `read_frame` ne panique jamais, ne rend jamais de trame
/// vide ni plus longue que la limite, et ne lit jamais au-delà de la trame annoncée.
#[test]
fn random_bytes_never_panic() {
    let seed = seed() ^ 0x5A5A;
    let mut rng = Rng::new(seed);
    for i in 0..iters(20_000) {
        let n = rng.range(0, 300);
        let mut data = rng.bytes(n);
        // parfois une longueur plausible en tête, pour aller plus loin que l'en-tête
        if n >= 2 && rng.range(0, 1) == 0 {
            let len = rng.range(0, n) as u16;
            data[..2].copy_from_slice(&len.to_be_bytes());
        }
        let mut c = Cursor::new(&data[..]);
        loop {
            let before = c.position() as usize;
            match read_frame(&mut c) {
                Ok(Some(p)) => {
                    assert!(
                        !p.is_empty() && p.len() <= MAX_PAYLOAD,
                        "graine {seed}, essai {i}"
                    );
                    let declared = u16::from_be_bytes([data[before], data[before + 1]]) as usize;
                    assert_eq!(declared, p.len() + 2, "graine {seed}, essai {i}");
                    assert_eq!(c.position() as usize, before + declared);
                }
                Ok(None) => {
                    assert_eq!(before, data.len(), "graine {seed}, essai {i}");
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

/// Suite des trames d'un flux, puis sa fin : propre (`None`) ou la nature de l'erreur.
type Outcome = (Vec<Vec<u8>>, Option<io::ErrorKind>);

fn frames_by_read_frame(r: &mut impl Read) -> Outcome {
    let mut frames = Vec::new();
    loop {
        match read_frame(r) {
            Ok(Some(f)) => frames.push(f),
            Ok(None) => return (frames, None),
            Err(e) => return (frames, Some(e.kind())),
        }
    }
}

fn frames_by_frame_reader(r: &mut impl Read) -> Outcome {
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    loop {
        match reader.read(r) {
            Ok(Some(f)) => frames.push(f.to_vec()),
            Ok(None) => return (frames, None),
            Err(e) => return (frames, Some(e.kind())),
        }
    }
}

/// `FrameReader` (tampon réutilisé, utilisé par les relais) rend exactement ce que
/// rend `read_frame` (référence, une allocation par trame) : mêmes trames, même fin,
/// quel que soit le découpage du flux, sur des flux valides, tronqués ou corrompus.
#[test]
fn random_frame_reader_matches_read_frame() {
    let seed = seed() ^ 0x3C3C;
    let mut rng = Rng::new(seed);
    for i in 0..iters(400) {
        let mut stream = Vec::new();
        let mut sent = Vec::new();
        for _ in 0..rng.range(0, 8) {
            let n = rng.payload_len();
            let p = rng.bytes(n);
            stream.extend(encode(&p).unwrap());
            sent.push(p);
        }
        // un essai sur trois est valide ; sinon le flux est tronqué, ou suivi
        // d'octets quelconques
        let valid = match rng.range(0, 2) {
            0 => true,
            1 => {
                let keep = rng.range(0, stream.len());
                stream.truncate(keep);
                false
            }
            _ => {
                let n = rng.range(1, 300);
                stream.extend(rng.bytes(n));
                false
            }
        };
        let chunked = |rng: &mut Rng| Chunked {
            data: &stream,
            pos: 0,
            rng: Rng::new(rng.next()),
        };
        let reference = frames_by_read_frame(&mut chunked(&mut rng));
        let by_reader = frames_by_frame_reader(&mut chunked(&mut rng));
        let whole = frames_by_frame_reader(&mut Cursor::new(&stream[..]));
        assert_eq!(
            by_reader, reference,
            "graine {seed}, essai {i} : par morceaux"
        );
        assert_eq!(whole, reference, "graine {seed}, essai {i} : d'un bloc");
        if valid {
            assert_eq!(reference, (sent, None), "graine {seed}, essai {i}");
        }
    }
}

/// Un lot de datagrammes aléatoires est exactement la suite de leurs trames, et se
/// relit trame par trame.
#[test]
fn random_batches_are_frames_end_to_end() {
    let seed = seed() ^ 0xC3C3;
    let mut rng = Rng::new(seed);
    let mut batch = FrameBatch::new();
    for i in 0..iters(300) {
        let mut expected = Vec::new();
        let mut sent = Vec::new();
        for _ in 0..rng.range(1, 60) {
            if batch.is_full() {
                break;
            }
            let n = rng.payload_len();
            let p = rng.bytes(n);
            batch.slot()[..n].copy_from_slice(&p);
            batch.push(n).unwrap();
            expected.extend(encode(&p).unwrap());
            sent.push(p);
        }
        assert_eq!(batch.bytes(), &expected[..], "graine {seed}, essai {i}");
        assert_eq!(batch.frames(), sent.len(), "graine {seed}, essai {i}");
        let relu = frames_by_read_frame(&mut Cursor::new(batch.bytes()));
        assert_eq!(relu, (sent, None), "graine {seed}, essai {i}");
        batch.clear(); // le tampon est réutilisé d'un essai à l'autre
    }
}

/// Seul le préambule exact est accepté.
#[test]
fn random_preambles() {
    let seed = seed() ^ 0xA5A5;
    let mut rng = Rng::new(seed);
    for i in 0..iters(20_000) {
        let mut p = PREAMBLE.to_vec();
        let n = rng.range(0, 6);
        p.truncate(n);
        if rng.range(0, 1) == 0 && n > 0 {
            let k = rng.range(0, n - 1);
            p[k] ^= (rng.range(1, 255)) as u8;
        }
        let ok = read_preamble(&mut Cursor::new(&p[..])).is_ok();
        assert_eq!(
            ok,
            p.as_slice() == PREAMBLE,
            "graine {seed}, essai {i} : {p:?}"
        );
    }
}

/// Des connexions qui envoient des octets quelconques, avec ou sans préambule valide :
/// le relais serveur ne tombe pas, ne relaie que des trames bien formées, et sert
/// ensuite normalement une session valide.
#[test]
fn server_survives_random_streams() {
    let seed = seed() ^ 0x0F0F;
    let mut rng = Rng::new(seed);
    let charon = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut cfg = Config::new(
        charon.local_addr().unwrap(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
    );
    cfg.max_conns = 8;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || cloison_ikev2_tcpd::server::serve(listener, cfg));

    // Chaque datagramme relayé doit être le contenu exact d'une trame valide envoyée :
    // jamais un morceau d'en-tête ni d'octets suivants.
    let mut sent_payloads: Vec<Vec<u8>> = Vec::new();
    for _ in 0..iters(40) {
        let mut t = TcpStream::connect(addr).unwrap();
        let mut data = Vec::new();
        if rng.range(0, 2) > 0 {
            data.extend_from_slice(PREAMBLE);
            for _ in 0..rng.range(0, 3) {
                let n = rng.range(1, 200);
                let p = rng.bytes(n);
                data.extend(encode(&p).unwrap());
                sent_payloads.push(p);
            }
        }
        // Déchets après les trames valides : une longueur invalide (0, 1 ou 2) en tête,
        // si bien qu'ils ne peuvent pas former une trame ; ou bien une trame tronquée.
        if rng.range(0, 1) == 0 {
            data.extend([0, rng.range(0, 2) as u8]);
        } else {
            data.extend([0, 200]); // trame annoncée de 198 octets, tronquée (< 150 suivent)
        }
        let n = rng.range(0, 150);
        data.extend(rng.bytes(n));
        let _ = t.write_all(&data);
        drop(t);
        thread::sleep(Duration::from_millis(5));
    }

    // datagrammes relayés : tous issus de trames valides
    charon
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut buf = [0u8; 65536];
    let mut relayed = 0;
    while let Ok((n, _)) = charon.recv_from(&mut buf) {
        let k = sent_payloads
            .iter()
            .position(|p| p.as_slice() == &buf[..n])
            .unwrap_or_else(|| panic!("graine {seed} : datagramme relayé non envoyé"));
        sent_payloads.swap_remove(k);
        relayed += 1;
    }
    assert!(relayed > 0, "graine {seed} : aucune trame relayée");

    // le relais sert encore une session valide
    thread::sleep(Duration::from_millis(300));
    let mut t = TcpStream::connect(addr).unwrap();
    t.write_all(PREAMBLE).unwrap();
    t.write_all(&encode(&[0x42, 0x43]).unwrap()).unwrap();
    charon
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    let (n, _) = charon
        .recv_from(&mut buf)
        .unwrap_or_else(|e| panic!("graine {seed} : relais hors service après les essais : {e}"));
    assert_eq!(&buf[..n], &[0x42, 0x43]);
}
