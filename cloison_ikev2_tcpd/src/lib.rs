// SPDX-License-Identifier: BSD-2-Clause
//
// Relais IKEv2 et ESP sur TCP (RFC 9329, qui remplace la RFC 8229) de CloisonOS.
//
// Côté IKE (charon), le relais parle UDP en boucle locale ; côté réseau, TCP. Avec
// un port distant autre que 500 et l'encapsulation imposée (encap = yes), charon
// envoie l'IKE précédé du marqueur non-ESP (4 octets nuls) et l'ESP tel quel : le
// contenu exact d'une trame RFC 9329. Chaque datagramme correspond donc à une trame
// (longueur sur 16 bits, longueur comprise, puis le datagramme), dans les deux sens,
// après le préambule « IKETCP » du flux TCP.
//
// Le chiffrement ESP reste dans charon (libipsec) ou dans le noyau : le relais ne
// voit aucune clé (ADR-0019, ADR-0033).

#![deny(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

pub mod client;
pub mod sandbox;
pub mod server;

/// Préambule d'un flux IKE sur TCP (RFC 9329, § 3.1).
pub const PREAMBLE: &[u8; 6] = b"IKETCP";

/// Taille maximale du contenu d'une trame : la longueur (16 bits) compte ses 2 octets.
pub const MAX_PAYLOAD: usize = u16::MAX as usize - 2;

/// Keepalive NAT-T (RFC 3948) : un octet 0xFF, inutile sur TCP, jamais relayé.
pub fn is_nat_keepalive(datagram: &[u8]) -> bool {
    datagram == [0xFF]
}

/// Encode un datagramme en trame RFC 9329.
pub fn encode(payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "taille de trame hors limites",
        ));
    }
    let len = (payload.len() + 2) as u16;
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Écrit une trame.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    w.write_all(&encode(payload)?)
}

/// Lit une trame ; `Ok(None)` en fin de flux propre (avant tout octet de la trame).
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 2];
    let mut got = 0;
    while got < hdr.len() {
        match r.read(&mut hdr[got..])? {
            0 if got == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => got += n,
        }
    }
    let len = u16::from_be_bytes(hdr) as usize;
    if len < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trame vide ou longueur invalide",
        ));
    }
    let mut payload = vec![0u8; len - 2];
    r.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Taille du tampon de lecture d'un flux de trames : la trame la plus longue y tient.
pub const READ_BUFFER: usize = 64 * 1024;

/// Lecture d'un flux de trames dans un tampon réutilisé : les trames complètes sont
/// rendues en place, sans allocation ni copie par trame, et une lecture du flux en
/// apporte autant que le noyau en tient. Mêmes contrôles que [`read_frame`].
///
/// Usage : [`fill`](Self::fill), puis [`buffered`](Self::buffered) jusqu'à `None`,
/// et ainsi de suite ; ou [`read`](Self::read), qui fait les deux.
pub struct FrameReader {
    buf: Vec<u8>,
    /// Octets lus et pas encore rendus : `buf[start..end]`.
    start: usize,
    end: usize,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameReader {
    pub fn new() -> FrameReader {
        FrameReader {
            buf: vec![0u8; READ_BUFFER],
            start: 0,
            end: 0,
        }
    }

    /// Bornes du contenu de la prochaine trame complète du tampon, qui est consommée.
    fn next(&mut self) -> io::Result<Option<(usize, usize)>> {
        let available = self.end - self.start;
        if available < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.buf[self.start], self.buf[self.start + 1]]) as usize;
        if len < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trame vide ou longueur invalide",
            ));
        }
        if available < len {
            return Ok(None);
        }
        let content = (self.start + 2, self.start + len);
        self.start += len;
        Ok(Some(content))
    }

    /// Prochaine trame complète déjà lue, sans toucher au flux ; `Ok(None)` s'il faut
    /// d'abord lire ([`fill`](Self::fill)).
    pub fn buffered(&mut self) -> io::Result<Option<&[u8]>> {
        Ok(self.next()?.map(|(from, to)| &self.buf[from..to]))
    }

    /// Lit le flux une fois, à la suite de ce qui reste. `Ok(false)` en fin de flux
    /// propre (aucun octet de trame en attente) ; une fin de flux au milieu d'une
    /// trame est une erreur.
    pub fn fill<R: Read>(&mut self, r: &mut R) -> io::Result<bool> {
        // Le reste, une trame incomplète, revient en tête du tampon : il y a alors
        // toujours la place de la finir.
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.end == self.buf.len() {
            return Ok(true); // tampon plein de trames complètes non encore rendues
        }
        loop {
            match r.read(&mut self.buf[self.end..]) {
                Ok(0) if self.end == 0 => return Ok(false),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.end += n;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Lit une trame ; `Ok(None)` en fin de flux propre. La trame reste valable
    /// jusqu'à l'appel suivant.
    pub fn read<R: Read>(&mut self, r: &mut R) -> io::Result<Option<&[u8]>> {
        loop {
            if let Some((from, to)) = self.next()? {
                return Ok(Some(&self.buf[from..to]));
            }
            if !self.fill(r)? {
                return Ok(None);
            }
        }
    }
}

/// Taille visée d'un lot de trames : au-delà, le lot est écrit avant de recevoir
/// d'autres datagrammes.
pub const BATCH_TARGET: usize = 64 * 1024;

/// Place offerte à la réception d'un datagramme : aucun datagramme UDP n'est plus long.
const DATAGRAM_SLOT: usize = 65536;

/// Lot de trames à écrire d'un seul appel : les datagrammes sont reçus directement à
/// leur place dans le tampon, après l'en-tête de leur trame, sans allocation ni copie.
///
/// Le lot ne retient rien : l'appelant n'y ajoute que les datagrammes déjà reçus par
/// le noyau (lecture non bloquante), puis l'écrit aussitôt.
pub struct FrameBatch {
    buf: Vec<u8>,
    len: usize,
    frames: usize,
}

impl Default for FrameBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameBatch {
    /// Lot vide. Le tampon garde toujours la place d'un datagramme de taille maximale
    /// tant que le lot n'est pas plein.
    pub fn new() -> FrameBatch {
        FrameBatch {
            buf: vec![0u8; BATCH_TARGET + 2 + DATAGRAM_SLOT],
            len: 0,
            frames: 0,
        }
    }

    /// Où recevoir le prochain datagramme. À n'utiliser que si le lot n'est pas plein.
    pub fn slot(&mut self) -> &mut [u8] {
        let start = (self.len + 2).min(self.buf.len());
        let end = (start + DATAGRAM_SLOT).min(self.buf.len());
        &mut self.buf[start..end]
    }

    /// Ajoute au lot le datagramme de `n` octets reçu dans [`slot`](Self::slot).
    /// Mêmes limites qu'[`encode`] : ni vide, ni plus long que [`MAX_PAYLOAD`].
    pub fn push(&mut self, n: usize) -> io::Result<()> {
        if n == 0 || n > MAX_PAYLOAD || self.is_full() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "taille de trame hors limites",
            ));
        }
        let frame = (n + 2) as u16;
        self.buf[self.len..self.len + 2].copy_from_slice(&frame.to_be_bytes());
        self.len += n + 2;
        self.frames += 1;
        Ok(())
    }

    /// Le dernier datagramme reçu dans [`slot`](Self::slot), avant [`push`](Self::push).
    pub fn pending(&self, n: usize) -> &[u8] {
        let start = (self.len + 2).min(self.buf.len());
        &self.buf[start..(start + n).min(self.buf.len())]
    }

    /// Le lot a atteint sa taille visée : il faut l'écrire avant de recevoir encore.
    pub fn is_full(&self) -> bool {
        self.len >= BATCH_TARGET
    }

    pub fn is_empty(&self) -> bool {
        self.frames == 0
    }

    /// Nombre de trames du lot.
    pub fn frames(&self) -> usize {
        self.frames
    }

    /// Octets de contenu du lot, en-têtes de trame non compris.
    pub fn payload_len(&self) -> usize {
        self.len - 2 * self.frames
    }

    /// Les trames, bout à bout, prêtes à écrire.
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Vide le lot (après écriture, ou pour l'abandonner).
    pub fn clear(&mut self) {
        self.len = 0;
        self.frames = 0;
    }
}

/// Écart entre deux datagrammes sous lequel une rafale est présumée.
pub const BURST_GAP: Duration = Duration::from_millis(1);

/// Réception UDP par rafales, avec la bibliothèque standard seule.
///
/// Le premier datagramme d'un lot est toujours attendu en mode bloquant. S'il suit le
/// précédent de moins de [`BURST_GAP`], la socket passe en mode non bloquant pour
/// prendre ce que le noyau a déjà reçu, sans jamais attendre un datagramme à venir ;
/// elle revient au mode bloquant dès qu'il n'y a plus rien. Un datagramme isolé (IKE,
/// trafic clairsemé) ne coûte ainsi aucun appel système de plus.
///
/// Le mode non bloquant n'est pas propre au descripteur : il appartient à la
/// description de fichier (`O_NONBLOCK`, et de même sous Windows pour la socket), que
/// partagent tous les clones (`try_clone`, soit `dup`). Pendant une rafale, un envoi
/// fait par un autre fil sur un clone de la socket peut donc rendre `WouldBlock` là
/// où il aurait attendu : tout envoi sur une socket gérée par `Burst` passe par
/// [`send_retrying`], qui attend comme en mode bloquant au lieu de perdre le
/// datagramme. Seul le fil qui tient le `Burst` lit la socket.
#[derive(Default)]
pub struct Burst {
    active: bool,
    last: Option<Instant>,
}

impl Burst {
    pub fn new() -> Burst {
        Burst::default()
    }

    /// La socket est en mode non bloquant.
    pub fn active(&self) -> bool {
        self.active
    }

    /// Un datagramme vient d'être reçu après une attente bloquante : entre en rafale
    /// s'il suit de près le précédent.
    pub fn arrival(&mut self, udp: &UdpSocket) -> io::Result<()> {
        let now = Instant::now();
        let close = self.last.is_some_and(|t| now.duration_since(t) < BURST_GAP);
        self.last = Some(now);
        if close {
            udp.set_nonblocking(true)?;
            self.active = true;
        }
        Ok(())
    }

    /// Fin de rafale : retour au mode bloquant.
    pub fn leave(&mut self, udp: &UdpSocket) -> io::Result<()> {
        if self.active {
            udp.set_nonblocking(false)?;
            self.active = false;
            self.last = Some(Instant::now());
        }
        Ok(())
    }
}

/// Durée au-delà de laquelle un envoi qui rend toujours `WouldBlock` est abandonné.
pub const SEND_RETRY_LIMIT: Duration = Duration::from_millis(100);

/// Envoi d'un datagramme sur une socket dont un autre fil peut basculer le mode non
/// bloquant (voir [`Burst`]) : `WouldBlock` signifie alors « tampon d'envoi plein »,
/// pas « perte acceptée ». L'envoi est repris, d'abord en cédant le processeur, puis
/// par pauses de 50 µs, jusqu'à ce que le noyau l'accepte, comme l'aurait fait un
/// envoi bloquant ; au-delà de [`SEND_RETRY_LIMIT`], l'erreur est rendue et le
/// datagramme perdu, comme sur UDP. Les autres erreurs sont rendues telles quelles.
pub fn send_retrying<F: FnMut() -> io::Result<usize>>(mut send: F) -> io::Result<usize> {
    let mut deadline = None;
    let mut tries = 0u32;
    loop {
        match send() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let now = Instant::now();
                if now >= *deadline.get_or_insert(now + SEND_RETRY_LIMIT) {
                    return Err(e);
                }
                tries += 1;
                if tries <= 16 {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// Lit et vérifie le préambule « IKETCP ».
pub fn read_preamble<R: Read>(r: &mut R) -> io::Result<()> {
    let mut buf = [0u8; 6];
    r.read_exact(&mut buf)?;
    if &buf != PREAMBLE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "préambule IKETCP absent",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn encode_then_read() {
        let ike = [0, 0, 0, 0, 0x21, 0x20, 0x22, 0x08];
        let frame = encode(&ike).unwrap();
        assert_eq!(&frame[..2], &[0, 10]);
        let got = read_frame(&mut Cursor::new(frame)).unwrap().unwrap();
        assert_eq!(got, ike);
    }

    #[test]
    fn limits() {
        assert!(encode(&[]).is_err());
        assert!(encode(&vec![1u8; MAX_PAYLOAD + 1]).is_err());
        assert_eq!(
            encode(&vec![1u8; MAX_PAYLOAD]).unwrap().len(),
            u16::MAX as usize
        );
    }

    #[test]
    fn rejects_bad_frames() {
        for bad in [&[0u8, 0][..], &[0, 1], &[0, 2]] {
            assert!(
                read_frame(&mut Cursor::new(bad.to_vec())).is_err(),
                "{bad:?}"
            );
        }
        // longueur annoncée plus grande que les données : fin de flux inattendue
        assert!(read_frame(&mut Cursor::new(vec![0, 10, 1, 2])).is_err());
        // en-tête tronqué
        assert!(read_frame(&mut Cursor::new(vec![0])).is_err());
        // fin de flux propre
        assert!(read_frame(&mut Cursor::new(Vec::new())).unwrap().is_none());
    }

    #[test]
    fn frame_reader_reads_frames_in_place() {
        let ike = [0, 0, 0, 0, 0x21, 0x20, 0x22, 0x08];
        let mut stream = encode(&ike).unwrap();
        stream.extend(encode(&[7]).unwrap());
        let mut c = Cursor::new(stream);
        let mut r = FrameReader::new();
        assert_eq!(r.read(&mut c).unwrap(), Some(&ike[..]));
        assert_eq!(r.read(&mut c).unwrap(), Some(&[7u8][..]));
        assert!(r.read(&mut c).unwrap().is_none());
        // les deux trames arrivent en une lecture : la seconde est rendue sans relire
        let mut c = Cursor::new(c.into_inner());
        let mut r = FrameReader::new();
        assert!(r.fill(&mut c).unwrap());
        assert_eq!(r.buffered().unwrap(), Some(&ike[..]));
        assert_eq!(r.buffered().unwrap(), Some(&[7u8][..]));
        assert!(r.buffered().unwrap().is_none());
        assert!(!r.fill(&mut c).unwrap());
    }

    #[test]
    fn frame_reader_rejects_bad_frames() {
        let read = |data: &[u8]| {
            let mut r = FrameReader::new();
            r.read(&mut Cursor::new(data.to_vec()))
                .map(|f| f.map(<[u8]>::to_vec))
        };
        for bad in [&[0u8, 0][..], &[0, 1], &[0, 2]] {
            let kind = read(bad).unwrap_err().kind();
            assert_eq!(kind, io::ErrorKind::InvalidData, "{bad:?}");
        }
        // longueur annoncée plus grande que les données, en-tête tronqué
        for cut in [&[0u8, 10, 1, 2][..], &[0]] {
            let kind = read(cut).unwrap_err().kind();
            assert_eq!(kind, io::ErrorKind::UnexpectedEof, "{cut:?}");
        }
        // fin de flux propre
        assert!(read(&[]).unwrap().is_none());
        // une trame valide puis une longueur invalide : la trame, puis l'erreur
        let mut c = Cursor::new(vec![0, 3, 9, 0, 2]);
        let mut r = FrameReader::new();
        assert_eq!(r.read(&mut c).unwrap(), Some(&[9u8][..]));
        assert!(r.read(&mut c).is_err());
    }

    #[test]
    fn frame_reader_largest_frames() {
        // trois trames de taille maximale : chacune remplit presque tout le tampon
        let payload: Vec<u8> = (0..MAX_PAYLOAD).map(|i| (i % 251) as u8).collect();
        let mut stream = Vec::new();
        for _ in 0..3 {
            stream.extend(encode(&payload).unwrap());
        }
        stream.extend(encode(&[1]).unwrap());
        let mut c = Cursor::new(stream);
        let mut r = FrameReader::new();
        for _ in 0..3 {
            assert_eq!(r.read(&mut c).unwrap(), Some(&payload[..]));
        }
        assert_eq!(r.read(&mut c).unwrap(), Some(&[1u8][..]));
        assert!(r.read(&mut c).unwrap().is_none());
    }

    #[test]
    fn frame_batch_is_frames_end_to_end() {
        let mut batch = FrameBatch::new();
        assert!(batch.is_empty());
        let payloads = [&[1u8, 2, 3][..], &[9u8; 1400], &[0xFF]];
        let mut expected = Vec::new();
        for p in payloads {
            batch.slot()[..p.len()].copy_from_slice(p);
            assert_eq!(batch.pending(p.len()), p);
            batch.push(p.len()).unwrap();
            expected.extend(encode(p).unwrap());
        }
        assert_eq!(batch.bytes(), &expected[..]);
        assert_eq!(batch.frames(), 3);
        assert_eq!(batch.payload_len(), 1404);
        batch.clear();
        assert!(batch.is_empty() && batch.bytes().is_empty());
    }

    #[test]
    fn frame_batch_limits() {
        let mut batch = FrameBatch::new();
        assert!(batch.push(0).is_err());
        assert!(batch.push(MAX_PAYLOAD + 1).is_err());
        assert!(batch.is_empty());
        // tant que le lot n'est pas plein, la place d'un datagramme maximal reste
        let mut frames = 0;
        while !batch.is_full() {
            assert_eq!(batch.slot().len(), 65536);
            batch.push(MAX_PAYLOAD).unwrap();
            frames += 1;
        }
        assert_eq!(batch.frames(), frames);
        assert_eq!(batch.bytes().len(), frames * u16::MAX as usize);
        // plein : plus rien n'entre avant l'écriture
        assert!(batch.push(1).is_err());
        assert_eq!(batch.frames(), frames);
    }

    #[test]
    fn preamble() {
        assert!(read_preamble(&mut Cursor::new(b"IKETCP".to_vec())).is_ok());
        assert!(read_preamble(&mut Cursor::new(b"IKETCQ".to_vec())).is_err());
        assert!(read_preamble(&mut Cursor::new(b"IKE".to_vec())).is_err());
    }

    #[test]
    fn send_retrying_waits_through_would_block() {
        // trois refus « tampon plein », puis l'envoi passe : une seule réussite
        let mut calls = 0;
        let sent = send_retrying(|| {
            calls += 1;
            if calls <= 3 {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(5)
            }
        });
        assert_eq!(sent.unwrap(), 5);
        assert_eq!(calls, 4);
        // interruption par un signal : reprise
        let mut calls = 0;
        let sent = send_retrying(|| {
            calls += 1;
            if calls == 1 {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(1)
            }
        });
        assert_eq!(sent.unwrap(), 1);
        // autre erreur : rendue aussitôt, sans reprise
        let mut calls = 0;
        let err = send_retrying(|| {
            calls += 1;
            Err(io::ErrorKind::ConnectionRefused.into())
        })
        .unwrap_err();
        assert_eq!((err.kind(), calls), (io::ErrorKind::ConnectionRefused, 1));
    }

    #[test]
    fn send_retrying_gives_up_after_limit() {
        let start = Instant::now();
        let err = send_retrying(|| Err(io::ErrorKind::WouldBlock.into())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        let waited = start.elapsed();
        assert!(waited >= SEND_RETRY_LIMIT, "{waited:?}");
        assert!(waited < SEND_RETRY_LIMIT * 10, "{waited:?}");
    }

    #[test]
    fn keepalive() {
        assert!(is_nat_keepalive(&[0xFF]));
        assert!(!is_nat_keepalive(&[0xFF, 0]));
        assert!(!is_nat_keepalive(&[0]));
    }
}
