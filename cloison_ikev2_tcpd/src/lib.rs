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
/// Le mode non bloquant vaut pour tous les descripteurs de la même socket : un envoi
/// fait par un autre fil pendant une rafale peut donc rendre `WouldBlock`, que
/// l'appelant traite comme la perte du datagramme.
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
    fn keepalive() {
        assert!(is_nat_keepalive(&[0xFF]));
        assert!(!is_nat_keepalive(&[0xFF, 0]));
        assert!(!is_nat_keepalive(&[0]));
    }
}
