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
