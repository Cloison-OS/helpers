// SPDX-License-Identifier: BSD-2-Clause
//
// Capsicum (FreeBSD) : entrée en mode capacité. Après `enter`, le processus ne peut
// plus ouvrir de fichier ni de socket, ni se connecter ou se lier à une adresse ; il
// n'agit plus que sur les descripteurs déjà ouverts (accept sur l'écoute, send et
// recv sur les sockets connectées). Seul module du crate où `unsafe` est permis :
// deux appels système, sans pointeur conservé.
//
// Ailleurs que sous FreeBSD : aucun effet, `enter` rend `Ok(false)`.

use std::io;

#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
mod sys {
    extern "C" {
        pub fn cap_enter() -> i32;
        pub fn cap_getmode(mode: *mut u32) -> i32;
    }
}

/// Entre en mode capacité ; `Ok(true)` si le noyau confirme le mode.
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
pub fn enter() -> io::Result<bool> {
    // SAFETY : cap_enter ne prend aucun argument ; cap_getmode écrit un u32 dans une
    // variable locale valide pendant l'appel.
    if unsafe { sys::cap_enter() } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut mode: u32 = 0;
    if unsafe { sys::cap_getmode(&mut mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode == 1)
}

/// Sans Capsicum : aucun effet.
#[cfg(not(target_os = "freebsd"))]
pub fn enter() -> io::Result<bool> {
    Ok(false)
}
