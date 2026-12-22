//! What the host reads from an executable file: its headers and imports ([`pe`]), the
//! instructions of its C runtime's startup code ([`x64`]), and from those the address
//! of `main` and of the runtime's `exit` ([`entry`]), cached per image ([`detect`]).

pub mod detect;
pub mod entry;
pub mod pe;
pub mod x64;
