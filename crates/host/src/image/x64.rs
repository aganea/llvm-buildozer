//! Just enough of an x64 instruction decoder to walk compiler-generated code one
//! instruction at a time: each instruction's length, whether it transfers control
//! (and where, for a direct branch), and which general-purpose register it writes
//! when that is one of the plain forms compilers use to set up arguments.
//!
//! # Why decode at all
//!
//! [`crate::image::entry`] has to find one `call` inside the CRT's startup function. A
//! byte search for `E8` would also find the `E8` inside `mov ecx, 0x...E8...` or a
//! displacement, and the only defence against that would be a plausibility check
//! on the target — a guess with good odds. Walking the function from its first
//! byte to its last, as the CPU does, makes "this is a call instruction" a fact.
//! That is sound for code the way MSVC and clang emit it: a `.pdata` extent is one
//! function's code, contiguous, with no data inside it on x64.
//!
//! # What is covered, and what fails
//!
//! Lengths are complete for the general-purpose, x87, SSE, VEX and EVEX encodings
//! a 64-bit compiler emits. A byte that is not a valid opcode in 64-bit mode makes
//! [`decode`] return `None` rather than a length, so a walk that wandered into
//! data stops instead of drifting. The register-write answer is deliberately
//! partial: it names the destination of `mov`/`lea`/`movzx`/`movsxd`, the ALU
//! forms and `mov reg, imm`, and says nothing about anything else. Callers use it
//! only to require that some registers *were* written, so a form it does not know
//! can only make them fail, loudly, never succeed wrongly.

/// How an instruction affects control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// `call`. `Some(rel)` for `call rel32`, where the target is the end of the
    /// instruction plus `rel`; `None` for an indirect call.
    Call(Option<i32>),
    /// Unconditional `jmp`, likewise. `rel8` and `rel32` are both direct.
    Jmp(Option<i32>),
    /// A conditional branch, `loop`/`jrcxz` included.
    Branch,
    /// `ret` / `retf` / `iret`.
    Ret,
}

/// One decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// Length in bytes, prefixes included.
    pub len: usize,
    pub flow: Flow,
    /// The general-purpose register this instruction writes, as a number 0..16
    /// (`rax`=0, `rcx`=1, `rdx`=2, ... `r8`=8), when it is one of the forms listed
    /// in the module docs. `None` means "not one of those", not "writes nothing".
    pub writes: Option<u8>,
}

pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const R8: u8 = 8;

/// Decode the instruction at the start of `b`.
///
/// `None` if `b` ends inside it or it is not a valid 64-bit instruction.
pub fn decode(b: &[u8]) -> Option<Insn> {
    let mut i = 0usize;
    let mut opsize16 = false;
    let mut addr32 = false;
    loop {
        match *b.get(i)? {
            0x66 => opsize16 = true,
            0x67 => addr32 = true,
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => {}
            _ => break,
        }
        i += 1;
        if i >= 15 {
            return None; // the architectural limit on an instruction's length
        }
    }
    let mut rex = 0u8;
    if (0x40..=0x4F).contains(b.get(i)?) {
        rex = b[i];
        i += 1;
    }
    let rex_w = rex & 0x08 != 0;
    let rex_r = (rex >> 2) & 1;
    let rex_b = rex & 1;
    // imm16 under 0x66, imm32 otherwise; REX.W wins over 0x66.
    let immz = if opsize16 && !rex_w { 2 } else { 4 };

    let op = *b.get(i)?;
    i += 1;

    let mut flow = Flow::Next;
    let mut writes = None;
    let (modrm, imm) = match op {
        0x0F => return decode_0f(b, i, rex_r),
        // VEX and EVEX. In 64-bit mode these bytes are always those prefixes, and
        // they may not follow a REX prefix.
        0xC4 | 0xC5 | 0x62 => {
            if rex != 0 {
                return None;
            }
            return decode_vex(b, i - 1);
        }
        // Invalid in 64-bit mode.
        0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x1F | 0x27 | 0x2F | 0x37 | 0x3F | 0x60
        | 0x61 | 0x82 | 0x9A | 0xCE | 0xD4 | 0xD5 | 0xD6 | 0xEA => return None,

        // ALU r/m,r and r,r/m: add or adc sbb and sub xor cmp.
        0x00..=0x3F if op & 7 < 4 => (true, 0),
        0x00..=0x3F if op & 7 == 4 => (false, 1),
        0x00..=0x3F if op & 7 == 5 => (false, immz),
        0x50..=0x5F => (false, 0),
        0x63 => (true, 0),
        0x68 => (false, immz),
        0x69 => (true, immz),
        0x6A => (false, 1),
        0x6B => (true, 1),
        0x6C..=0x6F => (false, 0),
        0x70..=0x7F => {
            flow = Flow::Branch;
            (false, 1)
        }
        0x80 | 0x83 => (true, 1),
        0x81 => (true, immz),
        0x84..=0x8F => (true, 0),
        0x90..=0x9F => (false, 0),
        // mov al/eax <-> moffs: a full 64-bit address, or 32 under 0x67.
        0xA0..=0xA3 => (false, if addr32 { 4 } else { 8 }),
        0xA4..=0xA7 | 0xAA..=0xAF => (false, 0),
        0xA8 => (false, 1),
        0xA9 => (false, immz),
        0xB0..=0xB7 => (false, 1),
        0xB8..=0xBF => {
            writes = Some((op - 0xB8) + (rex_b << 3));
            (false, if rex_w { 8 } else { immz })
        }
        0xC0 | 0xC1 => (true, 1),
        0xC2 => {
            flow = Flow::Ret;
            (false, 2)
        }
        0xC3 | 0xCB | 0xCF => {
            flow = Flow::Ret;
            (false, 0)
        }
        0xCA => {
            flow = Flow::Ret;
            (false, 2)
        }
        0xC6 => (true, 1),
        0xC7 => (true, immz),
        0xC8 => (false, 3),
        0xC9 | 0xCC => (false, 0),
        0xCD => (false, 1),
        0xD0..=0xD3 => (true, 0),
        0xD7 => (false, 0),
        0xD8..=0xDF => (true, 0),
        0xE0..=0xE3 => {
            flow = Flow::Branch;
            (false, 1)
        }
        0xE4..=0xE7 => (false, 1),
        0xE8 | 0xE9 => {
            let rel = i32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?);
            let flow = if op == 0xE8 { Flow::Call(Some(rel)) } else { Flow::Jmp(Some(rel)) };
            return Some(Insn { len: i + 4, flow, writes: None });
        }
        0xEB => {
            let rel = *b.get(i)? as i8 as i32;
            return Some(Insn { len: i + 1, flow: Flow::Jmp(Some(rel)), writes: None });
        }
        0xEC..=0xEF | 0xF1 | 0xF4 | 0xF5 | 0xF8..=0xFD => (false, 0),
        0xF6 | 0xF7 | 0xFE | 0xFF => (true, 0),
        _ => return None,
    };

    let mut len = i;
    if modrm {
        let m = *b.get(i)?;
        let reg = (m >> 3) & 7;
        let rm = m & 7;
        let direct = m >> 6 == 3;
        len += modrm_len(b, i)?;
        let mut imm = imm;
        match op {
            // test r/m, imm is the only member of these groups with an immediate.
            0xF6 if reg <= 1 => imm = 1,
            0xF7 if reg <= 1 => imm = immz,
            0xFF => match reg {
                2 | 3 => flow = Flow::Call(None),
                4 | 5 => flow = Flow::Jmp(None),
                _ => {}
            },
            _ => {}
        }
        writes = match op {
            // op reg, r/m — mov, lea, movsxd and the ALU forms all write `reg`.
            0x8B | 0x8D | 0x63 | 0x03 | 0x0B | 0x13 | 0x1B | 0x23 | 0x2B | 0x33 => {
                Some(reg + (rex_r << 3))
            }
            // op r/m, reg with a register destination.
            0x89 | 0x01 | 0x09 | 0x11 | 0x19 | 0x21 | 0x29 | 0x31 if direct => {
                Some(rm + (rex_b << 3))
            }
            0xC7 if direct && reg == 0 => Some(rm + (rex_b << 3)),
            _ => None,
        };
        len += imm;
    } else {
        len += imm;
    }
    if len > b.len() {
        return None;
    }
    Some(Insn { len, flow, writes })
}

/// The two- and three-byte opcode maps. `i` indexes the byte after `0F`.
fn decode_0f(b: &[u8], mut i: usize, rex_r: u8) -> Option<Insn> {
    let op = *b.get(i)?;
    i += 1;
    let mut flow = Flow::Next;
    let (modrm, imm) = match op {
        0x38 => {
            i += 1; // the third opcode byte
            (true, 0)
        }
        0x3A => {
            i += 1;
            (true, 1)
        }
        0x80..=0x8F => {
            flow = Flow::Branch;
            (false, 4)
        }
        0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0B | 0x0E | 0x30..=0x35 | 0x37 | 0x77 | 0xA0 | 0xA1
        | 0xA2 | 0xA8 | 0xA9 | 0xAA | 0xC8..=0xCF => (false, 0),
        0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4 | 0xC5 | 0xC6 => (true, 1),
        0x04 | 0x0A | 0x0C | 0x0F | 0x24..=0x27 | 0x36 | 0x39 | 0x3B..=0x3F | 0x7A | 0x7B => {
            return None
        }
        _ => (true, 0),
    };
    let mut len = i;
    let mut writes = None;
    if modrm {
        let m = *b.get(i)?;
        len += modrm_len(b, i)?;
        // movzx / movsx write `reg`.
        if matches!(op, 0xB6 | 0xB7 | 0xBE | 0xBF) {
            writes = Some(((m >> 3) & 7) + (rex_r << 3));
        }
    }
    len += imm;
    if len > b.len() {
        return None;
    }
    Some(Insn { len, flow, writes })
}

/// VEX (`C4`, `C5`) and EVEX (`62`). `at` indexes the prefix byte itself.
fn decode_vex(b: &[u8], at: usize) -> Option<Insn> {
    let vex = b[at] != 0x62;
    let (map, mut i) = match b[at] {
        0xC5 => (1u8, at + 2),
        0xC4 => (*b.get(at + 1)? & 0x1F, at + 3),
        _ => (*b.get(at + 1)? & 0x07, at + 4), // EVEX: P0, P1, P2
    };
    let op = *b.get(i)?;
    i += 1;
    // `vzeroupper` / `vzeroall`: the one VEX instruction with no ModRM.
    if vex && map == 1 && op == 0x77 {
        return (i <= b.len()).then_some(Insn { len: i, flow: Flow::Next, writes: None });
    }
    let mut len = i + modrm_len(b, i)?;
    let imm8 = match map {
        3 => true,
        1 => matches!(op, 0x70..=0x73 | 0xC2 | 0xC4..=0xC6),
        _ => false,
    };
    if imm8 {
        len += 1;
    }
    if len > b.len() {
        return None;
    }
    Some(Insn { len, flow: Flow::Next, writes: None })
}

/// Bytes taken by a ModRM byte at `b[i]` and whatever SIB and displacement it
/// implies. The encoding is the same under 32- and 64-bit addressing.
fn modrm_len(b: &[u8], i: usize) -> Option<usize> {
    let m = *b.get(i)?;
    let md = m >> 6;
    let rm = m & 7;
    let mut n = 1;
    if md != 3 && rm == 4 {
        let sib = *b.get(i + 1)?;
        n += 1;
        if md == 0 && sib & 7 == 5 {
            n += 4;
        }
    }
    n += match (md, rm) {
        (0, 5) => 4, // rip-relative
        (1, _) => 1,
        (2, _) => 4,
        _ => 0,
    };
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(bytes: &[u8]) -> Insn {
        let i = decode(bytes).unwrap_or_else(|| panic!("no decode for {bytes:02X?}"));
        assert_eq!(i.len, bytes.len(), "length of {bytes:02X?}");
        i
    }

    #[test]
    fn the_crt_startup_instructions_decode_to_their_lengths() {
        // Every shape that appears in mainCRTStartup and __scrt_common_main_seh.
        one(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        one(&[0x48, 0x89, 0x5C, 0x24, 0x08]); // mov [rsp+8], rbx
        one(&[0x57]); // push rdi
        one(&[0xB9, 0x01, 0x00, 0x00, 0x00]); // mov ecx, 1
        one(&[0x84, 0xC0]); // test al, al
        one(&[0x0F, 0x84, 0x39, 0x01, 0x00, 0x00]); // je rel32
        one(&[0x40, 0x32, 0xF6]); // xor sil, sil
        one(&[0x40, 0x88, 0x74, 0x24, 0x20]); // mov [rsp+0x20], sil
        one(&[0x0F, 0xB6, 0xD8]); // movzx ebx, al
        one(&[0x8B, 0x0D, 0x31, 0xF5, 0x1A, 0x00]); // mov ecx, [rip+x]
        one(&[0xC7, 0x05, 0x1A, 0xF5, 0x1A, 0x00, 0x01, 0x00, 0x00, 0x00]); // mov [rip+x], 1
        one(&[0x48, 0x83, 0x38, 0x00]); // cmp qword [rax], 0
        one(&[0xFF, 0x15, 0xD5, 0x1C, 0x02, 0x00]); // call [rip+x]
        one(&[0x80, 0x7C, 0x24, 0x20, 0x00]); // cmp byte [rsp+0x20], 0
        one(&[0x41, 0x8D, 0x50, 0x02]); // lea edx, [r8+2]
    }

    #[test]
    fn direct_branches_carry_their_displacement() {
        assert_eq!(one(&[0xE8, 0xD1, 0x52, 0xFF, 0xFF]).flow, Flow::Call(Some(-0xAD2F)));
        assert_eq!(one(&[0xE9, 0x6E, 0xFE, 0xFF, 0xFF]).flow, Flow::Jmp(Some(-0x192)));
        assert_eq!(one(&[0xEB, 0x08]).flow, Flow::Jmp(Some(8)));
        assert_eq!(one(&[0x75, 0x05]).flow, Flow::Branch);
        assert_eq!(one(&[0xFF, 0xD0]).flow, Flow::Call(None)); // call rax
        assert_eq!(one(&[0xFF, 0xE0]).flow, Flow::Jmp(None)); // jmp rax
        assert_eq!(one(&[0xC3]).flow, Flow::Ret);
    }

    #[test]
    fn the_argument_registers_are_named_when_written() {
        assert_eq!(one(&[0x4C, 0x8B, 0xC7]).writes, Some(R8)); // mov r8, rdi
        assert_eq!(one(&[0x48, 0x8B, 0xD3]).writes, Some(RDX)); // mov rdx, rbx
        assert_eq!(one(&[0x8B, 0x08]).writes, Some(RCX)); // mov ecx, [rax]
        assert_eq!(one(&[0x45, 0x33, 0xC0]).writes, Some(R8)); // xor r8d, r8d
        assert_eq!(one(&[0x33, 0xC9]).writes, Some(RCX)); // xor ecx, ecx
        assert_eq!(one(&[0x49, 0x89, 0xF8]).writes, Some(R8)); // mov r8, rdi (89 form)
        assert_eq!(one(&[0xBA, 0x02, 0x00, 0x00, 0x00]).writes, Some(RDX)); // mov edx, 2
        assert_eq!(one(&[0x41, 0x8D, 0x50, 0x02]).writes, Some(RDX)); // lea edx, [r8+2]
        // A store is not a register write, and an unknown form says nothing.
        assert_eq!(one(&[0x48, 0x89, 0x5C, 0x24, 0x08]).writes, None);
        assert_eq!(one(&[0x0F, 0xAF, 0xC8]).writes, None); // imul ecx, eax: not listed
    }

    #[test]
    fn immediates_follow_the_operand_size() {
        one(&[0x66, 0x81, 0xF9, 0x34, 0x12]); // cmp cx, 0x1234
        one(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]); // mov rax, imm64
        one(&[0x66, 0xB8, 0x34, 0x12]); // mov ax, imm16
        one(&[0xF6, 0xC1, 0x01]); // test cl, 1
        one(&[0xF7, 0xC1, 1, 0, 0, 0]); // test ecx, 1
        one(&[0xF7, 0xD9]); // neg ecx: same group, no immediate
        one(&[0x48, 0xA1, 1, 2, 3, 4, 5, 6, 7, 8]); // mov rax, [moffs64]
    }

    #[test]
    fn sib_and_displacement_forms() {
        one(&[0x8B, 0x04, 0x24]); // mov eax, [rsp]
        one(&[0x8B, 0x04, 0x25, 1, 2, 3, 4]); // mov eax, [disp32] via SIB, no base
        one(&[0x8B, 0x44, 0x8D, 0x10]); // mov eax, [rbp+rcx*4+0x10]
        one(&[0x8B, 0x84, 0x8D, 1, 2, 3, 4]); // disp32 with SIB
    }

    #[test]
    fn vex_and_evex_lengths() {
        one(&[0xC5, 0xF8, 0x77]); // vzeroupper: no ModRM
        one(&[0xC5, 0xFC, 0x10, 0x01]); // vmovups ymm0, [rcx]
        one(&[0xC4, 0xE3, 0x7D, 0x18, 0xC1, 0x01]); // vinsertf128 ymm0, ymm0, xmm1, 1
        one(&[0x62, 0xF1, 0x7C, 0x48, 0x10, 0x01]); // vmovups zmm0, [rcx]
        one(&[0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08]); // palignr xmm0, xmm1, 8
        one(&[0x66, 0x0F, 0x38, 0x00, 0xC1]); // pshufb xmm0, xmm1
        one(&[0xF3, 0x0F, 0x1E, 0xFA]); // endbr64
    }

    #[test]
    fn invalid_and_truncated_bytes_do_not_decode() {
        assert_eq!(decode(&[0x06]), None, "push es is invalid in 64-bit mode");
        assert_eq!(decode(&[0xE8, 0x00, 0x00]), None, "truncated rel32");
        assert_eq!(decode(&[0x48, 0x8B]), None, "missing ModRM");
        assert_eq!(decode(&[0x48, 0xC5, 0xF8, 0x77]), None, "REX before VEX");
        assert_eq!(decode(&[]), None);
    }
}
