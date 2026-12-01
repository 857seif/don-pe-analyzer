//! ASPack LZX-alike stream decoder.
//!
//! Ported from pedump's misc/aspack/lzxdec.c
//! (https://github.com/z0mbie1/pedump, MIT license, see NOTICE), itself
//! "based on ASPack Unpacker v1.00 by Dr.Golova". This is the raw stream
//! codec only: where the compressed stream sits inside an ASPack-packed PE
//! is a separate, version-specific question handled by src/packrec.rs.
//! Analysis only; nothing is ever executed.

/// Bit reader over the source bytes (MSB-first), port of BITRDR_* macros.
struct BitRdr<'a> {
    src: &'a [u8],
    offs: usize,
    buff: u32,
    free: u32,
}

impl<'a> BitRdr<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, offs: 0, buff: 0, free: 32 }
    }

    fn fill(&mut self) -> Result<(), String> {
        while self.free >= 8 {
            let b = *self.src.get(self.offs).ok_or("ASPack stream overrun")?;
            self.offs += 1;
            self.buff = (self.buff << 8) | b as u32;
            self.free -= 8;
        }
        Ok(())
    }

    /// 24-bit peek at the window (BITRDR_GETINT).
    fn get_int(&mut self) -> Result<u32, String> {
        self.fill()?;
        Ok((self.buff >> (8 - self.free)) & 0x00ff_ffff)
    }

    fn get_bits(&mut self, num: u32) -> Result<u32, String> {
        self.fill()?;
        let v = ((self.buff >> (8 - self.free)) & 0x00ff_ffff) >> (24 - num);
        self.free += num;
        Ok(v)
    }

    fn drop_bits(&mut self, num: u32) {
        self.free += num;
    }
}

/// Canonical Huffman decoder, port of LZX_HUFF + LzxHuf_*.
struct Huff {
    sym_lim: [u32; 16],
    sym_idx: [u32; 16],
    sym_num: usize,
    symbol: Vec<u32>,
    length: [u8; 256],
}

impl Huff {
    fn new(sym_num: usize) -> Self {
        Self {
            sym_lim: [0; 16],
            sym_idx: [0; 16],
            sym_num,
            symbol: vec![0; sym_num],
            length: [0; 256],
        }
    }

    /// Port of LzxHuf_HufTblBuild.
    fn build(&mut self, code_len: &[u8]) -> Result<(), String> {
        let mut len_cnt = [0u32; 16];
        for i in 0..self.sym_num {
            let l = *code_len.get(i).ok_or("ASPack huffman table truncated")? as usize;
            if l > 15 {
                return Err("ASPack huffman code length out of range".into());
            }
            len_cnt[l] += 1;
        }
        len_cnt[0] = 0;
        self.sym_idx[0] = 0;
        self.sym_lim[0] = 0;
        let mut lim = 0u32;
        let mut idx = 0u32;
        let mut cur_idx = [0u32; 16];
        for i in 1..16 {
            lim += len_cnt[i] << (24 - i);
            if lim > 0x100_0000 {
                return Err("ASPack huffman table overrun".into());
            }
            self.sym_lim[i] = lim;
            self.sym_idx[i] = self.sym_idx[i - 1] + len_cnt[i - 1];
            cur_idx[i] = self.sym_idx[i];
            if i <= 8 {
                let ofs = self.sym_lim[i] >> 16;
                for e in idx..ofs.min(256) {
                    self.length[e as usize] = i as u8;
                }
                idx = ofs;
            }
        }
        if lim != 0x100_0000 {
            return Err("ASPack huffman table is not a full set".into());
        }
        for sym in 0..self.sym_num {
            let l = code_len[sym] as usize;
            if l != 0 {
                let slot = cur_idx[l] as usize;
                if slot >= self.symbol.len() {
                    return Err("ASPack huffman symbol overflow".into());
                }
                self.symbol[slot] = sym as u32;
                cur_idx[l] += 1;
            }
        }
        Ok(())
    }

    /// Port of LzxHuf_DecodeSymbol.
    fn decode_symbol(&self, rdr: &mut BitRdr) -> Result<u32, String> {
        let hval = rdr.get_int()? & 0x00ff_fe00;
        let bnum = if hval < self.sym_lim[8] {
            self.length[(hval >> 16) as usize] as u32
        } else if hval < self.sym_lim[10] {
            if hval < self.sym_lim[9] { 9 } else { 10 }
        } else if hval < self.sym_lim[11] {
            11
        } else if hval < self.sym_lim[12] {
            12
        } else if hval < self.sym_lim[13] {
            13
        } else if hval < self.sym_lim[14] {
            14
        } else {
            15
        };
        if bnum == 0 {
            return Err("ASPack huffman decode hit unassigned code".into());
        }
        rdr.drop_bits(bnum);
        let iofs = (hval - self.sym_lim[(bnum - 1) as usize]) >> (24 - bnum);
        let slot = self.sym_idx[bnum as usize] as usize + iofs as usize;
        self.symbol
            .get(slot)
            .copied()
            .ok_or_else(|| "ASPack huffman symbol index out of range".to_string())
    }
}

const LEN_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const LEN_BASE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96,
    112, 128, 160, 192, 224,
];
const OFS_BITS: [u32; 58] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11,
    12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18,
];
const OFS_BASE: [u32; 58] = [
    0x0, 0x1, 0x2, 0x3, 0x4, 0x6, 0x8, 0xC, 0x10, 0x18, 0x20, 0x30, 0x40, 0x60, 0x80,
    0xC0, 0x100, 0x180, 0x200, 0x300, 0x400, 0x600, 0x800, 0xC00, 0x1000, 0x1800,
    0x2000, 0x3000, 0x4000, 0x6000, 0x8000, 0xC000, 0x10000, 0x18000, 0x20000,
    0x30000, 0x40000, 0x60000, 0x80000, 0xA0000, 0xC0000, 0xE0000, 0x100000, 0x120000,
    0x140000, 0x160000, 0x180000, 0x1A0000, 0x1C0000, 0x1E0000, 0x200000, 0x240000,
    0x280000, 0x2C0000, 0x300000, 0x340000, 0x380000, 0x3C0000,
];

/// Decoder context (port of LZX_CONTEXT).
pub struct AsLzx {
    base: Huff,
    lens: Huff,
    offs: Huff,
    spec: Huff,
    has_offs: bool,
    lst_ofs: [u32; 3],
    heap: [u8; 757],
}

impl AsLzx {
    pub fn new() -> Self {
        Self {
            base: Huff::new(721),
            lens: Huff::new(28),
            offs: Huff::new(8),
            spec: Huff::new(19),
            has_offs: false,
            lst_ofs: [0; 3],
            heap: [0; 757],
        }
    }

    /// Port of Lzx_LzxTblBuild: read the tree description and (re)build all
    /// four Huffman decoders.
    fn build_tables(&mut self, rdr: &mut BitRdr) -> Result<(), String> {
        if rdr.get_bits(1)? == 0 {
            self.heap = [0; 757];
        }
        let mut len_tbl = [0u8; 19];
        for e in &mut len_tbl {
            *e = rdr.get_bits(4)? as u8;
        }
        self.spec.build(&len_tbl)?;

        let mut huf_sym = [0u8; 757];
        let mut i = 0usize;
        while i < 757 {
            let sym = self.spec.decode_symbol(rdr)?;
            if sym < 16 {
                huf_sym[i] = (self.heap[i] + sym as u8) & 15;
                i += 1;
                continue;
            }
            if sym == 16 {
                if i == 0 {
                    return Err("ASPack repeat-run at tree start".into());
                }
                let mut val = rdr.get_bits(2)? + 3;
                while val > 0 && i < 757 {
                    huf_sym[i] = huf_sym[i - 1];
                    val -= 1;
                    i += 1;
                }
                continue;
            }
            let mut val = if sym == 17 {
                rdr.get_bits(3)? + 3
            } else {
                rdr.get_bits(7)? + 11
            };
            while val > 0 && i < 757 {
                huf_sym[i] = 0;
                val -= 1;
                i += 1;
            }
        }

        self.base.build(&huf_sym[0..721])?;
        self.lens.build(&huf_sym[721..749])?;
        self.offs.build(&huf_sym[749..757])?;

        self.has_offs = false;
        for i in 0..8 {
            if huf_sym[749 + i] != 3 {
                self.has_offs = true;
                break;
            }
        }
        self.heap = huf_sym;
        Ok(())
    }

    /// Port of DecodeLZX: decode `src` into exactly `usize` bytes.
    pub fn decode(&mut self, src: &[u8], out: &mut [u8]) -> Result<usize, String> {
        if out.is_empty() {
            return Err("ASPack decode needs a nonzero output size".into());
        }
        let mut rdr = BitRdr::new(src);
        self.has_offs = false;
        self.lst_ofs = [0; 3];
        self.build_tables(&mut rdr)?;

        let mut written = 0usize;
        while written < out.len() {
            let symbol = self.base.decode_symbol(&mut rdr)?;
            if symbol < 256 {
                out[written] = symbol as u8;
                written += 1;
                continue;
            }
            if symbol < 720 {
                let symbol = symbol - 256;
                let ofs_idx = (symbol >> 3) as usize;
                let mut len = (symbol & 7) + 2;
                if len == 9 {
                    let sym = self.lens.decode_symbol(&mut rdr)? as usize;
                    if sym >= 28 {
                        return Err("ASPack length symbol out of range".into());
                    }
                    let num = LEN_BITS[sym];
                    let val = rdr.get_bits(num)?;
                    len += val + LEN_BASE[sym];
                }
                if ofs_idx >= 58 {
                    return Err("ASPack offset symbol out of range".into());
                }
                let mut num = OFS_BITS[ofs_idx];
                let mut ofs = OFS_BASE[ofs_idx];
                if num < 3 || !self.has_offs {
                    ofs += rdr.get_bits(num)?;
                } else {
                    num -= 3;
                    let val = rdr.get_bits(num)?;
                    let sym = self.offs.decode_symbol(&mut rdr)?;
                    ofs += sym + (val << 3);
                }
                if ofs < 3 {
                    let n = ofs as usize;
                    ofs = self.lst_ofs[n];
                    if n != 0 {
                        self.lst_ofs[n] = self.lst_ofs[0];
                        self.lst_ofs[0] = ofs;
                    }
                } else {
                    self.lst_ofs[2] = self.lst_ofs[1];
                    self.lst_ofs[1] = self.lst_ofs[0];
                    ofs -= 3;
                    self.lst_ofs[0] = ofs;
                }
                // SWD_DELTACOPY
                let dist = ofs as usize + 1;
                let len = len as usize;
                if written < dist {
                    return Err("ASPack phrase offset beyond output".into());
                }
                if written + len > out.len() {
                    return Err("ASPack phrase overruns output".into());
                }
                for k in 0..len {
                    out[written + k] = out[written + k - dist];
                }
                written += len;
                continue;
            }
            // symbol >= 720: tree update
            self.build_tables(&mut rdr)?;
        }
        Ok(written)
    }
}

/// One-shot helper mirroring the pedump tool's `unpack()`.
pub fn aspack_lzx_decompress(src: &[u8], unpacked_size: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; unpacked_size];
    let mut ctx = AsLzx::new();
    let n = ctx.decode(src, &mut out)?;
    if n < unpacked_size {
        return Err("ASPack stream decoded short".into());
    }
    Ok(out)
}
