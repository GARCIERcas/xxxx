//! Read-only AMD64 PE32+/COFF inspection. Offsets follow Microsoft's PE format.
//! No address from a file is ever cast to a pointer or invoked.
#![forbid(unsafe_code)]
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, String>;
const AMD64: u16 = 0x8664;
const MAX_RECORDS: usize = 65_536;
const MAX_NAME: usize = 4096;

fn check(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(why.to_owned())
    }
}

fn bytes(b: &[u8], pos: usize, n: usize) -> Result<&[u8]> {
    b.get(pos..)
        .and_then(|s| s.get(..n))
        .ok_or_else(|| format!("truncated range at {pos:#x}, size {n:#x}"))
}

fn word<const N: usize>(b: &[u8], pos: usize) -> Result<[u8; N]> {
    bytes(b, pos, N)?
        .try_into()
        .map_err(|_| "invalid field width".into())
}
fn u16le(b: &[u8], p: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(word(b, p)?))
}
fn u32le(b: &[u8], p: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(word(b, p)?))
}
fn u64le(b: &[u8], p: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(word(b, p)?))
}

fn add(a: u32, b: u32) -> Result<u32> {
    a.checked_add(b).ok_or_else(|| "RVA overflow".into())
}

// A small file may point to the same table/string thousands of times.
// Bound aggregate work, not just individual reads or allocations.
struct Budget {
    records: usize,
    strings: usize,
}
impl Budget {
    fn reserve(&mut self, n: usize) -> Result<()> {
        self.records = self.records.checked_sub(n).ok_or("too many records")?;
        Ok(())
    }
    fn name(&mut self, data: &[u8]) -> Result<String> {
        let n = data
            .iter()
            .take(MAX_NAME + 1)
            .position(|&x| x == 0)
            .ok_or("unterminated or oversized name")?;
        self.strings = self.strings.checked_sub(n).ok_or("name budget exhausted")?;
        Ok(String::from_utf8_lossy(&data[..n]).into_owned())
    }
}

struct Section {
    name: String,
    rva: u32,
    vsize: u32,
    raw: u32,
    size: u32,
    flags: u32,
}
impl Section {
    fn as_json(&self) -> Value {
        json!({"name":self.name, "virtual_address":self.rva, "virtual_size":self.vsize,
               "raw_offset":self.raw, "raw_size":self.size, "characteristics":self.flags})
    }
}

struct Pe<'a> {
    data: &'a [u8],
    dirs: &'a [u8],
    sections: &'a [Section],
    headers: u32,
    image_size: u32,
    base: u64,
}

impl<'a> Pe<'a> {
    // Limit a read to file-backed data in a single mapping, not EOF.
    fn tail(&self, rva: u32) -> Result<&'a [u8]> {
        check(rva != 0, "null RVA")?;
        if rva < self.headers {
            return bytes(self.data, rva as usize, (self.headers - rva) as usize);
        }
        for s in self.sections {
            if let Some(delta) = rva.checked_sub(s.rva) {
                if delta < s.size {
                    return bytes(
                        self.data,
                        add(s.raw, delta)? as usize,
                        (s.size - delta) as usize,
                    );
                }
            }
        }
        Err(format!("unmapped or zero-filled RVA {rva:#x}"))
    }
    fn read(&self, rva: u32, n: usize) -> Result<&'a [u8]> {
        bytes(self.tail(rva)?, 0, n)
    }
    fn dir(&self, index: usize) -> Result<Option<(u32, &'a [u8])>> {
        let Some(entry) = self.dirs.chunks_exact(8).nth(index) else {
            return Ok(None);
        };
        let (rva, n) = (u32le(entry, 0)?, u32le(entry, 4)?);
        if rva == 0 && n == 0 {
            return Ok(None);
        }
        check(n != 0 && rva != 0, "incomplete directory")?;
        Ok(Some((rva, self.read(rva, n as usize)?)))
    }
    fn va_to_rva(&self, va: u64) -> Result<u32> {
        va.checked_sub(self.base)
            .and_then(|x| u32::try_from(x).ok())
            .filter(|&r| r < self.image_size)
            .ok_or_else(|| "VA outside image".into())
    }
    fn imports(&self, budget: &mut Budget) -> Result<Vec<Value>> {
        let mut out = vec![];
        let Some((_, dir)) = self.dir(1)? else {
            return Ok(out);
        };
        for d in dir.chunks_exact(20) {
            if d.iter().all(|&b| b == 0) {
                return Ok(out);
            }
            budget.reserve(1)?;
            let dll = budget.name(self.tail(u32le(d, 12)?)?)?;
            let ilt = u32le(d, 0)?;
            let iat = u32le(d, 16)?;
            let thunks = self.tail(if ilt == 0 { iat } else { ilt })?;
            let mut symbols = Vec::new();
            let mut terminated = false;
            for t in thunks.chunks_exact(8) {
                let v = u64le(t, 0)?;
                if v == 0 {
                    terminated = true;
                    break;
                }
                budget.reserve(1)?;
                if v >> 63 != 0 {
                    check(v & 0x7fff_ffff_ffff_0000 == 0, "invalid import ordinal")?;
                    symbols.push(json!({"ordinal":v as u16}));
                } else {
                    let rva = u32::try_from(v).map_err(|_| "invalid import name RVA")?;
                    let record = self.tail(rva)?;
                    let hint = u16le(record, 0)?;
                    let name = budget.name(&record[2..])?;
                    symbols.push(json!({"name":name, "hint":hint}));
                }
            }
            check(terminated, "unterminated import lookup table")?;
            self.read(iat, (symbols.len() + 1) * 8)?;
            out.push(json!({"dll":dll, "symbols":symbols, "iat_rva":iat}));
        }
        Err("unterminated import descriptor table".into())
    }

    fn exports(&self, budget: &mut Budget) -> Result<Vec<Value>> {
        let mut out = vec![];
        let Some((start, dir)) = self.dir(0)? else {
            return Ok(out);
        };
        let base = u32le(dir, 16)?;
        let count = u32le(dir, 20)? as usize;
        let named = u32le(dir, 24)? as usize;
        budget.reserve(count)?;
        budget.reserve(named)?;
        bytes(dir, 0, 40)?;
        if count == 0 {
            check(named == 0, "names without exports")?;
            return Ok(out);
        }
        let funcs = self.read(u32le(dir, 28)?, count * 4)?;
        // More than one export name may alias an EAT slot.
        let mut aliases = vec![Vec::<String>::new(); count];
        if named != 0 {
            let names = self.read(u32le(dir, 32)?, named * 4)?;
            let ords = self.read(u32le(dir, 36)?, named * 2)?;
            for i in 0..named {
                let idx = u16le(ords, 2 * i)? as usize;
                let slot = aliases.get_mut(idx).ok_or("export ordinal out of range")?;
                slot.push(budget.name(self.tail(u32le(names, 4 * i)?)?)?);
            }
        }
        for (i, names) in aliases.into_iter().enumerate() {
            let rva = u32le(funcs, i * 4)?;
            if rva == 0 {
                check(names.is_empty(), "named export has no address")?;
                continue;
            }
            check(rva < self.image_size, "export outside image")?;
            let ordinal = add(base, i as u32)?;
            let forwarder = match rva.checked_sub(start).and_then(|d| dir.get(d as usize..)) {
                Some(s) if !s.is_empty() => Some(budget.name(s)?),
                _ => None,
            };
            out.push(json!({"ordinal":ordinal,"name":names.first(),"names":names,
                "rva":rva,"forwarder":forwarder}));
        }
        Ok(out)
    }

    fn relocations(&self, budget: &mut Budget) -> Result<Vec<Value>> {
        let mut out = vec![];
        let Some((_, mut dir)) = self.dir(5)? else {
            return Ok(out);
        };
        while !dir.is_empty() {
            budget.reserve(1)?;
            let page = u32le(dir, 0)?;
            let n = u32le(dir, 4)? as usize;
            check(n >= 8 && n % 2 == 0, "invalid relocation block size")?;
            let entries = &bytes(dir, 0, n)?[8..];
            budget.reserve(entries.len() / 2)?;
            for e in entries.chunks_exact(2) {
                let item = u16le(e, 0)?;
                let kind = item >> 12;
                if kind == 0 {
                    continue;
                } // ABSOLUTE: padding, not a fixup
                let rva = add(page, u32::from(item & 0xfff))?;
                let width = match kind {
                    10 => 8,
                    3 => 4,
                    1 | 2 => 2,
                    _ => 1,
                };
                check(
                    add(rva, width)? <= self.image_size,
                    "relocation target outside image",
                )?;
                out.push(json!({"type":kind,"rva":rva}));
            }
            dir = &dir[n..];
        }
        Ok(out)
    }

    fn tls(&self, budget: &mut Budget) -> Result<Value> {
        let Some((_, t)) = self.dir(9)? else {
            return Ok(Value::Null);
        };
        let start = u64le(t, 0)?;
        let end = u64le(t, 8)?;
        let index = u64le(t, 16)?;
        let table = u64le(t, 24)?;
        check(end >= start, "reversed TLS data range")?;
        if start != 0 || end != 0 {
            let rva = self.va_to_rva(start)?;
            let n = usize::try_from(end - start).map_err(|_| "invalid TLS length")?;
            if n > 0 {
                self.read(rva, n)?;
            }
        }
        if index != 0 {
            check(
                add(self.va_to_rva(index)?, 4)? <= self.image_size,
                "TLS index outside image",
            )?;
        }
        let mut callbacks = vec![];
        if table != 0 {
            let mut terminated = false;
            for v in self.tail(self.va_to_rva(table)?)?.chunks_exact(8) {
                let va = u64le(v, 0)?;
                if va == 0 {
                    terminated = true;
                    break;
                }
                budget.reserve(1)?;
                self.va_to_rva(va)?;
                callbacks.push(va);
            }
            check(terminated, "unterminated TLS callbacks")?;
        }
        Ok(
            json!({"start_va":start, "end_va":end, "index_va":index, "callbacks_va":table,
            "callbacks":callbacks, "zero_fill":u32le(t,32)?, "characteristics":u32le(t,36)?}),
        )
    }
}

fn inline_name(b: &[u8]) -> String {
    let n = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}

struct Coff<'a> {
    symbols: &'a [u8],
    primary_symbols: Vec<bool>,
    strings: &'a [u8],
}
impl<'a> Coff<'a> {
    fn new(data: &'a [u8], h: &[u8], minimum: usize) -> Result<Self> {
        let ptr = u32le(h, 8)? as usize;
        let n = u32le(h, 12)? as usize;
        if ptr == 0 {
            check(n == 0, "missing COFF symbol table")?;
            return Ok(Self {
                symbols: &[],
                primary_symbols: Vec::new(),
                strings: &[],
            });
        }
        check(ptr >= minimum, "COFF symbol table overlaps headers")?;
        check(n <= MAX_RECORDS, "too many COFF symbol records")?;
        let size = n.checked_mul(18).ok_or("symbol count overflow")?;
        let symbols = bytes(data, ptr, size)?;
        let mut primary_symbols = vec![false; n];
        let mut index = 0;
        while index < n {
            primary_symbols[index] = true;
            index += 1 + usize::from(symbols[index * 18 + 17]);
            check(index <= n, "truncated COFF auxiliary symbol records")?;
        }
        let p = ptr + size;
        let len = u32le(data, p)? as usize;
        check(len >= 4, "invalid COFF string table size")?;
        Ok(Self {
            symbols,
            primary_symbols,
            strings: bytes(data, p, len)?,
        })
    }
    fn long_name(&self, pos: usize, budget: &mut Budget) -> Result<String> {
        check(pos >= 4, "invalid COFF string offset")?;
        budget.name(self.strings.get(pos..).ok_or("COFF string outside table")?)
    }
    fn symbol_name(&self, index: u32, budget: &mut Budget) -> Result<String> {
        check(
            self.primary_symbols.get(index as usize) == Some(&true),
            "COFF relocation does not reference a primary symbol",
        )?;
        let pos = (index as usize)
            .checked_mul(18)
            .ok_or("symbol index overflow")?;
        let name = bytes(self.symbols, pos, 8)?;
        if u32le(name, 0)? == 0 {
            self.long_name(u32le(name, 4)? as usize, budget)
        } else {
            Ok(inline_name(name))
        }
    }
    fn section_name(&self, field: &[u8], budget: &mut Budget) -> Result<String> {
        let s = inline_name(field);
        if let Some(long) = s.strip_prefix('/') {
            let pos = long
                .parse::<usize>()
                .map_err(|_| "invalid COFF section name offset")?;
            self.long_name(pos, budget)
        } else {
            Ok(s)
        }
    }

    fn relocations(
        &self,
        data: &[u8],
        table: &[u8],
        minimum: usize,
        budget: &mut Budget,
    ) -> Result<Vec<Value>> {
        let mut out = vec![];
        for (i, s) in table.chunks_exact(40).enumerate() {
            check(
                u32le(s, 36)? & 0x0100_0000 == 0,
                "extended COFF relocation counts unsupported",
            )?;
            let n = u16le(s, 32)? as usize;
            if n == 0 {
                continue;
            }
            budget.reserve(n)?;
            let ptr = u32le(s, 24)? as usize;
            check(ptr >= minimum, "COFF relocations overlap headers")?;
            let size = u32le(s, 16)?;
            for e in bytes(data, ptr, n * 10)?.chunks_exact(10) {
                let offset = u32le(e, 0)?;
                let idx = u32le(e, 4)?;
                let kind = u16le(e, 8)?;
                if kind == 0 {
                    continue;
                }
                check(offset < size, "COFF relocation outside section")?;
                let symbol = self.symbol_name(idx, budget)?;
                out.push(json!({"section":i+1, "offset":offset, "type":kind,
                    "symbol_index":idx, "symbol":symbol}));
            }
        }
        Ok(out)
    }
}

/// Parse supported on-disk records; not a Windows loader/validator.
pub fn analyze(data: &[u8]) -> Result<Value> {
    let pe = data.starts_with(b"MZ");
    let start = if pe {
        let off = u32le(data, 0x3c)? as usize;
        check(
            off >= 64 && bytes(data, off, 4)? == b"PE\0\0",
            "bad PE signature",
        )?;
        off + 4
    } else {
        0
    };
    let h = bytes(data, start, 20)?;
    let machine = u16le(h, 0)?;
    check(machine == AMD64, "expected AMD64 PE32+ or COFF")?;
    let count = u16le(h, 2)? as usize;
    check(
        count > 0 && count <= if pe { 96 } else { 8192 },
        "invalid or unsupported section count",
    )?;
    let opt_size = u16le(h, 16)? as usize;
    check(pe || opt_size == 0, "COFF optional header unsupported")?;
    let opt = bytes(data, start + 20, opt_size)?;
    let table_start = start + 20 + opt_size;
    let table = bytes(data, table_start, count * 40)?;
    let table_end = table_start + table.len();
    let mut budget = Budget {
        records: MAX_RECORDS,
        strings: 2 * 1024 * 1024,
    };
    let coff = Coff::new(data, h, table_end)?;
    let (dirs, headers, image_size, base, entry) = if pe {
        check(u16le(opt, 0)? == 0x20b, "expected PE32+ optional header")?;
        let num_dirs = u32le(opt, 108)? as usize;
        check(
            num_dirs <= (opt_size - 112) / 8,
            "directory count exceeds optional header",
        )?;
        let headers = u32le(opt, 60)?;
        let image_size = u32le(opt, 56)?;
        let base = u64le(opt, 24)?;
        let entry = u32le(opt, 16)?;
        check(
            (headers as usize) >= table_end && (headers as usize) <= data.len(),
            "invalid SizeOfHeaders",
        )?;
        check(
            image_size >= headers && entry < image_size,
            "invalid image or entry point size",
        )?;
        check(
            base.checked_add(u64::from(image_size)).is_some(),
            "image VA overflow",
        )?;
        (
            bytes(opt, 112, num_dirs * 8)?,
            headers,
            image_size,
            base,
            entry,
        )
    } else {
        (&[][..], 0, 0, 0, 0)
    };
    let mut sections: Vec<Section> = Vec::with_capacity(count);
    let mut file_spans = vec![];
    let mut virt_spans = vec![];
    for s in table.chunks_exact(40) {
        let section = Section {
            name: if pe {
                inline_name(&s[..8])
            } else {
                coff.section_name(&s[..8], &mut budget)?
            },
            vsize: u32le(s, 8)?,
            rva: u32le(s, 12)?,
            size: u32le(s, 16)?,
            raw: u32le(s, 20)?,
            flags: u32le(s, 36)?,
        };
        // BSS in object files can have a nonzero declared size but no file storage.
        let bss = !pe && section.raw == 0 && section.flags & 0x80 != 0;
        if section.size != 0 && !bss {
            let minimum = if pe { headers as usize } else { table_end };
            check(
                section.raw as usize >= minimum,
                "raw section overlaps headers",
            )?;
            bytes(data, section.raw as usize, section.size as usize)?;
            file_spans.push((section.raw, add(section.raw, section.size)?));
        }
        if pe {
            let span = section.vsize.max(section.size);
            if span != 0 {
                let end = add(section.rva, span)?;
                check(
                    section.rva >= headers && end <= image_size,
                    "invalid section RVA range",
                )?;
                virt_spans.push((section.rva, end));
            }
        }
        sections.push(section);
    }
    for spans in [&mut file_spans, &mut virt_spans] {
        spans.sort_unstable();
        check(
            spans.windows(2).all(|w| w[0].1 <= w[1].0),
            "overlapping sections",
        )?;
    }
    let mut result = json!({"format":if pe {"PE32+"} else {"COFF"}, "machine": machine,
        "sections":sections.iter().map(Section::as_json).collect::<Vec<_>>(),
        "imports":[], "exports":[], "relocations":[], "tls":null,
        "symbol_count":coff.symbols.len()/18});
    if pe {
        let image = Pe {
            data,
            dirs,
            sections: &sections,
            headers,
            image_size,
            base,
        };
        result["image_base"] = json!(base);
        result["entry_point"] = json!(entry);
        result["image_size"] = json!(image_size);
        result["imports"] = Value::Array(image.imports(&mut budget)?);
        result["exports"] = Value::Array(image.exports(&mut budget)?);
        result["relocations"] = Value::Array(image.relocations(&mut budget)?);
        result["tls"] = image.tls(&mut budget)?;
    } else {
        result["relocations"] =
            Value::Array(coff.relocations(data, table, table_end, &mut budget)?);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tiny_obj() -> Vec<u8> {
        let mut b = vec![0u8; 61];
        b[0..2].copy_from_slice(&AMD64.to_le_bytes());
        b[2] = 1;
        b[20..25].copy_from_slice(b".text");
        b[36] = 1;
        b[40] = 60;
        b[60] = 0xc3;
        b
    }
    #[test]
    fn coff_prefixes_and_bad_headers() {
        let b = tiny_obj();
        assert_eq!(analyze(&b).unwrap()["sections"][0]["name"], ".text");
        for n in 0..b.len() {
            assert!(analyze(&b[..n]).is_err());
        }
        for p in [0, 2, 8, 12, 16, 36, 40, 52] {
            let mut bad = b.clone();
            bad[p..p + 2].fill(0xff);
            assert!(analyze(&bad).is_err(), "field {p}");
        }
        let mut bss = b;
        bss[40] = 0;
        bss[56] = 0x80;
        assert!(analyze(&bss).is_ok());
    }
    #[test]
    fn bounded_names_and_record_counts() {
        let mut b = Budget {
            records: 1,
            strings: 3,
        };
        assert_eq!(b.name(b"abc\0rest").unwrap(), "abc");
        assert!(b.name(b"x\0").is_err());
        assert!(b.name(b"not terminated").is_err());
        assert!(b.reserve(1).is_ok());
        assert!(b.reserve(1).is_err());
        assert!(add(u32::MAX, 1).is_err());
        assert!(bytes(b"abc", 1, usize::MAX).is_err());
    }
    #[test]
    fn mapped_reads_do_not_cross_into_file_padding_or_virtual_tail() {
        let data = [0u8; 100];
        let s = Section {
            name: "test".into(),
            rva: 0x1000,
            vsize: 32,
            raw: 64,
            size: 10,
            flags: 0,
        };
        let image = Pe {
            data: &data,
            dirs: &[],
            sections: &[s],
            headers: 32,
            image_size: 0x2000,
            base: 0x140000000,
        };
        assert!(image.read(0x1009, 1).is_ok());
        assert!(image.read(0x1009, 2).is_err());
        assert!(image.read(0x100a, 1).is_err());
        assert!(image.read(31, 2).is_err());
        assert!(image.va_to_rva(image.base - 1).is_err());
        assert!(image.va_to_rva(image.base + 0x2000).is_err());
    }
}
