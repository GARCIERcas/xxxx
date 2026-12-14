//! Structural inspection of the public DirectX container format. No GPU work,
//! bitcode execution, signature verification or shader semantics validation.
//! References: https://llvm.org/docs/DirectX/DXContainer.html
//! and Microsoft's DxilContainer.h and D3D12TokenizedProgramFormat.hpp.
#![forbid(unsafe_code)]

use serde_json::{json, Value};

const MAX_CHUNKS: usize = 4096;
const MAX_INPUT: usize = 64 * 1024 * 1024;

fn span(data: &[u8], at: usize, len: usize) -> Result<&[u8], String> {
    data.get(at..)
        .and_then(|tail| tail.get(..len))
        .ok_or_else(|| format!("truncated shader range at {at:#x}: {len} bytes"))
}

fn word(data: &[u8], at: usize) -> Result<u32, String> {
    let bytes = span(data, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn stage(kind: u32, dxil: bool) -> Option<&'static str> {
    let stages = [
        "pixel",
        "vertex",
        "geometry",
        "hull",
        "domain",
        "compute",
        "library",
        "ray_generation",
        "intersection",
        "any_hit",
        "closest_hit",
        "miss",
        "callable",
        "mesh",
        "amplification",
        "node",
    ];
    if !dxil && kind > 5 {
        return None;
    }
    stages.get(kind as usize).copied()
}

fn parse_program(payload: &[u8], dxil: bool) -> Result<Value, String> {
    let version = word(payload, 0)?;
    let words = word(payload, 4)?;
    if words.checked_mul(4) != Some(payload.len() as u32) {
        return Err("shader program length does not match chunk".into());
    }
    let kind = version >> 16;
    let mut result = json!({
        "kind":kind,
        "stage":stage(kind, dxil),
        "shader_model":format!("{}.{}", (version >> 4) & 15, version & 15),
        "size_in_words":words,
    });
    if dxil {
        if span(payload, 8, 4)? != b"DXIL" {
            return Err("bad DXIL bitcode header magic".into());
        }
        let il_version = word(payload, 12)?;
        // BitcodeOffset is relative to the embedded header at byte 8.
        let relative = word(payload, 16)?;
        let size = word(payload, 20)?;
        if relative < 16 || size < 4 {
            return Err("invalid DXIL bitcode range".into());
        }
        let start = relative.checked_add(8).ok_or("DXIL offset overflow")?;
        let bits = span(payload, start as usize, size as usize)?;
        if !bits.starts_with(b"BC\xc0\xde") {
            return Err("missing LLVM bitcode magic".into());
        }
        result["dxil_version"] = json!(format!("{}.{}", il_version >> 8, il_version & 255));
        result["bitcode_offset_in_payload"] = json!(start);
        result["bitcode_size"] = json!(size);
    }
    Ok(result)
}

pub(crate) fn analyze(data: &[u8]) -> Result<Value, String> {
    if data.len() > MAX_INPUT {
        return Err("shader exceeds 64 MiB".into());
    }
    if span(data, 0, 4)? != b"DXBC" {
        return Err("expected DXBC container signature".into());
    }
    if word(data, 20)? != 1 {
        return Err("unsupported DirectX container version (expected 1.0)".into());
    }
    if word(data, 24)? as usize != data.len() {
        return Err("container size mismatch".into());
    }
    let count = word(data, 28)? as usize;
    if count == 0 || count > MAX_CHUNKS {
        return Err("invalid or unsupported shader chunk count".into());
    }
    let table = span(data, 32, count * 4)?;
    let mut ranges = Vec::with_capacity(count);
    let mut chunks = Vec::with_capacity(count);
    let mut program = None;
    let mut format = "DXBC";
    for i in 0..count {
        let start = word(table, i * 4)? as usize;
        if start < 32 + table.len() {
            return Err("shader chunk points into header".into());
        }
        let header = span(data, start, 8)?;
        let tag = &header[..4];
        let size = word(header, 4)? as usize;
        let payload = span(data, start + 8, size)?;
        ranges.push((start, start + 8 + size));
        let mut chunk = json!({
            "fourcc":String::from_utf8_lossy(tag), "offset":start, "size":size,
        });
        match tag {
            b"SHDR" | b"SHEX" | b"DXIL" => {
                if program.is_some() {
                    return Err("multiple primary shader programs".into());
                }
                let dxil = tag == b"DXIL";
                if dxil {
                    format = "DXIL";
                }
                program = Some(parse_program(payload, dxil)?);
            }
            b"SFI0" => {
                if size != 8 {
                    return Err("invalid feature-info chunk size".into());
                }
                let flags = u64::from(word(payload, 0)?) | (u64::from(word(payload, 4)?) << 32);
                chunk["feature_flags"] = json!(flags);
            }
            b"HASH" => {
                if size != 20 {
                    return Err("invalid hash chunk size".into());
                }
                chunk["flags"] = json!(word(payload, 0)?);
                chunk["digest"] = json!(&payload[4..]);
            }
            _ => {}
        }
        chunks.push(chunk);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err("overlapping shader chunks".into());
    }
    let program = program.ok_or("no SHDR, SHEX or DXIL shader program")?;
    Ok(json!({
        "format":format, "container":"DXBC","container_version":"1.0",
        "size":data.len(), "chunks":chunks,
        "stage":program["stage"], "shader_model":program["shader_model"], "program":program,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(data: &mut [u8], offset: usize, val: u32) {
        data[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn container(parts: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut data = vec![0; 32 + 4 * parts.len()];
        data[..4].copy_from_slice(b"DXBC");
        set(&mut data, 20, 1);
        set(&mut data, 28, parts.len() as u32);
        for (i, (tag, payload)) in parts.iter().enumerate() {
            let at = data.len();
            set(&mut data, 32 + 4 * i, at as u32);
            data.extend_from_slice(*tag);
            data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            data.extend_from_slice(payload);
        }
        let len = data.len() as u32;
        set(&mut data, 24, len);
        data
    }

    fn dxil() -> Vec<u8> {
        let mut bytes = vec![0; 28];
        set(&mut bytes, 0, 0x0005_0062);
        set(&mut bytes, 4, 7);
        bytes[8..12].copy_from_slice(b"DXIL");
        set(&mut bytes, 12, 0x102);
        set(&mut bytes, 16, 16);
        set(&mut bytes, 20, 4);
        bytes[24..].copy_from_slice(b"BC\xc0\xde");
        bytes
    }

    #[test]
    fn dxil_header_and_features() {
        // Structural fixture, not executable LLVM IR.
        let data = container(&[
            (b"SFI0", &3_u64.to_le_bytes()),
            (b"DXIL", &dxil()),
            (b"HASH", &[0; 20]),
        ]);
        let result = analyze(&data).unwrap();
        assert_eq!(result["format"], "DXIL");
        assert_eq!(result["shader_model"], "6.2");
        assert_eq!(result["stage"], "compute");
        assert_eq!(result["program"]["bitcode_offset_in_payload"], 24);
        assert_eq!(result["program"]["dxil_version"], "1.2");
        assert_eq!(result["chunks"][0]["feature_flags"], 3);
        assert_eq!(result["chunks"][2]["digest"].as_array().unwrap().len(), 16);
    }

    #[test]
    fn tokenized_stages_and_unknown_parts() {
        for tag in [b"SHDR", b"SHEX"] {
            let mut payload = [0x50, 0, 1, 0, 3, 0, 0, 0, 0x3e, 0, 0, 1];
            let data = container(&[(tag, &payload), (b"TEST", &[1, 2, 3])]);
            let v = analyze(&data).unwrap();
            assert_eq!(v["format"], "DXBC");
            assert_eq!(v["stage"], "vertex");
            assert_eq!(v["shader_model"], "5.0");
            payload[2] = 100;
            assert!(analyze(&container(&[(tag, &payload)])).unwrap()["stage"].is_null());
        }
    }

    #[test]
    fn malformed_fields_and_all_prefixes() {
        let valid = container(&[(b"DXIL", &dxil())]);
        for n in 0..valid.len() {
            assert!(analyze(&valid[..n]).is_err());
        }
        for (offset, value) in [
            (0, 0),
            (20, 2),
            (24, 99),
            (28, 0),
            (28, u32::MAX),
            (32, 32),
            (32, u32::MAX),
            (40, u32::MAX),
            (48, u32::MAX),
            (52, 0),
            (60, 4),
            (60, u32::MAX),
            (64, 0),
            (64, u32::MAX),
            (68, 0),
        ] {
            let mut data = valid.clone();
            set(&mut data, offset, value);
            assert!(analyze(&data).is_err(), "accepted bad field at {offset}");
        }
    }

    #[test]
    fn overlapping_and_missing_parts() {
        let mut data = container(&[(b"XXXX", &[0; 8]), (b"DXIL", &dxil())]);
        set(&mut data, 44, 12);
        assert!(analyze(&data).unwrap_err().contains("overlapping"));
        for tag in [b"HASH", b"SFI0", b"ABCD"] {
            assert!(analyze(&container(&[(tag, &[0])])).is_err());
        }
        assert!(analyze(&container(&[(b"DXIL", &dxil()), (b"DXIL", &dxil())])).is_err());
    }
}
