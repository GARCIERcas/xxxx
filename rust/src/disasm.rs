use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde_json::{json, Value};

pub(crate) const MAX_CODE_BYTES: usize = 64 * 1024;

pub(crate) fn decode(data: &[u8], base: u64) -> Result<Value, String> {
    if data.len() > MAX_CODE_BYTES {
        return Err("disassembly input exceeds 64 KiB".into());
    }
    if let Some(last) = data.len().checked_sub(1) {
        base.checked_add(last as u64)
            .ok_or("instruction addresses overflow u64")?;
    }
    let mut decoder = Decoder::with_ip(64, data, base, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instructions = Vec::new();
    let mut text = String::new();
    while decoder.can_decode() {
        let start = decoder.position();
        let insn = decoder.decode();
        let end = decoder.position();
        let mut bytes = String::with_capacity((end - start) * 2);
        for b in &data[start..end] {
            use std::fmt::Write;
            write!(bytes, "{b:02x}").expect("writing to a String");
        }
        text.clear();
        let valid = !insn.is_invalid();
        if valid {
            formatter.format(&insn, &mut text);
        } else {
            text.push_str("(invalid)");
        }
        instructions.push(json!({
            "address": insn.ip(), "size": end-start, "bytes": bytes,
            "text": text, "valid": valid
        }));
    }
    Ok(json!({"architecture":"x86-64","base_address":base,"instructions":instructions}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_instructions_and_truncation() {
        let v = decode(&[0x90, 0x48, 0x89, 0xd8, 0xc3, 0x0f], 0x1400).unwrap();
        let a = v["instructions"].as_array().unwrap();
        assert_eq!(a.len(), 4);
        assert_eq!(a[1]["address"], 0x1401);
        assert_eq!(a[1]["size"], 3);
        assert_eq!(a[1]["bytes"], "4889d8");
        assert_eq!(a[2]["text"], "ret");
        assert_eq!(a[3]["valid"], false);
    }
    #[test]
    fn boundaries() {
        assert!(decode(&[], u64::MAX).unwrap()["instructions"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(decode(&[0x90], u64::MAX).is_ok());
        assert!(decode(&[0x90, 0x90], u64::MAX).is_err());
        assert!(decode(&vec![0; MAX_CODE_BYTES + 1], 0).is_err());
    }
}
