use serde_json::{json, Value};

const PAGE: u64 = 4096;
const EXECUTE: u64 = 0x20000000;
const WRITE: u64 = 0x80000000;

// This is an offline policy for our test fixture profile, never a Windows
// security verdict, loader, or authorization to launch a file.
const IMPORT_POLICY: &[(&str, &[&str])] = &[("kernel32.dll", &["ExitProcess", "GetTickCount64"])];

pub(crate) fn audit(pe: &Value) -> Result<Value, String> {
    if pe["format"] != "PE32+" {
        return Err("preflight requires an AMD64 PE32+ image".into());
    }
    let sections = pe["sections"].as_array().ok_or("missing sections")?;
    let mut ranges: Vec<(u64, u64, u64, &str)> = Vec::new();
    let mut flags = Vec::new();
    for s in sections {
        let start = s["virtual_address"].as_u64().ok_or("missing section RVA")?;
        let size = s["virtual_size"]
            .as_u64()
            .ok_or("missing virtual size")?
            .max(s["raw_size"].as_u64().ok_or("missing raw size")?);
        if size == 0 {
            continue;
        }
        let rights = s["characteristics"]
            .as_u64()
            .ok_or("missing section flags")?;
        let name = s["name"].as_str().ok_or("missing section name")?;
        let limit = start.checked_add(size).ok_or("section range overflow")?;
        let first = start / PAGE;
        let last = (limit - 1) / PAGE;
        for &(lo, hi, other, label) in &ranges {
            if lo <= last
                && first <= hi
                && ((rights & EXECUTE != 0 && other & WRITE != 0)
                    || (rights & WRITE != 0 && other & EXECUTE != 0))
            {
                flags.push(json!({"reason":"write_execute_shared_page","sections":[label,name]}));
            }
        }
        if rights & (EXECUTE | WRITE) == (EXECUTE | WRITE) {
            flags.push(json!({"reason":"write_execute_section","sections":[name]}));
        }
        ranges.push((first, last, rights, name));
    }
    let mut disallowed = Vec::new();
    for lib in pe["imports"].as_array().ok_or("missing imports")? {
        let dll = lib["dll"].as_str().ok_or("missing library name")?;
        let allowed = IMPORT_POLICY
            .iter()
            .find(|(d, _)| d.eq_ignore_ascii_case(dll));
        for symbol in lib["symbols"].as_array().ok_or("missing import symbols")? {
            let ok = allowed
                .zip(symbol["name"].as_str())
                .is_some_and(|((_, names), name)| names.contains(&name));
            if !ok {
                disallowed.push(json!({"dll":dll,"symbol":symbol}));
            }
        }
    }
    Ok(json!({
        "kind":"offline_pe_policy",
        "page_size":PAGE,
        "write_execute_conflicts":flags,
        "disallowed_imports":disallowed,
        "passes_fixture_policy":flags.is_empty() && disallowed.is_empty()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_shared_pages_and_allowlist() {
        let mut pe = json!({"format":"PE32+","sections":[
            {"name":".text","virtual_address":4096,"virtual_size":16,"raw_size":16,"characteristics":EXECUTE},
            {"name":".data","virtual_address":4112,"virtual_size":16,"raw_size":16,"characteristics":WRITE}
        ],"imports":[{"dll":"KERNEL32.dll","symbols":[{"name":"ExitProcess"},{"ordinal":7}]}]});
        let v = audit(&pe).unwrap();
        assert_eq!(v["passes_fixture_policy"], false);
        assert_eq!(
            v["write_execute_conflicts"][0]["reason"],
            "write_execute_shared_page"
        );
        assert_eq!(v["disallowed_imports"].as_array().unwrap().len(), 1);
        pe["sections"][1]["virtual_address"] = json!(8192);
        pe["imports"][0]["symbols"] = json!([{"name":"ExitProcess"}]);
        assert_eq!(audit(&pe).unwrap()["passes_fixture_policy"], true);
        pe["sections"][0]["characteristics"] = json!(EXECUTE | WRITE);
        assert_eq!(
            audit(&pe).unwrap()["write_execute_conflicts"][0]["reason"],
            "write_execute_section"
        );
        assert!(audit(&json!({"format":"COFF"})).is_err());
    }
}
