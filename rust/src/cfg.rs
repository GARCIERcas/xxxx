//! Static recursive descent over one raw x86-64 region. No memory dereferences
//! beyond the supplied slice; indirect targets are deliberately left unresolved.
#![forbid(unsafe_code)]

use crate::disasm::MAX_CODE_BYTES;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_BLOCKS: usize = 8192;

struct Node {
    end: u64,
    kind: &'static str,
    target: Option<u64>,
    falls_through: bool,
}

fn decode(bytes: &[u8], address: u64) -> Node {
    let insn = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE).decode();
    let target = matches!(
        insn.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| insn.near_branch_target());
    let (kind, falls_through) = match insn.flow_control() {
        FlowControl::Next if insn.mnemonic() == Mnemonic::Hlt => ("halt", false),
        FlowControl::Next => ("next", true),
        FlowControl::UnconditionalBranch => ("branch", false),
        FlowControl::ConditionalBranch => ("conditional", true),
        FlowControl::IndirectBranch => ("indirect_branch", false),
        FlowControl::Call if target.is_some() => ("call", true),
        FlowControl::Call => ("system_call", true),
        FlowControl::IndirectCall => ("indirect_call", true),
        FlowControl::Return => ("return", false),
        FlowControl::Interrupt => ("interrupt", false),
        FlowControl::XbeginXabortXend => ("transaction", true),
        FlowControl::Exception if insn.is_invalid() => ("invalid", false),
        FlowControl::Exception => ("exception", false),
    };
    Node {
        end: insn.next_ip(),
        kind,
        target,
        falls_through,
    }
}

struct Block {
    start: u64,
    site: u64,
    count: usize,
    last: Node,
    owner: Option<u64>,
}

/// Propagate candidate entries along intraprocedural edges. A direct call
/// supplies a new seed, never a successor of the caller's own function.
/// Conflicting ownership is heuristic (e.g. tail calls or shared epilogues).
fn assign_functions(blocks: &mut BTreeMap<u64, Block>, entries: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut ambiguous = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &entry in entries {
        if let Some(b) = blocks.get_mut(&entry) {
            b.owner = Some(entry);
            queue.push_back(entry);
        }
    }
    while let Some(start) = queue.pop_front() {
        let block = &blocks[&start];
        let owner = block.owner;
        let last = &block.last;
        let jump = last.target.filter(|_| last.kind != "call");
        for next in [jump, last.falls_through.then_some(last.end)]
            .into_iter()
            .flatten()
        {
            if let Some(destination) = blocks.get_mut(&next) {
                if destination.owner.is_none() {
                    destination.owner = owner;
                    queue.push_back(next);
                } else if destination.owner != owner {
                    ambiguous.extend([owner, destination.owner].into_iter().flatten());
                }
            }
        }
    }
    ambiguous
}

pub(crate) fn analyze(data: &[u8], base: u64) -> Result<Value, String> {
    if data.is_empty() || data.len() > MAX_CODE_BYTES {
        return Err("CFG requires 1..65536 raw bytes".into());
    }
    let limit = base
        .checked_add(data.len() as u64)
        .ok_or("CFG address range overflow")?;
    let inside = |ip| (base..limit).contains(&ip);
    let mut pending = vec![base];
    let mut entries = BTreeSet::from([base]);
    let mut leaders = BTreeSet::from([base]);
    let mut nodes = BTreeMap::new();
    let mut occupied = vec![false; data.len()];
    let mut conflicts = 0;
    let mut invalid = 0;
    let mut indirect = 0;

    // Prefer the linear fallthrough stream. Decode a byte at most once as
    // part of an accepted instruction; report alternate overlapping streams.
    while let Some(mut ip) = pending.pop() {
        while inside(ip) && !nodes.contains_key(&ip) {
            let at = (ip - base) as usize;
            let node = decode(&data[at..], ip);
            let stop = (node.end - base) as usize;
            if occupied[at..stop].iter().any(|&v| v) {
                conflicts += 1;
                break;
            }
            occupied[at..stop].fill(true);
            invalid += usize::from(node.kind == "invalid");
            indirect += usize::from(matches!(node.kind, "indirect_branch" | "indirect_call"));
            if let Some(to) = node.target.filter(|&t| inside(t)) {
                if leaders.insert(to) {
                    pending.push(to);
                }
                if node.kind == "call" && to != node.end {
                    entries.insert(to);
                }
            }
            if node.kind != "next" && node.falls_through && inside(node.end) {
                leaders.insert(node.end);
            }
            let next = node.falls_through.then_some(node.end);
            nodes.insert(ip, node);
            if leaders.len() > MAX_BLOCKS {
                return Err("CFG exceeds 8192 candidate block starts".into());
            }
            let Some(next) = next else { break };
            ip = next;
        }
    }

    // Split only after discovery: a backwards edge can identify a new
    // leader in the middle of an already decoded linear run.
    let instruction_count = nodes.len();
    let mut blocks: BTreeMap<u64, Block> = BTreeMap::new();
    for (ip, node) in nodes {
        if let Some(mut prev) = blocks.last_entry() {
            let b = prev.get_mut();
            if b.last.kind == "next" && b.last.end == ip && !leaders.contains(&ip) {
                b.count += 1;
                b.site = ip;
                b.last = node;
                continue;
            }
        }
        blocks.insert(
            ip,
            Block {
                start: ip,
                site: ip,
                count: 1,
                last: node,
                owner: None,
            },
        );
    }
    entries.retain(|entry| blocks.contains_key(entry));
    let ambiguous = assign_functions(&mut blocks, &entries);
    let mut intervals: BTreeMap<u64, (u64, u64, Vec<u64>)> = BTreeMap::new();
    let mut block_rows = Vec::new();
    let mut edges = Vec::new();
    for b in blocks.values() {
        let last = &b.last;
        if let Some(owner) = b.owner {
            let (low, high, members) =
                intervals
                    .entry(owner)
                    .or_insert((b.start, last.end, vec![]));
            *low = (*low).min(b.start);
            *high = (*high).max(last.end);
            members.push(b.start);
        }
        block_rows.push(json!({
            "start":b.start,"end":last.end,"instruction_count":b.count,
            "terminator":last.kind,"function":b.owner
        }));
        let mut edge = |kind: &str, to: Option<u64>| {
            let resolution = match to {
                Some(t) if blocks.contains_key(&t) => "internal",
                Some(t) if inside(t) => "overlap",
                Some(_) => "external",
                None if matches!(kind, "indirect_branch" | "indirect_call" | "system_call") => {
                    "unresolved"
                }
                None => "terminal",
            };
            edges.push(json!({
                "from":b.start,"site":b.site,"kind":kind,"to":to,"resolution":resolution
            }));
        };
        if last.kind != "next" {
            edge(last.kind, last.target);
        }
        if last.falls_through {
            edge("fallthrough", Some(last.end));
        }
    }

    let functions: Vec<Value> = intervals
        .into_iter()
        .map(|(entry, (low, high, members))| {
            let first = entry == base;
            let confidence = if ambiguous.contains(&entry) || blocks[&entry].last.kind == "invalid"
            {
                "low"
            } else if first {
                "high"
            } else {
                "medium"
            };
            json!({
                "entry":entry,"start":low,"end":high,"blocks":members,
                "confidence":confidence,"reason":if first {"supplied_entry"} else {"direct_call"}
            })
        })
        .collect();
    let mut warnings = Vec::new();
    for (kind, count) in [
        ("overlapping_streams", conflicts),
        ("invalid_instructions", invalid),
        ("unresolved_indirect_transfers", indirect),
        ("ambiguous_function_ownership", ambiguous.len()),
    ] {
        if count != 0 {
            warnings.push(json!({"kind":kind,"count":count}));
        }
    }
    Ok(json!({
        "architecture":"x86-64","base_address":base,"entry":base,
        "instruction_count":instruction_count,"blocks":block_rows,"edges":edges,
        "functions":functions, "function_bounds":"heuristic_exclusive_envelopes",
        "warnings":warnings
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_retroactively_splits_block() {
        let v = analyze(&[0x90, 0x90, 0x75, 0xfd, 0xc3], 0x1000).unwrap();
        assert_eq!(v["blocks"].as_array().unwrap().len(), 3);
        assert_eq!(v["blocks"][1]["start"], 0x1001);
        assert_eq!(v["edges"][1]["kind"], "conditional");
        assert_eq!(v["edges"][1]["to"], 0x1001);
        assert_eq!(v["edges"][2]["to"], 0x1004);
        assert_eq!(v["edges"][3]["kind"], "return");
        assert_eq!(v["functions"][0]["end"], 0x1005);
    }

    #[test]
    fn direct_call_and_recursion_do_not_duplicate_entries() {
        // call 6; ret; call 6; ret; unreachable byte
        let v = analyze(
            &[
                0xe8, 1, 0, 0, 0, 0xc3, 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3, 0x90,
            ],
            0,
        )
        .unwrap();
        assert_eq!(v["functions"].as_array().unwrap().len(), 2);
        assert_eq!(v["functions"][0]["confidence"], "high");
        assert_eq!(v["functions"][1]["confidence"], "medium");
        assert_eq!(v["functions"][1]["blocks"], json!([6, 11]));
        assert_eq!(v["functions"][1]["end"], 12);
        assert_eq!(v["instruction_count"], 4);
        assert_eq!(v["edges"][0]["kind"], "call");
        assert_eq!(v["edges"][0]["to"], 6);
    }

    #[test]
    fn indirect_call_continues_but_indirect_jump_stops() {
        let v = analyze(&[0xff, 0xd0, 0xff, 0xe0, 0x90], 10).unwrap();
        assert_eq!(v["instruction_count"], 2);
        assert_eq!(v["edges"][0]["kind"], "indirect_call");
        assert_eq!(v["edges"][0]["resolution"], "unresolved");
        assert!(v["edges"][0]["to"].is_null());
        assert_eq!(v["edges"][2]["kind"], "indirect_branch");
        assert_eq!(v["warnings"][0]["count"], 2);
    }

    #[test]
    fn external_branch_and_disconnected_data() {
        let v = analyze(&[0xeb, 0x01, 0xcc, 0xeb, 0x01], 0x1000).unwrap();
        assert_eq!(v["instruction_count"], 2);
        assert_eq!(v["edges"][0]["to"], 0x1003);
        assert_eq!(v["edges"][1]["resolution"], "external");
        assert_eq!(v["edges"][1]["to"], 0x1006);
    }

    #[test]
    fn overlap_invalid_and_non_call_system_transfer() {
        let v = analyze(&[0x75, 0xff, 0x0f], 0).unwrap();
        assert_eq!(v["edges"][0]["resolution"], "overlap");
        assert_eq!(v["blocks"][1]["terminator"], "invalid");
        let v = analyze(&[0x0f, 0x05, 0xc3], 1).unwrap();
        assert_eq!(v["edges"][0]["kind"], "system_call");
        assert!(v["edges"][0]["to"].is_null());
        assert_eq!(v["functions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn bounds_and_branch_budget() {
        assert!(analyze(&[], 0).is_err());
        assert!(analyze(&[0xc3], u64::MAX).is_err());
        assert!(analyze(&vec![0xc3; MAX_CODE_BYTES + 1], 0).is_err());
        assert!(analyze(&[0x75, 0].repeat(MAX_BLOCKS + 1), 0).is_err());
    }
}
