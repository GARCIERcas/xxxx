mod cfg;
mod disasm;
mod parser;
mod preflight;
mod shader;

use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

pub const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;

/// Inspect an ordinary PE32+ image or AMD64 COFF object, never execute it.
pub fn analyze(data: &[u8]) -> Result<Value, String> {
    if data.len() > MAX_BINARY_BYTES {
        return Err("analysis input exceeds 64 MiB".into());
    }
    parser::analyze(data)
}

/// Decode raw bytes as x86-64 instructions without executing them.
pub fn disassemble(data: &[u8], base: u64) -> Result<Value, String> {
    disasm::decode(data, base)
}

#[repr(C)]
pub struct PviBuffer {
    data: *mut u8,
    len: usize,
}

fn emit(out: &mut PviBuffer, bytes: Vec<u8>) {
    let owned = bytes.into_boxed_slice();
    out.len = owned.len();
    out.data = Box::into_raw(owned) as *mut u8;
}

/// # Safety
/// `out` must be writable and not own an outstanding buffer. A nonempty input
/// must point to `len` readable bytes, remain immutable and not alias `out`.
#[no_mangle]
pub unsafe extern "C" fn pvi_analyze(data: *const u8, len: usize, out: *mut PviBuffer) -> i32 {
    run(data, len, out, MAX_BINARY_BYTES, analyze)
}

/// # Safety
/// Same pointer contract as `pvi_analyze`.
#[no_mangle]
pub unsafe extern "C" fn pvi_disassemble(
    data: *const u8,
    len: usize,
    base: u64,
    out: *mut PviBuffer,
) -> i32 {
    run(data, len, out, disasm::MAX_CODE_BYTES, |bytes| {
        disassemble(bytes, base)
    })
}

/// # Safety
/// Same pointer contract as `pvi_analyze`.
#[no_mangle]
pub unsafe extern "C" fn pvi_cfg(
    data: *const u8,
    len: usize,
    base: u64,
    out: *mut PviBuffer,
) -> i32 {
    run(data, len, out, disasm::MAX_CODE_BYTES, |b| {
        cfg::analyze(b, base)
    })
}

/// # Safety
/// Same pointer contract as `pvi_analyze`.
#[no_mangle]
pub unsafe extern "C" fn pvi_shader(data: *const u8, len: usize, out: *mut PviBuffer) -> i32 {
    run(data, len, out, MAX_BINARY_BYTES, shader::analyze)
}

/// # Safety
/// Same pointer contract as `pvi_analyze`.
#[no_mangle]
pub unsafe extern "C" fn pvi_preflight(data: *const u8, len: usize, out: *mut PviBuffer) -> i32 {
    run(data, len, out, MAX_BINARY_BYTES, |b| {
        preflight::audit(&analyze(b)?)
    })
}

unsafe fn run(
    data: *const u8,
    len: usize,
    out: *mut PviBuffer,
    limit: usize,
    f: impl FnOnce(&[u8]) -> Result<Value, String>,
) -> i32 {
    if out.is_null() {
        return 2;
    }
    out.write(PviBuffer {
        data: ptr::null_mut(),
        len: 0,
    });
    let out = &mut *out;
    let result = catch_unwind(AssertUnwindSafe(|| {
        let value = if len > limit {
            Err(format!("input exceeds {limit} bytes"))
        } else if len != 0 && data.is_null() {
            Err("null input pointer".into())
        } else {
            let bytes = if len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(data, len)
            };
            f(bytes)
        };
        let (code, payload) = match value {
            Ok(value) => (0, value),
            Err(message) => (1, json!({"error":message})),
        };
        match serde_json::to_vec(&payload) {
            Ok(bytes) => (code, bytes),
            Err(_) => (2, br#"{"error":"JSON serialization failed"}"#.to_vec()),
        }
    }));
    match result {
        Ok((code, bytes)) => {
            emit(out, bytes);
            code
        }
        Err(_) => {
            emit(out, br#"{"error":"internal Rust panic"}"#.to_vec());
            2
        }
    }
}

/// # Safety
/// Pass a live output buffer from this library, or a zero-initialized buffer.
/// Do not pass copied buffers or modify their pointer and size.
#[no_mangle]
pub unsafe extern "C" fn pvi_buffer_free(out: *mut PviBuffer) {
    if let Some(out) = out.as_mut() {
        let data = std::mem::replace(&mut out.data, ptr::null_mut());
        let len = std::mem::take(&mut out.len);
        if !data.is_null() {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(data, len)));
        }
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;
    #[test]
    fn buffers_and_error_status() {
        unsafe {
            let mut out = PviBuffer {
                data: ptr::null_mut(),
                len: 0,
            };
            assert_eq!(pvi_analyze(ptr::null(), 3, &mut out), 1);
            let payload: Value =
                serde_json::from_slice(std::slice::from_raw_parts(out.data, out.len)).unwrap();
            assert_eq!(payload["error"], "null input pointer");
            pvi_buffer_free(&mut out);
            pvi_buffer_free(&mut out);
            assert!(out.data.is_null() && out.len == 0);
            assert_eq!(pvi_analyze(ptr::null(), 0, ptr::null_mut()), 2);
            assert_eq!(pvi_disassemble([0x90].as_ptr(), 1, 0, &mut out), 0);
            pvi_buffer_free(&mut out);
        }
    }
}
