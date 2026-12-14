#![no_std]
#[no_mangle] pub extern "C" fn simple(n: i32) -> i32 { if n < 10 { n+4 } else { n-6 } }
