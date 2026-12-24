//! What a client or HAProxy sends at the start of a connection.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rdns_proxy_protocol::parse;

fuzz_target!(|data: &[u8]| {
    let Ok(Some((header, len))) = parse(data) else {
        return;
    };
    assert!(len > 0 && len <= data.len());
    let _ = header.tlv(0xe1);
    // What comes after the header doesn't matter.
    let (again, same) = parse(&data[..len]).unwrap().unwrap();
    assert_eq!((format!("{header:?}"), len), (format!("{again:?}"), same));
    // A part of it is never taken for a whole one.
    assert!(!matches!(parse(&data[..len - 1]), Ok(Some(_))));
});
