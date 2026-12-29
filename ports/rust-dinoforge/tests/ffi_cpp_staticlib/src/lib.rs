use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

#[unsafe(no_mangle)]
pub extern "C" fn rust_std_compute(n: u32) -> u64 {
    let acc = Arc::new(Mutex::new(0u64));
    let mut workers = Vec::new();
    for i in 0..2u64 {
        let acc_c = Arc::clone(&acc);
        workers.push(thread::spawn(move || {
            let mut m = HashMap::new();
            for k in 0..n as u64 {
                m.insert(format!("k{k}"), k + i);
            }
            let local: u64 = m.values().sum();
            *acc_c.lock().unwrap() += local;
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    let total = *acc.lock().unwrap();
    total
}
