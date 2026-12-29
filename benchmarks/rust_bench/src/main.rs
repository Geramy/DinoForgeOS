use std::hint::black_box;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
#[cfg(all(target_os = "dinoforge", target_arch = "x86_64"))]
use std::time::Duration;
use std::time::Instant;

#[cfg(all(target_os = "dinoforge", target_arch = "x86_64"))]
#[inline]
fn read_hw_cycles() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(all(target_os = "dinoforge", target_arch = "aarch64"))]
#[inline]
fn read_hw_cycles() -> u64 {
    let cnt: u64;
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {}, cntvct_el0",
            out(reg) cnt,
            options(nomem, nostack, preserves_flags)
        );
    }
    cnt
}

#[cfg(all(target_os = "dinoforge", target_arch = "aarch64"))]
#[inline]
fn read_cntfrq_hz() -> u64 {
    let frq: u64;
    unsafe {
        core::arch::asm!(
            "mrs {}, cntfrq_el0",
            out(reg) frq,
            options(nomem, nostack, preserves_flags)
        );
    }
    frq
}

struct Timer {
    use_hw: bool,
    ticks_to_ns: f64,
    source: &'static str,
}

impl Timer {
    fn init(_exe: &str) -> Self {
        #[cfg(all(target_os = "dinoforge", target_arch = "x86_64"))]
        {
            let t_start = Instant::now();
            while t_start.elapsed().as_nanos() == 0 {}
            let t0 = Instant::now();
            let c0 = read_hw_cycles();
            while t0.elapsed() < Duration::from_millis(40) {}
            let c1 = read_hw_cycles();
            let dt_ns = t0.elapsed().as_nanos() as f64;
            let dc = c1.saturating_sub(c0).max(1) as f64;
            return Self {
                use_hw: true,
                ticks_to_ns: dt_ns / dc,
                source: "rdtsc_calibrated",
            };
        }
        #[cfg(all(target_os = "dinoforge", target_arch = "aarch64"))]
        {
            if let Ok(st) = Command::new(_exe).arg("--probe-cntvct").status()
                && st.success()
            {
                let frq = read_cntfrq_hz();
                if frq > 0 {
                    return Self {
                        use_hw: true,
                        ticks_to_ns: 1_000_000_000.0 / (frq as f64),
                        source: "cntvct_el0",
                    };
                }
            }
            return Self {
                use_hw: false,
                ticks_to_ns: 1.0,
                source: "std_instant_10ms_tick",
            };
        }
        #[cfg(not(target_os = "dinoforge"))]
        {
            Self {
                use_hw: false,
                ticks_to_ns: 1.0,
                source: "std::time::Instant",
            }
        }
    }

    #[inline]
    fn now(&self) -> u64 {
        #[cfg(all(target_os = "dinoforge", any(target_arch = "x86_64", target_arch = "aarch64")))]
        if self.use_hw {
            return read_hw_cycles();
        }
        0
    }

    fn bench<F: FnMut(usize)>(&self, name: &str, warmup: usize, iters: usize, batch: usize, mut f: F) {
        for i in 0..warmup {
            f(i);
        }
        let eff_batch = batch.max(1);
        let mut samples = Vec::with_capacity(iters);
        for i in 0..iters {
            if self.use_hw {
                let c0 = self.now();
                for b in 0..eff_batch {
                    f(i * eff_batch + b);
                }
                let c1 = self.now();
                let ns = (c1.saturating_sub(c0) as f64) * self.ticks_to_ns / (eff_batch as f64);
                samples.push(ns);
            } else {
                let t0 = Instant::now();
                for b in 0..eff_batch {
                    f(i * eff_batch + b);
                }
                let ns = (t0.elapsed().as_nanos() as f64) / (eff_batch as f64);
                samples.push(ns);
            }
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        let p50 = samples[samples.len() / 2];
        let p95 = samples[(samples.len() * 95) / 100];
        let p99 = samples[(samples.len() * 99) / 100];
        println!("{name:<34} | iters={iters:<5} | p50={p50:9.1} ns | p95={p95:9.1} ns | p99={p99:9.1} ns");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--child-noop") {
        std::process::exit(0);
    }
    if args.iter().any(|a| a == "--probe-cntvct") {
        #[cfg(all(target_os = "dinoforge", target_arch = "aarch64"))]
        {
            let _ = black_box(read_hw_cycles());
            let frq = read_cntfrq_hz();
            std::process::exit(if frq > 0 { 0 } else { 1 });
        }
        #[cfg(not(all(target_os = "dinoforge", target_arch = "aarch64")))]
        std::process::exit(0);
    }

    let exe = args.first().map(String::as_str).unwrap_or("/bin/dino_bench_rs");
    let timer = Timer::init(exe);
    println!(
        "[dino_bench_rs] os={} arch={} timer={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        timer.source
    );

    let (mut a, mut b) = UnixStream::pair().expect("UnixStream::pair");
    let mut buf = [0u8; 8];
    timer.bench("rs_unix_stream_ping_pong_8b", 100, 1000, 1, |i| {
        let tx = (i as u64).to_le_bytes();
        a.write_all(&tx).unwrap();
        b.read_exact(&mut buf).unwrap();
        black_box(buf);
    });

    let armed = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let t_send = Arc::new(AtomicU64::new(0));
    let armed_c = Arc::clone(&armed);
    let done_c = Arc::clone(&done);
    let t_send_c = Arc::clone(&t_send);

    let mut samples_wake = Vec::with_capacity(1000);
    let (mut wx, mut rx) = UnixStream::pair().expect("UnixStream::pair");
    let t_handle = thread::spawn(move || {
        let mut byte = [0u8; 1];
        for i in 0..1100usize {
            armed_c.store(true, Ordering::Release);
            let _ = rx.read_exact(&mut byte);
            let now_c = if cfg!(target_os = "dinoforge") {
                0u64
            } else {
                0u64
            };
            let _ = (i, now_c);
            done_c.store(true, Ordering::Release);
        }
    });
    for i in 0..1100usize {
        while !armed.load(Ordering::Acquire) {
            thread::yield_now();
        }
        done.store(false, Ordering::Release);
        let t0 = Instant::now();
        let c0 = timer.now();
        wx.write_all(&[1u8]).unwrap();
        while !done.load(Ordering::Acquire) {
            thread::yield_now();
        }
        if i >= 100 {
            let ns = if timer.use_hw {
                (timer.now().saturating_sub(c0) as f64) * timer.ticks_to_ns
            } else {
                t0.elapsed().as_nanos() as f64
            };
            samples_wake.push(ns);
        }
        armed.store(false, Ordering::Release);
    }
    t_handle.join().unwrap();
    let _ = t_send_c;
    samples_wake.sort_by(|x, y| x.total_cmp(y));
    println!(
        "{:<34} | iters=1000  | p50={:9.1} ns | p95={:9.1} ns | p99={:9.1} ns",
        "rs_thread_unix_wake_rtt",
        samples_wake[500],
        samples_wake[950],
        samples_wake[990]
    );

    if std::path::Path::new(exe).exists() {
        timer.bench("rs_std_command_spawn_noop", 5, 50, 1, |_| {
            let st = Command::new(exe).arg("--child-noop").status().unwrap();
            assert!(st.success());
        });
    }
    println!("[dino_bench_rs] RUST_BENCH_DONE");
}
