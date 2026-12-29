use core::hint::black_box;
use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::eth_ring_crtp::{
    EthernetRingEngine, EthernetRingHw, IrqStatus, IrqWakeSink, LinkState, RxMeta, TxOffloadReq,
};
use kernel_driver_kit::net_crtp::{NetEngine, NetHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};
use std::time::Instant;

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_addr: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_addr: VirtAddr, _len: usize) {}
}

struct BenchWakeSink {
    rx_wakes: [AtomicUsize; 2],
    tx_wakes: [AtomicUsize; 2],
}

impl BenchWakeSink {
    const fn new() -> Self {
        Self {
            rx_wakes: [AtomicUsize::new(0), AtomicUsize::new(0)],
            tx_wakes: [AtomicUsize::new(0), AtomicUsize::new(0)],
        }
    }
}

impl IrqWakeSink for BenchWakeSink {
    #[inline(always)]
    fn wake_rx_waiters(&self, iface_idx: usize) {
        self.rx_wakes[iface_idx].fetch_add(1, Ordering::Relaxed);
    }

    #[inline(always)]
    fn wake_tx_waiters(&self, iface_idx: usize) {
        self.tx_wakes[iface_idx].fetch_add(1, Ordering::Relaxed);
    }
}

struct BenchNetHw {
    irq_enabled: bool,
    pending_rx: bool,
    pending_tx: bool,
    rx_frame: [u8; 64],
}

impl BenchNetHw {
    const fn new() -> Self {
        Self {
            irq_enabled: false,
            pending_rx: false,
            pending_tx: false,
            rx_frame: [0xAB; 64],
        }
    }
}

impl DriverMeta for BenchNetHw {
    const NAME: &'static str = "bench-net-crtp";
    const KIND: DriverKind = DriverKind::Network;
}

impl NetHw for BenchNetHw {
    fn hw_mac_addr(&self) -> [u8; 6] {
        [0x02, 0xDF, 0x00, 0x01, 0x02, 0x03]
    }
    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads(NicOffloads::CSUM_TX.0 | NicOffloads::CSUM_RX.0)
    }
    fn hw_tx_frame(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        self.pending_tx = true;
        Ok(())
    }
    fn hw_rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if !self.pending_rx {
            return Ok(None);
        }
        self.pending_rx = false;
        let n = self.rx_frame.len().min(out.len());
        out[..n].copy_from_slice(&self.rx_frame[..n]);
        Ok(Some(n))
    }
    fn hw_enable_interrupts(&mut self) {
        self.irq_enabled = true;
    }
    fn hw_disable_interrupts(&mut self) {
        self.irq_enabled = false;
    }
    #[inline(always)]
    fn hw_ack_irq(&mut self) -> IrqStatus {
        let rx_ready = self.irq_enabled && self.pending_rx;
        let tx_done = self.irq_enabled && self.pending_tx;
        self.pending_tx = false;
        IrqStatus {
            rx_ready,
            tx_done,
            link_change: false,
            rx_overrun: false,
            raw_cause: (rx_ready as u32) | ((tx_done as u32) << 1),
        }
    }
}

#[derive(Clone)]
#[repr(align(4096))]
#[allow(dead_code)]
struct Page([u8; 4096]);

struct ArenaAlloc {
    base: u64,
    next: usize,
    cap: usize,
}

impl FrameAllocator for ArenaAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next >= self.cap {
            return None;
        }
        let pa = self.base + (self.next as u64) * 4096;
        self.next += 1;
        Some(PhysAddr::new(pa))
    }
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next + count > self.cap {
            return None;
        }
        let pa = self.base + (self.next as u64) * 4096;
        self.next += count;
        Some(PhysAddr::new(pa))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

#[derive(Clone, Copy)]
struct RingTxDesc {
    done: bool,
}

#[derive(Clone, Copy)]
struct RingRxDesc {
    len: u16,
    done: bool,
}

struct BenchRingHw {
    irq_mask: u32,
    pending_icr: u32,
}

impl DriverMeta for BenchRingHw {
    const NAME: &'static str = "bench-eth-ring-crtp";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthernetRingHw for BenchRingHw {
    type TxDesc = RingTxDesc;
    type RxDesc = RingRxDesc;

    fn hw_mac_addr(&self) -> [u8; 6] {
        [0x02, 0xDF, 0xAA, 0xBB, 0xCC, 0xDD]
    }
    fn hw_offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX
    }
    fn hw_link_state(&self) -> LinkState {
        LinkState {
            up: true,
            speed_mbps: 10000,
            full_duplex: true,
        }
    }
    fn encode_tx_desc(_buf_phys: u64, _len: u16, _offloads: TxOffloadReq) -> Self::TxDesc {
        RingTxDesc { done: true }
    }
    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }
    fn encode_rx_desc(_buf_phys: u64) -> Self::RxDesc {
        RingRxDesc { len: 0, done: false }
    }
    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<RxMeta> {
        desc.done.then_some(RxMeta {
            len: desc.len,
            csum_good: true,
        })
    }
    fn hw_program_rings(&mut self, _tx_ring_phys: u64, _rx_ring_phys: u64, _ring_len: u16) {}
    fn hw_ring_tx_doorbell(&mut self, _tail: u16) {}
    fn hw_ring_rx_doorbell(&mut self, _tail: u16) {}
    fn hw_enable_interrupts(&mut self) {
        self.irq_mask = 0x85;
    }
    fn hw_disable_interrupts(&mut self) {
        self.irq_mask = 0;
    }
    #[inline(always)]
    fn hw_ack_irq(&mut self) -> IrqStatus {
        let active = self.pending_icr & self.irq_mask;
        self.pending_icr = 0;
        IrqStatus {
            rx_ready: (active & 0x80) != 0,
            tx_done: (active & 0x01) != 0,
            link_change: (active & 0x04) != 0,
            rx_overrun: false,
            raw_cause: active,
        }
    }
}

fn summarize(name: &str, samples_ns: &mut [f64]) -> (f64, f64, f64, f64) {
    samples_ns.sort_by(|a, b| a.total_cmp(b));
    let n = samples_ns.len();
    let p50 = samples_ns[n / 2];
    let p95 = samples_ns[(n * 95) / 100];
    let p99 = samples_ns[(n * 99) / 100];
    let mean = samples_ns.iter().sum::<f64>() / (n as f64);
    println!(
        "{name:<36} | p50={p50:7.2} ns | p95={p95:7.2} ns | p99={p99:7.2} ns | mean={mean:7.2} ns"
    );
    (p50, p95, p99, mean)
}

fn main() {
    const WARMUP: usize = 500;
    const ITERS: usize = 2000;
    const BATCH: usize = 64;

    let sink = BenchWakeSink::new();
    let mut net = NetEngine::<BenchNetHw, CoherentDma>::new(BenchNetHw::new());
    net.enable_interrupts();

    for _ in 0..WARMUP {
        net.hw.pending_rx = true;
        let st = net.on_irq(&sink, 0);
        black_box(st);
        let mut rx = [0u8; 64];
        let _ = net.rx_poll(&mut rx);
    }

    let mut net_samples = Vec::with_capacity(ITERS);
    let mut rx_buf = [0u8; 64];
    for _ in 0..ITERS {
        let t0 = Instant::now();
        for _ in 0..BATCH {
            net.hw.pending_rx = true;
            let st = net.on_irq(&sink, 0);
            black_box(st);
            let n = net.rx_poll(&mut rx_buf).unwrap();
            black_box(n);
        }
        let dt = t0.elapsed().as_nanos() as f64 / (BATCH as f64);
        net_samples.push(dt);
    }

    let mut arena_mem = vec![Page([0u8; 4096]); 96];
    let mut alloc = ArenaAlloc {
        base: arena_mem.as_mut_ptr() as u64,
        next: 0,
        cap: arena_mem.len(),
    };
    let mut ring = EthernetRingEngine::<BenchRingHw, CoherentDma>::init(
        BenchRingHw {
            irq_mask: 0,
            pending_icr: 0,
        },
        0,
        &mut alloc,
    )
    .expect("init ring");
    ring.enable_interrupts();

    for _ in 0..WARMUP {
        ring.hw.pending_icr = 0x80;
        let st = ring.on_irq(&sink, 1);
        black_box(st);
    }

    let mut ring_samples = Vec::with_capacity(ITERS);
    for _ in 0..ITERS {
        let t0 = Instant::now();
        for _ in 0..BATCH {
            ring.hw.pending_icr = 0x80;
            let st = ring.on_irq(&sink, 1);
            black_box(st);
        }
        let dt = t0.elapsed().as_nanos() as f64 / (BATCH as f64);
        ring_samples.push(dt);
    }

    println!("[crtp_irq_bench] Static-generic zero-dyn IrqWakeSink dispatch ({ITERS}x{BATCH} ops):");
    let (net_p50, net_p95, net_p99, _) = summarize("crtp_net_engine_on_irq_rx_drain", &mut net_samples);
    let (ring_p50, ring_p95, ring_p99, _) = summarize("crtp_eth_ring_on_irq_dispatch", &mut ring_samples);

    let total_wakes = sink.rx_wakes[0].load(Ordering::Relaxed) + sink.rx_wakes[1].load(Ordering::Relaxed);
    println!(
        "[crtp_irq_bench] Total zero-poll RX wakes={total_wakes} (dyn vtables=0, busy_spin_polls=0)"
    );
    println!(
        "CRTP_IRQ_JSON={{\"net_on_irq_p50_ns\":{net_p50:.2},\"net_on_irq_p95_ns\":{net_p95:.2},\"net_on_irq_p99_ns\":{net_p99:.2},\"ring_on_irq_p50_ns\":{ring_p50:.2},\"ring_on_irq_p95_ns\":{ring_p95:.2},\"ring_on_irq_p99_ns\":{ring_p99:.2},\"rx_wakes\":{total_wakes}}}"
    );
}
