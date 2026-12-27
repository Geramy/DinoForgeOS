//! Zero-allocation deterministic Flexbox layout solver for `loom-ui`.
//!
//! Compiles to a few kilobytes of native machine code with zero GC, zero VM, and zero heap
//! allocations — designed to feed `LoomGfxCmd` directly into `LoomChip` hardware buffers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const ZERO: Self = Self { x: 0, y: 0, w: 0, h: 0 };

    pub const fn inset(self, pad: u32) -> Self {
        Self {
            x: self.x.saturating_add(pad),
            y: self.y.saturating_add(pad),
            w: self.w.saturating_sub(pad.saturating_mul(2)),
            h: self.h.saturating_sub(pad.saturating_mul(2)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlexDir {
    Row,
    Column,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sizing {
    Fixed(u32),
    Grow(u32), // Flex grow weight
    Percent(u32),
}

/// Computes deterministic non-overlapping Flexbox child rectangles inside `container`.
pub fn solve_flex<const N: usize>(
    container: Rect,
    dir: FlexDir,
    pad: u32,
    gap: u32,
    specs: [Sizing; N],
) -> [Rect; N] {
    let inner = container.inset(pad);
    let main_total = match dir {
        FlexDir::Row => inner.w,
        FlexDir::Column => inner.h,
    };
    let total_gap = if N > 1 { gap.saturating_mul((N - 1) as u32) } else { 0 };
    let avail = main_total.saturating_sub(total_gap);

    let mut used = 0u32;
    let mut grow_sum = 0u32;
    let mut sizes = [0u32; N];

    for i in 0..N {
        match specs[i] {
            Sizing::Fixed(px) => {
                sizes[i] = px.min(avail.saturating_sub(used));
                used = used.saturating_add(sizes[i]);
            }
            Sizing::Percent(pct) => {
                let px = avail.saturating_mul(pct.min(100)) / 100;
                sizes[i] = px.min(avail.saturating_sub(used));
                used = used.saturating_add(sizes[i]);
            }
            Sizing::Grow(w) => {
                grow_sum = grow_sum.saturating_add(w.max(1));
            }
        }
    }

    let rem = avail.saturating_sub(used);
    if grow_sum > 0 {
        let mut assigned = 0u32;
        for i in 0..N {
            if let Sizing::Grow(w) = specs[i] {
                let px = rem.saturating_mul(w.max(1)) / grow_sum;
                sizes[i] = px;
                assigned = assigned.saturating_add(px);
            }
        }
        // Give any rounding remainder to the last Grow child
        if rem > assigned {
            for i in (0..N).rev() {
                if matches!(specs[i], Sizing::Grow(_)) {
                    sizes[i] = sizes[i].saturating_add(rem - assigned);
                    break;
                }
            }
        }
    }

    let mut out = [Rect::ZERO; N];
    let mut cursor = match dir {
        FlexDir::Row => inner.x,
        FlexDir::Column => inner.y,
    };

    for i in 0..N {
        out[i] = match dir {
            FlexDir::Row => Rect {
                x: cursor,
                y: inner.y,
                w: sizes[i],
                h: inner.h,
            },
            FlexDir::Column => Rect {
                x: inner.x,
                y: cursor,
                w: inner.w,
                h: sizes[i],
            },
        };
        cursor = cursor.saturating_add(sizes[i]).saturating_add(gap);
    }
    out
}
