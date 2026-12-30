//! Per-thread allocation accounting, so concurrently running tests cannot
//! contaminate each other's retained and temporary totals. Test builds only.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashSet,
    ptr::null_mut,
};

std::thread_local! {
    static USED: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static KEPT: Cell<Kept> = const { Cell::new(Kept { start: null_mut(), used: 0, open: false }) };
}

/// Memory that this thread allocated, freed or not. Nothing gives it back, so a
/// test finds there what its code left.
#[derive(Clone, Copy)]
pub struct Kept {
    start: *mut u8,
    used: usize,
    open: bool,
}

const KEPT_BYTES: usize = 256 << 20;

/// Run `work`, whose allocations all go to memory that is kept until the thread ends.
///
/// # Panics
/// If the thread already keeps memory.
pub fn keep<T>(work: impl FnOnce() -> T) -> (T, Kept) {
    assert!(KEPT.with(Cell::get).start.is_null(), "one for each thread");
    // SAFETY: the layout has a size above zero. The system gives the pages only once they are used.
    let start = unsafe { System.alloc_zeroed(Layout::new::<[u8; KEPT_BYTES]>()) };
    assert!(!start.is_null());
    let set = |open| {
        let used = KEPT.with(Cell::get).used;
        KEPT.set(Kept { start, used, open });
    };
    set(true);
    let output = work();
    set(false);
    (output, KEPT.with(Cell::get))
}

impl Kept {
    fn holds(&self, value: *mut u8) -> bool {
        !self.start.is_null() && (self.start..self.start.wrapping_add(KEPT_BYTES)).contains(&value)
    }

    fn take(&mut self, layout: Layout) -> *mut u8 {
        let start = (self.start as usize + self.used).next_multiple_of(layout.align())
            - self.start as usize;
        if start + layout.size() > KEPT_BYTES {
            return null_mut();
        }
        self.used = start + layout.size();
        self.start.wrapping_add(start)
    }

    /// Whether it holds any of these 16 bytes at any place.
    #[must_use]
    pub fn holds_any(&self, pieces: &[[u8; 16]]) -> bool {
        // SAFETY: the memory was zeroed and is never freed, and nothing else runs on this thread.
        let bytes = unsafe { std::slice::from_raw_parts(self.start, self.used) };
        let pieces: HashSet<_> = pieces.iter().map(<[u8; 16]>::as_slice).collect();
        // Most of the memory is zero, which is quicker to skip than to look up.
        bytes
            .windows(16)
            .any(|window| window[0] != 0 && pieces.contains(window))
    }
}

/// Fill the stack below the caller with `mark`, as a program leaves its values there.
///
/// A type with unused space, such as an `Option` without a value, takes them along when it moves to
/// the heap, but which ones depends on the compiler and the processor.
#[inline(never)]
#[expect(clippy::large_stack_arrays, reason = "the stack is what this is about")]
pub const fn mark_stack(mark: u8) {
    std::hint::black_box(&mut [mark; 256 << 10]);
}

/// Install as a test binary's `#[global_allocator]`.
pub struct Counting;

// SAFETY: every call forwards the unchanged layout and pointer to the system
// allocator, or takes memory that nobody else has; the constant-initialized
// thread-local values never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let kept = KEPT.try_with(|kept| {
            let mut memory = kept.get();
            memory.open.then(|| {
                let value = memory.take(layout);
                kept.set(memory);
                value
            })
        });
        let value = match kept {
            Ok(Some(value)) => value,
            // SAFETY: forwards the caller's layout unchanged.
            _ => unsafe { System.alloc(layout) },
        };
        if !value.is_null() {
            let _ = USED.try_with(|used| {
                used.set(used.get() + layout.size());
                let _ = PEAK.try_with(|peak| peak.set(peak.get().max(used.get())));
            });
        }
        value
    }

    unsafe fn dealloc(&self, value: *mut u8, layout: Layout) {
        let _ = USED.try_with(|used| used.set(used.get().saturating_sub(layout.size())));
        if !KEPT
            .try_with(|kept| kept.get().holds(value))
            .unwrap_or(false)
        {
            // SAFETY: returns the original allocation with its original layout.
            unsafe { System.dealloc(value, layout) };
        }
    }
}

/// Bytes currently allocated by this thread.
#[must_use]
pub fn used() -> usize {
    USED.with(Cell::get)
}

/// The highest usage since this thread last called `reset_peak`.
#[must_use]
pub fn peak() -> usize {
    PEAK.with(Cell::get)
}

/// Restart this thread's peak at its current usage.
pub fn reset_peak() {
    PEAK.with(|peak| peak.set(used()));
}
