//! Randomness seam (RESEARCH testing §): production uses OS entropy; tests inject
//! a deterministic generator so nonce/DEK generation is reproducible.

/// Fills buffers with random bytes. Implementations must be cryptographically
/// secure in production; test doubles may be deterministic.
///
/// Kept object-safe (only `fill`) so it can be used as `dyn Rng`; ergonomic
/// helpers live in [`RngExt`].
pub trait Rng: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

/// Convenience helpers on top of [`Rng`], blanket-implemented so they work
/// through `&dyn Rng` / `Arc<dyn Rng>` too.
pub trait RngExt: Rng {
    /// Return `N` fresh random bytes.
    fn gen_array<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

impl<R: Rng + ?Sized> RngExt for R {}

/// Production RNG backed by the operating system's CSPRNG (`getrandom`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl Rng for OsRng {
    fn fill(&self, buf: &mut [u8]) {
        getrandom::getrandom(buf).expect("OS CSPRNG unavailable");
    }
}
