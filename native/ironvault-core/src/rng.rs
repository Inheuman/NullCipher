//! Randomness: OS entropy for everything real, plus a small deterministic DRBG that
//! exists ONLY so the cross-fixture test can seal the same bytes twice.

use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Fills a buffer from the operating system CSPRNG (`getrandom`).
pub fn fill(buf: &mut [u8]) -> Result<(), CoreError> {
    getrandom::getrandom(buf).map_err(|e| CoreError::Crypto(format!("entropy: {e}")))
}

/// Counter-mode DRBG over SHA-256, used exclusively by tests to make vector
/// regeneration reproducible. Never use outside tests.
#[derive(Clone)]
pub struct TestDrbg {
    state: [u8; 32],
    counter: u64,
}

impl TestDrbg {
    pub fn new(seed: &[u8]) -> Self {
        let state: [u8; 32] = Sha256::digest(seed).into();
        Self { state, counter: 0 }
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            let mut input = Vec::with_capacity(40);
            input.extend_from_slice(&self.state);
            input.extend_from_slice(&self.counter.to_be_bytes());
            let block: [u8; 32] = Sha256::digest(&input).into();
            self.counter = self.counter.wrapping_add(1);
            let n = (buf.len() - i).min(block.len());
            buf[i..i + n].copy_from_slice(&block[..n]);
            i += n;
        }
        self.state = Sha256::digest(self.state).into();
    }
}
