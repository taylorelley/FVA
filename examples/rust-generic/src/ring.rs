//! Fixed-capacity byte ring buffer. [RB-001]
//!
//! Neutral-domain example: no aviation, no standards. Capacity is fixed at
//! compile time (4 bytes here); writes past a full buffer are refused,
//! reads from an empty buffer give None.

/// A ring buffer of `CAP` bytes.
pub struct Ring {
    buf: [u8; CAP],
    head: usize,
    count: usize,
}

/// Capacity of the buffer.
pub const CAP: usize = 4;

impl Ring {
    /// An empty buffer. [RB-001]
    pub fn new() -> Self {
        Ring {
            buf: [0; CAP],
            head: 0,
            count: 0,
        }
    }

    /// Append one byte; false if the buffer was full and nothing changed. [RB-002]
    pub fn write(&mut self, b: u8) -> bool {
        if self.count < CAP {
            let tail = (self.head + self.count) % CAP;
            self.buf[tail] = b;
            self.count += 1;
            true
        } else {
            false
        }
    }

    /// Remove and return the oldest byte; None if the buffer was empty. [RB-003]
    pub fn read(&mut self) -> Option<u8> {
        if self.count > 0 {
            let b = self.buf[self.head];
            self.buf[self.head] = 0;
            self.head = (self.head + 1) % CAP;
            self.count -= 1;
            Some(b)
        } else {
            None
        }
    }

    /// Number of bytes currently stored. [RB-001]
    pub fn count(&self) -> usize {
        self.count
    }
}
