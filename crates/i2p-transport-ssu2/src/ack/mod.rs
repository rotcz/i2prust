//! `AckWindow256`: a sliding acknowledgment bitmap over the last 256 packet
//! numbers.
//!
//! SSU2 retransmissions always carry a **new** packet number, so a lost number
//! never arrives later, and the window must not wait for a contiguous prefix
//! before advancing. It therefore follows the highest received number
//! (`ackThrough`) together with a 256-bit bitmap running backwards from it: bit
//! `i` is set when `highest_received - i` arrived. Numbers older than
//! `highest_received - 255` are dropped as too old to acknowledge, and
//! duplicates inside the window are rejected.
//!
//! The earlier model anchored the window on the highest *contiguous* number. A
//! single permanently lost number froze that anchor, so after 256 further datagrams
//! every new packet fell outside the window and was discarded forever.

/// The width of the acknowledgment window, measured in packet numbers.
const WINDOW_BITS: u64 = 256;

#[derive(Debug, Clone, Default)]
pub struct AckWindow256 {
    /// The highest packet number received so far (`ackThrough`); zero means that
    /// none has arrived yet.
    pub highest_received: u64,
    /// Bit `i` records that `highest_received - i` arrived.
    bits: [u8; 32],
}

impl AckWindow256 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a received packet number. Returns `false` for packet 0 (the handshake
    /// slot never enters the window), for duplicates, and for numbers that have
    /// already fallen out of the window.
    pub fn on_receive(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.highest_received == 0 || seq > self.highest_received {
            if self.highest_received != 0 {
                let jump = seq - self.highest_received;
                if jump < WINDOW_BITS {
                    self.shift_up(jump as usize);
                } else {
                    self.bits = [0; 32];
                }
            }
            self.highest_received = seq;
            self.bits[0] |= 1;
            return true;
        }
        let delta = self.highest_received - seq;
        if delta >= WINDOW_BITS {
            return false;
        }
        let byte = (delta / 8) as usize;
        let mask = 1u8 << (delta % 8);
        if self.bits[byte] & mask != 0 {
            false
        } else {
            self.bits[byte] |= mask;
            true
        }
    }

    /// Reports whether `seq` is currently recorded as received.
    pub fn contains(&self, seq: u64) -> bool {
        if seq == 0 || seq > self.highest_received {
            return false;
        }
        let delta = self.highest_received - seq;
        if delta >= WINDOW_BITS {
            return false;
        }
        self.bits[(delta / 8) as usize] & (1 << (delta % 8)) != 0
    }

    /// Returns the raw bitmap, in which bit `i` is set when `highest_received - i`
    /// was received.
    pub fn encode_bits(&self) -> [u8; 32] {
        self.bits
    }

    /// Moves the bitmap toward higher indexes by `n` bits (`n` < 256), letting
    /// everything that leaves the window fall away.
    fn shift_up(&mut self, n: usize) {
        debug_assert!(n > 0 && n < WINDOW_BITS as usize);
        let byte = n / 8;
        let bit = n % 8;
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            if i < byte {
                continue;
            }
            let src = i - byte;
            let mut v = self.bits[src];
            if bit != 0 {
                v <<= bit;
                if src > 0 {
                    v |= self.bits[src - 1] >> (8 - bit);
                }
            }
            *slot = v;
        }
        self.bits = out;
    }
}

#[cfg(test)]
mod tests;
