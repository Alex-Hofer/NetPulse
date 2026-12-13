//! Fixed-size ring buffer used for sparkline histories.

/// Number of samples kept per series (one per collector tick → 60 s at 1 Hz).
pub const HISTORY_LEN: usize = 60;

/// A ring buffer of the last [`HISTORY_LEN`] samples. Allocation-free after creation.
#[derive(Debug, Clone)]
pub struct Ring {
    data: [f32; HISTORY_LEN],
    head: usize,
    len: usize,
}

impl Default for Ring {
    fn default() -> Self {
        Self {
            data: [0.0; HISTORY_LEN],
            head: 0,
            len: 0,
        }
    }
}

impl Ring {
    pub fn push(&mut self, value: f32) {
        self.data[self.head] = value;
        self.head = (self.head + 1) % HISTORY_LEN;
        self.len = (self.len + 1).min(HISTORY_LEN);
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Samples from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = f32> + '_ {
        let start = (self.head + HISTORY_LEN - self.len) % HISTORY_LEN;
        (0..self.len).map(move |i| self.data[(start + i) % HISTORY_LEN])
    }

    /// Oldest-to-newest copy, left-padded with zeros to exactly [`HISTORY_LEN`] values,
    /// so every sparkline has the same time axis.
    pub fn to_padded_vec(&self) -> Vec<f32> {
        let mut out = Vec::with_capacity(HISTORY_LEN);
        out.extend(std::iter::repeat_n(0.0, HISTORY_LEN - self.len));
        out.extend(self.iter());
        out
    }

    /// True if every stored sample is zero.
    pub fn is_idle(&self) -> bool {
        self.iter().all(|v| v == 0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_before_wrap() {
        let mut r = Ring::default();
        r.push(1.0);
        r.push(2.0);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![1.0, 2.0]);
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn wraps_and_drops_oldest() {
        let mut r = Ring::default();
        for i in 0..(HISTORY_LEN + 5) {
            r.push(i as f32);
        }
        let v: Vec<f32> = r.iter().collect();
        assert_eq!(v.len(), HISTORY_LEN);
        assert_eq!(v[0], 5.0);
        assert_eq!(*v.last().unwrap(), (HISTORY_LEN + 4) as f32);
    }

    #[test]
    fn padded_vec_has_fixed_length() {
        let mut r = Ring::default();
        r.push(7.0);
        let v = r.to_padded_vec();
        assert_eq!(v.len(), HISTORY_LEN);
        assert_eq!(v[HISTORY_LEN - 1], 7.0);
        assert!(v[..HISTORY_LEN - 1].iter().all(|x| *x == 0.0));
    }

    #[test]
    fn idle_detection() {
        let mut r = Ring::default();
        assert!(r.is_idle());
        r.push(0.0);
        assert!(r.is_idle());
        r.push(3.0);
        assert!(!r.is_idle());
    }
}
