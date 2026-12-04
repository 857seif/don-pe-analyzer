#[cfg(windows)]
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemTimeAsFileTime(out: *mut FileTime);
}

pub fn unix_now() -> u64 {
    #[cfg(windows)]
    {
        let mut ft = FileTime { low: 0, high: 0 };
        unsafe { GetSystemTimeAsFileTime(&mut ft) };
        let ticks = ((ft.high as u64) << 32) | ft.low as u64;
        ticks.saturating_sub(116_444_736_000_000_000) / 10_000_000
    }
    #[cfg(not(windows))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::unix_now;

    #[test]
    fn unix_now_is_plausible() {
        let t = unix_now();
        assert!(t > 1_700_000_000, "got {t}");
        assert!(t < 4_000_000_000, "got {t}");
    }
}
