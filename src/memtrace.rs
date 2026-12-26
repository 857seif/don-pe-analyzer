//! Resident-set tracing for the stages of one analysis.
//!
//! `DON_MEM_TRACE=1` prints the process's resident set after each stage a caller
//! marks, so a peak can be attributed to the stage that caused it instead of
//! guessed at. Off by default, and it reads a file rather than allocating, so a
//! traced run measures the same thing an untraced one does.

/// Current and peak resident set in MiB, from /proc/self/statm and the VmHWM
/// line of /proc/self/status. Peak matters more than current here: a stage that
/// allocates and frees leaves the current figure low while the peak it caused is
/// the number a reader is asking about. Zero where those files do not exist.
pub fn rss_mib() -> (u64, u64) {
    let cur = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|t| t.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        .map(|pages| pages.saturating_mul(4096) / (1024 * 1024))
        .unwrap_or(0);
    let peak = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        })
        .map(|kb| kb / 1024)
        .unwrap_or(0);
    (cur, peak)
}

/// Milliseconds since the first mark, so an outside sampler can tie its own
/// readings to the same wall clock.
pub fn elapsed_ms() -> u128 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_millis()
}

/// One line per marked stage, only when DON_MEM_TRACE is set.
pub fn mark(stage: &str) {
    if std::env::var_os("DON_MEM_TRACE").is_none() {
        return;
    }
    let (cur, peak) = rss_mib();
    eprintln!("[mem] {} {stage}: {cur} MiB now, {peak} MiB peak so far", elapsed_ms());
}
