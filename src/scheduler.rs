//! PERF-03: Global resource scheduler computing safe per-worker JVM heap and
//! thread counts from available system RAM and worker concurrency.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerBudget {
    pub workers: usize,
    pub threads_per_worker: usize,
    pub jvm_xmx_mb: usize,
}

/// Computes bounded worker concurrency, per-worker thread count, and JVM heap
/// so aggregate memory stays within 60% of available RAM (minimum 512 MB/worker).
pub fn compute_worker_budget(
    available_ram_mb: usize,
    cpu_cores: usize,
    requested_workers: usize,
) -> WorkerBudget {
    let cores = cpu_cores.max(1);
    let ram_budget_mb = (available_ram_mb.saturating_mul(60)) / 100;
    let max_workers_by_ram = (ram_budget_mb / 512).max(1);
    let workers = requested_workers.max(1).min(cores).min(max_workers_by_ram);

    let per_worker_ram = (ram_budget_mb / workers).clamp(512, 4096);
    let threads_per_worker = (cores / workers).max(1);

    WorkerBudget {
        workers,
        threads_per_worker,
        jvm_xmx_mb: per_worker_ram,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_total_jvm_heap_within_available_ram() {
        let b = compute_worker_budget(8192, 8, 4);
        assert_eq!(b.workers, 4);
        assert!(b.workers * b.jvm_xmx_mb <= 8192 * 60 / 100);
        assert!(b.jvm_xmx_mb >= 512);
        assert_eq!(b.threads_per_worker, 2);
    }

    #[test]
    fn reduces_workers_on_low_ram_hosts() {
        let b = compute_worker_budget(1500, 8, 4);
        assert_eq!(b.workers, 1);
        assert_eq!(b.jvm_xmx_mb, 900);
        assert_eq!(b.threads_per_worker, 8);
    }
}
