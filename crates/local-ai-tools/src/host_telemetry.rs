//! Fail-closed Linux host telemetry and guarded qualification execution.

use jiff::Timestamp;
use local_ai_core::Sha256Digest;
use rustix::process::{Pid, Signal, getuid, kill_process_group};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Read, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const POLICY_VERSION: u32 = 2;
const SAMPLE_VERSION: u32 = 3;
const RECEIPT_VERSION: u32 = 3;
const MAX_POLICY_BYTES: u64 = 1024 * 1024;
const MAX_SMALL_FILE_BYTES: u64 = 1024 * 1024;
const MAX_HWMON_DEVICES: usize = 256;
const MAX_TEMPERATURE_CHANNELS: u8 = 64;
const MAX_PROCESSES: usize = 1_000_000;
const MAX_DURATION_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MIN_SAMPLE_INTERVAL_MS: u64 = 250;
const MAX_SAMPLE_INTERVAL_MS: u64 = 60_000;
const MAX_PROCESS_IO_PERMISSION_RECONCILIATIONS: usize = 64;
const PROCESS_IO_RECONCILIATION_ATTEMPTS: usize = 4;
const PROCESS_IO_RECONCILIATION_DELAY: Duration = Duration::from_millis(2);
const RUNNER_POLL_INTERVAL: Duration = Duration::from_millis(100);
const TELEMETRY_FILE: &str = "telemetry.jsonl";
const STDOUT_FILE: &str = "stdout.log";
const STDERR_FILE: &str = "stderr.log";
const RECEIPT_FILE: &str = "receipt.json";
const FAILURE_RECEIPT_FILE: &str = "failure.json";
const FAILURE_RECEIPT_VERSION: u32 = 3;
const PROCESS_GROUP_SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PRESSURE_PPM: u64 = 1_000_000;
const MAX_RETAINED_VANISHED_PROCESS_IDS: usize = 64;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedHostFile {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPaths {
    pub proc_root: PathBuf,
    pub hwmon_root: PathBuf,
    pub cgroup_root: PathBuf,
    pub guard_status: PathBuf,
    pub guard_program: PinnedHostFile,
    pub guard_interpreter: PinnedHostFile,
    pub guard_service_cgroup: PathBuf,
    pub evidence_filesystem: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPolicy {
    pub version: u32,
    pub owner_iana_zone: String,
    pub sample_interval_ms: u64,
    pub guard_status_max_age_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_duration_ms: u64,
    pub maximum_telemetry_bytes: u64,
    pub maximum_stdout_bytes: u64,
    pub maximum_stderr_bytes: u64,
    pub minimum_memory_available_bytes: u64,
    pub minimum_filesystem_available_bytes: u64,
    pub host_swap_advisory_bytes: u64,
    pub maximum_process_group_swap_bytes: u64,
    pub sampled_cgroup_swap_advisory_bytes: u64,
    pub system_memory_pressure_some_stop_ppm: u64,
    pub system_memory_pressure_full_stop_ppm: u64,
    pub sampled_cgroup_memory_pressure_some_stop_ppm: u64,
    pub sampled_cgroup_memory_pressure_full_stop_ppm: u64,
    pub cpu_critical_millic: u64,
    pub cpu_emergency_millic: u64,
    pub discrete_gpu_bdf: String,
    pub minimum_nvme_devices: usize,
    pub guard_arguments: Vec<String>,
    pub child_environment: BTreeMap<String, String>,
    pub paths: HostTelemetryPaths,
}

impl HostTelemetryPolicy {
    fn validate(&self) -> Result<(), HostTelemetryError> {
        if self.version != POLICY_VERSION {
            return Err(HostTelemetryError::InvalidPolicy(
                "unsupported policy version",
            ));
        }
        if self.owner_iana_zone.is_empty() || self.owner_iana_zone.len() > 255 {
            return Err(HostTelemetryError::InvalidPolicy(
                "owner IANA zone is empty or oversized",
            ));
        }
        Timestamp::now()
            .in_tz(&self.owner_iana_zone)
            .map_err(|error| HostTelemetryError::Time(error.to_string()))?;
        self.validate_time_and_evidence_limits()?;
        self.validate_resource_and_sensor_limits()?;
        self.validate_command_limits()?;
        self.validate_paths()
    }

    fn validate_time_and_evidence_limits(&self) -> Result<(), HostTelemetryError> {
        if !(MIN_SAMPLE_INTERVAL_MS..=MAX_SAMPLE_INTERVAL_MS).contains(&self.sample_interval_ms)
            || self.guard_status_max_age_ms < self.sample_interval_ms
            || self.guard_status_max_age_ms > 5 * 60 * 1_000
            || self.terminate_grace_ms == 0
            || self.terminate_grace_ms > 60_000
            || self.maximum_duration_ms == 0
            || self.maximum_duration_ms > MAX_DURATION_MS
        {
            return Err(HostTelemetryError::InvalidPolicy(
                "time limits are outside the bounded contract",
            ));
        }
        for limit in [
            self.maximum_telemetry_bytes,
            self.maximum_stdout_bytes,
            self.maximum_stderr_bytes,
        ] {
            if !(1024..=1024 * 1024 * 1024).contains(&limit) {
                return Err(HostTelemetryError::InvalidPolicy(
                    "evidence limits must be between 1 KiB and 1 GiB",
                ));
            }
        }
        Ok(())
    }

    fn validate_resource_and_sensor_limits(&self) -> Result<(), HostTelemetryError> {
        if self.minimum_memory_available_bytes == 0
            || self.minimum_filesystem_available_bytes == 0
            || self.host_swap_advisory_bytes == 0
            || self.maximum_process_group_swap_bytes == 0
            || self.sampled_cgroup_swap_advisory_bytes == 0
            || self.system_memory_pressure_some_stop_ppm == 0
            || self.system_memory_pressure_some_stop_ppm > MAX_PRESSURE_PPM
            || self.system_memory_pressure_full_stop_ppm == 0
            || self.system_memory_pressure_full_stop_ppm > MAX_PRESSURE_PPM
            || self.sampled_cgroup_memory_pressure_some_stop_ppm == 0
            || self.sampled_cgroup_memory_pressure_some_stop_ppm > MAX_PRESSURE_PPM
            || self.sampled_cgroup_memory_pressure_full_stop_ppm == 0
            || self.sampled_cgroup_memory_pressure_full_stop_ppm > MAX_PRESSURE_PPM
            || self.cpu_critical_millic == 0
            || self.cpu_emergency_millic <= self.cpu_critical_millic
            || self.cpu_emergency_millic > 125_000
            || self.discrete_gpu_bdf.len() != 12
            || !self
                .discrete_gpu_bdf
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
            || self.minimum_nvme_devices == 0
            || self.minimum_nvme_devices > 64
        {
            return Err(HostTelemetryError::InvalidPolicy(
                "resource or sensor limits are invalid",
            ));
        }
        Ok(())
    }

    fn validate_command_limits(&self) -> Result<(), HostTelemetryError> {
        if self.guard_arguments.len() < 2
            || self.guard_arguments.len() > 32
            || self.guard_arguments.iter().any(|value| {
                value.is_empty() || value.len() > 4_096 || value.as_bytes().contains(&0)
            })
            || self.child_environment.len() > 256
            || self.child_environment.iter().any(|(key, value)| {
                key.is_empty()
                    || key.len() > 256
                    || value.len() > 65_536
                    || key.as_bytes().contains(&0)
                    || value.as_bytes().contains(&0)
                    || key.contains('=')
            })
        {
            return Err(HostTelemetryError::InvalidPolicy(
                "guard arguments or child environment exceed the bounded contract",
            ));
        }
        Ok(())
    }

    fn validate_paths(&self) -> Result<(), HostTelemetryError> {
        validate_exact_directory(&self.paths.proc_root)?;
        validate_exact_directory(&self.paths.hwmon_root)?;
        validate_exact_directory(&self.paths.cgroup_root)?;
        validate_exact_directory(&self.paths.guard_service_cgroup)?;
        validate_exact_directory(&self.paths.evidence_filesystem)?;
        validate_exact_regular_file(&self.paths.guard_status)?;
        validate_pinned_file(&self.paths.guard_program)?;
        validate_pinned_file(&self.paths.guard_interpreter)?;
        if self.guard_arguments.first().map(String::as_str)
            != self.paths.guard_program.path.to_str()
        {
            return Err(HostTelemetryError::InvalidPolicy(
                "first guard argument must be the exact guard program path",
            ));
        }
        if !self
            .paths
            .guard_service_cgroup
            .starts_with(&self.paths.cgroup_root)
        {
            return Err(HostTelemetryError::InvalidPolicy(
                "guard service cgroup is outside the configured cgroup root",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ThermalSensorObservation {
    pub key: String,
    pub input_millic: u64,
    pub critical_millic: u64,
    pub emergency_millic: u64,
    pub source: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GpuObservation {
    pub pci_bdf: String,
    pub busy_percent: Option<u64>,
    pub vram_used_bytes: Option<u64>,
    pub vram_total_bytes: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ThermalGuardObservation {
    pub status_sampled_at_utc_ms: i64,
    pub status_age_ms: u64,
    pub armed: bool,
    pub service_main_pid: u32,
    pub service_main_start_ticks: u64,
    pub service_cgroup: PathBuf,
    pub guard_program_sha256: Sha256Digest,
    pub guard_interpreter_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CpuObservation {
    pub user_ticks: u64,
    pub nice_ticks: u64,
    pub system_ticks: u64,
    pub idle_ticks: u64,
    pub io_wait_ticks: u64,
    pub irq_ticks: u64,
    pub soft_irq_ticks: u64,
    pub steal_ticks: u64,
    pub load_1_milli: u64,
    pub load_5_milli: u64,
    pub load_15_milli: u64,
    pub runnable_processes: u64,
    pub total_processes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryObservation {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
    pub swap_used_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PressureLineObservation {
    pub avg10_ppm: u64,
    pub avg60_ppm: u64,
    pub avg300_ppm: u64,
    pub total_stall_micros: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryPressureObservation {
    pub some: PressureLineObservation,
    pub full: PressureLineObservation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProcessGroupObservation {
    pub process_group_id: u32,
    pub root_start_ticks: u64,
    pub process_count: u64,
    pub user_ticks: u64,
    pub system_ticks: u64,
    pub resident_bytes: u64,
    pub swap_bytes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub io_unavailable_processes: u64,
    pub thread_count: u64,
    /// `/proc` entries that vanished with `ENOENT`/`ESRCH` during this exact
    /// enumeration. They may exit before group membership can be classified.
    pub vanished_process_ids: Vec<u32>,
    pub omitted_vanished_process_ids: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CgroupObservation {
    pub path: PathBuf,
    pub cpu_stat: BTreeMap<String, u64>,
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: Option<u64>,
    pub memory_swap_current_bytes: u64,
    pub memory_pressure: Option<MemoryPressureObservation>,
    pub memory_events: BTreeMap<String, u64>,
    pub pids_current: u64,
    pub io_totals: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostTelemetrySample {
    pub version: u32,
    pub observed_utc_ms: i64,
    pub observed_utc: String,
    pub owner_local_civil: String,
    pub owner_iana_zone: String,
    pub guard: ThermalGuardObservation,
    pub cpu: CpuObservation,
    pub memory: MemoryObservation,
    pub memory_pressure: MemoryPressureObservation,
    pub filesystem_available_bytes: u64,
    pub thermal_sensors: Vec<ThermalSensorObservation>,
    pub gpu: GpuObservation,
    pub process_group: Option<ProcessGroupObservation>,
    pub cgroup: Option<CgroupObservation>,
    pub advisories: Vec<String>,
    pub violations: Vec<String>,
}

impl HostTelemetrySample {
    #[must_use]
    pub fn safe(&self) -> bool {
        self.violations.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProcessIdentity {
    process_group_id: u32,
    root_start_ticks: u64,
}

#[derive(Clone, Debug)]
struct DirectSensors {
    thermal: Vec<ThermalSensorObservation>,
    gpu: GpuObservation,
}

#[derive(Clone, Debug)]
struct GuardStatusSensor {
    input_millic: u64,
    critical_millic: u64,
    emergency_millic: u64,
    critical_samples: u64,
    emergency_samples: u64,
}

#[derive(Clone, Debug)]
struct ParsedGuardStatus {
    sampled_at_utc_ms: i64,
    armed: bool,
    sensors: BTreeMap<String, GuardStatusSensor>,
}

struct HostSampler<'a> {
    policy: &'a HostTelemetryPolicy,
}

impl<'a> HostSampler<'a> {
    fn new(policy: &'a HostTelemetryPolicy) -> Self {
        Self { policy }
    }

    fn sample(
        &self,
        target: Option<ProcessIdentity>,
        previous: Option<&HostTelemetrySample>,
    ) -> Result<HostTelemetrySample, HostTelemetryError> {
        let observed_utc_ms = current_utc_ms()?;
        let timestamp = Timestamp::from_millisecond(observed_utc_ms)
            .map_err(|error| HostTelemetryError::Time(error.to_string()))?;
        let owner_local_civil = timestamp
            .in_tz(&self.policy.owner_iana_zone)
            .map_err(|error| HostTelemetryError::Time(error.to_string()))?
            .strftime("%Y-%m-%dT%H:%M:%S%:z")
            .to_string();
        let sensors = collect_direct_sensors(self.policy)?;
        let guard = verify_guard(self.policy, observed_utc_ms, &sensors.thermal)?;
        let cpu = collect_cpu(&self.policy.paths.proc_root)?;
        let memory = collect_memory(&self.policy.paths.proc_root)?;
        let memory_pressure =
            collect_memory_pressure(&self.policy.paths.proc_root.join("pressure").join("memory"))?;
        let filesystem_available_bytes =
            filesystem_available_bytes(&self.policy.paths.evidence_filesystem)?;
        let (process_group, cgroup) = if let Some(identity) = target {
            let process = collect_process_group(&self.policy.paths.proc_root, identity)?;
            let cgroup = collect_cgroup(self.policy, identity)?;
            (Some(process), Some(cgroup))
        } else {
            (None, None)
        };
        let assessment = assess_sample(
            self.policy,
            SampleAssessmentInputs {
                sensors: &sensors.thermal,
                memory: &memory,
                memory_pressure: &memory_pressure,
                filesystem_available_bytes,
                process_group: process_group.as_ref(),
                cgroup: cgroup.as_ref(),
                previous,
            },
        );
        Ok(HostTelemetrySample {
            version: SAMPLE_VERSION,
            observed_utc_ms,
            observed_utc: timestamp.to_string(),
            owner_local_civil,
            owner_iana_zone: self.policy.owner_iana_zone.clone(),
            guard,
            cpu,
            memory,
            memory_pressure,
            filesystem_available_bytes,
            thermal_sensors: sensors.thermal,
            gpu: sensors.gpu,
            process_group,
            cgroup,
            advisories: assessment.advisories,
            violations: assessment.violations,
        })
    }
}

struct SampleAssessment {
    advisories: Vec<String>,
    violations: Vec<String>,
}

#[derive(Clone, Copy)]
struct SampleAssessmentInputs<'a> {
    sensors: &'a [ThermalSensorObservation],
    memory: &'a MemoryObservation,
    memory_pressure: &'a MemoryPressureObservation,
    filesystem_available_bytes: u64,
    process_group: Option<&'a ProcessGroupObservation>,
    cgroup: Option<&'a CgroupObservation>,
    previous: Option<&'a HostTelemetrySample>,
}

fn assess_sample(
    policy: &HostTelemetryPolicy,
    inputs: SampleAssessmentInputs<'_>,
) -> SampleAssessment {
    let SampleAssessmentInputs {
        sensors,
        memory,
        memory_pressure,
        filesystem_available_bytes,
        process_group,
        cgroup,
        previous,
    } = inputs;
    let mut advisories = Vec::new();
    let mut violations = Vec::new();
    for sensor in sensors {
        if sensor.input_millic >= sensor.critical_millic {
            violations.push(format!(
                "{} reached critical temperature ({} >= {})",
                sensor.key, sensor.input_millic, sensor.critical_millic
            ));
        }
    }
    if memory.available_bytes < policy.minimum_memory_available_bytes {
        violations.push(format!(
            "memory available below policy ({} < {})",
            memory.available_bytes, policy.minimum_memory_available_bytes
        ));
    }
    if memory.swap_used_bytes > policy.host_swap_advisory_bytes {
        advisories.push(format!(
            "host swap used above advisory ({} > {}); this counter is not workload attribution",
            memory.swap_used_bytes, policy.host_swap_advisory_bytes
        ));
    }
    if filesystem_available_bytes < policy.minimum_filesystem_available_bytes {
        violations.push(format!(
            "filesystem available below policy ({} < {})",
            filesystem_available_bytes, policy.minimum_filesystem_available_bytes
        ));
    }
    assess_pressure(
        "system memory",
        memory_pressure,
        policy.system_memory_pressure_some_stop_ppm,
        policy.system_memory_pressure_full_stop_ppm,
        &mut violations,
    );
    if let Some(previous) = previous {
        assess_pressure_counter_progress(
            "system memory",
            &previous.memory_pressure,
            memory_pressure,
            &mut violations,
        );
    }
    if let Some(process_group) = process_group {
        if process_group.swap_bytes > policy.maximum_process_group_swap_bytes {
            violations.push(format!(
                "owned process-group swap above policy ({} > {})",
                process_group.swap_bytes, policy.maximum_process_group_swap_bytes
            ));
        }
        if process_group.io_unavailable_processes > 0 {
            violations.push(format!(
                "owned process I/O counters unavailable for {} process(es)",
                process_group.io_unavailable_processes
            ));
        }
    }
    if let Some(cgroup) = cgroup {
        if cgroup.memory_swap_current_bytes > policy.sampled_cgroup_swap_advisory_bytes {
            advisories.push(format!(
                "sampled inherited cgroup swap above advisory ({} > {}); exclusivity is not established",
                cgroup.memory_swap_current_bytes, policy.sampled_cgroup_swap_advisory_bytes
            ));
        }
        if let Some(pressure) = cgroup.memory_pressure.as_ref() {
            assess_pressure(
                "sampled cgroup memory",
                pressure,
                policy.sampled_cgroup_memory_pressure_some_stop_ppm,
                policy.sampled_cgroup_memory_pressure_full_stop_ppm,
                &mut violations,
            );
        } else {
            advisories.push("sampled cgroup memory PSI is unavailable".into());
        }
        if let Some(previous) = previous {
            if let Some(previous_cgroup) = previous.cgroup.as_ref() {
                assess_cgroup_progress(cgroup, previous_cgroup, &mut advisories, &mut violations);
            } else {
                violations.push("previous sampled cgroup observation is missing".into());
            }
        }
    } else if previous.and_then(|sample| sample.cgroup.as_ref()).is_some() {
        violations.push("sampled cgroup observation disappeared".into());
    }
    SampleAssessment {
        advisories,
        violations,
    }
}

fn assess_pressure(
    label: &str,
    pressure: &MemoryPressureObservation,
    some_stop_ppm: u64,
    full_stop_ppm: u64,
    violations: &mut Vec<String>,
) {
    if pressure.some.avg10_ppm >= some_stop_ppm {
        violations.push(format!(
            "{label} PSI some avg10 reached policy ({} >= {} ppm)",
            pressure.some.avg10_ppm, some_stop_ppm
        ));
    }
    if pressure.full.avg10_ppm >= full_stop_ppm {
        violations.push(format!(
            "{label} PSI full avg10 reached policy ({} >= {} ppm)",
            pressure.full.avg10_ppm, full_stop_ppm
        ));
    }
}

fn assess_pressure_counter_progress(
    label: &str,
    previous: &MemoryPressureObservation,
    current: &MemoryPressureObservation,
    violations: &mut Vec<String>,
) {
    if current.some.total_stall_micros < previous.some.total_stall_micros
        || current.full.total_stall_micros < previous.full.total_stall_micros
    {
        violations.push(format!("{label} PSI total counter moved backwards"));
    }
}

fn assess_cgroup_progress(
    current: &CgroupObservation,
    previous: &CgroupObservation,
    advisories: &mut Vec<String>,
    violations: &mut Vec<String>,
) {
    if current.path != previous.path {
        violations.push("sampled cgroup identity changed between samples".into());
        return;
    }
    match (
        previous.memory_pressure.as_ref(),
        current.memory_pressure.as_ref(),
    ) {
        (Some(previous), Some(current)) => {
            assess_pressure_counter_progress(
                "sampled cgroup memory",
                previous,
                current,
                violations,
            );
        }
        (Some(_), None) => violations.push("sampled cgroup memory PSI disappeared".into()),
        _ => {}
    }
    for (key, previous_value) in &previous.memory_events {
        let Some(current_value) = current.memory_events.get(key) else {
            violations.push(format!("sampled cgroup memory event {key} disappeared"));
            continue;
        };
        if current_value < previous_value {
            violations.push(format!(
                "sampled cgroup memory event {key} moved backwards ({current_value} < {previous_value})"
            ));
        }
    }
    for key in ["max", "oom", "oom_kill", "oom_group_kill"] {
        let previous_value = previous.memory_events.get(key).copied().unwrap_or(0);
        let current_value = current.memory_events.get(key).copied().unwrap_or(0);
        if current_value > previous_value {
            violations.push(format!(
                "sampled cgroup memory event {key} increased ({current_value} > {previous_value})"
            ));
        }
    }
    for key in ["low", "high"] {
        let previous_value = previous.memory_events.get(key).copied().unwrap_or(0);
        let current_value = current.memory_events.get(key).copied().unwrap_or(0);
        if current_value > previous_value {
            advisories.push(format!(
                "sampled cgroup memory event {key} increased ({current_value} > {previous_value})"
            ));
        }
    }
}

/// Load and validate an exact, bounded host telemetry policy.
pub fn load_host_telemetry_policy(
    path: &Path,
) -> Result<(HostTelemetryPolicy, Sha256Digest), HostTelemetryError> {
    validate_exact_regular_file(path)?;
    let bytes = read_bounded(path, MAX_POLICY_BYTES)?;
    let policy = serde_json::from_slice::<HostTelemetryPolicy>(&bytes)?;
    policy.validate()?;
    Ok((policy, Sha256Digest::hash(&bytes)))
}

/// Collect one fail-closed preflight sample without launching a workload.
pub fn collect_host_telemetry_sample(
    policy: &HostTelemetryPolicy,
) -> Result<HostTelemetrySample, HostTelemetryError> {
    policy.validate()?;
    HostSampler::new(policy).sample(None, None)
}

fn collect_direct_sensors(
    policy: &HostTelemetryPolicy,
) -> Result<DirectSensors, HostTelemetryError> {
    let mut directories = fs::read_dir(&policy.paths.hwmon_root)?.collect::<Result<Vec<_>, _>>()?;
    directories.sort_by_key(std::fs::DirEntry::file_name);
    if directories.len() > MAX_HWMON_DEVICES {
        return Err(HostTelemetryError::SafetyViolation(
            "hwmon device count exceeds the bounded contract".into(),
        ));
    }
    let mut thermal = BTreeMap::new();
    let mut gpu = None;
    let mut nvme_devices = BTreeSet::new();
    for entry in directories {
        let directory = entry.path();
        let name_path = directory.join("name");
        if !name_path.is_file() {
            continue;
        }
        let name = read_trimmed(&name_path, 256)?;
        match name.as_str() {
            "k10temp" => collect_cpu_sensor(policy, &directory, &mut thermal)?,
            "amdgpu" => {
                if let Some(observation) = collect_gpu_sensors(policy, &directory, &mut thermal)? {
                    if gpu.is_some() {
                        return Err(HostTelemetryError::SafetyViolation(
                            "multiple hwmon devices matched the discrete GPU BDF".into(),
                        ));
                    }
                    gpu = Some(observation);
                }
            }
            "nvme" => collect_nvme_sensor(&directory, &mut thermal, &mut nvme_devices)?,
            _ => {}
        }
    }
    if !thermal.contains_key("cpu_tctl") {
        return Err(HostTelemetryError::SafetyViolation(
            "required CPU Tctl sensor is missing".into(),
        ));
    }
    if nvme_devices.len() < policy.minimum_nvme_devices {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "only {} NVMe sensors found; policy requires {}",
            nvme_devices.len(),
            policy.minimum_nvme_devices
        )));
    }
    let gpu = gpu.ok_or_else(|| {
        HostTelemetryError::SafetyViolation("required discrete GPU sensor is missing".into())
    })?;
    Ok(DirectSensors {
        thermal: thermal.into_values().collect(),
        gpu,
    })
}

fn collect_cpu_sensor(
    policy: &HostTelemetryPolicy,
    directory: &Path,
    thermal: &mut BTreeMap<String, ThermalSensorObservation>,
) -> Result<(), HostTelemetryError> {
    if let Some(channel) = find_temperature_channel(directory, "Tctl")? {
        insert_sensor(
            thermal,
            ThermalSensorObservation {
                key: "cpu_tctl".into(),
                input_millic: channel.input_millic,
                critical_millic: policy.cpu_critical_millic,
                emergency_millic: policy.cpu_emergency_millic,
                source: channel.input_path,
            },
        )?;
    }
    Ok(())
}

fn collect_gpu_sensors(
    policy: &HostTelemetryPolicy,
    directory: &Path,
    thermal: &mut BTreeMap<String, ThermalSensorObservation>,
) -> Result<Option<GpuObservation>, HostTelemetryError> {
    let device_path = directory.join("device").canonicalize()?;
    if !path_has_component(&device_path, &policy.discrete_gpu_bdf) {
        return Ok(None);
    }
    for label in ["edge", "junction", "mem"] {
        let channel = find_temperature_channel(directory, label)?.ok_or_else(|| {
            HostTelemetryError::SafetyViolation(format!(
                "required discrete GPU temperature {label} is missing"
            ))
        })?;
        let critical = channel.critical_millic.ok_or_else(|| {
            HostTelemetryError::SafetyViolation(format!(
                "required discrete GPU critical threshold {label} is missing"
            ))
        })?;
        insert_sensor(
            thermal,
            ThermalSensorObservation {
                key: format!("gpu_{label}"),
                input_millic: channel.input_millic,
                critical_millic: critical,
                emergency_millic: channel.emergency_millic.unwrap_or(0),
                source: channel.input_path,
            },
        )?;
    }
    let busy_percent = read_optional_u64(&device_path.join("gpu_busy_percent"))?;
    if busy_percent.is_some_and(|value| value > 100) {
        return Err(HostTelemetryError::SafetyViolation(
            "GPU busy percentage is outside 0..=100".into(),
        ));
    }
    let vram_used_bytes = read_optional_u64(&device_path.join("mem_info_vram_used"))?;
    let vram_total_bytes = read_optional_u64(&device_path.join("mem_info_vram_total"))?;
    if matches!((vram_used_bytes, vram_total_bytes), (Some(used), Some(total)) if used > total || total == 0)
    {
        return Err(HostTelemetryError::SafetyViolation(
            "GPU VRAM counters are invalid".into(),
        ));
    }
    Ok(Some(GpuObservation {
        pci_bdf: policy.discrete_gpu_bdf.clone(),
        busy_percent,
        vram_used_bytes,
        vram_total_bytes,
    }))
}

fn collect_nvme_sensor(
    directory: &Path,
    thermal: &mut BTreeMap<String, ThermalSensorObservation>,
    nvme_devices: &mut BTreeSet<String>,
) -> Result<(), HostTelemetryError> {
    let input_path = directory.join("temp1_input");
    let critical_path = directory.join("temp1_crit");
    if !input_path.is_file() || !critical_path.is_file() {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "NVMe hwmon device {} lacks composite input or critical threshold",
            directory.display()
        )));
    }
    let device_path = directory.join("device").canonicalize()?;
    let device_name = device_path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| {
            HostTelemetryError::SafetyViolation("NVMe device name is not valid UTF-8".into())
        })?
        .to_owned();
    if !nvme_devices.insert(device_name.clone()) {
        return Err(HostTelemetryError::SafetyViolation(
            "duplicate NVMe hwmon device identity".into(),
        ));
    }
    insert_sensor(
        thermal,
        ThermalSensorObservation {
            key: format!("nvme_{device_name}"),
            input_millic: read_u64(&input_path)?,
            critical_millic: read_u64(&critical_path)?,
            emergency_millic: 0,
            source: input_path,
        },
    )
}

struct TemperatureChannel {
    input_millic: u64,
    critical_millic: Option<u64>,
    emergency_millic: Option<u64>,
    input_path: PathBuf,
}

fn find_temperature_channel(
    directory: &Path,
    wanted_label: &str,
) -> Result<Option<TemperatureChannel>, HostTelemetryError> {
    let mut found = None;
    for index in 1..=MAX_TEMPERATURE_CHANNELS {
        let label_path = directory.join(format!("temp{index}_label"));
        if !label_path.is_file() || read_trimmed(&label_path, 256)? != wanted_label {
            continue;
        }
        if found.is_some() {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "duplicate temperature label {wanted_label}"
            )));
        }
        let input_path = directory.join(format!("temp{index}_input"));
        if !input_path.is_file() {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "temperature label {wanted_label} lacks an input"
            )));
        }
        found = Some(TemperatureChannel {
            input_millic: read_u64(&input_path)?,
            critical_millic: read_optional_u64(&directory.join(format!("temp{index}_crit")))?,
            emergency_millic: read_optional_u64(&directory.join(format!("temp{index}_emergency")))?,
            input_path,
        });
    }
    Ok(found)
}

fn insert_sensor(
    sensors: &mut BTreeMap<String, ThermalSensorObservation>,
    sensor: ThermalSensorObservation,
) -> Result<(), HostTelemetryError> {
    if sensor.input_millic > 125_000
        || sensor.critical_millic == 0
        || sensor.critical_millic > 125_000
        || (sensor.emergency_millic != 0
            && (sensor.emergency_millic < sensor.critical_millic
                || sensor.emergency_millic > 125_000))
    {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "thermal sensor {} has invalid units or thresholds",
            sensor.key
        )));
    }
    let key = sensor.key.clone();
    if sensors.insert(key.clone(), sensor).is_some() {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "thermal sensor key {key} is duplicated"
        )));
    }
    Ok(())
}

fn verify_guard(
    policy: &HostTelemetryPolicy,
    observed_utc_ms: i64,
    direct_sensors: &[ThermalSensorObservation],
) -> Result<ThermalGuardObservation, HostTelemetryError> {
    validate_secure_owner_file(&policy.paths.guard_status, 0o600)?;
    validate_pinned_file(&policy.paths.guard_program)?;
    validate_pinned_file(&policy.paths.guard_interpreter)?;
    let status = parse_guard_status(&read_bounded(
        &policy.paths.guard_status,
        MAX_SMALL_FILE_BYTES,
    )?)?;
    if !status.armed {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard status is not armed".into(),
        ));
    }
    let age = guard_status_age(
        observed_utc_ms,
        status.sampled_at_utc_ms,
        policy.guard_status_max_age_ms,
    )?;
    corroborate_guard_sensors(&status, direct_sensors)?;
    let (service_main_pid, service_main_start_ticks) = verify_guard_service(policy)?;
    Ok(ThermalGuardObservation {
        status_sampled_at_utc_ms: status.sampled_at_utc_ms,
        status_age_ms: age,
        armed: status.armed,
        service_main_pid,
        service_main_start_ticks,
        service_cgroup: policy.paths.guard_service_cgroup.clone(),
        guard_program_sha256: policy.paths.guard_program.sha256,
        guard_interpreter_sha256: policy.paths.guard_interpreter.sha256,
    })
}

fn guard_status_age(
    observed_utc_ms: i64,
    sampled_at_utc_ms: i64,
    maximum_age_ms: u64,
) -> Result<u64, HostTelemetryError> {
    let age = observed_utc_ms
        .checked_sub(sampled_at_utc_ms)
        .ok_or_else(|| {
            HostTelemetryError::SafetyViolation("thermal guard status is from the future".into())
        })?;
    let age = u64::try_from(age).map_err(|_| {
        HostTelemetryError::SafetyViolation("thermal guard status age is negative".into())
    })?;
    if age > maximum_age_ms {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "thermal guard status is stale ({age} ms)"
        )));
    }
    Ok(age)
}

fn corroborate_guard_sensors(
    status: &ParsedGuardStatus,
    direct_sensors: &[ThermalSensorObservation],
) -> Result<(), HostTelemetryError> {
    let direct_keys = direct_sensors
        .iter()
        .map(|sensor| sensor.key.clone())
        .collect::<BTreeSet<_>>();
    let guard_keys = status.sensors.keys().cloned().collect::<BTreeSet<_>>();
    if direct_keys != guard_keys {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard sensor set differs from direct hwmon observation".into(),
        ));
    }
    for direct in direct_sensors {
        let guarded = status.sensors.get(&direct.key).ok_or_else(|| {
            HostTelemetryError::SafetyViolation("thermal guard sensor disappeared".into())
        })?;
        if guarded.critical_millic != direct.critical_millic
            || guarded.emergency_millic != direct.emergency_millic
        {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "thermal guard thresholds differ for {}",
                direct.key
            )));
        }
        if guarded.input_millic > 125_000
            || guarded.critical_samples != 0
            || guarded.emergency_samples != 0
        {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "thermal guard reports an invalid or alarmed {} sensor",
                direct.key
            )));
        }
    }
    Ok(())
}

fn parse_guard_status(bytes: &[u8]) -> Result<ParsedGuardStatus, HostTelemetryError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        HostTelemetryError::SafetyViolation("thermal guard status is not UTF-8".into())
    })?;
    let mut sampled_at = None;
    let mut armed = None;
    let mut sensors = BTreeMap::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("sampled_at=") {
            if sampled_at.is_some() {
                return Err(HostTelemetryError::SafetyViolation(
                    "thermal guard has duplicate sampled_at".into(),
                ));
            }
            sampled_at = Some(
                value
                    .parse::<Timestamp>()
                    .map_err(|error| HostTelemetryError::Time(error.to_string()))?
                    .as_millisecond(),
            );
        } else if let Some(value) = line.strip_prefix("armed=") {
            if armed.is_some() || !matches!(value, "0" | "1") {
                return Err(HostTelemetryError::SafetyViolation(
                    "thermal guard armed field is invalid".into(),
                ));
            }
            armed = Some(value == "1");
        } else if !line.is_empty() {
            let (key, sensor) = parse_guard_sensor_line(line)?;
            if sensors.insert(key, sensor).is_some() {
                return Err(HostTelemetryError::SafetyViolation(
                    "thermal guard has a duplicate sensor".into(),
                ));
            }
        }
    }
    if sensors.is_empty() {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard status has no sensors".into(),
        ));
    }
    Ok(ParsedGuardStatus {
        sampled_at_utc_ms: sampled_at.ok_or_else(|| {
            HostTelemetryError::SafetyViolation("thermal guard lacks sampled_at".into())
        })?,
        armed: armed.ok_or_else(|| {
            HostTelemetryError::SafetyViolation("thermal guard lacks armed state".into())
        })?,
        sensors,
    })
}

fn parse_guard_sensor_line(line: &str) -> Result<(String, GuardStatusSensor), HostTelemetryError> {
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() != 5 {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard sensor line has the wrong field count".into(),
        ));
    }
    let (key, input_millic) = parse_named_value(fields[0], "_millic")?;
    let critical_millic = parse_exact_value(fields[1], "critical_millic")?;
    let emergency_millic = parse_exact_value(fields[2], "emergency_millic")?;
    let critical_samples = parse_exact_value(fields[3], "critical_samples")?;
    let emergency_samples = parse_exact_value(fields[4], "emergency_samples")?;
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        || input_millic > 125_000
        || critical_millic == 0
        || critical_millic > 125_000
        || emergency_millic > 125_000
    {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard sensor values are invalid".into(),
        ));
    }
    Ok((
        key,
        GuardStatusSensor {
            input_millic,
            critical_millic,
            emergency_millic,
            critical_samples,
            emergency_samples,
        },
    ))
}

fn parse_named_value(field: &str, suffix: &str) -> Result<(String, u64), HostTelemetryError> {
    let (name, value) = field.rsplit_once('=').ok_or_else(|| {
        HostTelemetryError::SafetyViolation("thermal guard field lacks equals".into())
    })?;
    let name = name.strip_suffix(suffix).ok_or_else(|| {
        HostTelemetryError::SafetyViolation("thermal guard field suffix differs".into())
    })?;
    Ok((name.to_owned(), parse_decimal(value)?))
}

fn parse_exact_value(field: &str, expected: &str) -> Result<u64, HostTelemetryError> {
    let (name, value) = field.split_once('=').ok_or_else(|| {
        HostTelemetryError::SafetyViolation("thermal guard field lacks equals".into())
    })?;
    if name != expected {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "expected thermal guard field {expected}, got {name}"
        )));
    }
    parse_decimal(value)
}

fn verify_guard_service(policy: &HostTelemetryPolicy) -> Result<(u32, u64), HostTelemetryError> {
    let populated = read_key_value_map(&policy.paths.guard_service_cgroup.join("cgroup.events"))?;
    if populated.get("populated") != Some(&1) || populated.get("frozen") == Some(&1) {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard service cgroup is empty or frozen".into(),
        ));
    }
    let pids = read_trimmed(
        &policy.paths.guard_service_cgroup.join("cgroup.procs"),
        MAX_SMALL_FILE_BYTES,
    )?
    .lines()
    .map(parse_u32)
    .collect::<Result<BTreeSet<_>, _>>()?;
    if pids.is_empty() || pids.len() > 64 {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard service process count is invalid".into(),
        ));
    }
    let mut matches = Vec::new();
    for pid in pids.iter().copied() {
        let process_root = policy.paths.proc_root.join(pid.to_string());
        let Some(before) = read_live_process_stat(&process_root.join("stat"))? else {
            continue;
        };
        // cgroup.procs contains both the long-lived service root and every
        // short-lived child it forks.  A child may be observed in the narrow
        // fork/exec window where /proc/<pid>/exe still names the interpreter
        // but /proc/<pid>/cmdline is temporarily empty.  Classify descendants
        // from the stable stat identity before reading either mutable view.
        // The unique cgroup root remains subject to every exact identity
        // check below, so an empty or malformed root command line still fails
        // closed.
        if pids.contains(&before.parent_process_id) {
            continue;
        }
        let executable = match process_root.join("exe").canonicalize() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if executable != policy.paths.guard_interpreter.path {
            continue;
        }
        let cmdline = match read_bounded(&process_root.join("cmdline"), MAX_SMALL_FILE_BYTES) {
            Ok(value) => value,
            Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        };
        let Some(after_cmdline) = read_live_process_stat(&process_root.join("stat"))? else {
            continue;
        };
        if after_cmdline.start_ticks != before.start_ticks {
            continue;
        }
        let arguments = parse_nul_arguments(&cmdline)?;
        if arguments.get(1..) != Some(policy.guard_arguments.as_slice()) {
            continue;
        }
        match verify_process_uid(&process_root.join("status")) {
            Ok(()) => {}
            Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        }
        let expected_cgroup = policy
            .paths
            .guard_service_cgroup
            .strip_prefix(&policy.paths.cgroup_root)
            .map_err(|_| {
                HostTelemetryError::SafetyViolation(
                    "thermal guard service cgroup escaped its root".into(),
                )
            })?;
        let expected_cgroup = format!("0::/{}", expected_cgroup.display());
        let observed_cgroup = match read_trimmed(&process_root.join("cgroup"), MAX_SMALL_FILE_BYTES)
        {
            Ok(value) => value,
            Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        };
        if !observed_cgroup.lines().any(|line| line == expected_cgroup) {
            continue;
        }
        let Some(stat) = read_live_process_stat(&process_root.join("stat"))? else {
            continue;
        };
        if stat.start_ticks != before.start_ticks
            || stat.parent_process_id != before.parent_process_id
        {
            continue;
        }
        // Bash implements command/process substitutions with short-lived
        // interpreter children that retain the script's exact argv. The
        // systemd service authority is the unique matching cgroup root, not
        // every transient interpreter descendant.
        if pids.contains(&stat.parent_process_id) {
            continue;
        }
        matches.push((pid, stat.start_ticks));
    }
    if matches.len() != 1 {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "expected one exact armed thermal guard process, observed {}",
            matches.len()
        )));
    }
    Ok(matches[0])
}

fn read_live_process_stat(path: &Path) -> Result<Option<ParsedProcessStat>, HostTelemetryError> {
    let text = match read_trimmed(path, MAX_SMALL_FILE_BYTES) {
        Ok(value) => value,
        Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let stat = parse_process_stat(&text)?;
    if stat.state == 'Z' {
        return Ok(None);
    }
    Ok(Some(stat))
}

fn verify_process_uid(status_path: &Path) -> Result<(), HostTelemetryError> {
    let status = read_trimmed(status_path, MAX_SMALL_FILE_BYTES)?;
    let uid_line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or_else(|| HostTelemetryError::SafetyViolation("process status lacks Uid".into()))?;
    let real_uid = uid_line
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| HostTelemetryError::SafetyViolation("process Uid is malformed".into()))?;
    if parse_decimal(real_uid)? != u64::from(getuid().as_raw()) {
        return Err(HostTelemetryError::SafetyViolation(
            "thermal guard process belongs to another user".into(),
        ));
    }
    Ok(())
}

fn collect_cpu(proc_root: &Path) -> Result<CpuObservation, HostTelemetryError> {
    let stat = read_trimmed(&proc_root.join("stat"), MAX_SMALL_FILE_BYTES)?;
    let cpu_line = stat
        .lines()
        .next()
        .ok_or_else(|| HostTelemetryError::SafetyViolation("/proc/stat is empty".into()))?;
    let mut fields = cpu_line.split_ascii_whitespace();
    if fields.next() != Some("cpu") {
        return Err(HostTelemetryError::SafetyViolation(
            "/proc/stat lacks aggregate CPU counters".into(),
        ));
    }
    let values = fields
        .take(8)
        .map(parse_decimal)
        .collect::<Result<Vec<_>, _>>()?;
    if values.len() != 8 {
        return Err(HostTelemetryError::SafetyViolation(
            "/proc/stat aggregate CPU counters are incomplete".into(),
        ));
    }
    let load = read_trimmed(&proc_root.join("loadavg"), 4_096)?;
    let load_fields = load.split_ascii_whitespace().collect::<Vec<_>>();
    if load_fields.len() < 4 {
        return Err(HostTelemetryError::SafetyViolation(
            "/proc/loadavg is incomplete".into(),
        ));
    }
    let (runnable, total) = load_fields[3].split_once('/').ok_or_else(|| {
        HostTelemetryError::SafetyViolation("/proc/loadavg process counts are malformed".into())
    })?;
    Ok(CpuObservation {
        user_ticks: values[0],
        nice_ticks: values[1],
        system_ticks: values[2],
        idle_ticks: values[3],
        io_wait_ticks: values[4],
        irq_ticks: values[5],
        soft_irq_ticks: values[6],
        steal_ticks: values[7],
        load_1_milli: parse_decimal_milli(load_fields[0])?,
        load_5_milli: parse_decimal_milli(load_fields[1])?,
        load_15_milli: parse_decimal_milli(load_fields[2])?,
        runnable_processes: parse_decimal(runnable)?,
        total_processes: parse_decimal(total)?,
    })
}

fn collect_memory(proc_root: &Path) -> Result<MemoryObservation, HostTelemetryError> {
    let text = read_trimmed(&proc_root.join("meminfo"), MAX_SMALL_FILE_BYTES)?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let Some((key, remainder)) = line.split_once(':') else {
            return Err(HostTelemetryError::SafetyViolation(
                "/proc/meminfo line lacks a colon".into(),
            ));
        };
        if matches!(key, "MemTotal" | "MemAvailable" | "SwapTotal" | "SwapFree") {
            let fields = remainder.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() != 2 || fields[1] != "kB" {
                return Err(HostTelemetryError::SafetyViolation(format!(
                    "/proc/meminfo {key} has unexpected units"
                )));
            }
            let bytes = parse_decimal(fields[0])?.checked_mul(1024).ok_or_else(|| {
                HostTelemetryError::SafetyViolation("memory counter overflowed".into())
            })?;
            if values.insert(key, bytes).is_some() {
                return Err(HostTelemetryError::SafetyViolation(format!(
                    "/proc/meminfo duplicated {key}"
                )));
            }
        }
    }
    let required = |key| {
        values.get(key).copied().ok_or_else(|| {
            HostTelemetryError::SafetyViolation(format!("/proc/meminfo lacks {key}"))
        })
    };
    let total_bytes = required("MemTotal")?;
    let available_bytes = required("MemAvailable")?;
    let swap_total_bytes = required("SwapTotal")?;
    let swap_free_bytes = required("SwapFree")?;
    if available_bytes > total_bytes || swap_free_bytes > swap_total_bytes {
        return Err(HostTelemetryError::SafetyViolation(
            "memory counters are internally inconsistent".into(),
        ));
    }
    Ok(MemoryObservation {
        total_bytes,
        available_bytes,
        swap_total_bytes,
        swap_free_bytes,
        swap_used_bytes: swap_total_bytes - swap_free_bytes,
    })
}

fn collect_memory_pressure(path: &Path) -> Result<MemoryPressureObservation, HostTelemetryError> {
    parse_memory_pressure(&read_trimmed(path, MAX_SMALL_FILE_BYTES)?)
}

fn collect_optional_memory_pressure(
    path: &Path,
) -> Result<Option<MemoryPressureObservation>, HostTelemetryError> {
    match read_trimmed(path, MAX_SMALL_FILE_BYTES) {
        Ok(text) => parse_memory_pressure(&text).map(Some),
        Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn parse_memory_pressure(text: &str) -> Result<MemoryPressureObservation, HostTelemetryError> {
    let mut lines = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let kind = fields.next().ok_or_else(|| {
            HostTelemetryError::SafetyViolation("memory PSI contains an empty line".into())
        })?;
        if !matches!(kind, "some" | "full") {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "memory PSI contains unknown line kind {kind}"
            )));
        }
        let mut values = BTreeMap::new();
        for field in fields {
            let (key, value) = field.split_once('=').ok_or_else(|| {
                HostTelemetryError::SafetyViolation("memory PSI field is malformed".into())
            })?;
            if !matches!(key, "avg10" | "avg60" | "avg300" | "total")
                || values.insert(key, value).is_some()
            {
                return Err(HostTelemetryError::SafetyViolation(
                    "memory PSI field is unknown or duplicated".into(),
                ));
            }
        }
        if values.len() != 4 {
            return Err(HostTelemetryError::SafetyViolation(
                "memory PSI line lacks required fields".into(),
            ));
        }
        let value = PressureLineObservation {
            avg10_ppm: parse_pressure_percent_ppm(required_pressure_field(&values, "avg10")?)?,
            avg60_ppm: parse_pressure_percent_ppm(required_pressure_field(&values, "avg60")?)?,
            avg300_ppm: parse_pressure_percent_ppm(required_pressure_field(&values, "avg300")?)?,
            total_stall_micros: parse_decimal(required_pressure_field(&values, "total")?)?,
        };
        if lines.insert(kind, value).is_some() {
            return Err(HostTelemetryError::SafetyViolation(
                "memory PSI line is duplicated".into(),
            ));
        }
    }
    if lines.len() != 2 {
        return Err(HostTelemetryError::SafetyViolation(
            "memory PSI lacks some or full observation".into(),
        ));
    }
    Ok(MemoryPressureObservation {
        some: lines.remove("some").ok_or_else(|| {
            HostTelemetryError::SafetyViolation("memory PSI lacks some observation".into())
        })?,
        full: lines.remove("full").ok_or_else(|| {
            HostTelemetryError::SafetyViolation("memory PSI lacks full observation".into())
        })?,
    })
}

fn required_pressure_field<'a>(
    values: &'a BTreeMap<&str, &str>,
    key: &str,
) -> Result<&'a str, HostTelemetryError> {
    values
        .get(key)
        .copied()
        .ok_or_else(|| HostTelemetryError::SafetyViolation(format!("memory PSI lacks {key}")))
}

fn parse_pressure_percent_ppm(value: &str) -> Result<u64, HostTelemetryError> {
    let split = value.split_once('.');
    let (whole, fraction) = split.unwrap_or((value, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || split.is_some_and(|_| fraction.is_empty())
        || fraction.len() > 4
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || value.matches('.').count() > 1
    {
        return Err(HostTelemetryError::SafetyViolation(
            "memory PSI average is malformed".into(),
        ));
    }
    let whole = parse_decimal(whole)?;
    let fraction_value = if fraction.is_empty() {
        0
    } else {
        parse_decimal(fraction)?
            .checked_mul(10_u64.pow(u32::try_from(4 - fraction.len()).unwrap_or(0)))
            .ok_or_else(|| {
                HostTelemetryError::SafetyViolation("memory PSI average overflowed".into())
            })?
    };
    let ppm = whole
        .checked_mul(10_000)
        .and_then(|value| value.checked_add(fraction_value))
        .ok_or_else(|| {
            HostTelemetryError::SafetyViolation("memory PSI average overflowed".into())
        })?;
    if ppm > MAX_PRESSURE_PPM {
        return Err(HostTelemetryError::SafetyViolation(
            "memory PSI average exceeds 100 percent".into(),
        ));
    }
    Ok(ppm)
}

#[derive(Clone, Copy, Debug)]
struct ParsedProcessStat {
    state: char,
    parent_process_id: u32,
    process_group_id: u32,
    user_ticks: u64,
    system_ticks: u64,
    thread_count: u64,
    start_ticks: u64,
    resident_pages: u64,
}

enum ProcessIoRead {
    Observed(String),
    Disappeared,
    PermissionDenied,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ProcessIoPermissionReconciliation {
    Observed(String),
    Exited,
    StillUnavailable,
}

fn parse_process_stat(text: &str) -> Result<ParsedProcessStat, HostTelemetryError> {
    let close = text.rfind(')').ok_or_else(|| {
        HostTelemetryError::SafetyViolation("process stat lacks command terminator".into())
    })?;
    let remainder = text.get(close + 1..).ok_or_else(|| {
        HostTelemetryError::SafetyViolation("process stat command is malformed".into())
    })?;
    let fields = remainder.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() < 22 {
        return Err(HostTelemetryError::SafetyViolation(
            "process stat has too few fields".into(),
        ));
    }
    let resident_pages = fields[21].parse::<i64>().map_err(|_| {
        HostTelemetryError::SafetyViolation("process resident pages are malformed".into())
    })?;
    let state = fields[0]
        .chars()
        .next()
        .filter(|_| fields[0].len() == 1)
        .ok_or_else(|| HostTelemetryError::SafetyViolation("process state is malformed".into()))?;
    Ok(ParsedProcessStat {
        state,
        parent_process_id: parse_u32(fields[1])?,
        process_group_id: parse_u32(fields[2])?,
        user_ticks: parse_decimal(fields[11])?,
        system_ticks: parse_decimal(fields[12])?,
        thread_count: parse_decimal(fields[17])?,
        start_ticks: parse_decimal(fields[19])?,
        resident_pages: u64::try_from(resident_pages).map_err(|_| {
            HostTelemetryError::SafetyViolation("process resident pages are negative".into())
        })?,
    })
}

fn empty_process_group_observation(identity: ProcessIdentity) -> ProcessGroupObservation {
    ProcessGroupObservation {
        process_group_id: identity.process_group_id,
        root_start_ticks: identity.root_start_ticks,
        process_count: 0,
        user_ticks: 0,
        system_ticks: 0,
        resident_bytes: 0,
        swap_bytes: 0,
        read_bytes: 0,
        write_bytes: 0,
        io_unavailable_processes: 0,
        thread_count: 0,
        vanished_process_ids: Vec::new(),
        omitted_vanished_process_ids: 0,
    }
}

fn collect_process_group(
    proc_root: &Path,
    identity: ProcessIdentity,
) -> Result<ProcessGroupObservation, HostTelemetryError> {
    let root_stat_path = proc_root
        .join(identity.process_group_id.to_string())
        .join("stat");
    let root = parse_process_stat(&read_trimmed(&root_stat_path, MAX_SMALL_FILE_BYTES)?)?;
    if root.start_ticks != identity.root_start_ticks
        || root.process_group_id != identity.process_group_id
    {
        return Err(HostTelemetryError::SafetyViolation(
            "guarded process identity changed".into(),
        ));
    }
    let mut entries = fs::read_dir(proc_root)?.collect::<Result<Vec<_>, _>>()?;
    if entries.len() > MAX_PROCESSES {
        return Err(HostTelemetryError::SafetyViolation(
            "process count exceeds the bounded contract".into(),
        ));
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut observation = empty_process_group_observation(identity);
    let page_size = u64::try_from(rustix::param::page_size()).map_err(|_| {
        HostTelemetryError::SafetyViolation("host page size does not fit u64".into())
    })?;
    let mut remaining_io_permission_reconciliations = MAX_PROCESS_IO_PERMISSION_RECONCILIATIONS;
    for entry in entries {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        let process_root = proc_root.join(pid.to_string());
        let stat_text = match read_trimmed(&process_root.join("stat"), MAX_SMALL_FILE_BYTES) {
            Ok(value) => value,
            Err(HostTelemetryError::Io(error)) if process_disappeared(&error) => {
                record_vanished_process(&mut observation, pid)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let stat = parse_process_stat(&stat_text)?;
        if stat.process_group_id != identity.process_group_id {
            continue;
        }
        // Linux exposes a zombie's `/proc/<pid>/stat` until its parent reaps
        // it, but rejects `/proc/<pid>/io` with EACCES.  Treat the terminal
        // state as a retained exit observation, not as unavailable live
        // telemetry.  A non-zombie permission denial still fails closed below.
        if process_state_is_terminal(stat.state) {
            record_vanished_process(&mut observation, pid)?;
            continue;
        }
        accumulate_process_stat(&mut observation, stat, page_size)?;
        let Some(swap_bytes) = read_owned_process_swap_bytes(&process_root.join("status"), pid)?
        else {
            record_vanished_process(&mut observation, pid)?;
            continue;
        };
        observation.swap_bytes = checked_add(observation.swap_bytes, swap_bytes)?;
        let io_text = match read_process_io(&process_root.join("io"))? {
            ProcessIoRead::Observed(value) => value,
            ProcessIoRead::Disappeared => {
                record_vanished_process(&mut observation, pid)?;
                continue;
            }
            ProcessIoRead::PermissionDenied => {
                // The process can enter the zombie state after the first stat
                // read but before the I/O read.  Reconcile only that exact
                // transition.  PID reuse or a still-live unreadable process
                // remains a fail-closed telemetry gap.
                match reconcile_process_io_permission_denial(
                    &process_root,
                    stat,
                    identity,
                    pid,
                    &mut remaining_io_permission_reconciliations,
                )? {
                    ProcessIoPermissionReconciliation::Observed(value) => value,
                    ProcessIoPermissionReconciliation::Exited => {
                        record_vanished_process(&mut observation, pid)?;
                        continue;
                    }
                    ProcessIoPermissionReconciliation::StillUnavailable => {
                        observation.io_unavailable_processes =
                            checked_add(observation.io_unavailable_processes, 1)?;
                        continue;
                    }
                }
            }
        };
        let io_values = parse_colon_map(&io_text)?;
        observation.read_bytes = checked_add(
            observation.read_bytes,
            io_values.get("read_bytes").copied().unwrap_or(0),
        )?;
        observation.write_bytes = checked_add(
            observation.write_bytes,
            io_values.get("write_bytes").copied().unwrap_or(0),
        )?;
    }
    if observation.process_count == 0 {
        return Err(HostTelemetryError::SafetyViolation(
            "guarded process group is empty".into(),
        ));
    }
    Ok(observation)
}

fn accumulate_process_stat(
    observation: &mut ProcessGroupObservation,
    stat: ParsedProcessStat,
    page_size: u64,
) -> Result<(), HostTelemetryError> {
    observation.process_count = checked_add(observation.process_count, 1)?;
    observation.user_ticks = checked_add(observation.user_ticks, stat.user_ticks)?;
    observation.system_ticks = checked_add(observation.system_ticks, stat.system_ticks)?;
    observation.thread_count = checked_add(observation.thread_count, stat.thread_count)?;
    observation.resident_bytes = checked_add(
        observation.resident_bytes,
        stat.resident_pages
            .checked_mul(page_size)
            .ok_or_else(|| HostTelemetryError::SafetyViolation("process RSS overflowed".into()))?,
    )?;
    Ok(())
}

fn read_owned_process_swap_bytes(
    status_path: &Path,
    process_id: u32,
) -> Result<Option<u64>, HostTelemetryError> {
    let status = match read_trimmed(status_path, MAX_SMALL_FILE_BYTES) {
        Ok(value) => value,
        Err(HostTelemetryError::Io(error)) if process_disappeared(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    if !status_belongs_to_current_user(&status)? {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "guarded process {process_id} changed user identity"
        )));
    }
    Ok(Some(parse_status_kib(&status, "VmSwap")?.unwrap_or(0)))
}

fn reconcile_process_io_permission_denial(
    process_root: &Path,
    before: ParsedProcessStat,
    identity: ProcessIdentity,
    process_id: u32,
    remaining_reconciliations: &mut usize,
) -> Result<ProcessIoPermissionReconciliation, HostTelemetryError> {
    if *remaining_reconciliations == 0 {
        return Ok(ProcessIoPermissionReconciliation::StillUnavailable);
    }
    *remaining_reconciliations -= 1;

    for attempt in 0..PROCESS_IO_RECONCILIATION_ATTEMPTS {
        let after = match read_trimmed(&process_root.join("stat"), MAX_SMALL_FILE_BYTES) {
            Ok(value) => parse_process_stat(&value)?,
            Err(HostTelemetryError::Io(error)) if process_disappeared(&error) => {
                return Ok(ProcessIoPermissionReconciliation::Exited);
            }
            Err(error) => return Err(error),
        };
        if after.start_ticks != before.start_ticks
            || after.process_group_id != identity.process_group_id
        {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "guarded process {process_id} identity changed during I/O observation"
            )));
        }
        if process_state_is_terminal(after.state) {
            return Ok(ProcessIoPermissionReconciliation::Exited);
        }
        match read_process_io(&process_root.join("io"))? {
            ProcessIoRead::Observed(value) => {
                return Ok(ProcessIoPermissionReconciliation::Observed(value));
            }
            ProcessIoRead::Disappeared => {
                return Ok(ProcessIoPermissionReconciliation::Exited);
            }
            ProcessIoRead::PermissionDenied if attempt + 1 < PROCESS_IO_RECONCILIATION_ATTEMPTS => {
                thread::sleep(PROCESS_IO_RECONCILIATION_DELAY);
            }
            ProcessIoRead::PermissionDenied => {
                return Ok(ProcessIoPermissionReconciliation::StillUnavailable);
            }
        }
    }
    Ok(ProcessIoPermissionReconciliation::StillUnavailable)
}

fn process_state_is_terminal(state: char) -> bool {
    matches!(state, 'Z' | 'X' | 'x')
}

fn read_process_io(path: &Path) -> Result<ProcessIoRead, HostTelemetryError> {
    classify_process_io_read(read_trimmed(path, MAX_SMALL_FILE_BYTES))
}

fn classify_process_io_read(
    result: Result<String, HostTelemetryError>,
) -> Result<ProcessIoRead, HostTelemetryError> {
    match result {
        Ok(value) => Ok(ProcessIoRead::Observed(value)),
        Err(HostTelemetryError::Io(error)) if process_disappeared(&error) => {
            Ok(ProcessIoRead::Disappeared)
        }
        Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => {
            Ok(ProcessIoRead::PermissionDenied)
        }
        Err(error) => Err(error),
    }
}

fn record_vanished_process(
    observation: &mut ProcessGroupObservation,
    process_id: u32,
) -> Result<(), HostTelemetryError> {
    if observation.vanished_process_ids.contains(&process_id) {
        return Ok(());
    }
    if observation.vanished_process_ids.len() < MAX_RETAINED_VANISHED_PROCESS_IDS {
        observation.vanished_process_ids.push(process_id);
        observation.vanished_process_ids.sort_unstable();
    } else {
        observation.omitted_vanished_process_ids =
            checked_add(observation.omitted_vanished_process_ids, 1)?;
    }
    Ok(())
}

fn process_disappeared(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
}

fn status_belongs_to_current_user(text: &str) -> Result<bool, HostTelemetryError> {
    let uid_line = text
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or_else(|| HostTelemetryError::SafetyViolation("process status lacks Uid".into()))?;
    let values = uid_line.split_ascii_whitespace().collect::<Vec<_>>();
    if values.len() != 4 {
        return Err(HostTelemetryError::SafetyViolation(
            "process status Uid is malformed".into(),
        ));
    }
    let expected = u64::from(getuid().as_raw());
    for value in values {
        if parse_decimal(value)? != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

fn live_process_group_members(
    proc_root: &Path,
    process_group_id: u32,
) -> Result<Vec<u32>, HostTelemetryError> {
    let mut entries = fs::read_dir(proc_root)?.collect::<Result<Vec<_>, _>>()?;
    if entries.len() > MAX_PROCESSES {
        return Err(HostTelemetryError::SafetyViolation(
            "process count exceeds the bounded contract".into(),
        ));
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut members = Vec::new();
    for entry in entries {
        let Some(process_id) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        let stat = match read_trimmed(&entry.path().join("stat"), MAX_SMALL_FILE_BYTES) {
            Ok(text) => parse_process_stat(&text)?,
            Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) => return Err(error),
        };
        if stat.process_group_id == process_group_id && stat.state != 'Z' {
            members.push(process_id);
        }
    }
    Ok(members)
}

fn wait_for_process_group_cleanup(
    proc_root: &Path,
    process_group_id: u32,
) -> Result<Vec<u32>, HostTelemetryError> {
    let deadline = Instant::now() + PROCESS_GROUP_SETTLE_TIMEOUT;
    loop {
        let members = live_process_group_members(proc_root, process_group_id)?;
        if members.is_empty() || Instant::now() >= deadline {
            return Ok(members);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn collect_cgroup(
    policy: &HostTelemetryPolicy,
    identity: ProcessIdentity,
) -> Result<CgroupObservation, HostTelemetryError> {
    let cgroup_text = read_trimmed(
        &policy
            .paths
            .proc_root
            .join(identity.process_group_id.to_string())
            .join("cgroup"),
        MAX_SMALL_FILE_BYTES,
    )?;
    let relative = cgroup_text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| {
            HostTelemetryError::SafetyViolation("process lacks a cgroup-v2 identity".into())
        })?;
    let relative = Path::new(relative);
    if relative.components().any(|component| {
        !matches!(
            component,
            Component::RootDir | Component::Normal(_) | Component::CurDir
        )
    }) {
        return Err(HostTelemetryError::SafetyViolation(
            "process cgroup path contains an unsafe component".into(),
        ));
    }
    let path = policy
        .paths
        .cgroup_root
        .join(relative.strip_prefix("/").unwrap_or(relative));
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(&policy.paths.cgroup_root) || canonical != path {
        return Err(HostTelemetryError::SafetyViolation(
            "process cgroup escaped or aliased the configured root".into(),
        ));
    }
    let cpu_stat = read_key_value_map(&path.join("cpu.stat"))?;
    let memory_current_bytes = read_u64(&path.join("memory.current"))?;
    let memory_peak_bytes = read_optional_u64(&path.join("memory.peak"))?;
    let memory_swap_current_bytes = read_u64(&path.join("memory.swap.current"))?;
    let memory_pressure = collect_optional_memory_pressure(&path.join("memory.pressure"))?;
    let memory_events = read_key_value_map(&path.join("memory.events"))?;
    for key in ["low", "high", "max", "oom", "oom_kill"] {
        if !memory_events.contains_key(key) {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "cgroup memory.events lacks {key}"
            )));
        }
    }
    let pids_current = read_u64(&path.join("pids.current"))?;
    let io_totals = read_optional_io_stat(&path.join("io.stat"))?;
    Ok(CgroupObservation {
        path,
        cpu_stat,
        memory_current_bytes,
        memory_peak_bytes,
        memory_swap_current_bytes,
        memory_pressure,
        memory_events,
        pids_current,
        io_totals,
    })
}

fn read_optional_io_stat(path: &Path) -> Result<BTreeMap<String, u64>, HostTelemetryError> {
    let values = match read_trimmed(path, MAX_SMALL_FILE_BYTES) {
        Ok(text) => parse_io_stat(&text)?,
        Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            BTreeMap::new()
        }
        Err(error) => return Err(error),
    };
    Ok(values)
}

fn parse_io_stat(text: &str) -> Result<BTreeMap<String, u64>, HostTelemetryError> {
    let mut totals = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let device = fields.next().ok_or_else(|| {
            HostTelemetryError::SafetyViolation("cgroup io.stat line is empty".into())
        })?;
        if device.split_once(':').is_none() {
            return Err(HostTelemetryError::SafetyViolation(
                "cgroup io.stat device is malformed".into(),
            ));
        }
        for field in fields {
            let (key, value) = field.split_once('=').ok_or_else(|| {
                HostTelemetryError::SafetyViolation("cgroup io.stat field is malformed".into())
            })?;
            if key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            {
                return Err(HostTelemetryError::SafetyViolation(
                    "cgroup io.stat key is invalid".into(),
                ));
            }
            let value = parse_decimal(value)?;
            let current = totals.get(key).copied().unwrap_or(0_u64);
            totals.insert(key.to_owned(), checked_add(current, value)?);
        }
    }
    Ok(totals)
}

fn read_key_value_map(path: &Path) -> Result<BTreeMap<String, u64>, HostTelemetryError> {
    let text = read_trimmed(path, MAX_SMALL_FILE_BYTES)?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() != 2
            || fields[0].is_empty()
            || fields[0].len() > 128
            || !fields[0]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
        {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "key/value file {} is malformed",
                path.display()
            )));
        }
        if values
            .insert(fields[0].to_owned(), parse_decimal(fields[1])?)
            .is_some()
        {
            return Err(HostTelemetryError::SafetyViolation(format!(
                "key/value file {} has duplicate keys",
                path.display()
            )));
        }
    }
    Ok(values)
}

fn parse_colon_map(text: &str) -> Result<BTreeMap<String, u64>, HostTelemetryError> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once(':').ok_or_else(|| {
            HostTelemetryError::SafetyViolation("colon key/value line is malformed".into())
        })?;
        if values
            .insert(key.to_owned(), parse_decimal(value.trim())?)
            .is_some()
        {
            return Err(HostTelemetryError::SafetyViolation(
                "colon key/value input has duplicate keys".into(),
            ));
        }
    }
    Ok(values)
}

fn parse_status_kib(text: &str, key: &str) -> Result<Option<u64>, HostTelemetryError> {
    let prefix = format!("{key}:");
    let Some(line) = text.lines().find(|line| line.starts_with(&prefix)) else {
        return Ok(None);
    };
    let fields = line[prefix.len()..]
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    if fields.len() != 2 || fields[1] != "kB" {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "process status {key} has unexpected units"
        )));
    }
    Ok(Some(
        parse_decimal(fields[0])?.checked_mul(1024).ok_or_else(|| {
            HostTelemetryError::SafetyViolation("process status counter overflowed".into())
        })?,
    ))
}

fn filesystem_available_bytes(path: &Path) -> Result<u64, HostTelemetryError> {
    let file = File::open(path)?;
    let statistics = rustix::fs::fstatvfs(&file).map_err(io::Error::from)?;
    let fragment_size = if statistics.f_frsize == 0 {
        statistics.f_bsize
    } else {
        statistics.f_frsize
    };
    statistics
        .f_bavail
        .checked_mul(fragment_size)
        .ok_or_else(|| HostTelemetryError::SafetyViolation("filesystem capacity overflowed".into()))
}

fn current_utc_ms() -> Result<i64, HostTelemetryError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| HostTelemetryError::Time("system time precedes Unix epoch".into()))?;
    i64::try_from(duration.as_millis())
        .map_err(|_| HostTelemetryError::Time("system time exceeds i64 milliseconds".into()))
}

fn path_has_component(path: &Path, wanted: &str) -> bool {
    path.components()
        .any(|component| component.as_os_str() == OsStr::new(wanted))
}

fn parse_nul_arguments(bytes: &[u8]) -> Result<Vec<String>, HostTelemetryError> {
    if bytes.is_empty() || *bytes.last().unwrap_or(&1) != 0 {
        return Err(HostTelemetryError::SafetyViolation(
            "process cmdline is empty or unterminated".into(),
        ));
    }
    bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .map(|value| {
            std::str::from_utf8(value).map(str::to_owned).map_err(|_| {
                HostTelemetryError::SafetyViolation("process cmdline is not UTF-8".into())
            })
        })
        .collect()
}

fn parse_decimal(value: &str) -> Result<u64, HostTelemetryError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "decimal value {value:?} is malformed"
        )));
    }
    value.parse().map_err(|_| {
        HostTelemetryError::SafetyViolation(format!("decimal value {value:?} overflowed"))
    })
}

fn parse_u32(value: &str) -> Result<u32, HostTelemetryError> {
    u32::try_from(parse_decimal(value)?)
        .map_err(|_| HostTelemetryError::SafetyViolation(format!("u32 value {value:?} overflowed")))
}

fn parse_decimal_milli(value: &str) -> Result<u64, HostTelemetryError> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "decimal load value {value:?} is malformed"
        )));
    }
    let mut padded = fraction.to_owned();
    while padded.len() < 3 {
        padded.push('0');
    }
    parse_decimal(whole)?
        .checked_mul(1_000)
        .and_then(|base| {
            parse_decimal(&padded)
                .ok()
                .and_then(|part| base.checked_add(part))
        })
        .ok_or_else(|| {
            HostTelemetryError::SafetyViolation(format!("decimal load value {value:?} overflowed"))
        })
}

fn checked_add(left: u64, right: u64) -> Result<u64, HostTelemetryError> {
    left.checked_add(right)
        .ok_or_else(|| HostTelemetryError::SafetyViolation("counter overflowed".into()))
}

fn read_u64(path: &Path) -> Result<u64, HostTelemetryError> {
    let value = read_trimmed(path, 256)?;
    parse_decimal(&value).map_err(|error| match error {
        HostTelemetryError::SafetyViolation(reason) => {
            HostTelemetryError::SafetyViolation(format!(
                "{} contains an invalid unsigned integer: {reason}",
                path.display()
            ))
        }
        other => other,
    })
}

fn read_optional_u64(path: &Path) -> Result<Option<u64>, HostTelemetryError> {
    match read_u64(path) {
        Ok(value) => Ok(Some(value)),
        Err(HostTelemetryError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_trimmed(path: &Path, maximum_bytes: u64) -> Result<String, HostTelemetryError> {
    let bytes = read_bounded(path, maximum_bytes)?;
    let value = std::str::from_utf8(&bytes).map_err(|_| {
        HostTelemetryError::SafetyViolation(format!("{} is not UTF-8", path.display()))
    })?;
    Ok(value.trim().to_owned())
}

fn read_bounded(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, HostTelemetryError> {
    let mut file = File::open(path).map_err(|error| io_at("open", path, &error))?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_at("read", path, &error))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum_bytes {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "{} exceeds the bounded read limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn io_at(operation: &str, path: &Path, error: &io::Error) -> HostTelemetryError {
    // procfs may return ESRCH after an entry was opened but before it is read.
    // Normalize that one transient-exit errno to NotFound while preserving all
    // other error kinds, especially PermissionDenied.
    let kind = if error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) {
        io::ErrorKind::NotFound
    } else {
        error.kind()
    };
    HostTelemetryError::Io(io::Error::new(
        kind,
        format!("{operation} {}: {error}", path.display()),
    ))
}

fn validate_exact_directory(path: &Path) -> Result<(), HostTelemetryError> {
    if !path.is_absolute() || path.canonicalize()? != path || !path.is_dir() {
        return Err(HostTelemetryError::InvalidPolicy(
            "configured directory is not exact, canonical, and present",
        ));
    }
    Ok(())
}

fn validate_exact_regular_file(path: &Path) -> Result<(), HostTelemetryError> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !metadata.is_file()
        || metadata.file_type().is_symlink()
    {
        return Err(HostTelemetryError::InvalidPolicy(
            "configured file is not an exact canonical regular file",
        ));
    }
    Ok(())
}

fn validate_secure_owner_file(path: &Path, expected_mode: u32) -> Result<(), HostTelemetryError> {
    validate_exact_regular_file(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.uid() != getuid().as_raw() || metadata.mode() & 0o777 != expected_mode {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "{} has the wrong owner or permissions",
            path.display()
        )));
    }
    Ok(())
}

fn validate_pinned_file(file: &PinnedHostFile) -> Result<(), HostTelemetryError> {
    validate_exact_regular_file(&file.path)?;
    let observed = hash_file_stable(&file.path)?;
    if observed != file.sha256 {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "pinned file identity changed: {}",
            file.path.display()
        )));
    }
    Ok(())
}

fn hash_file_stable(path: &Path) -> Result<Sha256Digest, HostTelemetryError> {
    let before = fs::metadata(path)?;
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file_state(&before, &opened) {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "{} changed while opening",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let after = file.metadata()?;
    let path_after = fs::metadata(path)?;
    if !same_file_state(&before, &after) || !same_file_state(&before, &path_after) {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "{} changed while hashing",
            path.display()
        )));
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn same_file_state(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mode() == right.mode()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[derive(Clone, Debug)]
pub struct GuardedCommandRequest {
    pub policy: HostTelemetryPolicy,
    pub policy_sha256: Sha256Digest,
    pub evidence_directory: PathBuf,
    pub current_directory: PathBuf,
    pub program: PathBuf,
    pub arguments: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardedCommandOutcome {
    Completed,
    CommandFailed,
    SafetyStopped,
    TimedOut,
    Cancelled,
    EvidenceFailed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamEvidence {
    pub path: PathBuf,
    pub retained_bytes: u64,
    pub observed_bytes: u64,
    pub sha256: Sha256Digest,
    pub limit_exceeded: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedCommandReceipt {
    pub version: u32,
    pub policy_sha256: Sha256Digest,
    pub runner_program: PathBuf,
    pub runner_sha256: Sha256Digest,
    pub program: PathBuf,
    pub program_sha256: Sha256Digest,
    pub arguments_sha256: Sha256Digest,
    pub environment_sha256: Sha256Digest,
    pub current_directory: PathBuf,
    pub evidence_directory: PathBuf,
    pub process_id: u32,
    pub process_start_ticks: u64,
    pub started_utc_ms: i64,
    pub finished_utc_ms: i64,
    pub elapsed_ms: u64,
    pub outcome: GuardedCommandOutcome,
    pub stop_reason: String,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub process_group_kill_error: Option<String>,
    pub telemetry_path: PathBuf,
    pub telemetry_records: u64,
    pub telemetry_bytes: u64,
    pub telemetry_sha256: Sha256Digest,
    pub final_record_sha256: Sha256Digest,
    pub stdout: StreamEvidence,
    pub stderr: StreamEvidence,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartialFileEvidence {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedCommandFailureReceipt {
    pub version: u32,
    pub policy_sha256: Sha256Digest,
    pub runner_program: PathBuf,
    pub runner_sha256: Sha256Digest,
    pub program: PathBuf,
    pub program_sha256: Option<Sha256Digest>,
    pub arguments_sha256: Sha256Digest,
    pub environment_sha256: Sha256Digest,
    pub current_directory: PathBuf,
    pub evidence_directory: PathBuf,
    pub failed_phase: String,
    pub error: String,
    pub process_id: Option<u32>,
    pub process_start_ticks: Option<u64>,
    pub started_utc_ms: Option<i64>,
    pub finished_utc_ms: Option<i64>,
    pub elapsed_ms: Option<u64>,
    pub process_group_cleanup_verified: bool,
    pub live_process_group_members: Vec<u32>,
    pub cleanup_observation_error: Option<String>,
    pub telemetry: Option<PartialFileEvidence>,
    pub stdout: Option<PartialFileEvidence>,
    pub stderr: Option<PartialFileEvidence>,
    pub completed_receipt: Option<PartialFileEvidence>,
}

#[derive(Serialize)]
struct TelemetryRecord<'a> {
    version: u32,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    event: TelemetryEvent<'a>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TelemetryEvent<'a> {
    Sample {
        phase: &'a str,
        sample: &'a HostTelemetrySample,
    },
    Failure {
        observed_utc_ms: i64,
        phase: &'a str,
        reason: &'a str,
    },
    ObservationGap {
        observed_utc_ms: i64,
        phase: &'a str,
        reason: &'a str,
    },
}

struct TelemetryWriter {
    file: File,
    path: PathBuf,
    maximum_bytes: u64,
    bytes: u64,
    records: u64,
    previous: Option<Sha256Digest>,
}

impl TelemetryWriter {
    fn create(path: &Path, maximum_bytes: u64) -> Result<Self, HostTelemetryError> {
        Ok(Self {
            file: create_new_owner_file(path)?,
            path: path.to_owned(),
            maximum_bytes,
            bytes: 0,
            records: 0,
            previous: None,
        })
    }

    fn append(&mut self, event: TelemetryEvent<'_>) -> Result<(), HostTelemetryError> {
        let record = TelemetryRecord {
            version: 1,
            sequence: self.records,
            previous_record_sha256: self.previous,
            event,
        };
        let bytes = serde_json::to_vec(&record)?;
        let added = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .checked_add(1)
            .ok_or_else(|| HostTelemetryError::Evidence("telemetry length overflowed".into()))?;
        if self.bytes.saturating_add(added) > self.maximum_bytes {
            return Err(HostTelemetryError::Evidence(
                "telemetry evidence budget is exhausted".into(),
            ));
        }
        self.file.write_all(&bytes)?;
        self.file.write_all(b"\n")?;
        self.file.sync_data()?;
        self.bytes += added;
        self.records += 1;
        self.previous = Some(Sha256Digest::hash(&bytes));
        Ok(())
    }

    fn finish(mut self) -> Result<TelemetryEvidence, HostTelemetryError> {
        self.file.flush()?;
        self.file.sync_all()?;
        let final_record_sha256 = self
            .previous
            .ok_or_else(|| HostTelemetryError::Evidence("telemetry contains no records".into()))?;
        drop(self.file);
        Ok(TelemetryEvidence {
            path: self.path.clone(),
            records: self.records,
            bytes: self.bytes,
            sha256: hash_file_stable(&self.path)?,
            final_record_sha256,
        })
    }
}

struct TelemetryEvidence {
    path: PathBuf,
    records: u64,
    bytes: u64,
    sha256: Sha256Digest,
    final_record_sha256: Sha256Digest,
}

#[derive(Clone, Copy)]
struct CaptureResult {
    observed_bytes: u64,
    retained_bytes: u64,
    limit_exceeded: bool,
}

struct CaptureHandle {
    path: PathBuf,
    thread: Option<JoinHandle<Result<CaptureResult, HostTelemetryError>>>,
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct CaptureFiles {
    stdout_file: File,
    stderr_file: File,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

struct SpawnedCommand {
    owned_child: OwnedChild,
    process_id: u32,
    identity: ProcessIdentity,
    stdout_handle: CaptureHandle,
    stderr_handle: CaptureHandle,
}

struct MonitorInputs<'a> {
    identity: ProcessIdentity,
    initial: &'a HostTelemetrySample,
    sampler: &'a HostSampler<'a>,
    termination: &'a crate::termination::TerminationFlag,
    capture_failure: &'a Mutex<Option<String>>,
    policy: &'a HostTelemetryPolicy,
    started: Instant,
    started_utc_ms: i64,
}

struct MonitorResult {
    outcome: GuardedCommandOutcome,
    stop_reason: String,
    status: Option<ExitStatus>,
}

struct LaunchObservation {
    sample: HostTelemetrySample,
    phase: &'static str,
    status: Option<ExitStatus>,
}

struct ReceiptParts {
    request: GuardedCommandRequest,
    runner_identity: RunnerIdentity,
    process_id: u32,
    process_start_ticks: u64,
    started_utc_ms: i64,
    finished_utc_ms: i64,
    elapsed_ms: u64,
    monitor: MonitorResult,
    cleanup: ProcessCleanup,
    telemetry: TelemetryEvidence,
    stdout: StreamEvidence,
    stderr: StreamEvidence,
    program_sha256: Sha256Digest,
    arguments_sha256: Sha256Digest,
    environment_sha256: Sha256Digest,
}

struct CommandFinalization {
    telemetry: TelemetryWriter,
    spawned: SpawnedCommand,
    capture_failure: Arc<Mutex<Option<String>>>,
    monitor: MonitorResult,
    runner_identity: RunnerIdentity,
    program_sha256: Sha256Digest,
    arguments_sha256: Sha256Digest,
    environment_sha256: Sha256Digest,
    started_utc_ms: i64,
    started: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunnerIdentity {
    program: PathBuf,
    sha256: Sha256Digest,
}

struct GuardedRunContext {
    phase: &'static str,
    evidence_created: bool,
    runner_identity: Option<RunnerIdentity>,
    program_sha256: Option<Sha256Digest>,
    started_utc_ms: Option<i64>,
    started: Option<Instant>,
    process_id: Option<u32>,
    process_identity: Option<ProcessIdentity>,
}

impl GuardedRunContext {
    fn new() -> Self {
        Self {
            phase: "request_validation",
            evidence_created: false,
            runner_identity: None,
            program_sha256: None,
            started_utc_ms: None,
            started: None,
            process_id: None,
            process_identity: None,
        }
    }
}

fn assemble_receipt(parts: ReceiptParts) -> GuardedCommandReceipt {
    let passed = parts.monitor.outcome == GuardedCommandOutcome::Completed
        && parts.cleanup.status.is_some_and(|value| value.success())
        && parts.cleanup.process_group_kill_error.is_none()
        && !parts.stdout.limit_exceeded
        && !parts.stderr.limit_exceeded;
    GuardedCommandReceipt {
        version: RECEIPT_VERSION,
        policy_sha256: parts.request.policy_sha256,
        runner_program: parts.runner_identity.program,
        runner_sha256: parts.runner_identity.sha256,
        program: parts.request.program,
        program_sha256: parts.program_sha256,
        arguments_sha256: parts.arguments_sha256,
        environment_sha256: parts.environment_sha256,
        current_directory: parts.request.current_directory,
        evidence_directory: parts.request.evidence_directory,
        process_id: parts.process_id,
        process_start_ticks: parts.process_start_ticks,
        started_utc_ms: parts.started_utc_ms,
        finished_utc_ms: parts.finished_utc_ms,
        elapsed_ms: parts.elapsed_ms,
        outcome: parts.monitor.outcome,
        stop_reason: parts.monitor.stop_reason,
        exit_code: parts.cleanup.status.and_then(|value| value.code()),
        exit_signal: parts.cleanup.status.and_then(|value| value.signal()),
        forced_kill: parts.cleanup.forced_kill,
        process_group_kill_error: parts.cleanup.process_group_kill_error,
        telemetry_path: parts.telemetry.path,
        telemetry_records: parts.telemetry.records,
        telemetry_bytes: parts.telemetry.bytes,
        telemetry_sha256: parts.telemetry.sha256,
        final_record_sha256: parts.telemetry.final_record_sha256,
        stdout: parts.stdout,
        stderr: parts.stderr,
        passed,
    }
}

fn spawn_guarded_command(
    request: &GuardedCommandRequest,
    captures: CaptureFiles,
    capture_failure: &Arc<Mutex<Option<String>>>,
) -> Result<SpawnedCommand, HostTelemetryError> {
    let mut command = Command::new(&request.program);
    command
        .args(&request.arguments)
        .env_clear()
        .envs(&request.policy.child_environment)
        .current_dir(&request.current_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut owned_child = OwnedChild::new(command.spawn()?);
    let process_id = owned_child.child.id();
    let identity = read_process_identity(&request.policy.paths.proc_root, process_id)?;
    let stdout =
        owned_child.child.stdout.take().ok_or_else(|| {
            HostTelemetryError::Evidence("guarded child stdout was not piped".into())
        })?;
    let stderr =
        owned_child.child.stderr.take().ok_or_else(|| {
            HostTelemetryError::Evidence("guarded child stderr was not piped".into())
        })?;
    let stdout_handle = spawn_capture(
        "guarded-stdout",
        stdout,
        captures.stdout_file,
        captures.stdout_path,
        request.policy.maximum_stdout_bytes,
        Arc::clone(capture_failure),
    )?;
    let stderr_handle = match spawn_capture(
        "guarded-stderr",
        stderr,
        captures.stderr_file,
        captures.stderr_path,
        request.policy.maximum_stderr_bytes,
        Arc::clone(capture_failure),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            owned_child.cleanup();
            drop(stdout_handle);
            return Err(error);
        }
    };
    Ok(SpawnedCommand {
        owned_child,
        process_id,
        identity,
        stdout_handle,
        stderr_handle,
    })
}

fn monitor_command(
    child: &mut Child,
    telemetry: &mut TelemetryWriter,
    inputs: &MonitorInputs<'_>,
) -> Result<MonitorResult, HostTelemetryError> {
    let mut result = MonitorResult {
        outcome: if inputs.initial.safe() {
            GuardedCommandOutcome::Completed
        } else {
            GuardedCommandOutcome::SafetyStopped
        },
        stop_reason: inputs.initial.violations.join("; "),
        status: None,
    };
    let sample_interval = Duration::from_millis(inputs.policy.sample_interval_ms);
    let timeout = Duration::from_millis(inputs.policy.maximum_duration_ms);
    let mut next_sample = Instant::now() + sample_interval;
    let mut previous_sample = inputs.initial.clone();
    while inputs.initial.safe() {
        if let Some(reason) = capture_failure_reason(inputs.capture_failure)? {
            result.outcome = GuardedCommandOutcome::EvidenceFailed;
            result.stop_reason = reason;
            break;
        }
        if inputs.termination.received() {
            result.outcome = GuardedCommandOutcome::Cancelled;
            result.stop_reason = "operator cancellation signal received".into();
            break;
        }
        if inputs.started.elapsed() >= timeout {
            result.outcome = GuardedCommandOutcome::TimedOut;
            result.stop_reason = "maximum guarded duration elapsed".into();
            break;
        }
        match child.try_wait() {
            Ok(Some(observed)) => {
                result = monitor_result_for_exit(observed);
                break;
            }
            Ok(None) => {}
            Err(error) => {
                result.outcome = GuardedCommandOutcome::EvidenceFailed;
                result.stop_reason = format!("child observation failed: {error}");
                break;
            }
        }
        if Instant::now() >= next_sample {
            if !append_running_sample(child, telemetry, inputs, &mut previous_sample, &mut result)?
            {
                break;
            }
            next_sample = Instant::now() + sample_interval;
        }
        thread::sleep(RUNNER_POLL_INTERVAL);
    }
    Ok(result)
}

fn monitor_result_for_exit(status: ExitStatus) -> MonitorResult {
    MonitorResult {
        outcome: if status.success() {
            GuardedCommandOutcome::Completed
        } else {
            GuardedCommandOutcome::CommandFailed
        },
        stop_reason: if status.success() {
            "command exited successfully".into()
        } else {
            "command exited unsuccessfully".into()
        },
        status: Some(status),
    }
}

fn append_running_sample(
    child: &mut Child,
    telemetry: &mut TelemetryWriter,
    inputs: &MonitorInputs<'_>,
    previous: &mut HostTelemetrySample,
    result: &mut MonitorResult,
) -> Result<bool, HostTelemetryError> {
    match inputs.sampler.sample(Some(inputs.identity), Some(previous)) {
        Ok(sample) => {
            let safe = sample.safe();
            let stop_reason = sample.violations.join("; ");
            if !safe
                && only_process_io_observation_is_unavailable(&sample)
                && reconcile_running_exit_race(
                    child,
                    telemetry,
                    inputs,
                    previous,
                    result,
                    &format!("process I/O telemetry raced with exact command exit: {stop_reason}"),
                )?
            {
                return Ok(false);
            }
            telemetry.append(TelemetryEvent::Sample {
                phase: "running",
                sample: &sample,
            })?;
            if safe {
                *previous = sample;
                Ok(true)
            } else {
                result.outcome = GuardedCommandOutcome::SafetyStopped;
                result.stop_reason = stop_reason;
                Ok(false)
            }
        }
        Err(error) => {
            if reconcile_running_exit_race(
                child,
                telemetry,
                inputs,
                previous,
                result,
                &format!("process telemetry raced with exact command exit: {error}"),
            )? {
                return Ok(false);
            }
            result.outcome = GuardedCommandOutcome::SafetyStopped;
            result.stop_reason = error.to_string();
            telemetry.append(TelemetryEvent::Failure {
                observed_utc_ms: current_utc_ms().unwrap_or(inputs.started_utc_ms),
                phase: "running",
                reason: &result.stop_reason,
            })?;
            Ok(false)
        }
    }
}

fn reconcile_running_exit_race(
    child: &mut Child,
    telemetry: &mut TelemetryWriter,
    inputs: &MonitorInputs<'_>,
    previous: &HostTelemetrySample,
    result: &mut MonitorResult,
    reason: &str,
) -> Result<bool, HostTelemetryError> {
    let Some(status) = child.try_wait()? else {
        return Ok(false);
    };
    let members = live_process_group_members(
        &inputs.policy.paths.proc_root,
        inputs.identity.process_group_id,
    )?;
    if !members.is_empty() {
        return Ok(false);
    }
    telemetry.append(TelemetryEvent::ObservationGap {
        observed_utc_ms: current_utc_ms().unwrap_or(inputs.started_utc_ms),
        phase: "running_exit_race",
        reason,
    })?;
    let mut host_only_previous = previous.clone();
    host_only_previous.process_group = None;
    host_only_previous.cgroup = None;
    match inputs.sampler.sample(None, Some(&host_only_previous)) {
        Ok(host_only) => {
            let host_safe = host_only.safe();
            let host_stop_reason = host_only.violations.join("; ");
            telemetry.append(TelemetryEvent::Sample {
                phase: "running_after_exit",
                sample: &host_only,
            })?;
            if host_safe {
                *result = monitor_result_for_exit(status);
            } else {
                result.outcome = GuardedCommandOutcome::SafetyStopped;
                result.stop_reason = host_stop_reason;
                result.status = Some(status);
            }
        }
        Err(error) => {
            result.outcome = GuardedCommandOutcome::SafetyStopped;
            result.stop_reason = error.to_string();
            result.status = Some(status);
            telemetry.append(TelemetryEvent::Failure {
                observed_utc_ms: current_utc_ms().unwrap_or(inputs.started_utc_ms),
                phase: "running_after_exit",
                reason: &result.stop_reason,
            })?;
        }
    }
    Ok(true)
}

fn only_process_io_observation_is_unavailable(sample: &HostTelemetrySample) -> bool {
    only_process_io_unavailable_violation(sample.process_group.as_ref(), &sample.violations)
}

fn only_process_io_unavailable_violation(
    process_group: Option<&ProcessGroupObservation>,
    violations: &[String],
) -> bool {
    let Some(process_group) = process_group else {
        return false;
    };
    process_group.io_unavailable_processes > 0
        && violations.len() == 1
        && violations[0]
            == format!(
                "owned process I/O counters unavailable for {} process(es)",
                process_group.io_unavailable_processes
            )
}

fn append_final_sample(
    sampler: &HostSampler<'_>,
    telemetry: &mut TelemetryWriter,
    started_utc_ms: i64,
    result: &mut MonitorResult,
) -> Result<(), HostTelemetryError> {
    match sampler.sample(None, None) {
        Ok(sample) => {
            telemetry.append(TelemetryEvent::Sample {
                phase: "final",
                sample: &sample,
            })?;
            if !sample.safe() {
                result.outcome = GuardedCommandOutcome::SafetyStopped;
                result.stop_reason = sample.violations.join("; ");
            }
        }
        Err(error) => {
            result.outcome = GuardedCommandOutcome::SafetyStopped;
            result.stop_reason = error.to_string();
            telemetry.append(TelemetryEvent::Failure {
                observed_utc_ms: current_utc_ms().unwrap_or(started_utc_ms),
                phase: "final",
                reason: &result.stop_reason,
            })?;
        }
    }
    Ok(())
}

fn prepare_guarded_evidence(
    request: &GuardedCommandRequest,
    context: &mut GuardedRunContext,
) -> Result<(TelemetryWriter, CaptureFiles), HostTelemetryError> {
    validate_request(request)?;
    let preflight = HostSampler::new(&request.policy).sample(None, None)?;
    if !preflight.safe() {
        return Err(HostTelemetryError::SafetyViolation(
            preflight.violations.join("; "),
        ));
    }
    create_evidence_directory(&request.evidence_directory)?;
    context.evidence_created = true;
    let stdout_path = request.evidence_directory.join(STDOUT_FILE);
    let stderr_path = request.evidence_directory.join(STDERR_FILE);
    let telemetry = TelemetryWriter::create(
        &request.evidence_directory.join(TELEMETRY_FILE),
        request.policy.maximum_telemetry_bytes,
    )?;
    let stdout_file = create_new_owner_file(&stdout_path)?;
    let stderr_file = create_new_owner_file(&stderr_path)?;
    Ok((
        telemetry,
        CaptureFiles {
            stdout_file,
            stderr_file,
            stdout_path,
            stderr_path,
        },
    ))
}

fn collect_runner_identity(proc_root: &Path) -> Result<RunnerIdentity, HostTelemetryError> {
    let proc_executable = proc_root.join("self/exe");
    let program = fs::read_link(&proc_executable)
        .map_err(|error| io_at("read runner executable link", &proc_executable, &error))?;
    if !program.is_absolute()
        || program.canonicalize()? != program
        || !fs::metadata(&program)?.is_file()
    {
        return Err(HostTelemetryError::SafetyViolation(
            "running executable path is not exact, canonical, and regular".into(),
        ));
    }
    let sha256 = hash_file_stable(&proc_executable)?;
    if hash_file_stable(&program)? != sha256 {
        return Err(HostTelemetryError::SafetyViolation(
            "running executable inode differs from its recorded path".into(),
        ));
    }
    Ok(RunnerIdentity { program, sha256 })
}

fn verify_runner_after_run(
    proc_root: &Path,
    expected: &RunnerIdentity,
    result: &mut MonitorResult,
) {
    match collect_runner_identity(proc_root) {
        Ok(observed) if observed == *expected => {}
        Ok(_) => {
            result.outcome = GuardedCommandOutcome::EvidenceFailed;
            result.stop_reason = "guarded runner identity changed during execution".into();
        }
        Err(error) => {
            result.outcome = GuardedCommandOutcome::EvidenceFailed;
            result.stop_reason = format!("guarded runner re-verification failed: {error}");
        }
    }
}

fn verify_program_after_run(program: &Path, expected: Sha256Digest, result: &mut MonitorResult) {
    match hash_file_stable(program) {
        Ok(observed) if observed == expected => {}
        Ok(_) => {
            result.outcome = GuardedCommandOutcome::EvidenceFailed;
            result.stop_reason = "guarded program identity changed during execution".into();
        }
        Err(error) => {
            result.outcome = GuardedCommandOutcome::EvidenceFailed;
            result.stop_reason = format!("guarded program re-verification failed: {error}");
        }
    }
}

/// Run one exact command under continuous fail-closed telemetry.
pub fn run_guarded_command(
    request: &GuardedCommandRequest,
) -> Result<GuardedCommandReceipt, HostTelemetryError> {
    let mut context = GuardedRunContext::new();
    match run_guarded_command_inner(request, &mut context) {
        Ok(receipt) => {
            context.phase = "receipt_verification";
            match verify_guarded_command_evidence(&request.evidence_directory) {
                Ok(verified) if verified == receipt => Ok(receipt),
                Ok(_) => fail_guarded_run(
                    request,
                    &context,
                    HostTelemetryError::Evidence(
                        "post-run evidence verification returned a different receipt".into(),
                    ),
                ),
                Err(error) => fail_guarded_run(request, &context, error),
            }
        }
        Err(error) => fail_guarded_run(request, &context, error),
    }
}

fn run_guarded_command_inner(
    request: &GuardedCommandRequest,
    context: &mut GuardedRunContext,
) -> Result<GuardedCommandReceipt, HostTelemetryError> {
    let sampler = HostSampler::new(&request.policy);
    context.phase = "runner_identity";
    let runner_identity = collect_runner_identity(&request.policy.paths.proc_root)?;
    context.runner_identity = Some(runner_identity.clone());
    context.phase = "evidence_preparation";
    let (mut telemetry, captures) = prepare_guarded_evidence(request, context)?;
    context.phase = "termination_handler_installation";
    let termination = crate::termination::TerminationFlag::install()?;
    context.phase = "program_identity";
    let program_sha256 = hash_file_stable(&request.program)?;
    context.program_sha256 = Some(program_sha256);
    let arguments_sha256 = Sha256Digest::hash(&serde_json::to_vec(&request.arguments)?);
    let environment_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&request.policy.child_environment)?);
    context.phase = "start_clock";
    let started_utc_ms = current_utc_ms()?;
    let started = Instant::now();
    context.started_utc_ms = Some(started_utc_ms);
    context.started = Some(started);
    let capture_failure = Arc::new(Mutex::new(None));
    context.phase = "command_launch";
    let mut spawned = spawn_guarded_command(request, captures, &capture_failure)?;
    context.process_id = Some(spawned.process_id);
    context.process_identity = Some(spawned.identity);
    context.phase = "launch_sample";
    let launch = collect_launch_observation(
        &mut spawned.owned_child.child,
        &sampler,
        &mut telemetry,
        spawned.identity,
        started_utc_ms,
    )?;
    context.phase = "launch_sample_recording";
    telemetry.append(TelemetryEvent::Sample {
        phase: launch.phase,
        sample: &launch.sample,
    })?;
    context.phase = "command_monitoring";
    let monitor = monitor_launched_command(
        &mut spawned.owned_child.child,
        &mut telemetry,
        &launch,
        &MonitorInputs {
            identity: spawned.identity,
            initial: &launch.sample,
            sampler: &sampler,
            termination: &termination,
            capture_failure: &capture_failure,
            policy: &request.policy,
            started,
            started_utc_ms,
        },
    )?;
    finalize_guarded_command(
        request,
        context,
        CommandFinalization {
            telemetry,
            spawned,
            capture_failure,
            monitor,
            runner_identity,
            program_sha256,
            arguments_sha256,
            environment_sha256,
            started_utc_ms,
            started,
        },
    )
}

fn finalize_guarded_command(
    request: &GuardedCommandRequest,
    context: &mut GuardedRunContext,
    parts: CommandFinalization,
) -> Result<GuardedCommandReceipt, HostTelemetryError> {
    let CommandFinalization {
        mut telemetry,
        mut spawned,
        capture_failure,
        mut monitor,
        runner_identity,
        program_sha256,
        arguments_sha256,
        environment_sha256,
        started_utc_ms,
        started,
    } = parts;
    let sampler = HostSampler::new(&request.policy);
    context.phase = "process_cleanup";
    let cleanup = finish_process(
        &mut spawned.owned_child.child,
        spawned.owned_child.process_group,
        monitor.status,
        monitor.outcome,
        Duration::from_millis(request.policy.terminate_grace_ms),
    )?;
    spawned.owned_child.reaped = true;
    if let Some(error) = cleanup.process_group_kill_error.as_ref() {
        monitor.outcome = GuardedCommandOutcome::EvidenceFailed;
        monitor.stop_reason = format!("process-group cleanup failed: {error}");
    }
    context.phase = "stdout_capture_finalization";
    let stdout = finish_capture(spawned.stdout_handle)?;
    context.phase = "stderr_capture_finalization";
    let stderr = finish_capture(spawned.stderr_handle)?;
    context.phase = "capture_status";
    if let Some(reason) = capture_failure_reason(&capture_failure)? {
        monitor.outcome = GuardedCommandOutcome::EvidenceFailed;
        monitor.stop_reason = reason;
    }
    context.phase = "program_reverification";
    verify_program_after_run(&request.program, program_sha256, &mut monitor);
    context.phase = "runner_reverification";
    verify_runner_after_run(
        &request.policy.paths.proc_root,
        &runner_identity,
        &mut monitor,
    );
    context.phase = "final_sample";
    append_final_sample(&sampler, &mut telemetry, started_utc_ms, &mut monitor)?;
    context.phase = "telemetry_finalization";
    let telemetry = telemetry.finish()?;
    context.phase = "finish_clock";
    let finished_utc_ms = current_utc_ms()?;
    context.phase = "stream_evidence_finalization";
    let stdout = stream_evidence(stdout, &request.evidence_directory.join(STDOUT_FILE))?;
    let stderr = stream_evidence(stderr, &request.evidence_directory.join(STDERR_FILE))?;
    let receipt_path = request.evidence_directory.join(RECEIPT_FILE);
    let receipt = assemble_receipt(ReceiptParts {
        request: request.clone(),
        runner_identity,
        process_id: spawned.process_id,
        process_start_ticks: spawned.identity.root_start_ticks,
        started_utc_ms,
        finished_utc_ms,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        monitor,
        cleanup,
        telemetry,
        stdout,
        stderr,
        program_sha256,
        arguments_sha256,
        environment_sha256,
    });
    context.phase = "receipt_write";
    write_receipt(&receipt_path, &receipt)?;
    Ok(receipt)
}

fn monitor_launched_command(
    child: &mut Child,
    telemetry: &mut TelemetryWriter,
    launch: &LaunchObservation,
    inputs: &MonitorInputs<'_>,
) -> Result<MonitorResult, HostTelemetryError> {
    if !launch.sample.safe() {
        return Ok(MonitorResult {
            outcome: GuardedCommandOutcome::SafetyStopped,
            stop_reason: launch.sample.violations.join("; "),
            status: launch.status,
        });
    }
    if let Some(status) = launch.status {
        return Ok(monitor_result_for_exit(status));
    }
    monitor_command(child, telemetry, inputs)
}

fn collect_launch_observation(
    child: &mut Child,
    sampler: &HostSampler<'_>,
    telemetry: &mut TelemetryWriter,
    identity: ProcessIdentity,
    started_utc_ms: i64,
) -> Result<LaunchObservation, HostTelemetryError> {
    if let Some(status) = child.try_wait()? {
        return collect_host_only_launch_observation(
            sampler,
            telemetry,
            identity,
            started_utc_ms,
            status,
            "command exited before the first process telemetry sample",
        );
    }
    match sampler.sample(Some(identity), None) {
        Ok(sample) => Ok(LaunchObservation {
            sample,
            phase: "launch",
            status: child.try_wait()?,
        }),
        Err(error) => {
            let Some(status) = child.try_wait()? else {
                let reason = error.to_string();
                let _ = telemetry.append(TelemetryEvent::Failure {
                    observed_utc_ms: current_utc_ms().unwrap_or(started_utc_ms),
                    phase: "launch",
                    reason: &reason,
                });
                return Err(error);
            };
            collect_host_only_launch_observation(
                sampler,
                telemetry,
                identity,
                started_utc_ms,
                status,
                &format!("process telemetry raced with exact command exit: {error}"),
            )
        }
    }
}

fn collect_host_only_launch_observation(
    sampler: &HostSampler<'_>,
    telemetry: &mut TelemetryWriter,
    identity: ProcessIdentity,
    started_utc_ms: i64,
    status: ExitStatus,
    reason: &str,
) -> Result<LaunchObservation, HostTelemetryError> {
    let members =
        live_process_group_members(&sampler.policy.paths.proc_root, identity.process_group_id)?;
    if !members.is_empty() {
        return Err(HostTelemetryError::SafetyViolation(format!(
            "command root exited before process telemetry while live process-group members remained: {members:?}"
        )));
    }
    telemetry.append(TelemetryEvent::ObservationGap {
        observed_utc_ms: current_utc_ms().unwrap_or(started_utc_ms),
        phase: "launch",
        reason,
    })?;
    Ok(LaunchObservation {
        sample: sampler.sample(None, None)?,
        phase: "launch_after_exit",
        status: Some(status),
    })
}

struct ProcessCleanup {
    status: Option<ExitStatus>,
    forced_kill: bool,
    process_group_kill_error: Option<String>,
}

struct OwnedChild {
    child: Child,
    process_group: Pid,
    reaped: bool,
}

impl OwnedChild {
    fn new(child: Child) -> Self {
        let process_group = Pid::from_child(&child);
        Self {
            child,
            process_group,
            reaped: false,
        }
    }

    fn cleanup(&mut self) {
        if self.reaped {
            return;
        }
        kill_and_reap(&mut self.child, self.process_group);
        self.reaped = true;
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn validate_request(request: &GuardedCommandRequest) -> Result<(), HostTelemetryError> {
    request.policy.validate()?;
    validate_exact_regular_file(&request.program)?;
    validate_exact_directory(&request.current_directory)?;
    if request.arguments.len() > 1_024
        || request.arguments.iter().map(String::len).sum::<usize>() > 1024 * 1024
        || request
            .arguments
            .iter()
            .any(|argument| argument.as_bytes().contains(&0))
    {
        return Err(HostTelemetryError::InvalidRequest(
            "command arguments exceed the bounded contract",
        ));
    }
    let parent = request
        .evidence_directory
        .parent()
        .ok_or(HostTelemetryError::InvalidRequest(
            "evidence directory has no parent",
        ))?;
    if !request.evidence_directory.is_absolute()
        || request.evidence_directory.exists()
        || parent.canonicalize()? != parent
        || !parent.is_dir()
        || !request
            .evidence_directory
            .starts_with(&request.policy.paths.evidence_filesystem)
    {
        return Err(HostTelemetryError::InvalidRequest(
            "evidence directory must be new, absolute, and below the admitted filesystem",
        ));
    }
    if fs::metadata(parent)?.dev() != fs::metadata(&request.policy.paths.evidence_filesystem)?.dev()
    {
        return Err(HostTelemetryError::InvalidRequest(
            "evidence directory is on a different filesystem than the admitted capacity probe",
        ));
    }
    Ok(())
}

fn create_evidence_directory(path: &Path) -> Result<(), HostTelemetryError> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    validate_secure_owner_directory(path, 0o700)
}

fn validate_secure_owner_directory(
    path: &Path,
    expected_mode: u32,
) -> Result<(), HostTelemetryError> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != getuid().as_raw()
        || metadata.mode() & 0o777 != expected_mode
    {
        return Err(HostTelemetryError::Evidence(
            "evidence directory has an unsafe identity".into(),
        ));
    }
    Ok(())
}

fn create_new_owner_file(path: &Path) -> Result<File, HostTelemetryError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != getuid().as_raw()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(HostTelemetryError::Evidence(format!(
            "new evidence file {} has an unsafe identity",
            path.display()
        )));
    }
    Ok(file)
}

fn read_process_identity(
    proc_root: &Path,
    process_id: u32,
) -> Result<ProcessIdentity, HostTelemetryError> {
    let text = read_trimmed(
        &proc_root.join(process_id.to_string()).join("stat"),
        MAX_SMALL_FILE_BYTES,
    )?;
    let stat = parse_process_stat(&text)?;
    if stat.process_group_id != process_id {
        return Err(HostTelemetryError::SafetyViolation(
            "guarded child did not enter its private process group".into(),
        ));
    }
    Ok(ProcessIdentity {
        process_group_id: process_id,
        root_start_ticks: stat.start_ticks,
    })
}

fn spawn_capture<R>(
    name: &str,
    mut reader: R,
    mut file: File,
    path: PathBuf,
    maximum_bytes: u64,
    shared_failure: Arc<Mutex<Option<String>>>,
) -> Result<CaptureHandle, HostTelemetryError>
where
    R: Read + Send + 'static,
{
    let stream_name = name.to_owned();
    let thread = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let mut observed_bytes = 0_u64;
            let mut retained_bytes = 0_u64;
            let mut buffer = vec![0_u8; 64 * 1024];
            loop {
                let count = match reader.read(&mut buffer) {
                    Ok(value) => value,
                    Err(error) => {
                        set_capture_failure(
                            &shared_failure,
                            format!("{stream_name} read failed: {error}"),
                        );
                        return Err(error.into());
                    }
                };
                if count == 0 {
                    file.flush()?;
                    file.sync_all()?;
                    return Ok(CaptureResult {
                        observed_bytes,
                        retained_bytes,
                        limit_exceeded: false,
                    });
                }
                observed_bytes = observed_bytes
                    .checked_add(u64::try_from(count).unwrap_or(u64::MAX))
                    .ok_or_else(|| {
                        HostTelemetryError::Evidence("output counter overflowed".into())
                    })?;
                let remaining = maximum_bytes.saturating_sub(retained_bytes);
                let retain =
                    usize::try_from(remaining.min(u64::try_from(count).unwrap_or(u64::MAX)))
                        .unwrap_or(0);
                if retain > 0 {
                    if let Err(error) = file.write_all(&buffer[..retain]) {
                        set_capture_failure(
                            &shared_failure,
                            format!("{stream_name} evidence write failed: {error}"),
                        );
                        return Err(error.into());
                    }
                    retained_bytes = retained_bytes
                        .checked_add(u64::try_from(retain).unwrap_or(u64::MAX))
                        .ok_or_else(|| {
                            HostTelemetryError::Evidence(
                                "retained output counter overflowed".into(),
                            )
                        })?;
                }
                if retain < count {
                    file.flush()?;
                    file.sync_all()?;
                    set_capture_failure(
                        &shared_failure,
                        format!("{stream_name} exceeded its {maximum_bytes}-byte evidence limit"),
                    );
                    return Ok(CaptureResult {
                        observed_bytes,
                        retained_bytes,
                        limit_exceeded: true,
                    });
                }
            }
        })?;
    Ok(CaptureHandle {
        path,
        thread: Some(thread),
    })
}

fn set_capture_failure(shared: &Mutex<Option<String>>, reason: String) {
    if let Ok(mut failure) = shared.lock()
        && failure.is_none()
    {
        *failure = Some(reason);
    }
}

fn capture_failure_reason(
    shared: &Mutex<Option<String>>,
) -> Result<Option<String>, HostTelemetryError> {
    shared
        .lock()
        .map(|value| value.clone())
        .map_err(|_| HostTelemetryError::Evidence("capture failure lock was poisoned".into()))
}

fn finish_capture(mut handle: CaptureHandle) -> Result<CaptureResult, HostTelemetryError> {
    let thread = handle
        .thread
        .take()
        .ok_or_else(|| HostTelemetryError::Evidence("capture thread was already joined".into()))?;
    thread.join().map_err(|_| {
        HostTelemetryError::Evidence(format!(
            "capture thread for {} panicked",
            handle.path.display()
        ))
    })?
}

fn stream_evidence(
    capture: CaptureResult,
    path: &Path,
) -> Result<StreamEvidence, HostTelemetryError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() != capture.retained_bytes {
        return Err(HostTelemetryError::Evidence(format!(
            "stream evidence length changed for {}",
            path.display()
        )));
    }
    Ok(StreamEvidence {
        path: path.to_owned(),
        retained_bytes: capture.retained_bytes,
        observed_bytes: capture.observed_bytes,
        sha256: hash_file_stable(path)?,
        limit_exceeded: capture.limit_exceeded,
    })
}

fn finish_process(
    child: &mut Child,
    process_group: Pid,
    mut status: Option<ExitStatus>,
    outcome: GuardedCommandOutcome,
    terminate_grace: Duration,
) -> Result<ProcessCleanup, HostTelemetryError> {
    let mut forced_kill = false;
    if status.is_none() && outcome != GuardedCommandOutcome::Completed {
        let _ = kill_process_group(process_group, Signal::TERM);
        let deadline = Instant::now() + terminate_grace;
        while Instant::now() < deadline {
            if let Some(observed) = child.try_wait()? {
                status = Some(observed);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        forced_kill = status.is_none();
    }
    let group_result = kill_process_group(process_group, Signal::KILL);
    let process_group_kill_error = match group_result {
        Ok(()) | Err(rustix::io::Errno::SRCH) => None,
        Err(error) => Some(error.to_string()),
    };
    if status.is_none() {
        if forced_kill && process_group_kill_error.is_some() {
            let _ = child.kill();
        }
        status = Some(child.wait()?);
    }
    Ok(ProcessCleanup {
        status,
        forced_kill,
        process_group_kill_error,
    })
}

fn kill_and_reap(child: &mut Child, process_group: Pid) {
    let _ = kill_process_group(process_group, Signal::KILL);
    let _ = child.kill();
    let _ = child.wait();
}

fn write_receipt(path: &Path, receipt: &GuardedCommandReceipt) -> Result<(), HostTelemetryError> {
    let mut file = create_new_owner_file(path)?;
    serde_json::to_writer_pretty(&mut file, receipt)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn fail_guarded_run(
    request: &GuardedCommandRequest,
    context: &GuardedRunContext,
    source: HostTelemetryError,
) -> Result<GuardedCommandReceipt, HostTelemetryError> {
    if !context.evidence_created {
        return Err(source);
    }
    let original = source.to_string();
    match retain_guarded_failure_evidence(request, context, &original) {
        Ok(path) => Err(HostTelemetryError::Evidence(format!(
            "guarded command failed during {}: {original}; retained failure evidence at {}",
            context.phase,
            path.display()
        ))),
        Err(retention_error) => Err(HostTelemetryError::Evidence(format!(
            "guarded command failed during {}: {original}; failure evidence retention also failed: {retention_error}",
            context.phase
        ))),
    }
}

fn retain_guarded_failure_evidence(
    request: &GuardedCommandRequest,
    context: &GuardedRunContext,
    error: &str,
) -> Result<PathBuf, HostTelemetryError> {
    validate_secure_owner_directory(&request.evidence_directory, 0o700)?;
    let runner_identity = context.runner_identity.as_ref().ok_or_else(|| {
        HostTelemetryError::Evidence(
            "retained failure evidence has no guarded runner identity".into(),
        )
    })?;
    let (live_process_group_members, cleanup_observation_error) =
        observe_failed_process_cleanup(request, context);
    let process_group_cleanup_verified =
        live_process_group_members.is_empty() && cleanup_observation_error.is_none();
    let receipt = GuardedCommandFailureReceipt {
        version: FAILURE_RECEIPT_VERSION,
        policy_sha256: request.policy_sha256,
        runner_program: runner_identity.program.clone(),
        runner_sha256: runner_identity.sha256,
        program: request.program.clone(),
        program_sha256: context.program_sha256,
        arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(&request.arguments)?),
        environment_sha256: Sha256Digest::hash(&serde_json::to_vec(
            &request.policy.child_environment,
        )?),
        current_directory: request.current_directory.clone(),
        evidence_directory: request.evidence_directory.clone(),
        failed_phase: context.phase.into(),
        error: error.into(),
        process_id: context.process_id,
        process_start_ticks: context
            .process_identity
            .map(|identity| identity.root_start_ticks),
        started_utc_ms: context.started_utc_ms,
        finished_utc_ms: current_utc_ms().ok(),
        elapsed_ms: context
            .started
            .map(|started| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        process_group_cleanup_verified,
        live_process_group_members,
        cleanup_observation_error,
        telemetry: snapshot_optional_file(&request.evidence_directory.join(TELEMETRY_FILE))?,
        stdout: snapshot_optional_file(&request.evidence_directory.join(STDOUT_FILE))?,
        stderr: snapshot_optional_file(&request.evidence_directory.join(STDERR_FILE))?,
        completed_receipt: snapshot_optional_file(&request.evidence_directory.join(RECEIPT_FILE))?,
    };
    let path = request.evidence_directory.join(FAILURE_RECEIPT_FILE);
    let mut file = create_new_owner_file(&path)?;
    serde_json::to_writer_pretty(&mut file, &receipt)?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    let verified = verify_guarded_failure_evidence(&request.evidence_directory)?;
    if verified != receipt {
        return Err(HostTelemetryError::Evidence(
            "failure evidence verification returned a different receipt".into(),
        ));
    }
    Ok(path)
}

fn observe_failed_process_cleanup(
    request: &GuardedCommandRequest,
    context: &GuardedRunContext,
) -> (Vec<u32>, Option<String>) {
    let Some(identity) = context.process_identity else {
        return (Vec::new(), None);
    };
    match wait_for_process_group_cleanup(&request.policy.paths.proc_root, identity.process_group_id)
    {
        Ok(members) => (members, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

fn snapshot_optional_file(path: &Path) -> Result<Option<PartialFileEvidence>, HostTelemetryError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            validate_secure_owner_file(path, 0o600)?;
            Ok(Some(PartialFileEvidence {
                path: path.to_owned(),
                bytes: fs::metadata(path)?.len(),
                sha256: hash_file_stable(path)?,
            }))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Recompute every retained partial-file hash in an infrastructure-failure receipt.
pub fn verify_guarded_failure_evidence(
    evidence_directory: &Path,
) -> Result<GuardedCommandFailureReceipt, HostTelemetryError> {
    validate_secure_owner_directory(evidence_directory, 0o700)?;
    verify_evidence_directory_contents(evidence_directory)?;
    let failure_path = evidence_directory.join(FAILURE_RECEIPT_FILE);
    validate_secure_owner_file(&failure_path, 0o600)?;
    let receipt = serde_json::from_slice::<GuardedCommandFailureReceipt>(&read_bounded(
        &failure_path,
        MAX_POLICY_BYTES,
    )?)?;
    if receipt.version != FAILURE_RECEIPT_VERSION
        || receipt.evidence_directory != evidence_directory
        || !path_is_lexically_exact_absolute(&receipt.runner_program)
        || !path_is_lexically_exact_absolute(&receipt.program)
        || !path_is_lexically_exact_absolute(&receipt.current_directory)
        || receipt.failed_phase.is_empty()
        || receipt.error.is_empty()
        || receipt.process_id.is_some() != receipt.process_start_ticks.is_some()
        || receipt.process_id == Some(0)
        || receipt.failed_phase.len() > 256
        || receipt.error.len() > 64 * 1024
        || receipt.process_group_cleanup_verified
            != (receipt.live_process_group_members.is_empty()
                && receipt.cleanup_observation_error.is_none())
        || (receipt.process_id.is_none()
            && (!receipt.live_process_group_members.is_empty()
                || receipt.cleanup_observation_error.is_some()))
        || receipt
            .live_process_group_members
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || receipt
            .live_process_group_members
            .first()
            .is_some_and(|process_id| *process_id == 0)
    {
        return Err(HostTelemetryError::Evidence(
            "failure receipt identity or cleanup state differs".into(),
        ));
    }
    verify_optional_partial_file(
        receipt.telemetry.as_ref(),
        &evidence_directory.join(TELEMETRY_FILE),
    )?;
    verify_optional_partial_file(
        receipt.stdout.as_ref(),
        &evidence_directory.join(STDOUT_FILE),
    )?;
    verify_optional_partial_file(
        receipt.stderr.as_ref(),
        &evidence_directory.join(STDERR_FILE),
    )?;
    verify_optional_partial_file(
        receipt.completed_receipt.as_ref(),
        &evidence_directory.join(RECEIPT_FILE),
    )?;
    Ok(receipt)
}

fn verify_evidence_directory_contents(evidence_directory: &Path) -> Result<(), HostTelemetryError> {
    let allowed = BTreeSet::from([
        TELEMETRY_FILE,
        STDOUT_FILE,
        STDERR_FILE,
        RECEIPT_FILE,
        FAILURE_RECEIPT_FILE,
    ]);
    let entries = fs::read_dir(evidence_directory)?.collect::<Result<Vec<_>, _>>()?;
    if entries.len() > allowed.len() {
        return Err(HostTelemetryError::Evidence(
            "evidence directory contains too many entries".into(),
        ));
    }
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(HostTelemetryError::Evidence(
                "evidence directory contains a non-UTF-8 entry".into(),
            ));
        };
        if !allowed.contains(name) {
            return Err(HostTelemetryError::Evidence(format!(
                "evidence directory contains an unexpected entry: {name}"
            )));
        }
    }
    Ok(())
}

fn path_is_lexically_exact_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

fn verify_optional_partial_file(
    evidence: Option<&PartialFileEvidence>,
    expected_path: &Path,
) -> Result<(), HostTelemetryError> {
    let Some(evidence) = evidence else {
        if expected_path.exists() {
            return Err(HostTelemetryError::Evidence(format!(
                "unrecorded partial evidence appeared at {}",
                expected_path.display()
            )));
        }
        return Ok(());
    };
    if evidence.path != expected_path {
        return Err(HostTelemetryError::Evidence(
            "partial evidence path differs".into(),
        ));
    }
    validate_secure_owner_file(&evidence.path, 0o600)?;
    let metadata = fs::metadata(&evidence.path)?;
    if metadata.len() != evidence.bytes || hash_file_stable(&evidence.path)? != evidence.sha256 {
        return Err(HostTelemetryError::Evidence(format!(
            "partial evidence differs for {}",
            evidence.path.display()
        )));
    }
    Ok(())
}

/// Recompute every retained file hash and the append-only telemetry chain.
pub fn verify_guarded_command_evidence(
    evidence_directory: &Path,
) -> Result<GuardedCommandReceipt, HostTelemetryError> {
    validate_secure_owner_directory(evidence_directory, 0o700)?;
    verify_evidence_directory_contents(evidence_directory)?;
    match fs::symlink_metadata(evidence_directory.join(FAILURE_RECEIPT_FILE)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(HostTelemetryError::Evidence(
                "completed evidence also contains a failure receipt".into(),
            ));
        }
        Err(error) => return Err(error.into()),
    }
    let receipt_path = evidence_directory.join(RECEIPT_FILE);
    validate_secure_owner_file(&receipt_path, 0o600)?;
    let receipt = serde_json::from_slice::<GuardedCommandReceipt>(&read_bounded(
        &receipt_path,
        MAX_POLICY_BYTES,
    )?)?;
    if receipt.version != RECEIPT_VERSION
        || receipt.evidence_directory != evidence_directory
        || !path_is_lexically_exact_absolute(&receipt.runner_program)
        || !path_is_lexically_exact_absolute(&receipt.program)
        || !path_is_lexically_exact_absolute(&receipt.current_directory)
        || receipt.telemetry_path != evidence_directory.join(TELEMETRY_FILE)
        || receipt.stdout.path != evidence_directory.join(STDOUT_FILE)
        || receipt.stderr.path != evidence_directory.join(STDERR_FILE)
    {
        return Err(HostTelemetryError::Evidence(
            "receipt path or version identity differs".into(),
        ));
    }
    verify_stream(&receipt.stdout)?;
    verify_stream(&receipt.stderr)?;
    validate_completed_receipt_semantics(&receipt)?;
    let telemetry_metadata = fs::metadata(&receipt.telemetry_path)?;
    if telemetry_metadata.len() != receipt.telemetry_bytes
        || hash_file_stable(&receipt.telemetry_path)? != receipt.telemetry_sha256
    {
        return Err(HostTelemetryError::Evidence(
            "telemetry length or digest differs".into(),
        ));
    }
    verify_telemetry_chain(
        &receipt.telemetry_path,
        receipt.telemetry_records,
        receipt.final_record_sha256,
    )?;
    Ok(receipt)
}

fn validate_completed_receipt_semantics(
    receipt: &GuardedCommandReceipt,
) -> Result<(), HostTelemetryError> {
    let has_success_status = receipt.exit_code == Some(0) && receipt.exit_signal.is_none();
    let has_failure_status =
        receipt.exit_code.is_some_and(|code| code != 0) || receipt.exit_signal.is_some();
    let status_is_exact = receipt.exit_code.is_some() ^ receipt.exit_signal.is_some();
    let expected_pass = receipt.outcome == GuardedCommandOutcome::Completed
        && has_success_status
        && !receipt.forced_kill
        && receipt.process_group_kill_error.is_none()
        && !receipt.stdout.limit_exceeded
        && !receipt.stderr.limit_exceeded;
    if receipt.process_id == 0
        || receipt.stop_reason.is_empty()
        || receipt.stop_reason.len() > 64 * 1024
        || receipt.telemetry_records == 0
        || receipt.telemetry_bytes == 0
        || !status_is_exact
        || receipt.passed != expected_pass
        || (receipt.outcome == GuardedCommandOutcome::Completed && !expected_pass)
        || (receipt.outcome == GuardedCommandOutcome::CommandFailed && !has_failure_status)
        || (receipt.process_group_kill_error.is_some()
            && receipt.outcome != GuardedCommandOutcome::EvidenceFailed)
        || (receipt.forced_kill && receipt.exit_signal != Some(9))
    {
        return Err(HostTelemetryError::Evidence(
            "completed receipt semantic invariants differ".into(),
        ));
    }
    validate_stream_semantics(&receipt.stdout)?;
    validate_stream_semantics(&receipt.stderr)
}

fn validate_stream_semantics(stream: &StreamEvidence) -> Result<(), HostTelemetryError> {
    if stream.retained_bytes > stream.observed_bytes
        || stream.limit_exceeded != (stream.observed_bytes > stream.retained_bytes)
    {
        return Err(HostTelemetryError::Evidence(format!(
            "stream counters differ for {}",
            stream.path.display()
        )));
    }
    Ok(())
}

fn verify_stream(stream: &StreamEvidence) -> Result<(), HostTelemetryError> {
    validate_secure_owner_file(&stream.path, 0o600)?;
    let metadata = fs::metadata(&stream.path)?;
    if metadata.len() != stream.retained_bytes || hash_file_stable(&stream.path)? != stream.sha256 {
        return Err(HostTelemetryError::Evidence(format!(
            "stream evidence differs for {}",
            stream.path.display()
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct ChainRecord {
    version: u32,
    sequence: u64,
    previous_record_sha256: Option<Sha256Digest>,
    #[serde(flatten)]
    remainder: BTreeMap<String, serde_json::Value>,
}

fn verify_telemetry_chain(
    path: &Path,
    expected_records: u64,
    expected_final: Sha256Digest,
) -> Result<(), HostTelemetryError> {
    validate_secure_owner_file(path, 0o600)?;
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut sequence = 0_u64;
    let mut previous = None;
    loop {
        line.clear();
        let count = reader.read_until(b'\n', &mut line)?;
        if count == 0 {
            break;
        }
        if line.len() > usize::try_from(MAX_SMALL_FILE_BYTES).unwrap_or(usize::MAX)
            || line.last() != Some(&b'\n')
        {
            return Err(HostTelemetryError::Evidence(
                "telemetry record is oversized or unterminated".into(),
            ));
        }
        line.pop();
        let record = serde_json::from_slice::<ChainRecord>(&line)?;
        if record.version != 1
            || record.sequence != sequence
            || record.previous_record_sha256 != previous
            || !record.remainder.contains_key("event")
        {
            return Err(HostTelemetryError::Evidence(
                "telemetry sequence or hash chain differs".into(),
            ));
        }
        previous = Some(Sha256Digest::hash(&line));
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| HostTelemetryError::Evidence("telemetry sequence overflowed".into()))?;
    }
    if sequence != expected_records || previous != Some(expected_final) {
        return Err(HostTelemetryError::Evidence(
            "telemetry record count or final hash differs".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum HostTelemetryError {
    #[error("invalid host telemetry policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("invalid guarded command request: {0}")]
    InvalidRequest(&'static str),
    #[error("host safety violation: {0}")]
    SafetyViolation(String),
    #[error("host telemetry evidence failure: {0}")]
    Evidence(String),
    #[error("host telemetry time failure: {0}")]
    Time(String),
    #[error("host telemetry I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("host telemetry JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use tempfile::TempDir;

    fn fixture_policy(root: &Path) -> HostTelemetryPolicy {
        let pinned = PinnedHostFile {
            path: root.join("guard"),
            sha256: Sha256Digest::hash(b"guard"),
        };
        HostTelemetryPolicy {
            version: POLICY_VERSION,
            owner_iana_zone: "America/Phoenix".into(),
            sample_interval_ms: 1_000,
            guard_status_max_age_ms: 5_000,
            terminate_grace_ms: 1_000,
            maximum_duration_ms: 60_000,
            maximum_telemetry_bytes: 1024 * 1024,
            maximum_stdout_bytes: 1024 * 1024,
            maximum_stderr_bytes: 1024 * 1024,
            minimum_memory_available_bytes: 100,
            minimum_filesystem_available_bytes: 100,
            host_swap_advisory_bytes: 100,
            maximum_process_group_swap_bytes: 100,
            sampled_cgroup_swap_advisory_bytes: 100,
            system_memory_pressure_some_stop_ppm: 200_000,
            system_memory_pressure_full_stop_ppm: 100_000,
            sampled_cgroup_memory_pressure_some_stop_ppm: 200_000,
            sampled_cgroup_memory_pressure_full_stop_ppm: 100_000,
            cpu_critical_millic: 100_000,
            cpu_emergency_millic: 105_000,
            discrete_gpu_bdf: "0000:07:00.0".into(),
            minimum_nvme_devices: 1,
            guard_arguments: vec![root.join("guard").display().to_string(), "--armed".into()],
            child_environment: BTreeMap::new(),
            paths: HostTelemetryPaths {
                proc_root: root.to_owned(),
                hwmon_root: root.to_owned(),
                cgroup_root: root.to_owned(),
                guard_status: root.join("status"),
                guard_program: pinned.clone(),
                guard_interpreter: pinned,
                guard_service_cgroup: root.to_owned(),
                evidence_filesystem: root.to_owned(),
            },
        }
    }

    fn direct_sensor(input: u64) -> ThermalSensorObservation {
        ThermalSensorObservation {
            key: "cpu_tctl".into(),
            input_millic: input,
            critical_millic: 100_000,
            emergency_millic: 105_000,
            source: PathBuf::from("/fixture/cpu"),
        }
    }

    fn guard_status(critical_samples: u64) -> String {
        format!(
            "sampled_at=2026-08-25T16:00:00-07:00\narmed=1\n\
             cpu_tctl_millic=45000 critical_millic=100000 emergency_millic=105000 \
             critical_samples={critical_samples} emergency_samples=0\n"
        )
    }

    fn pressure(some_avg10_ppm: u64, full_avg10_ppm: u64) -> MemoryPressureObservation {
        MemoryPressureObservation {
            some: PressureLineObservation {
                avg10_ppm: some_avg10_ppm,
                avg60_ppm: 0,
                avg300_ppm: 0,
                total_stall_micros: 1,
            },
            full: PressureLineObservation {
                avg10_ppm: full_avg10_ppm,
                avg60_ppm: 0,
                avg300_ppm: 0,
                total_stall_micros: 1,
            },
        }
    }

    fn process_group(swap_bytes: u64, io_unavailable_processes: u64) -> ProcessGroupObservation {
        ProcessGroupObservation {
            process_group_id: 42,
            root_start_ticks: 100,
            process_count: 1,
            user_ticks: 0,
            system_ticks: 0,
            resident_bytes: 0,
            swap_bytes,
            read_bytes: 0,
            write_bytes: 0,
            io_unavailable_processes,
            thread_count: 1,
            vanished_process_ids: Vec::new(),
            omitted_vanished_process_ids: 0,
        }
    }

    fn cgroup(
        swap_bytes: u64,
        pressure: Option<MemoryPressureObservation>,
        events: BTreeMap<String, u64>,
    ) -> CgroupObservation {
        CgroupObservation {
            path: PathBuf::from("/fixture/cgroup"),
            cpu_stat: BTreeMap::new(),
            memory_current_bytes: 0,
            memory_peak_bytes: Some(0),
            memory_swap_current_bytes: swap_bytes,
            memory_pressure: pressure,
            memory_events: events,
            pids_current: 1,
            io_totals: BTreeMap::new(),
        }
    }

    fn memory_events(
        low: u64,
        high: u64,
        max: u64,
        oom: u64,
        oom_kill: u64,
    ) -> BTreeMap<String, u64> {
        BTreeMap::from([
            ("low".into(), low),
            ("high".into(), high),
            ("max".into(), max),
            ("oom".into(), oom),
            ("oom_kill".into(), oom_kill),
            ("oom_group_kill".into(), 0),
        ])
    }

    #[test]
    fn guard_parser_and_corroboration_reject_alarm_and_shape_changes() {
        let parsed = parse_guard_status(guard_status(0).as_bytes()).expect("valid guard status");
        corroborate_guard_sensors(&parsed, &[direct_sensor(45_000)])
            .expect("matching direct sensor");

        let alarmed = parse_guard_status(guard_status(1).as_bytes()).expect("parse alarmed status");
        assert!(corroborate_guard_sensors(&alarmed, &[direct_sensor(45_000)]).is_err());
        assert!(corroborate_guard_sensors(&parsed, &[]).is_err());
    }

    #[test]
    fn guard_parser_rejects_malformed_and_duplicate_fields() {
        assert!(parse_guard_status(b"armed=1\ncpu_tctl=invalid\n").is_err());
        assert!(
            parse_guard_status(
                b"sampled_at=2026-08-25T23:00:00Z\narmed=1\narmed=1\n\
                  cpu_tctl_millic=1 critical_millic=2 emergency_millic=3 \
                  critical_samples=0 emergency_samples=0\n"
            )
            .is_err()
        );
    }

    #[test]
    fn guard_age_rejects_future_and_stale_status() {
        assert_eq!(guard_status_age(10_000, 5_000, 5_000).unwrap(), 5_000);
        assert!(guard_status_age(10_001, 5_000, 5_000).is_err());
        assert!(guard_status_age(4_999, 5_000, 5_000).is_err());
    }

    #[test]
    fn threshold_equality_stops_thermal_but_not_resource_counters() {
        let temporary = TempDir::new().expect("temporary directory");
        let policy = fixture_policy(temporary.path());
        let memory = MemoryObservation {
            total_bytes: 1_000,
            available_bytes: 100,
            swap_total_bytes: 200,
            swap_free_bytes: 100,
            swap_used_bytes: 100,
        };
        let assessment = assess_sample(
            &policy,
            SampleAssessmentInputs {
                sensors: &[direct_sensor(100_000)],
                memory: &memory,
                memory_pressure: &pressure(0, 0),
                filesystem_available_bytes: 100,
                process_group: None,
                cgroup: None,
                previous: None,
            },
        );
        assert_eq!(assessment.violations.len(), 1);
        assert!(assessment.violations[0].contains("reached critical"));
        assert!(assessment.advisories.is_empty());
    }

    #[test]
    fn preexisting_host_swap_alone_is_not_a_workload_safety_violation() {
        let temporary = TempDir::new().expect("temporary directory");
        let policy = fixture_policy(temporary.path());
        let memory = MemoryObservation {
            total_bytes: 10_000,
            available_bytes: 9_000,
            swap_total_bytes: 1_000,
            swap_free_bytes: 899,
            swap_used_bytes: 101,
        };

        let assessment = assess_sample(
            &policy,
            SampleAssessmentInputs {
                sensors: &[direct_sensor(50_000)],
                memory: &memory,
                memory_pressure: &pressure(0, 0),
                filesystem_available_bytes: 1_000,
                process_group: None,
                cgroup: None,
                previous: None,
            },
        );

        assert!(
            assessment.violations.is_empty(),
            "unattributed host swap with ample RAM and no pressure evidence must be advisory"
        );
        assert_eq!(assessment.advisories.len(), 1);
        assert!(assessment.advisories[0].contains("not workload attribution"));
    }

    #[test]
    fn exit_race_reconciliation_accepts_only_the_exact_process_io_gap() {
        let unavailable = process_group(0, 1);
        let exact = vec!["owned process I/O counters unavailable for 1 process(es)".to_owned()];
        assert!(only_process_io_unavailable_violation(
            Some(&unavailable),
            &exact
        ));

        let mut with_thermal = exact.clone();
        with_thermal.push("gpu_junction reached critical temperature".to_owned());
        assert!(!only_process_io_unavailable_violation(
            Some(&unavailable),
            &with_thermal
        ));
        assert!(!only_process_io_unavailable_violation(None, &exact));
        assert!(!only_process_io_unavailable_violation(
            Some(&process_group(0, 0)),
            &exact
        ));
    }

    #[test]
    fn memory_pressure_parser_is_integer_exact_and_rejects_malformed_input() {
        let parsed = parse_memory_pressure(
            "some avg10=12.34 avg60=0.01 avg300=100.00 total=42\n\
             full avg10=0.00 avg60=1.25 avg300=2 total=7",
        )
        .expect("valid PSI fixture");
        assert_eq!(parsed.some.avg10_ppm, 123_400);
        assert_eq!(parsed.some.avg60_ppm, 100);
        assert_eq!(parsed.some.avg300_ppm, 1_000_000);
        assert_eq!(parsed.full.avg60_ppm, 12_500);
        assert_eq!(parsed.full.avg300_ppm, 20_000);
        assert_eq!(parsed.full.total_stall_micros, 7);

        for malformed in [
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=1",
            "some avg10=100.01 avg60=0 avg300=0 total=1\nfull avg10=0 avg60=0 avg300=0 total=1",
            "some avg10=1. avg60=0 avg300=0 total=1\nfull avg10=0 avg60=0 avg300=0 total=1",
            "some avg10=0 avg10=0 avg60=0 avg300=0 total=1\nfull avg10=0 avg60=0 avg300=0 total=1",
        ] {
            assert!(
                parse_memory_pressure(malformed).is_err(),
                "accepted {malformed}"
            );
        }
    }

    #[test]
    fn pressure_equality_and_process_swap_overrun_stop() {
        let temporary = TempDir::new().expect("temporary directory");
        let policy = fixture_policy(temporary.path());
        let memory = MemoryObservation {
            total_bytes: 10_000,
            available_bytes: 9_000,
            swap_total_bytes: 1_000,
            swap_free_bytes: 1_000,
            swap_used_bytes: 0,
        };
        let process = process_group(101, 1);
        let cgroup = cgroup(
            101,
            Some(pressure(200_000, 100_000)),
            memory_events(0, 0, 0, 0, 0),
        );

        let assessment = assess_sample(
            &policy,
            SampleAssessmentInputs {
                sensors: &[direct_sensor(50_000)],
                memory: &memory,
                memory_pressure: &pressure(200_000, 100_000),
                filesystem_available_bytes: 1_000,
                process_group: Some(&process),
                cgroup: Some(&cgroup),
                previous: None,
            },
        );

        assert!(
            assessment
                .violations
                .iter()
                .any(|value| value.contains("process-group swap"))
        );
        assert!(
            assessment
                .advisories
                .iter()
                .any(|value| value.contains("exclusivity is not established"))
        );
        assert_eq!(
            assessment
                .violations
                .iter()
                .filter(|value| value.contains("PSI some"))
                .count(),
            2
        );
        assert_eq!(
            assessment
                .violations
                .iter()
                .filter(|value| value.contains("PSI full"))
                .count(),
            2
        );
        assert!(
            assessment
                .violations
                .iter()
                .any(|value| value.contains("I/O counters unavailable"))
        );
    }

    #[test]
    fn cgroup_event_deltas_stop_on_max_or_rollback_but_high_is_advisory() {
        let previous = cgroup(0, Some(pressure(0, 0)), memory_events(0, 2, 3, 0, 0));
        let current = cgroup(0, Some(pressure(0, 0)), memory_events(0, 3, 4, 0, 0));
        let mut advisories = Vec::new();
        let mut violations = Vec::new();
        assess_cgroup_progress(&current, &previous, &mut advisories, &mut violations);
        assert!(
            advisories
                .iter()
                .any(|value| value.contains("event high increased"))
        );
        assert!(
            violations
                .iter()
                .any(|value| value.contains("event max increased"))
        );

        let rolled_back = cgroup(0, Some(pressure(0, 0)), memory_events(0, 1, 2, 0, 0));
        let mut rollback_advisories = Vec::new();
        let mut rollback_violations = Vec::new();
        assess_cgroup_progress(
            &rolled_back,
            &previous,
            &mut rollback_advisories,
            &mut rollback_violations,
        );
        assert!(
            rollback_violations
                .iter()
                .any(|value| value.contains("moved backwards"))
        );
    }

    #[test]
    fn symlinked_status_and_wrong_permissions_fail_closed() {
        let temporary = TempDir::new().expect("temporary directory");
        let target = temporary.path().join("target");
        fs::write(&target, b"status").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("set mode");
        let link = temporary.path().join("status");
        symlink(&target, &link).expect("create symlink");
        assert!(validate_secure_owner_file(&link, 0o600).is_err());

        let ordinary = temporary.path().join("ordinary");
        fs::write(&ordinary, b"status").expect("write ordinary");
        fs::set_permissions(&ordinary, fs::Permissions::from_mode(0o664)).expect("set mode");
        assert!(validate_secure_owner_file(&ordinary, 0o600).is_err());
    }

    #[test]
    fn missing_required_hwmon_devices_fail_closed() {
        let temporary = TempDir::new().expect("temporary directory");
        let policy = fixture_policy(temporary.path());
        let error = collect_direct_sensors(&policy).expect_err("missing sensors must fail");
        assert!(error.to_string().contains("CPU Tctl"));
    }

    #[test]
    fn inactive_guard_service_cgroup_fails_closed() {
        let temporary = TempDir::new().expect("temporary directory");
        fs::write(
            temporary.path().join("cgroup.events"),
            b"populated 0\nfrozen 0\n",
        )
        .expect("write events");
        let policy = fixture_policy(temporary.path());
        let error = verify_guard_service(&policy).expect_err("inactive guard must fail");
        assert!(error.to_string().contains("empty or frozen"));
    }

    #[test]
    fn guard_service_uses_the_exact_cgroup_root_not_a_transient_bash_subprocess() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path();
        fs::write(root.join("guard"), b"guard").expect("write guard fixture");
        fs::write(root.join("cgroup.events"), b"populated 1\nfrozen 0\n")
            .expect("write cgroup events");
        fs::write(root.join("cgroup.procs"), b"100\n101\n102\n103\n").expect("write cgroup pids");
        let uid = getuid().as_raw();
        let guard_path = root.join("guard");
        for (pid, parent, start_ticks) in [(100_u32, 1_u32, 1_000_u64), (101, 100, 1_001)] {
            let process = root.join(pid.to_string());
            fs::create_dir(&process).expect("create process fixture");
            symlink(&guard_path, process.join("exe")).expect("link exact interpreter");
            let mut cmdline = b"bash\0".to_vec();
            cmdline.extend_from_slice(guard_path.as_os_str().as_encoded_bytes());
            cmdline.extend_from_slice(b"\0--armed\0");
            fs::write(process.join("cmdline"), cmdline).expect("write command line");
            fs::write(
                process.join("status"),
                format!("Name:\tbash\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .expect("write process status");
            fs::write(process.join("cgroup"), b"0::/\n").expect("write process cgroup");
            fs::write(
                process.join("stat"),
                format!(
                    "{pid} (bash) S {parent} {pid} 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 {start_ticks} 0 5\n"
                ),
            )
            .expect("write process stat");
        }
        let exec_race = root.join("102");
        fs::create_dir(&exec_race).expect("create exec-race fixture");
        symlink(&guard_path, exec_race.join("exe")).expect("link exec-race interpreter");
        fs::write(exec_race.join("cmdline"), b"").expect("write empty exec-race command line");
        fs::write(
            exec_race.join("stat"),
            "102 (bash) S 100 102 1 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 1002 0 5\n",
        )
        .expect("write exec-race stat");

        let zombie = root.join("103");
        fs::create_dir(&zombie).expect("create zombie fixture");
        symlink(&guard_path, zombie.join("exe")).expect("link zombie interpreter");
        fs::write(zombie.join("cmdline"), b"").expect("write empty zombie command line");
        fs::write(
            zombie.join("stat"),
            "103 (bash) Z 100 103 1 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 1003 0 0\n",
        )
        .expect("write zombie stat");

        let policy = fixture_policy(root);
        assert_eq!(
            verify_guard_service(&policy).expect("exact guard root"),
            (100, 1_000)
        );
    }

    #[test]
    fn live_guard_process_with_empty_cmdline_still_fails_closed() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path();
        fs::write(root.join("guard"), b"guard").expect("write guard fixture");
        fs::write(root.join("cgroup.events"), b"populated 1\nfrozen 0\n")
            .expect("write cgroup events");
        fs::write(root.join("cgroup.procs"), b"100\n").expect("write cgroup pids");
        let process = root.join("100");
        fs::create_dir(&process).expect("create process fixture");
        symlink(root.join("guard"), process.join("exe")).expect("link exact interpreter");
        fs::write(process.join("cmdline"), b"").expect("write empty command line");
        fs::write(
            process.join("stat"),
            "100 (bash) S 1 100 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1000 0 5\n",
        )
        .expect("write process stat");

        let policy = fixture_policy(root);
        let error = verify_guard_service(&policy).expect_err("live empty argv must fail");
        assert!(error.to_string().contains("cmdline is empty"));
    }

    #[test]
    fn absent_optional_cgroup_io_controller_is_recorded_as_unavailable() {
        let temporary = TempDir::new().expect("temporary directory");
        let values = read_optional_io_stat(&temporary.path().join("io.stat"))
            .expect("missing optional file");
        assert!(values.is_empty());
    }

    #[test]
    fn same_owner_process_io_permission_denial_is_typed_and_fails_assessment() {
        let denied = classify_process_io_read(Err(HostTelemetryError::Io(io::Error::from(
            io::ErrorKind::PermissionDenied,
        ))))
        .expect("permission denial has a typed outcome");
        assert!(matches!(denied, ProcessIoRead::PermissionDenied));

        let temporary = TempDir::new().expect("temporary directory");
        let policy = fixture_policy(temporary.path());
        let process = process_group(0, 1);
        let memory = MemoryObservation {
            total_bytes: 10_000,
            available_bytes: 9_000,
            swap_total_bytes: 1_000,
            swap_free_bytes: 1_000,
            swap_used_bytes: 0,
        };
        let assessment = assess_sample(
            &policy,
            SampleAssessmentInputs {
                sensors: &[direct_sensor(50_000)],
                memory: &memory,
                memory_pressure: &pressure(0, 0),
                filesystem_available_bytes: 1_000,
                process_group: Some(&process),
                cgroup: None,
                previous: None,
            },
        );
        assert!(assessment.advisories.is_empty());
        assert!(
            assessment
                .violations
                .iter()
                .any(|value| value.contains("I/O counters unavailable"))
        );

        let uid = getuid().as_raw();
        assert!(
            status_belongs_to_current_user(&format!(
                "Name:\tfixture\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            ))
            .expect("same-owner status")
        );
        let other = uid.checked_add(1).unwrap_or_else(|| uid.saturating_sub(1));
        assert!(
            !status_belongs_to_current_user(&format!("Uid:\t{other}\t{other}\t{other}\t{other}\n"))
                .unwrap_or(false)
        );
    }

    #[test]
    fn proc_esrch_is_normalized_and_vanished_pid_is_retained() {
        let esrch = io::Error::from_raw_os_error(rustix::io::Errno::SRCH.raw_os_error());
        let HostTelemetryError::Io(normalized) = io_at("read", Path::new("/proc/43/stat"), &esrch)
        else {
            panic!("expected contextual I/O error");
        };
        assert_eq!(normalized.kind(), io::ErrorKind::NotFound);
        assert!(process_disappeared(&normalized));

        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path();
        let process = root.join("42");
        fs::create_dir(&process).expect("create root process fixture");
        fs::write(
            process.join("stat"),
            "42 (root) S 1 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1000 0 5\n",
        )
        .expect("write root stat");
        let uid = getuid().as_raw();
        fs::write(
            process.join("status"),
            format!("Name:\troot\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmSwap:\t0 kB\n"),
        )
        .expect("write root status");
        fs::write(process.join("io"), "read_bytes: 1\nwrite_bytes: 2\n").expect("write root I/O");
        fs::create_dir(root.join("43")).expect("create already-vanished proc entry");

        let observation = collect_process_group(
            root,
            ProcessIdentity {
                process_group_id: 42,
                root_start_ticks: 1_000,
            },
        )
        .expect("vanished unrelated proc entry is typed, not fatal");
        assert_eq!(observation.process_count, 1);
        assert_eq!(observation.vanished_process_ids, [43]);
        assert_eq!(observation.omitted_vanished_process_ids, 0);
        assert_eq!(observation.read_bytes, 1);
        assert_eq!(observation.write_bytes, 2);
    }

    #[test]
    fn zombie_process_group_member_is_retained_without_an_io_gap() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path();
        let uid = getuid().as_raw();

        let live = root.join("42");
        fs::create_dir(&live).expect("create live process fixture");
        fs::write(
            live.join("stat"),
            "42 (root) S 1 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1000 0 5\n",
        )
        .expect("write live stat");
        fs::write(
            live.join("status"),
            format!("Name:\troot\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmSwap:\t0 kB\n"),
        )
        .expect("write live status");
        fs::write(live.join("io"), "read_bytes: 1\nwrite_bytes: 2\n").expect("write live I/O");

        let zombie = root.join("43");
        fs::create_dir(&zombie).expect("create zombie process fixture");
        fs::write(
            zombie.join("stat"),
            "43 (finished child) Z 42 42 1 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 1001 0 0\n",
        )
        .expect("write zombie stat");

        let observation = collect_process_group(
            root,
            ProcessIdentity {
                process_group_id: 42,
                root_start_ticks: 1_000,
            },
        )
        .expect("zombie member is a retained terminal observation");
        assert_eq!(observation.process_count, 1);
        assert_eq!(observation.io_unavailable_processes, 0);
        assert_eq!(observation.vanished_process_ids, [43]);
        assert_eq!(observation.read_bytes, 1);
        assert_eq!(observation.write_bytes, 2);
    }

    #[test]
    fn io_permission_reconciliation_accepts_only_same_identity_exit() {
        let temporary = TempDir::new().expect("temporary directory");
        let process_root = temporary.path();
        let stat_path = process_root.join("stat");
        let io_path = process_root.join("io");
        let before =
            parse_process_stat("43 (child) S 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1001 0 5\n")
                .expect("parse live state");
        let identity = ProcessIdentity {
            process_group_id: 42,
            root_start_ticks: 1_000,
        };

        fs::write(
            &stat_path,
            "43 (child) Z 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1001 0 0\n",
        )
        .expect("write zombie transition");
        let mut budget = 1;
        assert_eq!(
            reconcile_process_io_permission_denial(
                process_root,
                before,
                identity,
                43,
                &mut budget,
            )
            .expect("same identity zombie transition"),
            ProcessIoPermissionReconciliation::Exited
        );

        fs::write(
            &stat_path,
            "43 (child) S 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1001 0 5\n",
        )
        .expect("write still-live state");
        fs::write(&io_path, "read_bytes: 1\nwrite_bytes: 2\n").expect("write process I/O");
        let mut budget = 1;
        assert_eq!(
            reconcile_process_io_permission_denial(
                process_root,
                before,
                identity,
                43,
                &mut budget,
            )
            .expect("same identity live state"),
            ProcessIoPermissionReconciliation::Observed(
                "read_bytes: 1\nwrite_bytes: 2".into()
            )
        );

        fs::set_permissions(&io_path, fs::Permissions::from_mode(0o000))
            .expect("deny process I/O fixture");
        let mut budget = 1;
        assert_eq!(
            reconcile_process_io_permission_denial(
                process_root,
                before,
                identity,
                43,
                &mut budget,
            )
            .expect("persistent live denial is typed"),
            ProcessIoPermissionReconciliation::StillUnavailable
        );
        fs::set_permissions(&io_path, fs::Permissions::from_mode(0o600))
            .expect("restore process I/O fixture");

        fs::write(
            &stat_path,
            "43 (reused) S 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1002 0 5\n",
        )
        .expect("write changed identity");
        let mut budget = 1;
        let error =
            reconcile_process_io_permission_denial(process_root, before, identity, 43, &mut budget)
                .expect_err("PID reuse must fail closed");
        assert!(error.to_string().contains("identity changed"));
    }

    #[test]
    fn io_permission_reconciliation_retries_a_bounded_exit_race() {
        let temporary = TempDir::new().expect("temporary directory");
        let process_root = temporary.path();
        let stat_path = process_root.join("stat");
        let io_path = process_root.join("io");
        let before =
            parse_process_stat("43 (child) R 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1001 0 5\n")
                .expect("parse running state");
        fs::write(
            &stat_path,
            "43 (child) R 42 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 1 0 1001 0 5\n",
        )
        .expect("write running state");
        fs::write(&io_path, "read_bytes: 1\nwrite_bytes: 2\n").expect("write process I/O");
        fs::set_permissions(&io_path, fs::Permissions::from_mode(0o000))
            .expect("deny process I/O fixture");

        let disappearing_root = process_root.to_owned();
        let remover = thread::spawn(move || {
            thread::sleep(Duration::from_millis(1));
            fs::remove_file(disappearing_root.join("stat")).expect("remove process stat");
        });
        let mut budget = 1;
        let outcome = reconcile_process_io_permission_denial(
            process_root,
            before,
            ProcessIdentity {
                process_group_id: 42,
                root_start_ticks: 1_000,
            },
            43,
            &mut budget,
        )
        .expect("running-to-disappeared transition is reconciled");
        remover.join().expect("join fixture remover");
        assert_eq!(outcome, ProcessIoPermissionReconciliation::Exited);
        assert!(process_state_is_terminal('Z'));
        assert!(process_state_is_terminal('X'));
        assert!(!process_state_is_terminal('R'));
    }

    #[test]
    fn invalid_temperature_units_fail_closed() {
        let mut sensors = BTreeMap::new();
        let error = insert_sensor(&mut sensors, direct_sensor(125_001))
            .expect_err("out-of-range sensor must fail");
        assert!(error.to_string().contains("invalid units"));
    }

    #[test]
    fn malformed_unsigned_file_reports_the_exact_source_path() {
        let temporary = TempDir::new().expect("temporary directory");
        let path = temporary.path().join("gpu_busy_percent");
        fs::write(&path, b"-1\n").expect("write malformed counter");

        let error = read_u64(&path).expect_err("negative counter must fail closed");
        let message = error.to_string();
        assert!(message.contains(&path.display().to_string()));
        assert!(message.contains("decimal value \"-1\" is malformed"));
    }

    #[test]
    fn process_start_identity_change_fails_before_aggregation() {
        let temporary = TempDir::new().expect("temporary directory");
        let process = temporary.path().join("42");
        fs::create_dir(&process).expect("create process fixture");
        fs::write(
            process.join("stat"),
            "42 (fixture with spaces) S 1 42 1 0 0 0 0 0 0 0 11 12 0 0 0 0 3 0 99 0 5\n",
        )
        .expect("write stat");
        let error = collect_process_group(
            temporary.path(),
            ProcessIdentity {
                process_group_id: 42,
                root_start_ticks: 100,
            },
        )
        .expect_err("changed start identity must fail");
        assert!(error.to_string().contains("identity changed"));
    }

    #[test]
    fn telemetry_chain_is_bounded_and_detects_mutation() {
        let temporary = TempDir::new().expect("temporary directory");
        let path = temporary.path().join("telemetry.jsonl");
        let mut writer = TelemetryWriter::create(&path, 4_096).expect("create writer");
        writer
            .append(TelemetryEvent::Failure {
                observed_utc_ms: 1,
                phase: "test",
                reason: "fixture",
            })
            .expect("append record");
        let evidence = writer.finish().expect("finish evidence");
        verify_telemetry_chain(&path, evidence.records, evidence.final_record_sha256)
            .expect("verify chain");

        let mut append = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open append");
        append.write_all(b"{}\n").expect("mutate chain");
        assert!(
            verify_telemetry_chain(&path, evidence.records, evidence.final_record_sha256).is_err()
        );
    }

    #[test]
    fn telemetry_budget_and_create_new_contract_fail_closed() {
        let temporary = TempDir::new().expect("temporary directory");
        let path = temporary.path().join("telemetry.jsonl");
        let mut writer = TelemetryWriter::create(&path, 1_024).expect("create writer");
        let reason = "x".repeat(2_000);
        assert!(
            writer
                .append(TelemetryEvent::Failure {
                    observed_utc_ms: 1,
                    phase: "test",
                    reason: &reason,
                })
                .is_err()
        );
        assert!(TelemetryWriter::create(&path, 1_024).is_err());
    }

    #[test]
    fn stream_capture_stops_at_exact_evidence_limit() {
        let temporary = TempDir::new().expect("temporary directory");
        let path = temporary.path().join("stdout.log");
        let file = create_new_owner_file(&path).expect("create output");
        let failure = Arc::new(Mutex::new(None));
        let handle = spawn_capture(
            "bounded-test-output",
            io::Cursor::new(vec![b'x'; 2_048]),
            file,
            path.clone(),
            1_024,
            Arc::clone(&failure),
        )
        .expect("spawn capture");
        let result = finish_capture(handle).expect("finish capture");
        assert!(result.limit_exceeded);
        assert_eq!(result.retained_bytes, 1_024);
        assert_eq!(fs::metadata(path).unwrap().len(), 1_024);
        assert!(capture_failure_reason(&failure).unwrap().is_some());
    }

    #[test]
    fn failure_receipt_snapshots_partial_files_and_detects_mutation() {
        let temporary = TempDir::new().expect("temporary directory");
        let evidence_directory = temporary.path().join("failure-evidence");
        create_evidence_directory(&evidence_directory).expect("create evidence directory");
        for name in [TELEMETRY_FILE, STDOUT_FILE, STDERR_FILE] {
            let mut file = create_new_owner_file(&evidence_directory.join(name))
                .expect("create partial evidence");
            file.write_all(name.as_bytes())
                .expect("write partial evidence");
            file.sync_all().expect("sync partial evidence");
        }
        let policy = fixture_policy(temporary.path());
        let request = GuardedCommandRequest {
            policy,
            policy_sha256: Sha256Digest::hash(b"policy"),
            evidence_directory: evidence_directory.clone(),
            current_directory: temporary.path().to_owned(),
            program: temporary.path().join("program"),
            arguments: vec!["fixture".into()],
        };
        let context = GuardedRunContext {
            phase: "fixture_failure",
            evidence_created: true,
            runner_identity: Some(RunnerIdentity {
                program: PathBuf::from("/fixture/runner"),
                sha256: Sha256Digest::hash(b"runner"),
            }),
            program_sha256: None,
            started_utc_ms: Some(1),
            started: Some(Instant::now()),
            process_id: None,
            process_identity: None,
        };
        let failure_path = retain_guarded_failure_evidence(&request, &context, "fixture error")
            .expect("retain failure receipt");
        assert_eq!(failure_path, evidence_directory.join(FAILURE_RECEIPT_FILE));
        let verified =
            verify_guarded_failure_evidence(&evidence_directory).expect("verify failure evidence");
        assert!(verified.process_group_cleanup_verified);
        assert_eq!(verified.failed_phase, "fixture_failure");

        let mut stdout = OpenOptions::new()
            .append(true)
            .open(evidence_directory.join(STDOUT_FILE))
            .expect("open stdout for mutation");
        stdout.write_all(b"mutation").expect("mutate stdout");
        stdout.sync_all().expect("sync mutation");
        assert!(verify_guarded_failure_evidence(&evidence_directory).is_err());
    }

    #[test]
    fn completed_receipt_verifier_rejects_false_semantic_pass_state() {
        let temporary = TempDir::new().expect("temporary directory");
        let evidence_directory = temporary.path().join("completed-evidence");
        create_evidence_directory(&evidence_directory).expect("create evidence directory");
        let mut telemetry =
            TelemetryWriter::create(&evidence_directory.join(TELEMETRY_FILE), 1024 * 1024)
                .expect("create telemetry");
        telemetry
            .append(TelemetryEvent::ObservationGap {
                observed_utc_ms: 1,
                phase: "fixture",
                reason: "synthetic verifier fixture",
            })
            .expect("append telemetry");
        let telemetry = telemetry.finish().expect("finish telemetry");
        let make_stream = |name| {
            let path = evidence_directory.join(name);
            let file = create_new_owner_file(&path).expect("create stream");
            file.sync_all().expect("sync stream");
            stream_evidence(
                CaptureResult {
                    observed_bytes: 0,
                    retained_bytes: 0,
                    limit_exceeded: false,
                },
                &path,
            )
            .expect("stream evidence")
        };
        let mut receipt = GuardedCommandReceipt {
            version: RECEIPT_VERSION,
            policy_sha256: Sha256Digest::hash(b"policy"),
            runner_program: PathBuf::from("/fixture/runner"),
            runner_sha256: Sha256Digest::hash(b"runner"),
            program: PathBuf::from("/fixture/program"),
            program_sha256: Sha256Digest::hash(b"program"),
            arguments_sha256: Sha256Digest::hash(b"arguments"),
            environment_sha256: Sha256Digest::hash(b"environment"),
            current_directory: temporary.path().to_owned(),
            evidence_directory: evidence_directory.clone(),
            process_id: 1,
            process_start_ticks: 1,
            started_utc_ms: 1,
            finished_utc_ms: 2,
            elapsed_ms: 1,
            outcome: GuardedCommandOutcome::Completed,
            stop_reason: "command exited successfully".into(),
            exit_code: Some(0),
            exit_signal: None,
            forced_kill: false,
            process_group_kill_error: None,
            telemetry_path: telemetry.path,
            telemetry_records: telemetry.records,
            telemetry_bytes: telemetry.bytes,
            telemetry_sha256: telemetry.sha256,
            final_record_sha256: telemetry.final_record_sha256,
            stdout: make_stream(STDOUT_FILE),
            stderr: make_stream(STDERR_FILE),
            passed: true,
        };
        let receipt_path = evidence_directory.join(RECEIPT_FILE);
        write_receipt(&receipt_path, &receipt).expect("write receipt");
        verify_guarded_command_evidence(&evidence_directory).expect("verify completed evidence");

        receipt.passed = false;
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&receipt_path)
            .expect("open receipt mutation");
        serde_json::to_writer_pretty(&mut file, &receipt).expect("write semantic mutation");
        file.write_all(b"\n").expect("terminate receipt");
        file.sync_all().expect("sync semantic mutation");
        assert!(verify_guarded_command_evidence(&evidence_directory).is_err());
    }

    #[test]
    fn runner_identity_hashes_the_actual_executing_inode() {
        let identity = collect_runner_identity(Path::new("/proc"))
            .expect("collect current test executable identity");
        assert!(path_is_lexically_exact_absolute(&identity.program));
        assert_eq!(
            identity.sha256,
            hash_file_stable(Path::new("/proc/self/exe")).expect("hash current test executable")
        );
        assert_eq!(
            identity.sha256,
            hash_file_stable(&identity.program).expect("hash recorded executable path")
        );
    }

    #[test]
    fn graceful_cleanup_honors_term_before_kill_deadline() {
        let mut command = Command::new("/usr/bin/bash");
        command
            .args([
                "-c",
                "trap 'exit 23' TERM; while :; do /usr/bin/sleep 1; done",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = command.spawn().expect("spawn fixture");
        let process_group = Pid::from_child(&child);
        thread::sleep(Duration::from_millis(50));
        let cleanup = finish_process(
            &mut child,
            process_group,
            None,
            GuardedCommandOutcome::SafetyStopped,
            Duration::from_secs(2),
        )
        .expect("graceful cleanup");
        assert!(!cleanup.forced_kill);
        assert_eq!(cleanup.status.and_then(|status| status.code()), Some(23));
        assert!(cleanup.process_group_kill_error.is_none());
        assert!(
            wait_for_process_group_cleanup(
                Path::new("/proc"),
                process_group.as_raw_nonzero().get().cast_unsigned(),
            )
            .expect("observe group cleanup")
            .is_empty()
        );
    }

    #[test]
    fn forced_cleanup_kills_private_process_group_descendant() {
        let temporary = TempDir::new().expect("temporary directory");
        let pid_file = temporary.path().join("descendant.pid");
        let mut command = Command::new("/usr/bin/bash");
        command
            .args([
                "-c",
                "trap '' TERM; /usr/bin/sleep 60 & printf '%s' \"$!\" > \"$PID_FILE\"; wait",
            ])
            .env_clear()
            .env("PID_FILE", &pid_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = command.spawn().expect("spawn fixture");
        let process_group = Pid::from_child(&child);
        let descendant = wait_for_descendant_pid(&pid_file);
        let cleanup = finish_process(
            &mut child,
            process_group,
            None,
            GuardedCommandOutcome::SafetyStopped,
            Duration::from_millis(50),
        )
        .expect("cleanup process group");
        assert!(cleanup.forced_kill);
        assert!(cleanup.process_group_kill_error.is_none());
        assert!(wait_until_not_running(descendant));
    }

    fn wait_for_descendant_pid(path: &Path) -> u32 {
        for _ in 0..200 {
            if let Ok(value) = fs::read_to_string(path)
                && let Ok(pid) = value.parse::<u32>()
            {
                return pid;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("descendant PID was not published");
    }

    fn wait_until_not_running(process_id: u32) -> bool {
        for _ in 0..200 {
            let path = PathBuf::from(format!("/proc/{process_id}/stat"));
            match fs::read_to_string(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
                Ok(stat) => {
                    let state = stat
                        .rfind(')')
                        .and_then(|index| stat.get(index + 1..))
                        .and_then(|tail| tail.split_ascii_whitespace().next());
                    if state == Some("Z") {
                        return true;
                    }
                }
                Err(_) => {}
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }
}
