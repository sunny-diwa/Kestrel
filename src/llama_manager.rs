//! Managed `llama.cpp` (`llama-server.exe`) supervisor and GPU-to-CPU fallback ladder.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::db::{get_app_data_dir, get_program_data_dir};
use crate::offline_manifest_verifier::{rename_or_copy_and_remove, verify_file_sha256};
use crate::runner::{build_sanitized_env, WindowsJobObject};

pub fn get_default_runtime_dir() -> PathBuf {
    get_program_data_dir().join("runtime")
}

pub fn get_default_models_dir() -> PathBuf {
    get_app_data_dir().join("models")
}

pub fn get_default_staging_dir() -> PathBuf {
    get_app_data_dir().join("staging")
}

/// Single attempt along the automatic GPU -> reduced offload -> CPU -> small tier ladder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaLaunchAttempt {
    pub tier_name: String,
    pub backend: String,
    pub model_path: String,
    pub ngl: i32,
    pub context_size: i32,
    pub succeeded: bool,
    pub error: Option<String>,
}

/// Outcome of starting `llama-server.exe` across the fallback ladder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaLaunchResult {
    pub ok: bool,
    pub port: Option<u16>,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub active_backend: Option<String>,
    pub active_model_path: Option<String>,
    pub attempts: Vec<LlamaLaunchAttempt>,
    pub ui_actions: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FallbackStep {
    pub tier_name: String,
    pub backend: String,
    pub model_path: PathBuf,
    pub ngl: i32,
    pub context_size: i32,
}

/// Allocate an ephemeral free TCP port on loopback.
pub fn find_free_port(host: &str) -> Result<u16> {
    let listener = TcpListener::bind((host, 0))?;
    Ok(listener.local_addr()?.port())
}

/// Generate a cryptographically random bearer token for local `llama-server` auth.
pub fn generate_local_api_key() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn is_real_sha256(expected: Option<&str>) -> bool {
    expected
        .map(|s| {
            let trimmed = s.trim();
            !trimmed.is_empty() && !trimmed.starts_with('<')
        })
        .unwrap_or(false)
}

/// Supervises `llama-server.exe` with loopback-only binding, SHA-256 verification, and fallback.
pub struct LlamaManager {
    pub runtime_dir: PathBuf,
    pub models_dir: PathBuf,
    pub staging_dir: PathBuf,
    process: Option<Child>,
    job_object: Option<WindowsJobObject>,
    pub port: Option<u16>,
    pub api_key: Option<String>,
    pub active_model_path: Option<PathBuf>,
}

impl Default for LlamaManager {
    fn default() -> Self {
        Self::new(
            get_default_runtime_dir(),
            get_default_models_dir(),
            get_default_staging_dir(),
        )
    }
}

impl LlamaManager {
    pub fn new(runtime_dir: PathBuf, models_dir: PathBuf, staging_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            models_dir,
            staging_dir,
            process: None,
            job_object: None,
            port: None,
            api_key: None,
            active_model_path: None,
        }
    }

    pub fn get_server_executable(&self) -> PathBuf {
        if cfg!(windows) {
            self.runtime_dir.join("llama-server.exe")
        } else {
            self.runtime_dir.join("llama-server")
        }
    }

    pub fn build_launch_command(
        &self,
        exe_path: &Path,
        model_path: &Path,
        port: u16,
        api_key: &str,
        ngl: i32,
        context_size: i32,
        extra_server_args: Option<&[String]>,
    ) -> Vec<String> {
        let mut cmd = vec![
            exe_path.to_string_lossy().to_string(),
            "-m".to_string(),
            model_path.to_string_lossy().to_string(),
            "-ngl".to_string(),
            ngl.to_string(),
            "-c".to_string(),
            context_size.to_string(),
            "--host".to_string(),
            "127.0.0.1".to_string(),
            "--port".to_string(),
            port.to_string(),
            "--api-key".to_string(),
            api_key.to_string(),
        ];

        if let Some(extras) = extra_server_args {
            let mut skip_next = false;
            for (idx, token) in extras.iter().enumerate() {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(
                    token.as_str(),
                    "-c" | "--ctx-size"
                        | "-ngl"
                        | "--n-gpu-layers"
                        | "--host"
                        | "--port"
                        | "--api-key"
                        | "--api-key-file"
                        | "-m"
                        | "--model"
                        | "-b"
                        | "--bind"
                        | "--log-file"
                        | "--ssl-key-file"
                        | "--ssl-cert-file"
                        | "--hf-repo"
                        | "--hf-file"
                        | "--hf-token"
                ) {
                    skip_next = idx + 1 < extras.len();
                    continue;
                }
                if [
                    "-c=",
                    "--ctx-size=",
                    "-ngl=",
                    "--n-gpu-layers=",
                    "--host=",
                    "--port=",
                    "--api-key=",
                    "--api-key-file=",
                    "-m=",
                    "--model=",
                    "-b=",
                    "--bind=",
                    "--log-file=",
                    "--ssl-key-file=",
                    "--ssl-cert-file=",
                    "--hf-repo=",
                    "--hf-file=",
                    "--hf-token=",
                ]
                .iter()
                .any(|prefix| token.starts_with(prefix))
                {
                    continue;
                }
                cmd.push(token.clone());
            }
        }
        cmd
    }

    pub fn verify_artifacts(
        &self,
        exe_path: &Path,
        model_path: &Path,
        expected_exe_sha256: Option<&str>,
        expected_model_sha256: Option<&str>,
    ) -> Result<()> {
        if !exe_path.is_file() {
            bail!("llama-server executable not found: {}", exe_path.display());
        }
        if !model_path.is_file() {
            bail!("GGUF model file not found: {}", model_path.display());
        }
        if let Some(sha) = expected_exe_sha256.filter(|s| is_real_sha256(Some(s))) {
            if !verify_file_sha256(exe_path, sha) {
                bail!("SHA-256 verification failed for {}", exe_path.display());
            }
        }
        if let Some(sha) = expected_model_sha256.filter(|s| is_real_sha256(Some(s))) {
            if !verify_file_sha256(model_path, sha) {
                bail!("SHA-256 verification failed for {}", model_path.display());
            }
        }
        Ok(())
    }

    /// Construct the 4-tier GPU -> reduced offload -> CPU -> smaller tier ladder.
    pub fn build_fallback_ladder(
        &self,
        preferred_backend: &str,
        model_path: &Path,
        fallback_model_path: Option<&Path>,
        context_size: i32,
    ) -> Vec<FallbackStep> {
        let mut ladder = Vec::new();
        if preferred_backend != "cpu" {
            ladder.push(FallbackStep {
                tier_name: "preferred_gpu".to_string(),
                backend: preferred_backend.to_string(),
                model_path: model_path.to_path_buf(),
                ngl: 99,
                context_size,
            });
            ladder.push(FallbackStep {
                tier_name: "reduced_gpu_offload".to_string(),
                backend: preferred_backend.to_string(),
                model_path: model_path.to_path_buf(),
                ngl: 20,
                context_size: context_size.min(4096),
            });
        }
        ladder.push(FallbackStep {
            tier_name: "cpu_fallback".to_string(),
            backend: "cpu".to_string(),
            model_path: model_path.to_path_buf(),
            ngl: 0,
            context_size: context_size.min(4096),
        });
        if let Some(fb) = fallback_model_path {
            if fb != model_path {
                ladder.push(FallbackStep {
                    tier_name: "smaller_model_tier".to_string(),
                    backend: "cpu".to_string(),
                    model_path: fb.to_path_buf(),
                    ngl: 0,
                    context_size: context_size.min(4096),
                });
            }
        }
        ladder
    }

    async fn wait_until_ready(&mut self, port: u16, api_key: &str, timeout: Duration) -> bool {
        let base_url = format!("http://127.0.0.1:{port}");
        let deadline = Instant::now() + timeout;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("valid LlamaManager health HTTP client");

        while Instant::now() < deadline {
            if let Some(proc) = self.process.as_mut() {
                if let Ok(Some(_)) = proc.try_wait() {
                    return false;
                }
            }
            if let Ok(resp) = client
                .get(format!("{base_url}/health"))
                .bearer_auth(api_key)
                .send()
                .await
            {
                if resp.status().is_success() {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        false
    }

    fn spawn_process(&mut self, cmd: &[String]) -> Result<Child> {
        let mut command = Command::new(&cmd[0]);
        command
            .args(&cmd[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .envs(build_sanitized_env());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command.spawn()?;
        let mut job = WindowsJobObject::new();
        job.assign_pid(child.id());
        self.job_object = Some(job);
        Ok(child)
    }

    pub fn stop(&mut self) {
        if let Some(mut job) = self.job_object.take() {
            job.terminate(0);
            job.close();
        }
        if let Some(mut proc) = self.process.take() {
            #[cfg(unix)]
            {
                if matches!(proc.try_wait(), Ok(None)) {
                    let pid = proc.id();
                    if pid > 0 && pid <= i32::MAX as u32 {
                        unsafe {
                            let _ = libc::killpg(pid as i32, libc::SIGKILL);
                        }
                    }
                }
            }
            let _ = proc.kill();
            let _ = proc.wait();
        }
        self.port = None;
        self.api_key = None;
    }

    pub fn is_running(&mut self) -> bool {
        match self.process.as_mut() {
            Some(proc) => matches!(proc.try_wait(), Ok(None)),
            None => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_fallback(
        &mut self,
        model_path: &Path,
        preferred_backend: &str,
        fallback_model_path: Option<&Path>,
        exe_path: Option<&Path>,
        expected_exe_sha256: Option<&str>,
        expected_model_sha256: Option<&str>,
        context_size: i32,
        extra_server_args: Option<&[String]>,
        ready_timeout: Duration,
    ) -> LlamaLaunchResult {
        self.stop();
        let resolved_exe = exe_path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.get_server_executable());
        let ladder = self.build_fallback_ladder(
            preferred_backend,
            model_path,
            fallback_model_path,
            context_size,
        );
        let mut attempts = Vec::new();

        for step in ladder {
            let mut attempt = LlamaLaunchAttempt {
                tier_name: step.tier_name.clone(),
                backend: step.backend.clone(),
                model_path: step.model_path.to_string_lossy().to_string(),
                ngl: step.ngl,
                context_size: step.context_size,
                succeeded: false,
                error: None,
            };

            let model_hash = if step.model_path == model_path {
                expected_model_sha256
            } else {
                None
            };

            let step_res: Result<(u16, String)> = async {
                self.verify_artifacts(
                    &resolved_exe,
                    &step.model_path,
                    expected_exe_sha256,
                    model_hash,
                )?;
                let port = find_free_port("127.0.0.1")?;
                let api_key = generate_local_api_key();
                let cmd = self.build_launch_command(
                    &resolved_exe,
                    &step.model_path,
                    port,
                    &api_key,
                    step.ngl,
                    step.context_size,
                    extra_server_args,
                );
                let child = self.spawn_process(&cmd)?;
                self.process = Some(child);
                self.port = Some(port);
                self.api_key = Some(api_key.clone());

                if self.wait_until_ready(port, &api_key, ready_timeout).await {
                    Ok((port, api_key))
                } else {
                    bail!("llama-server failed readiness check");
                }
            }
            .await;

            match step_res {
                Ok((port, api_key)) => {
                    attempt.succeeded = true;
                    attempts.push(attempt);
                    self.active_model_path = Some(step.model_path);
                    return LlamaLaunchResult {
                        ok: true,
                        port: Some(port),
                        api_key: Some(api_key),
                        base_url: Some(format!("http://127.0.0.1:{port}/v1")),
                        active_backend: Some(step.backend),
                        active_model_path: self
                            .active_model_path
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_string()),
                        attempts,
                        ui_actions: Vec::new(),
                        error: None,
                    };
                }
                Err(e) => {
                    attempt.error = Some(e.to_string());
                    self.stop();
                    attempts.push(attempt);
                }
            }
        }

        LlamaLaunchResult {
            ok: false,
            port: None,
            api_key: None,
            base_url: None,
            active_backend: None,
            active_model_path: None,
            attempts,
            ui_actions: vec!["Retry with CPU".to_string(), "Open AI Settings".to_string()],
            error: Some("All llama.cpp launch fallback tiers failed.".to_string()),
        }
    }

    pub async fn safe_replace_model(
        &mut self,
        staged_model_path: &Path,
        active_model_path: &Path,
        expected_sha256: &str,
        expected_size_bytes: u64,
        preferred_backend: &str,
        exe_path: Option<&Path>,
        smoke_ok: bool,
    ) -> Result<LlamaLaunchResult> {
        if !staged_model_path.is_file() {
            bail!("Staged model not found: {}", staged_model_path.display());
        }
        let actual_size = fs::metadata(staged_model_path)?.len();
        if actual_size != expected_size_bytes {
            bail!("Staged model size mismatch: expected {expected_size_bytes}, got {actual_size}");
        }
        if !verify_file_sha256(staged_model_path, expected_sha256) {
            bail!("Staged model failed SHA-256 verification.");
        }
        if !smoke_ok {
            bail!("Staged model failed 1-token smoke test; keeping current active model.");
        }

        let mut superseded_backup: Option<PathBuf> = None;
        if active_model_path.is_file() && active_model_path != staged_model_path {
            let backup = active_model_path.with_extension("gguf.old");
            if backup.exists() {
                let _ = fs::remove_file(&backup);
            }
            self.stop();
            fs::rename(active_model_path, &backup)?;
            superseded_backup = Some(backup);
        } else {
            self.stop();
        }

        if let Some(parent) = active_model_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Err(e) = rename_or_copy_and_remove(staged_model_path, active_model_path) {
            if let Some(backup) = superseded_backup {
                if backup.is_file() {
                    let _ = fs::rename(&backup, active_model_path);
                }
            }
            return Err(e);
        }

        let launch_res = self
            .start_with_fallback(
                active_model_path,
                preferred_backend,
                None,
                exe_path,
                None,
                Some(expected_sha256),
                8192,
                None,
                Duration::from_secs(20),
            )
            .await;

        if launch_res.ok {
            if let Some(backup) = superseded_backup {
                let _ = fs::remove_file(backup);
            }
            return Ok(launch_res);
        }

        if let Some(backup) = superseded_backup {
            if backup.is_file() {
                let _ = fs::rename(&backup, active_model_path);
                let _ = self
                    .start_with_fallback(
                        active_model_path,
                        preferred_backend,
                        None,
                        exe_path,
                        None,
                        None,
                        8192,
                        None,
                        Duration::from_secs(20),
                    )
                    .await;
            }
        }
        Ok(launch_res)
    }
}

impl Drop for LlamaManager {
    fn drop(&mut self) {
        self.stop();
    }
}
