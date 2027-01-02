use super::super::*;

impl FixAIServer {
    pub(super) async fn handle_offline_event(
        &self,
        ev: &str,
        payload: Value,
        req_id: Option<String>,
        client_id: u64,
    ) -> Result<()> {
        match ev {
            CLIENT_EVENT_DOWNLOAD_OFFLINE_ASSETS => {
                let parsed: DownloadOfflineAssetsPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                self.handle_download_offline_assets(parsed, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_UPGRADE_OFFLINE_MODEL => {
                let parsed: UpgradeOfflineModelPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                self.handle_upgrade_offline_model(parsed, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_CHECK_OFFLINE_MODEL_UPDATE => {
                self.handle_check_offline_model_update(req_id, client_id)
                    .await;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_download_offline_assets(
        &self,
        parsed: DownloadOfflineAssetsPayload,
        req_id: Option<String>,
        client_id: u64,
    ) {
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Failed to load offline manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        if !manifest_res.verified {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Offline manifest signature verification failed; refusing to download unverified assets."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let tier_id = parsed
            .tier_id
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());
        let models_dir = match parsed.storage_dir {
            Some(dir) => match validate_offline_path_within_app_data(Path::new(&dir), "storage_dir") {
                Ok(safe) => safe,
                Err(e) => {
                    self.send_to(
                        SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                        json!({"ok": false, "error": e.to_string()}),
                        req_id,
                        Some(client_id),
                    );
                    return;
                }
            },
            None => get_default_models_dir(),
        };
        let _ = self
            .db_manager
            .set_config("offline_models_dir", &models_dir.to_string_lossy());

        let seq_c = Arc::clone(&self.seq_counter);
        let clients_c = Arc::clone(&self.clients);
        let req_c = req_id.clone();
        let progress_cb: ProgressCallback = Arc::new(move |prog| {
            Self::send_envelope_raw(
                &seq_c,
                &clients_c,
                SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS,
                prog,
                req_c.clone(),
                Some(client_id),
            );
        });

        match download_offline_assets(
            &manifest_res.manifest,
            &tier_id,
            &hw.preferred_backend,
            &get_default_runtime_dir(),
            &models_dir,
            Some(&get_default_staging_dir()),
            Some(&hw.fallback_backend),
            Some(&progress_cb),
        )
        .await
        {
            Ok(bundle) => {
                let model_path = bundle["model_path"].as_str().unwrap_or("");
                let model_sha = bundle["model_sha256"].as_str().unwrap_or("");
                let _ = self.db_manager.set_config("offline_tier", &tier_id);
                let _ = self.db_manager.set_config("offline_model_path", model_path);
                let _ = self.db_manager.set_config("offline_model_sha256", model_sha);
                let launch = self
                    .start_offline_llama_from_db(Some(model_path), Some(model_sha), None)
                    .await;
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({
                        "ok": launch.ok,
                        "tier_id": tier_id,
                        "model": bundle["model"],
                        "model_path": model_path,
                        "port": launch.port,
                        "error": launch.error
                    }),
                    req_id,
                    Some(client_id),
                );
            }
            Err(e) => {
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({
                        "ok": false,
                        "tier_id": tier_id,
                        "error": e.to_string(),
                        "guidance": manifest_res.guidance
                    }),
                    req_id,
                    Some(client_id),
                );
            }
        }
    }

    async fn handle_upgrade_offline_model(
        &self,
        parsed: UpgradeOfflineModelPayload,
        req_id: Option<String>,
        client_id: u64,
    ) {
        let is_running = self
            .runner
            .lock()
            .await
            .as_ref()
            .map(|r| r.is_running())
            .unwrap_or(false);
        if is_running {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Cannot swap offline model while a diagnostic session is running."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Failed to load offline manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        if !manifest_res.verified {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Offline manifest signature verification failed; refusing to upgrade from unverified manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let tier_id = parsed
            .tier_id
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());
        let Some(tier_meta) = self
            .offline_manifest_manager
            .get_tier(&manifest_res.manifest, &tier_id)
        else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": format!("Unknown offline tier: {tier_id}")}),
                req_id,
                Some(client_id),
            );
            return;
        };

        let models_dir = match parsed.storage_dir {
            Some(dir) => match validate_offline_path_within_app_data(Path::new(&dir), "storage_dir") {
                Ok(safe) => safe,
                Err(e) => {
                    self.send_to(
                        SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                        json!({"ok": false, "upgraded": true, "error": e.to_string()}),
                        req_id,
                        Some(client_id),
                    );
                    return;
                }
            },
            None => self
                .db_manager
                .get_config("offline_models_dir", None)
                .ok()
                .flatten()
                .and_then(|d| validate_offline_path_within_app_data(Path::new(&d), "offline_models_dir").ok())
                .unwrap_or_else(get_default_models_dir),
        };
        let staging_dir = get_default_staging_dir();
        let staged_path = staging_dir.join(format!("upgrade_{tier_id}.gguf"));
        let active_path = match self
            .db_manager
            .get_config("offline_model_path", None)
            .ok()
            .flatten()
        {
            Some(p) if !p.trim().is_empty() => {
                match validate_offline_path_within_app_data(Path::new(&p), "offline_model_path") {
                    Ok(safe) => safe,
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                            req_id,
                            Some(client_id),
                        );
                        return;
                    }
                }
            }
            _ => models_dir.join("active_model.gguf"),
        };
        let expected_sha = tier_meta
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let expected_size = tier_meta
            .get("size_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let urls: Vec<String> = tier_meta
            .get("urls")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let seq_c = Arc::clone(&self.seq_counter);
        let clients_c = Arc::clone(&self.clients);
        let req_c = req_id.clone();
        let progress_cb: ProgressCallback = Arc::new(move |prog| {
            Self::send_envelope_raw(
                &seq_c,
                &clients_c,
                SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS,
                prog,
                req_c.clone(),
                Some(client_id),
            );
        });

        match download_and_verify_file(
            &urls,
            &staged_path,
            &expected_sha,
            if expected_size > 0 {
                Some(expected_size)
            } else {
                None
            },
            Some(&staging_dir),
            &format!("upgrade:{tier_id}"),
            Some(&progress_cb),
        )
        .await
        {
            Ok(_) => {
                let size_to_check = if expected_size > 0 {
                    expected_size
                } else {
                    fs::metadata(&staged_path).map(|m| m.len()).unwrap_or(0)
                };
                let smoke_ok = if self.mock_mode {
                    true
                } else {
                    let mut smoke_mgr = LlamaManager::default();
                    let smoke_launch = smoke_mgr
                        .start_with_fallback(
                            &staged_path,
                            &hw.preferred_backend,
                            None,
                            None,
                            None,
                            Some(&expected_sha),
                            2048,
                            None,
                            Duration::from_secs(20),
                        )
                        .await;
                    let ok = if smoke_launch.ok {
                        arun_smoke_test(
                            "builtin_offline",
                            "",
                            "",
                            "",
                            "",
                            smoke_launch.port,
                            15,
                        )
                        .await
                        .ok
                    } else {
                        false
                    };
                    smoke_mgr.stop();
                    ok
                };
                let mut llama = self.llama_manager.lock().await;
                match llama
                    .safe_replace_model(
                        &staged_path,
                        &active_path,
                        &expected_sha,
                        size_to_check,
                        &hw.preferred_backend,
                        None,
                        smoke_ok,
                    )
                    .await
                {
                    Ok(launch) => {
                        if launch.ok {
                            let model_name = tier_meta
                                .get("model")
                                .and_then(|v| v.as_str())
                                .unwrap_or(&tier_id);
                            let _ = self.db_manager.set_config("offline_tier", &tier_id);
                            let _ = self
                                .db_manager
                                .set_config("offline_model_path", &active_path.to_string_lossy());
                            let _ = self
                                .db_manager
                                .set_config("offline_model_sha256", &expected_sha);
                            let _ = self.db_manager.set_config("selected_model", model_name);
                        }
                        drop(llama);
                        if launch.ok && !self.mock_mode {
                            let _ = self.aconfigure_llm_from_db().await;
                        }
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({
                                "ok": launch.ok,
                                "tier_id": tier_id,
                                "model": tier_meta.get("model").and_then(|v| v.as_str()).unwrap_or(&tier_id),
                                "model_path": active_path.to_string_lossy(),
                                "port": launch.port,
                                "upgraded": true,
                                "error": launch.error
                            }),
                            req_id,
                            Some(client_id),
                        );
                    }
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                            req_id,
                            Some(client_id),
                        );
                    }
                }
            }
            Err(e) => {
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                    req_id,
                    Some(client_id),
                );
            }
        }
    }

    async fn handle_check_offline_model_update(&self, req_id: Option<String>, client_id: u64) {
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
                json!({"update_available": false, "eligible": false, "message": "Failed to load manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        let Some(rec_tier) = self
            .offline_manifest_manager
            .select_tier_for_hardware(&manifest_res.manifest, &hw)
        else {
            self.send_to(
                SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
                json!({
                    "update_available": false,
                    "eligible": false,
                    "message": hw.offline_disabled_reason.unwrap_or_else(|| "Built-in offline AI ineligible.".to_string())
                }),
                req_id,
                Some(client_id),
            );
            return;
        };
        let current_sha = self
            .db_manager
            .get_config("offline_model_sha256", None)
            .ok()
            .flatten()
            .unwrap_or_default();
        let current_size = self
            .db_manager
            .get_config("offline_model_path", None)
            .ok()
            .flatten()
            .and_then(|p| fs::metadata(Path::new(&p)).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let new_size = rec_tier
            .get("size_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let plan = calculate_upgrade_storage(
            new_size,
            current_size,
            DEFAULT_DOWNLOAD_BUFFER_BYTES,
            if hw.disk_free_bytes > 0 {
                Some(hw.disk_free_bytes)
            } else {
                None
            },
        );
        let rec_sha = rec_tier
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let update_available = rec_sha != current_sha;
        let tier_id = rec_tier
            .get("tier_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let model = rec_tier.get("model").and_then(|v| v.as_str()).unwrap_or("");
        self.send_to(
            SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
            json!({
                "update_available": update_available,
                "eligible": true,
                "tier_id": tier_id,
                "model": model,
                "manifest_verified": manifest_res.verified,
                "storage_plan": plan,
                "message": if update_available {
                    format!("Recommended tier {tier_id} ({model}) available ({}).", plan.net_difference_label)
                } else {
                    "Offline model is up to date.".to_string()
                }
            }),
            req_id,
            Some(client_id),
        );
    }
}
