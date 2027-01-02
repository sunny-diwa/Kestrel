use super::super::*;

impl FixAIServer {
    pub(super) async fn handle_settings_event(
        &self,
        ev: &str,
        payload: Value,
        req_id: Option<String>,
        client_id: u64,
    ) -> Result<()> {
        match ev {
            CLIENT_EVENT_HARDWARE_QUERY => {
                let hw = detect_hardware(None);
                let manifest_res = self.offline_manifest_manager.afetch_and_verify().await?;
                let tier_meta = self
                    .offline_manifest_manager
                    .select_tier_for_hardware(&manifest_res.manifest, &hw);
                let mut hw_val = serde_json::to_value(&hw)?;
                if let Some(obj) = hw_val.as_object_mut() {
                    obj.insert(
                        "offline_tier_details".to_string(),
                        tier_meta.map(Value::Object).unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "offline_manifest_verified".to_string(),
                        Value::Bool(manifest_res.verified),
                    );
                    obj.insert(
                        "offline_manifest_source".to_string(),
                        Value::String(manifest_res.source),
                    );
                    obj.insert(
                        "offline_manifest_guidance".to_string(),
                        manifest_res
                            .guidance
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "offline_models_dir".to_string(),
                        Value::String(
                            self.db_manager
                                .get_config("offline_models_dir", None)?
                                .unwrap_or_else(|| {
                                    get_default_models_dir().to_string_lossy().to_string()
                                }),
                        ),
                    );
                }
                self.send_to(SERVER_EVENT_HARDWARE_INFO, hw_val, req_id, Some(client_id));
                Ok(())
            }
            CLIENT_EVENT_DETECT_EXTERNAL_SERVERS => {
                let servers = self.external_llm_manager.adetect_running_servers().await;
                self.send_to(
                    SERVER_EVENT_EXTERNAL_SERVERS,
                    json!({"servers": servers}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_CATALOG_FETCH => {
                let (load_res, providers, filtered_catalog) = {
                    let mgr = self.models_dev_manager.lock().await;
                    let r = mgr.aget_catalog(false).await?;
                    let filtered_raw = filter_text_catalog(&r.catalog);
                    let provs = mgr.list_providers(&filtered_raw, true);
                    let mut cat_map = Map::new();
                    for p in &provs {
                        if let Some(pid) = p.get("id").and_then(|v| v.as_str()) {
                            if let Some(entry) = filtered_raw.get(pid) {
                                cat_map.insert(pid.to_string(), entry.clone());
                            }
                        }
                    }
                    (r.source, provs, Value::Object(cat_map))
                };
                self.send_to(
                    SERVER_EVENT_CATALOG_DATA,
                    json!({
                        "source": load_res,
                        "providers": providers,
                        "catalog": filtered_catalog
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SMOKE_TEST => {
                let parsed: SmokeTestPayload = serde_json::from_value(payload)?;
                let mut port = parsed.port;
                let mut api_key = parsed.api_key.clone();
                let model_name = parsed.model.clone();
                if parsed.mode == "builtin_offline" && port.is_none() {
                    let running = self.llama_manager.lock().await.is_running();
                    if !running {
                        let launch = self.start_offline_llama_from_db(None, None, None).await;
                        if !launch.ok {
                            self.send_to(
                                SERVER_EVENT_SMOKE_TEST_RESULT,
                                json!({"ok": false, "latency_ms": 0.0, "response_preview": "", "error": launch.error}),
                                req_id,
                                Some(client_id),
                            );
                            return Ok(());
                        }
                    }
                    let llama = self.llama_manager.lock().await;
                    port = llama.port;
                    api_key = llama.api_key.clone().unwrap_or_default();
                }
                let mut result = arun_smoke_test(
                    &parsed.mode,
                    &model_name,
                    &parsed.provider_id,
                    &api_key,
                    &parsed.base_url,
                    port,
                    15,
                )
                .await;
                let tav_key = parsed.tavily_key.trim();
                if result.ok && parsed.web_search_enabled && !tav_key.is_empty() {
                    let tav_res = arun_tavily_smoke_test(tav_key, 10).await;
                    if !tav_res.ok {
                        result = SmokeTestResult {
                            ok: false,
                            latency_ms: ((result.latency_ms + tav_res.latency_ms) * 100.0).round()
                                / 100.0,
                            response_preview: String::new(),
                            error: Some(format!(
                                "Tavily API smoke test failed: {}",
                                tav_res.error.unwrap_or_default()
                            )),
                        };
                    }
                }
                self.send_to(
                    SERVER_EVENT_SMOKE_TEST_RESULT,
                    serde_json::to_value(result)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SAVE_ONBOARDING_CONFIG => {
                let parsed: SaveOnboardingConfigPayload = serde_json::from_value(payload)?;
                self.db_manager.set_config("theme", &parsed.theme)?;
                self.db_manager.set_config(
                    "terms_accepted",
                    if parsed.terms_accepted { "true" } else { "false" },
                )?;
                if parsed.terms_accepted {
                    if self
                        .db_manager
                        .get_config("terms_accepted_at", None)?
                        .is_none()
                    {
                        self.db_manager
                            .set_config("terms_accepted_at", &Utc::now().to_rfc3339())?;
                    }
                    self.db_manager
                        .set_config("terms_version", &parsed.terms_version)?;
                }
                self.db_manager.set_config("execution_mode", &parsed.mode)?;
                self.db_manager
                    .set_config("selected_provider", &parsed.provider_id)?;
                self.db_manager.set_config("selected_model", &parsed.model)?;
                if !parsed.base_url.trim().is_empty() {
                    let allow_loopback = parsed.mode != "cloud";
                    validate_outbound_url(&parsed.base_url, allow_loopback)?;
                }
                self.db_manager
                    .set_config("external_endpoint_url", &parsed.base_url)?;
                self.db_manager.set_config(
                    "web_search_enabled",
                    if parsed.web_search_enabled {
                        "true"
                    } else {
                        "false"
                    },
                )?;
                if !parsed.offline_tier.is_empty() {
                    self.db_manager
                        .set_config("offline_tier", &parsed.offline_tier)?;
                }
                if !parsed.offline_model_path.is_empty() {
                    let safe_model_path = validate_offline_path_within_app_data(
                        Path::new(&parsed.offline_model_path),
                        "offline_model_path",
                    )?;
                    self.db_manager.set_config(
                        "offline_model_path",
                        &safe_model_path.to_string_lossy(),
                    )?;
                }
                if !parsed.api_key.is_empty() {
                    let target = if parsed.mode == "cloud" {
                        parsed.provider_id.as_str()
                    } else {
                        "external_local"
                    };
                    if !target.is_empty() {
                        if let Err(e) = write_api_key(target, &parsed.api_key) {
                            tracing::warn!("Failed to store API key for '{target}': {e}");
                        }
                    }
                }
                if !parsed.tavily_key.is_empty() {
                    if let Err(e) = write_api_key("tavily", &parsed.tavily_key) {
                        tracing::warn!("Failed to store Tavily API key: {e}");
                    }
                }
                if !self.mock_mode {
                    let _ = self.aconfigure_llm_from_db().await;
                }
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SET_THEME => {
                let parsed: SetThemePayload = serde_json::from_value(payload)?;
                if matches!(parsed.theme.as_str(), "light" | "grey" | "black") {
                    self.db_manager.set_config("theme", &parsed.theme)?;
                }
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_SETTINGS => {
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_DELETE_API_KEY => {
                let parsed: DeleteApiKeyPayload = serde_json::from_value(payload)?;
                let deleted = delete_api_key(&parsed.provider);
                let mut data = self.build_settings_payload();
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("deleted_provider".to_string(), Value::String(parsed.provider));
                    obj.insert("deleted".to_string(), Value::Bool(deleted));
                }
                self.send_to(SERVER_EVENT_SETTINGS_DATA, data, req_id, Some(client_id));
                Ok(())
            }
            CLIENT_EVENT_SAVE_WEB_SEARCH_SETTINGS => {
                let parsed: SaveWebSearchSettingsPayload = serde_json::from_value(payload)?;
                let tav_key = parsed.tavily_key.trim();
                if parsed.web_search_enabled && !tav_key.is_empty() {
                    let tav_res = arun_tavily_smoke_test(tav_key, 10).await;
                    if !tav_res.ok {
                        let mut err_p = self.build_settings_payload();
                        if let Some(obj) = err_p.as_object_mut() {
                            obj.insert("search_ok".to_string(), Value::Bool(false));
                            obj.insert(
                                "search_error".to_string(),
                                Value::String(format!(
                                    "Tavily API smoke test failed: {}",
                                    tav_res.error.unwrap_or_default()
                                )),
                            );
                        }
                        self.send_to(SERVER_EVENT_SETTINGS_DATA, err_p, req_id, Some(client_id));
                        return Ok(());
                    }
                }
                self.db_manager.set_config(
                    "web_search_enabled",
                    if parsed.web_search_enabled {
                        "true"
                    } else {
                        "false"
                    },
                )?;
                if !tav_key.is_empty() {
                    let _ = write_api_key("tavily", tav_key);
                }
                let mut ok_p = self.build_settings_payload();
                if let Some(obj) = ok_p.as_object_mut() {
                    obj.insert("search_ok".to_string(), Value::Bool(true));
                }
                self.send_to(SERVER_EVENT_SETTINGS_DATA, ok_p, req_id, Some(client_id));
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
