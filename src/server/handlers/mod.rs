use super::*;

mod agent;
mod offline;
mod settings;
mod stats;

impl FixAIServer {
    pub(super) async fn dispatch_client_event(self: &Arc<Self>, env: WSEnvelope, client_id: u64) {
        let ev = env.event_type.as_str();
        let req_id = env.request_id.clone();
        let payload = Value::Object(env.payload);

        let res: Result<()> = match ev {
            CLIENT_EVENT_CATALOG_FETCH | CLIENT_EVENT_DELETE_API_KEY | CLIENT_EVENT_DETECT_EXTERNAL_SERVERS | CLIENT_EVENT_GET_SETTINGS | CLIENT_EVENT_HARDWARE_QUERY | CLIENT_EVENT_SAVE_ONBOARDING_CONFIG | CLIENT_EVENT_SAVE_WEB_SEARCH_SETTINGS | CLIENT_EVENT_SET_THEME | CLIENT_EVENT_SMOKE_TEST => {
                self.handle_settings_event(ev, payload, req_id, client_id)
                    .await
            }
            CLIENT_EVENT_STATS_DELETE_ALARM | CLIENT_EVENT_STATS_DIAGNOSTICS_CONTEXT | CLIENT_EVENT_STATS_EXPORT | CLIENT_EVENT_STATS_GET_ALARMS | CLIENT_EVENT_STATS_GET_ALARM_HISTORY | CLIENT_EVENT_STATS_HISTORY | CLIENT_EVENT_STATS_RESET_ALARMS | CLIENT_EVENT_STATS_SET_ALARM | CLIENT_EVENT_STATS_SET_ALARM_ENABLED | CLIENT_EVENT_STATS_SNAPSHOT | CLIENT_EVENT_STATS_SUBSCRIBE | CLIENT_EVENT_STATS_SUMMARY | CLIENT_EVENT_STATS_UNSUBSCRIBE => {
                self.handle_stats_event(ev, payload, req_id, client_id).await
            }
            CLIENT_EVENT_CHECK_OFFLINE_MODEL_UPDATE | CLIENT_EVENT_DOWNLOAD_OFFLINE_ASSETS | CLIENT_EVENT_UPGRADE_OFFLINE_MODEL => {
                self.handle_offline_event(ev, payload, req_id, client_id)
                    .await
            }
            _ => {
                self.handle_agent_event(ev, payload, req_id, client_id).await
            }
        };

        if let Err(e) = res {
            self.send_to(
                SERVER_EVENT_ERROR,
                json!({"message": e.to_string()}),
                env.request_id,
                Some(client_id),
            );
        }
    }
}
