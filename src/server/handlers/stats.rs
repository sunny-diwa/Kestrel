use super::super::*;

impl FixAIServer {
    pub(super) async fn handle_stats_event(
        &self,
        ev: &str,
        payload: Value,
        req_id: Option<String>,
        client_id: u64,
    ) -> Result<()> {
        match ev {
            CLIENT_EVENT_STATS_SUBSCRIBE => {
                {
                    let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
                    subs.insert(client_id);
                }
                let (snap, _events) = self.stats_service.snapshot_now(false).await;
                self.send_to(
                    SERVER_EVENT_STATS_UPDATE,
                    serde_json::to_value(&snap)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_UNSUBSCRIBE => {
                let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
                subs.remove(&client_id);
                Ok(())
            }
            CLIENT_EVENT_STATS_SNAPSHOT => {
                let parsed: crate::protocol::StatsSnapshotPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let (snap, events) = self
                    .stats_service
                    .snapshot_now(parsed.include_processes)
                    .await;
                self.send_to(
                    SERVER_EVENT_STATS_UPDATE,
                    serde_json::to_value(&snap)?,
                    req_id,
                    Some(client_id),
                );
                for ev in events {
                    let event_name = if ev.kind == "resolved" {
                        SERVER_EVENT_STATS_ALARM_RESOLVED
                    } else {
                        SERVER_EVENT_STATS_ALARM_TRIGGERED
                    };
                    self.send_to(event_name, serde_json::to_value(&ev)?, None, None);
                }
                Ok(())
            }
            CLIENT_EVENT_STATS_HISTORY => {
                let history = self.stats_service.history().await;
                self.send_to(
                    SERVER_EVENT_STATS_HISTORY_DATA,
                    json!({"samples": history}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_GET_ALARMS => {
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SET_ALARM => {
                let rule: AlarmRule = serde_json::from_value(payload)?;
                self.stats_service.upsert_alarm_rule(rule).await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_DELETE_ALARM => {
                let parsed: crate::protocol::StatsDeleteAlarmPayload =
                    serde_json::from_value(payload)?;
                let deleted = self.stats_service.delete_alarm_rule(&parsed.rule_id).await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"deleted": deleted, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_GET_ALARM_HISTORY => {
                let parsed: crate::protocol::StatsAlarmHistoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let events = self.stats_service.list_alarm_events(parsed.limit);
                self.send_to(
                    SERVER_EVENT_STATS_ALARM_HISTORY,
                    json!({"events": events}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SUMMARY => {
                let summary = self.stats_service.summary().await;
                self.send_to(
                    SERVER_EVENT_STATS_SUMMARY_DATA,
                    serde_json::to_value(&summary)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_EXPORT => {
                let parsed: crate::protocol::StatsExportPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let normalized_fmt = parsed.format.trim().to_lowercase();
                let data = self.stats_service.export_history(&normalized_fmt).await?;
                self.send_to(
                    SERVER_EVENT_STATS_EXPORT_DATA,
                    json!({
                        "format": if normalized_fmt.is_empty() { "json" } else { normalized_fmt.as_str() },
                        "data": data
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SET_ALARM_ENABLED => {
                let parsed: crate::protocol::StatsSetAlarmEnabledPayload =
                    serde_json::from_value(payload)?;
                let updated = self
                    .stats_service
                    .set_alarm_enabled(&parsed.rule_id, parsed.enabled)
                    .await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"updated": updated, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_RESET_ALARMS => {
                self.stats_service.reset_default_alarms().await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"reset": true, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_DIAGNOSTICS_CONTEXT => {
                let ctx = self.stats_service.diagnostic_context().await;
                self.send_to(
                    SERVER_EVENT_STATS_DIAGNOSTICS_CONTEXT_DATA,
                    ctx,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
