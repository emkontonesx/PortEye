use crate::types::{PortEntry, WatchCondition, WatchEvent, WatchRule};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortOccupancy {
    occupied: bool,
    owner_pid: Option<u32>,
    owner_name: Option<String>,
}

/// Evaluates `WatchRule`s across successive port scans and produces `WatchEvent`s.
#[derive(Default)]
pub struct WatchEngine {
    rules: Vec<WatchRule>,
    last_state: HashMap<String, PortOccupancy>,
}

impl WatchEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rules(&self) -> &[WatchRule] {
        &self.rules
    }

    pub fn add_rule(&mut self, rule: WatchRule) {
        self.rules.retain(|r| r.id != rule.id);
        self.rules.push(rule);
    }

    pub fn remove_rule(&mut self, id: &str) {
        self.rules.retain(|r| r.id != id);
        self.last_state.remove(id);
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) {
        if let Some(r) = self.rules.iter_mut().find(|r| r.id == id) {
            r.enabled = enabled;
        }
    }

    /// Evaluate all active watch rules against the latest full port entries.
    pub fn evaluate(&mut self, entries: &[PortEntry], timestamp_ms: u64) -> Vec<WatchEvent> {
        let mut events = Vec::new();

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            let listener = entries
                .iter()
                .find(|e| e.local_port == rule.port && e.state.is_listening());

            let current = match listener {
                Some(e) => PortOccupancy {
                    occupied: true,
                    owner_pid: Some(e.pid),
                    owner_name: Some(e.process_name.clone()),
                },
                None => PortOccupancy {
                    occupied: false,
                    owner_pid: None,
                    owner_name: None,
                },
            };

            if let Some(prev) = self.last_state.get(&rule.id) {
                if prev != &current {
                    let triggered = match rule.condition {
                        WatchCondition::WhenFreed => prev.occupied && !current.occupied,
                        WatchCondition::WhenOccupied => !prev.occupied && current.occupied,
                        WatchCondition::AnyChange => true,
                    };
                    if triggered {
                        let msg = if current.occupied {
                            format!(
                                "Port {} is now occupied by {} (PID {})",
                                rule.port,
                                current.owner_name.as_deref().unwrap_or("unknown"),
                                current.owner_pid.unwrap_or(0)
                            )
                        } else {
                            format!("Port {} is now FREE", rule.port)
                        };
                        events.push(WatchEvent {
                            rule_id: rule.id.clone(),
                            port: rule.port,
                            condition: rule.condition,
                            timestamp_ms,
                            occupied: current.occupied,
                            owner_pid: current.owner_pid,
                            owner_name: current.owner_name.clone(),
                            message: msg,
                        });
                    }
                }
            }

            self.last_state.insert(rule.id.clone(), current);
        }

        events
    }
}
