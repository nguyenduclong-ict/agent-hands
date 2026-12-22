use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio_util::sync::CancellationToken;

pub const CANCELLED_ERROR: &str = "Tool call cancelled by client";

#[derive(Default)]
pub struct ToolCallCancellationManager {
    active: Mutex<HashMap<String, CancellationToken>>,
}

pub struct ToolCallRegistration {
    manager: Arc<ToolCallCancellationManager>,
    key: String,
    token: CancellationToken,
    finished: bool,
}

impl ToolCallCancellationManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn key(principal: &str, request_id: &Value) -> String {
        format!("{principal}\u{1}{}", request_id)
    }

    pub fn register(self: &Arc<Self>, principal: &str, request_id: &Value) -> ToolCallRegistration {
        let key = Self::key(principal, request_id);
        let token = CancellationToken::new();
        self.active
            .lock()
            .unwrap()
            .insert(key.clone(), token.clone());
        ToolCallRegistration {
            manager: self.clone(),
            key,
            token,
            finished: false,
        }
    }

    pub fn cancel(&self, principal: &str, request_id: &Value) -> bool {
        let key = Self::key(principal, request_id);
        let token = self.active.lock().unwrap().get(&key).cloned();
        if let Some(token) = token {
            token.cancel();
            true
        } else {
            false
        }
    }

    fn remove(&self, key: &str) {
        self.active.lock().unwrap().remove(key);
    }
}

impl ToolCallRegistration {
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            self.manager.remove(&self.key);
        }
    }
}

impl Drop for ToolCallRegistration {
    fn drop(&mut self) {
        if !self.finished {
            self.token.cancel();
            self.manager.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_marks_registered_call() {
        let manager = ToolCallCancellationManager::new();
        let registration = manager.register("client", &serde_json::json!(7));
        assert!(!registration.token().is_cancelled());
        assert!(manager.cancel("client", &serde_json::json!(7)));
        assert!(registration.token().is_cancelled());
    }

    #[test]
    fn finish_removes_registered_call() {
        let manager = ToolCallCancellationManager::new();
        let mut registration = manager.register("client", &serde_json::json!("req"));
        registration.finish();
        assert!(!manager.cancel("client", &serde_json::json!("req")));
        assert!(!registration.token().is_cancelled());
    }
}
