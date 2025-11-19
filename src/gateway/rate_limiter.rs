use std::collections::HashMap;
use std::time::Instant;
use log::{info, warn};

#[derive(Debug, Clone)]
pub struct RateLimitInfo {
    pub requests: Vec<Instant>,
    pub ban_expires_at: Option<Instant>,
    pub ban_level: u32,
    pub abuse_count_during_ban: u32,
}

impl RateLimitInfo {
    pub fn new() -> Self {
        Self {
            requests: Vec::new(),
            ban_expires_at: None,
            ban_level: 0,
            abuse_count_during_ban: 0,
        }
    }

    pub fn calculate_ban_duration(&self) -> std::time::Duration {
        match self.ban_level {
            0 => std::time::Duration::from_secs(60),
            1 => std::time::Duration::from_secs(300),
            2 => std::time::Duration::from_secs(900),
            3 => std::time::Duration::from_secs(1800),
            4 => std::time::Duration::from_secs(3600),
            _ => std::time::Duration::from_secs(7200),
        }
    }
}

pub async fn filter_request(
    rate_limits: &tokio::sync::Mutex<HashMap<String, RateLimitInfo>>,
    client_ip: &str,
    is_weak_cipher: bool,
) -> Result<bool, String> {
    if is_weak_cipher {
        return Err("Weak cipher suite not allowed".to_string());
    }

    let mut rate_limits = rate_limits.lock().await;
    let rate_info = rate_limits
        .entry(client_ip.to_string())
        .or_insert_with(RateLimitInfo::new);

    let now = Instant::now();

    if let Some(ban_expires_at) = rate_info.ban_expires_at {
        if now < ban_expires_at {
            rate_info.abuse_count_during_ban += 1;
            let remaining = ban_expires_at.duration_since(now).as_secs();

            if rate_info.abuse_count_during_ban % 50 == 0 {
                rate_info.ban_level = std::cmp::min(rate_info.ban_level + 1, 5);
                let additional_ban_duration = rate_info.calculate_ban_duration();
                rate_info.ban_expires_at = Some(now + additional_ban_duration);
                let new_remaining = additional_ban_duration.as_secs();
                warn!(
                    "IP {} escalated to ban level {} for continued abuse. New ban duration: {}s",
                    client_ip, rate_info.ban_level, new_remaining
                );
                return Err(format!(
                    "IP {} ban escalated to level {} ({}s). Stop abusing the system!",
                    client_ip, rate_info.ban_level, new_remaining
                ));
            }
            return Err(format!(
                "IP {} is banned ({}s remaining, {} abuses during ban)",
                client_ip, remaining, rate_info.abuse_count_during_ban
            ));
        } else {
            info!("IP {} ban expired, resetting stats", client_ip);
            rate_info.ban_expires_at = None;
            rate_info.requests.clear();
            rate_info.abuse_count_during_ban = 0;
        }
    }

    let cutoff = now - std::time::Duration::from_secs(5);
    rate_info.requests.retain(|&time| time > cutoff);
    rate_info.requests.push(now);

    if rate_info.requests.len() > 10 {
        let ban_duration = rate_info.calculate_ban_duration();
        rate_info.ban_expires_at = Some(now + ban_duration);
        rate_info.abuse_count_during_ban = 0;

        warn!(
            "IP {} banned at level {} for {}s due to rate limit violation",
            client_ip,
            rate_info.ban_level,
            ban_duration.as_secs()
        );
        return Err(format!(
            "Rate limit exceeded! Banned for {}s (level {})",
            ban_duration.as_secs(),
            rate_info.ban_level
        ));
    }

    Ok(true)
}
