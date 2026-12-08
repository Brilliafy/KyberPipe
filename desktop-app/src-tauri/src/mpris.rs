use crate::state::AppState;
use std::sync::Arc;
use zbus::interface;

pub struct MprisRoot {
    #[allow(dead_code)]
    state: Arc<AppState>,
}

pub struct MprisPlayer {
    state: Arc<AppState>,
    last_action: std::sync::Mutex<Option<std::time::Instant>>,
}

impl MprisPlayer {
    /// Enforce pairing and a 2-second cooldown on D-Bus MPRIS playback actions.
    fn allow_playback_action(&self) -> bool {
        if !self.state.settings.lock().is_paired {
            return false;
        }
        let mut last = self.last_action.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if let Some(prev) = *last
            && now.duration_since(prev) < std::time::Duration::from_secs(2)
        {
            return false;
        }
        *last = Some(now);
        true
    }
}

#[interface(name = "org.mpris.MediaPlayer2")]
impl MprisRoot {
    async fn raise(&self) {
        if let Some(app) = crate::handlers::APP_HANDLE.get() {
            use tauri::Manager;
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
    }

    async fn quit(&self) {
        tracing::debug!("[MPRIS] Ignoring remote D-Bus Quit request");
    }

    #[zbus(property)]
    fn can_quit(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn can_raise(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn identity(&self) -> &'static str {
        "KyberPipe Phone Media"
    }

    #[zbus(property)]
    fn supported_uri_schemes(&self) -> Vec<String> {
        vec![]
    }

    #[zbus(property)]
    fn supported_mime_types(&self) -> Vec<String> {
        vec![]
    }
}

#[interface(name = "org.mpris.MediaPlayer2.Player")]
impl MprisPlayer {
    async fn next(&self) {
        if !self.allow_playback_action() {
            return;
        }
        let media = self.state.get_media_state();
        if let Some(action) = media.actions.iter().find(|a| {
            a.title.to_lowercase().contains("next") || a.title.to_lowercase().contains("skip")
        }) {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Next (action index {})",
                action.index
            ));
        }
    }

    async fn previous(&self) {
        if !self.allow_playback_action() {
            return;
        }
        let media = self.state.get_media_state();
        if let Some(action) = media.actions.iter().find(|a| {
            a.title.to_lowercase().contains("prev") || a.title.to_lowercase().contains("back")
        }) {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Previous (action index {})",
                action.index
            ));
        }
    }

    async fn pause(&self) {
        if !self.allow_playback_action() {
            return;
        }
        let media = self.state.get_media_state();
        if let Some(action) = media
            .actions
            .iter()
            .find(|a| a.title.to_lowercase().contains("pause"))
        {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Pause (action index {})",
                action.index
            ));
        }
    }

    async fn play_pause(&self) {
        if !self.allow_playback_action() {
            return;
        }
        let media = self.state.get_media_state();
        let target = if media.is_playing { "pause" } else { "play" };
        if let Some(action) = media
            .actions
            .iter()
            .find(|a| a.title.to_lowercase().contains(target))
        {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Play/Pause -> {target} (action index {})",
                action.index
            ));
        } else if let Some(action) = media
            .actions
            .iter()
            .find(|a| a.title.to_lowercase().contains("toggle"))
        {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Play/Pause toggle (action index {})",
                action.index
            ));
        }
    }

    async fn stop(&self) {
        self.pause().await;
    }

    async fn play(&self) {
        if !self.allow_playback_action() {
            return;
        }
        let media = self.state.get_media_state();
        if let Some(action) = media
            .actions
            .iter()
            .find(|a| a.title.to_lowercase().contains("play"))
        {
            self.state.set_pending_media_action(Some(action.index));
            self.state.add_log(format!(
                "[MPRIS] Triggered Play (action index {})",
                action.index
            ));
        }
    }

    #[zbus(property)]
    fn playback_status(&self) -> String {
        let media = self.state.get_media_state();
        if media.title.is_empty() {
            "Stopped".to_string()
        } else if media.is_playing {
            "Playing".to_string()
        } else {
            "Paused".to_string()
        }
    }

    #[zbus(property)]
    fn can_control(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn can_play(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn can_pause(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn can_go_next(&self) -> bool {
        let media = self.state.get_media_state();
        media.actions.iter().any(|a| {
            a.title.to_lowercase().contains("next") || a.title.to_lowercase().contains("skip")
        })
    }

    #[zbus(property)]
    fn can_go_previous(&self) -> bool {
        let media = self.state.get_media_state();
        media.actions.iter().any(|a| {
            a.title.to_lowercase().contains("prev") || a.title.to_lowercase().contains("back")
        })
    }

    #[zbus(property)]
    fn metadata(&self) -> std::collections::HashMap<String, zbus::Variant<'_>> {
        use zbus::Variant;
        let mut map = std::collections::HashMap::new();
        let media = self.state.get_media_state();
        map.insert(
            "mpris:trackid".to_string(),
            Variant::from("/org/mpris/MediaPlayer2/track/0"),
        );
        if !media.title.is_empty() {
            map.insert(
                "xesam:title".to_string(),
                Variant::from(media.title.clone()),
            );
        }
        if !media.artist.is_empty() {
            map.insert(
                "xesam:artist".to_string(),
                Variant::from(vec![media.artist.clone()]),
            );
        }
        if media.album_art.starts_with("data:image/") && media.album_art.len() <= 256 * 1024 {
            map.insert(
                "mpris:artUrl".to_string(),
                Variant::from(media.album_art.clone()),
            );
        }
        map
    }
}

pub fn start_mpris_service(state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let root = MprisRoot {
            state: state.clone(),
        };
        let player = MprisPlayer {
            state,
            last_action: std::sync::Mutex::new(None),
        };
        let builder = zbus::connection::Builder::session()
            .name("org.mpris.MediaPlayer2.kyberpipe")
            .serve_at("/org/mpris/MediaPlayer2", root)
            .serve_at("/org/mpris/MediaPlayer2", player);

        match builder.build().await {
            Ok(_conn) => {
                eprintln!("[MPRIS] Registered D-Bus service org.mpris.MediaPlayer2.kyberpipe");
                std::future::pending::<()>().await;
            }
            Err(e) => {
                tracing::debug!("[MPRIS] Failed to connect to session bus: {e}");
            }
        }
    });
}
