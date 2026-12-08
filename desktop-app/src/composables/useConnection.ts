import { ref, computed } from "vue";
import { invoke } from "@tauri-apps/api/core";

export interface SystemInfo {
  is_flatpak: boolean;
  platform: string;
  app_version: string;
  pqc_algorithm: string;
}

export interface KeyPair {
  x25519_pk_hex: string;
  mlkem_pk_hex: string;
}

export interface MediaAction {
  title: string;
  index: number;
}

export interface MediaState {
  title: string;
  artist: string;
  album_art: string;
  is_playing: boolean;
  actions: MediaAction[];
}

export function useConnection() {
  const connectionStatus = ref("DISCONNECTED");
  const connectionMethod = ref("None");
  const connectionColor = ref("red");
  const isConnected = computed(() => connectionColor.value === "green");
  const currentLatency = ref(0);

  const keyPair = ref<KeyPair | null>(null);
  const pairingConfigJson = ref("");

  const sasCode = ref("");
  const sasWords = ref(["", "", "", ""]);

  const showSasVerification = ref(false);
  const showPairingQr = ref(false);

  const pairingQrData = ref("");
  const pairingQrUrl = ref("");

  const localMethod = ref("");
  const remoteMethod = ref("");
  const localActive = ref(false);
  const remoteActive = ref(false);
  const localPriority = ref(true);

  const meshEndpointId = ref("");
  const meshRelayUrl = ref("");
  const torShieldActive = ref(false);

  const deviceName = ref("My Linux Workstation");
  const devicePicture = ref("");
  const pairedDeviceName = ref("");
  const pairedDevicePicture = ref("");
  const isPaired = ref(false);
  const fileAccessGrantedDesktop = ref(false);
  const fileAccessGrantedPhone = ref(false);
  const themeMode = ref("auto");
  const directP2pEnabled = ref(true);
  const torShieldEnabled = ref(false);
  const personalRelayEnabled = ref(false);
  const customRelayUrl = ref("");

  const mediaState = ref<MediaState | null>(null);
  const neuralAnomalyEnabled = ref(false);
  const flightRecorderEnabled = ref(false);

  const latencyColor = computed(() => {
    const ms = currentLatency.value;
    if (ms < 50) return '#22c55e';
    if (ms < 100) return '#84cc16';
    if (ms < 200) return '#facc15';
    if (ms < 500) return '#f97316';
    return '#ef4444';
  });

  const fetchMediaState = async () => {
    if (!isPaired.value) return;
    try {
      mediaState.value = await invoke<MediaState>("get_media_state");
    } catch (e) {
      console.error("Failed to fetch media state:", e);
    }
  };

  const handleMediaAction = async (actionIndex: number) => {
    try {
      // AUDIT P4-1(c)/P5-2: Tier-2 — requires a fresh native user-gesture
      // token (the command drives a remote side effect on the phone).
      const confirmed = window.confirm(
        "Trigger this media action on the paired phone?"
      );
      if (!confirmed) return;
      const token = await invoke<string>("request_privilege_token", {
        action: "trigger_desktop_media_action",
      });
      await invoke("trigger_desktop_media_action", { actionIndex, token });
    } catch (e) {
      console.error("Failed to trigger media action:", e);
    }
  };

  let lastNetworkSnapshot = {
    directP2pEnabled: true,
    personalRelayEnabled: false,
    customRelayUrl: "",
  };

  const loadSettings = async () => {
    try {
      const s = await invoke<any>("get_settings");
      deviceName.value = s.device_name || "My Linux Workstation";
      devicePicture.value = s.device_picture || "";
      pairedDeviceName.value = s.paired_device_name || "";
      pairedDevicePicture.value = s.paired_device_picture || "";
      isPaired.value = s.is_paired || false;
      fileAccessGrantedDesktop.value = s.file_access_granted_desktop || false;
      fileAccessGrantedPhone.value = s.file_access_granted_phone || false;
      themeMode.value = s.theme_mode || "auto";
      directP2pEnabled.value = s.direct_p2p_enabled !== false;
      torShieldEnabled.value = s.tor_shield_enabled || false;
      personalRelayEnabled.value = s.personal_relay_enabled || false;
      customRelayUrl.value = s.custom_relay_url || "";
      lastNetworkSnapshot = {
        directP2pEnabled: directP2pEnabled.value,
        personalRelayEnabled: personalRelayEnabled.value,
        customRelayUrl: customRelayUrl.value.trim(),
      };
    } catch (e) {
      console.error("Load settings error:", e);
    }
  };

  const saveSettings = async () => {
    const trimmedRelay = customRelayUrl.value.trim();
    const networkChanged =
      directP2pEnabled.value !== lastNetworkSnapshot.directP2pEnabled ||
      personalRelayEnabled.value !== lastNetworkSnapshot.personalRelayEnabled ||
      trimmedRelay !== lastNetworkSnapshot.customRelayUrl;
    try {
      let token: string | undefined;
      if (networkChanged) {
        token = await invoke<string>("request_privilege_token", {
          action: "save_network_settings",
        });
      }
      await invoke("save_settings", {
        deviceName: deviceName.value,
        devicePicture: devicePicture.value,
        pairedDeviceName: pairedDeviceName.value,
        pairedDevicePicture: pairedDevicePicture.value,
        themeMode: themeMode.value,
        directP2pEnabled: directP2pEnabled.value,
        torShieldEnabled: torShieldEnabled.value,
        personalRelayEnabled: personalRelayEnabled.value,
        customRelayUrl: customRelayUrl.value,
        token,
      });
      lastNetworkSnapshot = {
        directP2pEnabled: directP2pEnabled.value,
        personalRelayEnabled: personalRelayEnabled.value,
        customRelayUrl: trimmedRelay,
      };
    } catch (e) {
      console.error("Save settings error:", e);
      if (networkChanged) {
        directP2pEnabled.value = lastNetworkSnapshot.directP2pEnabled;
        personalRelayEnabled.value = lastNetworkSnapshot.personalRelayEnabled;
        customRelayUrl.value = lastNetworkSnapshot.customRelayUrl;
      }
    }
  };

  const checkConnectionState = async () => {
    try {
      const res = await invoke<any>("get_connection_status_full");
      connectionStatus.value = res.status;
      connectionMethod.value = res.method;
      connectionColor.value = res.color;
      try {
        const mesh = await invoke<any>("get_mesh_node_status");
        meshEndpointId.value = mesh.endpoint_id || "";
        meshRelayUrl.value = mesh.relay_url || "";
        torShieldActive.value = !!mesh.tor_shield_active;
      } catch {
        // Mesh node may still be binding on first tick
      }
    } catch (e) {
      console.error(e);
      connectionStatus.value = "UNKNOWN";
      connectionColor.value = "red";
    }
  };

  const handleGenerateKeyPair = async () => {
    try {
      keyPair.value = await invoke<KeyPair>("generate_keypair");
    } catch (e) {
      console.error("Key generation error: ", e);
    }
  };

const handleDeleteConnection = async () => {
    // The renderer surfaces a user-gesture confirmation, then requests the
    // single-use privilege token so the destructive backend command is gated
    // like every other destructive action (audit finding #9).
    const confirmed = window.confirm(
      "Delete this connection? This clears the session key, ratchet state, and all pairing data on this desktop."
    );
    if (!confirmed) return;
    // Audit finding #13: NO optimistic state mutation before the backend
    // confirms — a rejected token request or a failed delete must not leave
    // the UI claiming "deleted" while the backend kept the pairing (or vice
    // versa). All local state flips happen only after the destructive command
    // succeeds.
    let token: string;
    try {
      token = await invoke<string>("request_privilege_token", {
        action: "delete_connection",
      });
    } catch (e) {
      console.error("Privilege token request failed:", e);
      alert("Delete failed: could not obtain a confirmation token.");
      return;
    }
    try {
      await invoke("delete_connection", { token });
      await invoke("set_connection_status_full", {
        status: "DISCONNECTED",
        method: "None",
        color: "red",
      });
      // Backend confirmed — now reconcile the mirror state.
      isPaired.value = false;
      pairedDeviceName.value = "";
      pairedDevicePicture.value = "";
      localMethod.value = "";
      remoteMethod.value = "";
      localActive.value = false;
      remoteActive.value = false;
    } catch (e) {
      console.error("Delete connection failed:", e);
      alert("Delete failed: " + e);
    }
  };

  const loadPairingConfig = async () => {
    if (!keyPair.value) return;
    try {
      // Audit F9 (regression): `get_pairing_config` is token-gated (KYP-2026-02
      // #6 hardening) but the renderer never passed a token, so every call
      // errored and the error was swallowed. Mint a fresh token for this exact
      // action and pass it through.
      const token = await invoke<string>("request_privilege_token", {
        action: "get_pairing_config",
      });
      const config = await invoke<any>("get_pairing_config", {
        hostPkHex: keyPair.value.mlkem_pk_hex,
        hostX25519PkHex: keyPair.value.x25519_pk_hex,
        token,
      });
      pairingConfigJson.value = JSON.stringify(config);
    } catch (e) {
      console.error(e);
    }
  };

  return {
    connectionStatus, connectionMethod, connectionColor, isConnected,
    currentLatency, latencyColor,
    keyPair, pairingConfigJson,
    sasCode, sasWords,
    showSasVerification, showPairingQr,
    pairingQrData, pairingQrUrl,
    localMethod, remoteMethod, localActive, remoteActive, localPriority,
    meshEndpointId, meshRelayUrl, torShieldActive,
    deviceName, devicePicture, pairedDeviceName, pairedDevicePicture,
    isPaired, directP2pEnabled, torShieldEnabled, personalRelayEnabled, customRelayUrl,
    fileAccessGrantedDesktop, fileAccessGrantedPhone,
    themeMode,
    mediaState, neuralAnomalyEnabled, flightRecorderEnabled,
    fetchMediaState, handleMediaAction, loadSettings, saveSettings,
    checkConnectionState, handleGenerateKeyPair, handleDeleteConnection,
    loadPairingConfig,
  };
}
