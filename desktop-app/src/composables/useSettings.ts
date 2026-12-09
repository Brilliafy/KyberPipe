import { ref, computed, watch, onMounted, onUnmounted } from "vue";
import { invoke } from "@tauri-apps/api/core";

export function useSettings() {
  // Settings / Storage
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
  const inboundClipboardEnabled = ref(true);

  const isSystemDark = ref(window.matchMedia("(prefers-color-scheme: dark)").matches);

  const currentThemeClass = computed(() => {
    if (themeMode.value === "light") return "theme-daylight";
    if (themeMode.value === "dark") return ""; // Default dark theme
    return isSystemDark.value ? "" : "theme-daylight";
  });

  watch(currentThemeClass, (newClass) => {
    document.documentElement.className = newClass;
  }, { immediate: true });

  let mediaQueryListener: ((e: MediaQueryListEvent) => void) | null = null;

  onMounted(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    mediaQueryListener = (e: MediaQueryListEvent) => {
      isSystemDark.value = e.matches;
    };
    media.addEventListener("change", mediaQueryListener);
  });

  onUnmounted(() => {
    if (mediaQueryListener) {
      window.matchMedia("(prefers-color-scheme: dark)").removeEventListener("change", mediaQueryListener);
    }
  });

  let lastNetworkSnapshot = {
    directP2pEnabled: true,
    personalRelayEnabled: false,
    customRelayUrl: "",
    inboundClipboardEnabled: true,
  };

  const loadSettings = async () => {
    try {
      const settings = await invoke<any>("get_settings");
      deviceName.value = settings.device_name || "My Linux Workstation";
      devicePicture.value = settings.device_picture || "";
      pairedDeviceName.value = settings.paired_device_name || "";
      pairedDevicePicture.value = settings.paired_device_picture || "";
      isPaired.value = settings.is_paired || false;
      fileAccessGrantedDesktop.value = settings.file_access_granted_desktop || false;
      fileAccessGrantedPhone.value = settings.file_access_granted_phone || false;
      themeMode.value = settings.theme_mode || "auto";
      directP2pEnabled.value = settings.direct_p2p_enabled !== false;
      torShieldEnabled.value = settings.tor_shield_enabled || false;
      personalRelayEnabled.value = settings.personal_relay_enabled || false;
      customRelayUrl.value = settings.custom_relay_url || "";
      inboundClipboardEnabled.value = settings.inbound_clipboard_enabled !== false;
      lastNetworkSnapshot = {
        directP2pEnabled: directP2pEnabled.value,
        personalRelayEnabled: personalRelayEnabled.value,
        customRelayUrl: customRelayUrl.value.trim(),
        inboundClipboardEnabled: inboundClipboardEnabled.value,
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
      trimmedRelay !== lastNetworkSnapshot.customRelayUrl ||
      inboundClipboardEnabled.value !== lastNetworkSnapshot.inboundClipboardEnabled;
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
        inboundClipboardEnabled: inboundClipboardEnabled.value,
        token,
      });
      lastNetworkSnapshot = {
        directP2pEnabled: directP2pEnabled.value,
        personalRelayEnabled: personalRelayEnabled.value,
        customRelayUrl: trimmedRelay,
        inboundClipboardEnabled: inboundClipboardEnabled.value,
      };
    } catch (e) {
      console.error("Save settings error:", e);
      if (networkChanged) {
        directP2pEnabled.value = lastNetworkSnapshot.directP2pEnabled;
        personalRelayEnabled.value = lastNetworkSnapshot.personalRelayEnabled;
        customRelayUrl.value = lastNetworkSnapshot.customRelayUrl;
        inboundClipboardEnabled.value = lastNetworkSnapshot.inboundClipboardEnabled;
      }
    }
  };

  const toggleTorShield = async (enabled: boolean) => {
    try {
      const token = await invoke<string>("request_privilege_token", {
        action: "set_tor_shield_enabled",
      });
      const res = await invoke<{ active: boolean }>("set_tor_shield_enabled", {
        enabled,
        token,
      });
      torShieldEnabled.value = res.active;
    } catch (e) {
      console.error("Tor Metadata Shield toggle failed:", e);
      torShieldEnabled.value = !enabled;
    }
  };

  return {
    deviceName,
    devicePicture,
    pairedDeviceName,
    pairedDevicePicture,
    isPaired,
    fileAccessGrantedDesktop,
    fileAccessGrantedPhone,
    themeMode,
    directP2pEnabled,
    torShieldEnabled,
    personalRelayEnabled,
    customRelayUrl,
    inboundClipboardEnabled,
    loadSettings,
    saveSettings,
    toggleTorShield,
    isSystemDark,
    currentThemeClass,
  };
}
