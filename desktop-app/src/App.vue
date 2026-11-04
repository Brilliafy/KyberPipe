<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import type { NavigationTab } from "./types";
import { useSettings } from "./composables/useSettings";
import { usePairing } from "./composables/usePairing";
import { useMedia } from "./composables/useMedia";
import { useTelemetry } from "./composables/useTelemetry";
import { useConnectionPolling } from "./composables/useConnectionPolling";
import { useNotifications } from "./composables/useNotifications";
import { useFlatpak } from "./composables/useFlatpak";
import { useAutomation } from "./composables/useAutomation";
import { usePanic } from "./composables/usePanic";
import { useClipboardHistory } from "./composables/useClipboardHistory";
import { usePairingDialogs } from "./composables/usePairingDialogs";
import { useBackgroundSync } from "./composables/useBackgroundSync";
import { useHeartbeat } from "./composables/useHeartbeat";
import { useLogs } from "./composables/useLogs";
import { useKeyPairOrchestration } from "./composables/useKeyPairOrchestration";

// Sub-Components
import Sidebar from "./components/Sidebar.vue";
import TopHeader from "./components/TopHeader.vue";
import Dashboard from "./components/Dashboard.vue";
import ConnectivityManager from "./components/ConnectivityManager.vue";
import FileManager from "./components/FileManager.vue";
import ClipboardManager from "./components/ClipboardManager.vue";
import NotificationCenter from "./components/NotificationCenter.vue";
import AutomationManager from "./components/AutomationManager.vue";
import LogStreamViewer from "./components/LogStreamViewer.vue";
import SettingsPanel from "./components/SettingsPanel.vue";
import PersistentMediaBar from "./components/PersistentMediaBar.vue";

// Modals
import FlatpakModal from "./components/modals/FlatpakModal.vue";
import ManualIpModal from "./components/modals/ManualIpModal.vue";
import SasVerificationModal from "./components/modals/SasVerificationModal.vue";
import PairingQrModal from "./components/modals/PairingQrModal.vue";
import FirewallModal from "./components/modals/FirewallModal.vue";

const {
  deviceName, devicePicture, pairedDeviceName, pairedDevicePicture,
  ddnsHostname, enableUpnp, enableDdns, isPaired,
  fileAccessGrantedDesktop, fileAccessGrantedPhone,
  themeMode, beaconDiscoveryEnabled, loadSettings, saveSettings,
  currentThemeClass
} = useSettings();

const {
  connectionStatus, connectionMethod, connectionColor, isConnected,
  showFirewallModal,
  checkConnectionState, triggerConnectionAttempt
} = useConnectionPolling();

// Diagnostic logs and crash-log surface
const {
  logs, crashLog,
  refreshLogs, checkCrashLog,
  copyStacktrace, exportDiagnosticLogs, exportCrashLog,
} = useLogs();

// Identity keypair and pairing config orchestration
const {
  keyPair, pairingConfigJson,
  handleGenerateKeyPair, loadPairingConfig,
} = useKeyPairOrchestration({ refreshLogs });

const currentTab = ref<NavigationTab>("dashboard");

// Pairing-related state
const pairingQrData = ref("");
const pairingQrUrl = ref("");
const showPairingQr = ref(false);
const showManualIpDialog = ref(false);
const localMethod = ref("");
const remoteMethod = ref("");
const localActive = ref(false);
const remoteActive = ref(false);
const localPriority = ref(true);

const handleDeleteConnection = async () => {
  if (!window.confirm("Delete this connection? This clears the session key, ratchet state, and all pairing data on this desktop.")) {
    return;
  }
  const token = await invoke<string>("request_privilege_token", {
    action: "delete_connection",
  });
  isPaired.value = false;
  pairedDeviceName.value = "";
  pairedDevicePicture.value = "";
  localMethod.value = "";
  remoteMethod.value = "";
  localActive.value = false;
  remoteActive.value = false;
  await invoke("delete_connection", { token });
  await invoke("set_connection_status_full", {
    status: "DISCONNECTED",
    method: "None",
    color: "red"
  });
  await saveSettings();
};

const {
  showSasVerification, sasCode, sasInput,
  pollPairingStatus, startSasListeners, stopSasListeners,
} = usePairingDialogs({ isPaired, checkConnectionState });

const {
  clipboardItems, lastSyncStatus,
  startClipboardSync, stopClipboardSync,
  addRecord, copyToClipboard, removeRecord, updateRecord,
} = useClipboardHistory({ onSynced: refreshLogs });

const {
  flightRecorderEnabled, neuralAnomalyEnabled,
  handleToggleFlightRecorder, handleToggleNeuralAnomaly
} = useTelemetry(refreshLogs);

const pairingDeps = {
  keyPair,
  isPaired,
  pairedDeviceName,
  pairedDevicePicture,
  deviceName,
  devicePicture,
  localMethod,
  remoteMethod,
  localActive,
  remoteActive,
  pairingConfigJson,
  pairingQrData,
  pairingQrUrl,
  showPairingQr,
  showManualIpDialog,
  showSasVerification,
  sasCode,
  isConnected,
  connectionStatus,
  connectionMethod,
  connectionColor,
  saveSettings,
  handleGenerateKeyPair,
  handleDeleteConnection,
  loadPairingConfig,
  checkConnectionState,
  refreshLogs,
};

const {
  manualIpInput,
  manualPortInput,
  handleCompletePairing,
  handlePairLocally,
  handlePairExternally,
  submitManualPairing,
  confirmSas,
  rejectSas,
  checkFirewall,
  requestFirewallOpen,
  handleFixFirewall,
  firewallStatus,
  firewallBusy,
  firewallResult,
} = usePairing(pairingDeps);

const {
  mediaState, currentLatency, latencyColor,
  fetchMediaState, handleMediaAction, getMediaIcon
} = useMedia(isPaired);

const {
  optimisticStatus,
  displayNotifications, removeNotification,
} = useNotifications();

const {
  showFlatpakModal, flatpakCopyStatus, systemInfo,
  verifyFlatpakPermissions, copyFlatpakCommand, handleFlatpakVerifyProceed,
} = useFlatpak();

const { currentLux, scriptResult, handleRunScript } = useAutomation(refreshLogs);

const { triggerSelfDestruct } = usePanic(refreshLogs, checkConnectionState);

const {
  startBackgroundSync, stopBackgroundSync,
} = useBackgroundSync({
  isPaired,
  deviceName,
  devicePicture,
  pairedDeviceName,
  pairedDevicePicture,
  isConnected,
  triggerConnectionAttempt,
  fetchMediaState,
  pollPairingStatus,
  showSasVerification,
});

let unsubscribeLatency: (() => void) | null = null;

watch(currentTab, (newTab) => {
  if (newTab === "logs") {
    checkCrashLog();
    refreshLogs();
  }
});

onMounted(async () => {
  await loadSettings();
  await handleGenerateKeyPair();
  await verifyFlatpakPermissions();
  checkFirewall();

  unsubscribeLatency = useHeartbeat(() => {
    currentLatency.value = 0;
  });

  try {
    const pqcPub = keyPair.value?.mlkem_pk_hex || "";
    if (pqcPub) {
      await invoke("register_mdns_service", {
        serviceName: deviceName.value || "KyberPipe-Desktop",
        port: 9876,
        txtData: pqcPub
      });
    }
  } catch (e) {
    console.error("mDNS registration failed:", e);
  }

  startClipboardSync();
  startBackgroundSync();
  await startSasListeners();
});

onUnmounted(() => {
  stopClipboardSync();
  stopBackgroundSync();
  stopSasListeners();
  if (unsubscribeLatency) {
    unsubscribeLatency();
    unsubscribeLatency = null;
  }
});
</script>

<template>
  <div class="app-layout" :class="currentThemeClass">
    <Sidebar v-model:currentTab="currentTab" :systemInfo="systemInfo" />

    <main class="main-content">
      <TopHeader 
        :connectionColor="connectionColor"
        :connectionMethod="connectionMethod"
        :isConnected="isConnected"
        :currentLatency="currentLatency"
        :latencyColor="latencyColor"
      />

      <Transition name="fade-slide" mode="out-in">
        <div :key="currentTab" class="tab-transition-wrapper">
          <Dashboard 
            v-if="currentTab === 'dashboard'" 
            :isPaired="isPaired"
            :sasCode="sasCode" 
            :pairingConfigJson="pairingConfigJson"
            :clipboardItems="clipboardItems"
            :displayNotifications="displayNotifications"
            :currentLux="currentLux"
            :fileAccessGrantedDesktop="fileAccessGrantedDesktop"
            :fileAccessGrantedPhone="fileAccessGrantedPhone"
            :deviceName="deviceName"
            :devicePicture="devicePicture"
            :pairedDeviceName="pairedDeviceName"
            :pairedDevicePicture="pairedDevicePicture"
            :isConnected="isConnected"
            @completePairing="handleCompletePairing"
            @regenerateKeys="handleGenerateKeyPair" 
            @navigate="currentTab = $event as NavigationTab" 
          />

          <ConnectivityManager
            v-else-if="currentTab === 'connectivity'"
            :isPaired="isPaired"
            :pairedDeviceName="pairedDeviceName"
            :localMethod="localMethod"
            :remoteMethod="remoteMethod"
            :localActive="localActive"
            :remoteActive="remoteActive"
            @pairLocally="handlePairLocally"
            @pairExternally="handlePairExternally"
            @removeDevice="handleDeleteConnection"
            @swapPriority="localPriority = !localPriority"
            @fixFirewall="handleFixFirewall"
            @navigate="currentTab = $event as NavigationTab"
          />

          <FileManager
            v-else-if="currentTab === 'files'"
            :fileAccessGrantedDesktop="fileAccessGrantedDesktop"
            :fileAccessGrantedPhone="fileAccessGrantedPhone"
            :isConnected="isConnected"
            @updateSettings="loadSettings"
          />

          <ClipboardManager 
            v-else-if="currentTab === 'clipboard'" 
            :clipboardItems="clipboardItems" 
            :lastSyncStatus="lastSyncStatus"
            :isConnected="isConnected"
            @add="addRecord"
            @copy="copyToClipboard"
            @remove="removeRecord"
            @saveEdit="updateRecord"
            @connectDevice="currentTab = 'dashboard'"
          />

          <NotificationCenter 
            v-else-if="currentTab === 'notifications'" 
            :displayNotifications="displayNotifications" 
            :optimisticStatus="optimisticStatus"
            :isConnected="isConnected"
            @connectDevice="currentTab = 'dashboard'"
            @remove="removeNotification"
          />

          <AutomationManager 
            v-else-if="currentTab === 'light'" 
            v-model:currentLux="currentLux"
            :scriptResult="scriptResult"
            @runScript="handleRunScript"
          />

          <LogStreamViewer 
            v-else-if="currentTab === 'logs'"
            :logs="logs"
            :crashLog="crashLog"
            @copyStacktrace="copyStacktrace"
            @exportDiagnosticLogs="exportDiagnosticLogs"
            @exportCrashLog="exportCrashLog"
          />

          <SettingsPanel 
            v-else-if="currentTab === 'settings'" 
            :flightRecorderEnabled="flightRecorderEnabled"
            :neuralAnomalyEnabled="neuralAnomalyEnabled"
            :beaconDiscoveryEnabled="beaconDiscoveryEnabled"
            :keyPair="keyPair"
            :deviceName="deviceName"
            :devicePicture="devicePicture"
            :pairedDeviceName="pairedDeviceName"
            :pairedDevicePicture="pairedDevicePicture"
            :ddnsHostname="ddnsHostname"
            :enableUpnp="enableUpnp"
            :enableDdns="enableDdns"
            :fileAccessGrantedDesktop="fileAccessGrantedDesktop"
            :fileAccessGrantedPhone="fileAccessGrantedPhone"
            :themeMode="themeMode"
            @update:flightRecorderEnabled="handleToggleFlightRecorder"
            @update:neuralAnomalyEnabled="handleToggleNeuralAnomaly"
            @update:beaconDiscoveryEnabled="beaconDiscoveryEnabled = $event"
            @update:deviceName="deviceName = $event"
            @update:devicePicture="devicePicture = $event"
            @update:ddnsHostname="ddnsHostname = $event"
            @update:enableUpnp="enableUpnp = $event"
            @update:enableDdns="enableDdns = $event"
            @update:fileAccessGrantedDesktop="fileAccessGrantedDesktop = $event"
            @update:fileAccessGrantedPhone="fileAccessGrantedPhone = $event"
            @update:themeMode="themeMode = $event"
            @regenerateKeys="handleGenerateKeyPair"
            @saveSettings="saveSettings"
            @triggerSelfDestruct="triggerSelfDestruct"
            @deleteConnection="handleDeleteConnection"
          />
        </div>
      </Transition>

      <FlatpakModal 
        :show="showFlatpakModal"
        :copyStatus="flatpakCopyStatus"
        @copyCommand="copyFlatpakCommand"
        @verifyProceed="handleFlatpakVerifyProceed"
      />

      <PersistentMediaBar 
        :isPaired="isPaired"
        :mediaState="mediaState"
        :getMediaIcon="getMediaIcon"
        @mediaAction="handleMediaAction"
      />

      <ManualIpModal 
        :show="showManualIpDialog"
        v-model:manualIpInput="manualIpInput"
        v-model:manualPortInput="manualPortInput"
        @close="showManualIpDialog = false"
        @submit="submitManualPairing"
      />

      <SasVerificationModal 
        :show="showSasVerification"
        v-model:sasInput="sasInput"
        @close="showSasVerification = false"
        @confirm="confirmSas"
        @reject="rejectSas"
      />

      <PairingQrModal 
        :show="showPairingQr"
        :localMethod="localMethod"
        :pairingQrUrl="pairingQrUrl"
        :pairingQrData="pairingQrData"
        @close="showPairingQr = false"
      />

      <FirewallModal 
        :show="showFirewallModal"
        :firewallResult="firewallResult"
        :firewallStatus="firewallStatus"
        :firewallBusy="firewallBusy"
        @close="showFirewallModal = false"
        @allow="requestFirewallOpen"
      />
    </main>
  </div>
</template>
