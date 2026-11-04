<script setup lang="ts">
import { ref } from "vue";
import type { ClipboardRecord, UnifiedNotification } from "../types";
import PairingPrompt from "./dashboard/PairingPrompt.vue";
import ConnectedDashboard from "./dashboard/ConnectedDashboard.vue";
import PairingProfileModal from "./dashboard/PairingProfileModal.vue";

defineProps<{
  isPaired: boolean;
  sasCode: string;
  pairingConfigJson: string;
  clipboardItems: ClipboardRecord[];
  displayNotifications: UnifiedNotification[];
  currentLux: number;
  fileAccessGrantedDesktop: boolean;
  fileAccessGrantedPhone: boolean;
  deviceName: string;
  devicePicture: string;
  pairedDeviceName: string;
  pairedDevicePicture: string;
  isConnected: boolean;
}>();

const emit = defineEmits<{
  (e: "regenerateKeys"): void;
  (e: "navigate", tab: string): void;
  (e: "completePairing", name: string, pic: string): void;
  (e: "saveSettings"): void;
}>();

const showNameModal = ref(false);

const handleCompletePairing = (name: string, pic: string) => {
  emit("completePairing", name, pic);
};
</script>

<template>
  <div class="dashboard-wrapper">
    <!-- Not paired view: pairing prompt and QR/beacon code -->
    <PairingPrompt 
      v-if="!isPaired"
      :pairingConfigJson="pairingConfigJson"
      :sasCode="sasCode"
    />

    <!-- Paired view: companion status and interactive widgets -->
    <ConnectedDashboard 
      v-else
      :pairedDeviceName="pairedDeviceName"
      :pairedDevicePicture="pairedDevicePicture"
      :clipboardItems="clipboardItems"
      :displayNotifications="displayNotifications"
      :currentLux="currentLux"
      :fileAccessGrantedDesktop="fileAccessGrantedDesktop"
      :fileAccessGrantedPhone="fileAccessGrantedPhone"
      :isConnected="isConnected"
      @navigate="emit('navigate', $event)"
    />

    <!-- Modal to configure local nickname and avatar upon pairing -->
    <PairingProfileModal 
      v-model="showNameModal"
      @completePairing="handleCompletePairing"
    />
  </div>
</template>

<style scoped>
.dashboard-wrapper {
  flex: 1;
  display: flex;
  flex-direction: column;
}
</style>
