<script setup lang="ts">
import { ShieldAlert } from "@lucide/vue";

defineProps<{
  show: boolean;
  copyStatus: string;
}>();

const emit = defineEmits<{
  (e: "copyCommand"): void;
  (e: "verifyProceed"): void;
}>();
</script>

<template>
  <div class="flatpak-modal-overlay" v-if="show" @click.prevent>
    <div class="flatpak-modal-card" @click.stop>
      <h3 class="modal-title">
        <ShieldAlert :size="24" /> Sandbox Permissions Required
      </h3>
      <p class="modal-desc">
        KyberPipe is running inside a Flatpak container sandbox. To connect to companion devices, stream audio, and resolve local interfaces, you must grant host network, window, and pulseaudio portal permissions.
      </p>
      <div class="code-box">
        flatpak override --user --share=network --socket=wayland --socket=fallback-x11 --socket=pulseaudio --talk-name=org.freedesktop.portal.Desktop io.github.brilliafy.kyberpipe
      </div>
      <div class="btn-group">
        <button class="btn btn-secondary" @click="emit('copyCommand')">
          {{ copyStatus || 'Copy Command' }}
        </button>
        <button class="btn btn-primary" @click="emit('verifyProceed')">
          Verify & Proceed
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.modal-title {
  font-size: 1.25rem;
  font-weight: 800;
  color: #f87171;
  margin-bottom: 0.75rem;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 0.5rem;
}
.modal-desc {
  font-size: 0.85rem;
  color: #94a3b8;
  margin-bottom: 1.5rem;
  line-height: 1.5;
}
.code-box {
  background: #0f172a;
  padding: 0.75rem;
  border-radius: 8px;
  border: 1px solid #334155;
  font-family: monospace;
  font-size: 0.75rem;
  overflow-x: auto;
  margin-bottom: 1.25rem;
  text-align: left;
  white-space: pre-wrap;
  word-break: break-all;
  color: #38bdf8;
}
.btn-group {
  display: flex;
  gap: 0.75rem;
  justify-content: center;
}
</style>
