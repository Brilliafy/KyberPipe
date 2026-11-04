<script setup lang="ts">
import type { FirewallStatus } from "../../composables/usePairing";

defineProps<{
  show: boolean;
  firewallResult: string;
  firewallStatus: FirewallStatus | null;
  firewallBusy: boolean;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "allow"): void;
}>();
</script>

<template>
  <div class="flatpak-modal-overlay" v-if="show" @click.self="emit('close')">
    <div class="flatpak-modal-card firewall-card">
      <h3>🛡️ Allow Android to connect?</h3>
      <p class="card-desc">
        KyberPipe needs to open port <strong>9876/tcp</strong> on your firewall so your Android device can pair and sync with this desktop.
      </p>
      <p class="card-subdesc">
        If you skip this, Android won't be able to discover or connect to this desktop over the local network.
      </p>
      <div v-if="firewallResult" class="result-box">
        {{ firewallResult }}
      </div>
      <div v-if="!firewallResult && firewallStatus && firewallStatus.commands.length > 0" class="manual-cmd-box">
        <p class="cmd-tip">If the automatic method fails, run this in a terminal:</p>
        <code class="cmd-code">{{ firewallStatus.commands[0] }}</code>
      </div>
      <div class="modal-actions">
        <button class="btn btn-secondary" @click="emit('close')">Skip</button>
        <button class="btn btn-primary" :disabled="firewallBusy" @click="emit('allow')">
          {{ firewallBusy ? 'Opening...' : 'Allow connection' }}
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.firewall-card {
  max-width: 550px;
  text-align: left;
}
.firewall-card h3 {
  text-align: center;
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin: 0.75rem 0;
  line-height: 1.5;
}
.card-subdesc {
  margin-bottom: 0.75rem;
  font-size: 0.8rem;
  color: var(--text-secondary);
  line-height: 1.4;
}
.result-box {
  margin: 0.75rem 0;
  padding: 0.5rem;
  background: #1e293b;
  border-radius: 6px;
  font-size: 0.8rem;
  color: var(--accent-cyan);
}
.manual-cmd-box {
  margin: 0.75rem 0;
}
.cmd-tip {
  font-size: 0.75rem;
  color: var(--text-secondary);
  margin-bottom: 0.5rem;
}
.cmd-code {
  display: block;
  background: #1e293b;
  padding: 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
  word-break: break-all;
  color: #38bdf8;
  font-family: monospace;
}
.modal-actions {
  margin-top: 1rem;
  display: flex;
  gap: 0.5rem;
  justify-content: flex-end;
}
</style>
