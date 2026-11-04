<script setup lang="ts">
import { CheckCircle2, Loader2, XCircle } from "@lucide/vue";

defineProps<{
  connectionColor: string;
  connectionMethod: string;
  isConnected: boolean;
  currentLatency: number;
  latencyColor: string;
}>();
</script>

<template>
  <header class="top-bar">
    <div class="status-indicator">
      <span 
        class="status-pill"
        :class="{
          'status-green': connectionColor === 'green',
          'status-yellow': connectionColor === 'yellow',
          'status-red': connectionColor === 'red'
        }"
      >
        <component 
          :is="connectionColor === 'green' ? CheckCircle2 : (connectionColor === 'yellow' ? Loader2 : XCircle)"
          class="status-icon"
          :class="{ 'animate-spin': connectionColor === 'yellow' }"
        />
        <span v-if="connectionColor === 'green'">Connected</span>
        <span v-else-if="connectionColor === 'yellow'">Connecting</span>
        <span v-else>Offline</span>
        <span class="method-lbl" v-if="connectionColor === 'green'">via {{ connectionMethod }}</span>
      </span>
    </div>

    <div class="header-right">
      <div class="latency-display">
        <span class="latency-label">Latency</span>
        <span class="latency-value" :style="{ color: latencyColor }">
          {{ isConnected ? currentLatency + 'ms' : '- ms' }}
        </span>
      </div>
    </div>
  </header>
</template>

<style scoped>
.top-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 2rem;
}
.header-right {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}
.latency-display {
  display: flex;
  align-items: center;
  gap: 0.35rem;
  background: transparent;
  padding: 0;
  font-size: 0.8rem;
}
.latency-label {
  color: var(--text-secondary);
  font-weight: 600;
}
.latency-value {
  font-weight: 800;
  font-family: monospace;
  font-size: 0.9rem;
  transition: color 0.3s ease;
}
</style>
