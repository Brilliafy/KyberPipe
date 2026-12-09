<script setup lang="ts">
import { Terminal } from "@lucide/vue";

defineProps<{
  logs: string[];
  crashLog: string | null;
}>();

const emit = defineEmits<{
  (e: "copyStacktrace"): void;
  (e: "exportDiagnosticLogs"): void;
  (e: "exportCrashLog"): void;
}>();
</script>

<template>
  <section class="panel">
    <h2 class="section-title">
      <Terminal style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="20" /> Real-Time System Log Stream
    </h2>
    <div class="terminal-box">
      <div v-for="(log, i) in logs" :key="i" class="log-line">
        {{ log }}
      </div>
    </div>
    <div class="logs-actions">
      <button class="action-btn secondary-btn" :disabled="!crashLog" @click="emit('copyStacktrace')">
        Copy Stacktrace
      </button>
      <button class="action-btn primary-btn" @click="emit('exportDiagnosticLogs')">
        Export Diagnostic Logs
      </button>
      <button class="action-btn danger-btn" :disabled="!crashLog" @click="emit('exportCrashLog')">
        Export Anonymous Crash Log
      </button>
    </div>
  </section>
</template>

<style scoped>
.panel {
  background: var(--bg-card);
  backdrop-filter: blur(12px);
  border: 1px solid var(--border-color);
  border-radius: 16px;
  padding: 2rem;
  flex: 1;
  display: flex;
  flex-direction: column;
}
.section-title {
  font-size: 1.5rem;
  font-weight: 800;
  margin-bottom: 1.5rem;
  letter-spacing: -0.5px;
}
.terminal-box {
  background: #05070f;
  border: 1px solid var(--border-color);
  border-radius: 12px;
  padding: 1rem;
  font-family: monospace;
  font-size: 0.85rem;
  color: #38bdf8;
  height: 400px;
  overflow-y: auto;
}
.log-line {
  margin-bottom: 0.25rem;
  border-bottom: 1px solid rgba(255, 255, 255, 0.02);
  padding-bottom: 0.25rem;
}
.logs-actions {
  display: flex;
  gap: 1rem;
  margin-top: 1rem;
}
.logs-actions button {
  flex: 1;
  padding: 0.75rem 1rem;
  border-radius: 8px;
  font-weight: 700;
  font-size: 0.85rem;
  cursor: pointer;
  transition: all 0.2s ease;
  border: 1px solid var(--border-color);
}
.logs-actions button:disabled {
  opacity: 0.5;
  cursor: not-allowed;
  background: var(--bg-dark);
  color: var(--text-secondary);
}
.logs-actions .primary-btn {
  background: var(--accent-cyan);
  color: var(--bg-card);
  border-color: var(--accent-cyan);
}
.logs-actions .primary-btn:hover:not(:disabled) {
  opacity: 0.9;
}
.logs-actions .secondary-btn {
  background: var(--bg-dark);
  color: var(--text-primary);
}
.logs-actions .secondary-btn:hover:not(:disabled) {
  background: var(--border-color);
}
.logs-actions .danger-btn {
  background: rgba(220, 38, 38, 0.15);
  color: #f87171;
  border-color: rgba(220, 38, 38, 0.4);
}
.logs-actions .danger-btn:hover:not(:disabled) {
  background: rgba(220, 38, 38, 0.3);
}
</style>
