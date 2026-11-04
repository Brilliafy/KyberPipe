<script setup lang="ts">
defineProps<{
  show: boolean;
  manualIpInput: string;
  manualPortInput: number | string;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "update:manualIpInput", value: string): void;
  (e: "update:manualPortInput", value: number | string): void;
  (e: "submit"): void;
}>();
</script>

<template>
  <div class="flatpak-modal-overlay" v-if="show" @click.self="emit('close')">
    <div class="flatpak-modal-card manual-ip-card">
      <h3>Manual IP / DDNS</h3>
      <p class="card-desc">Enter the desktop's LAN IP or DDNS hostname and port.</p>
      <div class="form-group">
        <label>IP Address or Hostname</label>
        <input 
          type="text" 
          :value="manualIpInput" 
          @input="emit('update:manualIpInput', ($event.target as HTMLInputElement).value)" 
          class="input-text" 
          placeholder="192.168.1.11 or desktop.example.com" 
        />
      </div>
      <div class="form-group">
        <label>Port</label>
        <input 
          type="number" 
          :value="manualPortInput" 
          @input="emit('update:manualPortInput', ($event.target as HTMLInputElement).value)" 
          class="input-text" 
          placeholder="9876" 
        />
      </div>
      <p class="card-desc">A QR will be generated for the Android app to scan.</p>
      <div class="modal-actions">
        <button class="btn btn-secondary" @click="emit('close')">Cancel</button>
        <button class="btn btn-primary" @click="emit('submit')">Generate QR</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.manual-ip-card {
  max-width: 420px;
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin: 0.5rem 0;
}
.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  text-align: left;
  margin: 1rem 0;
}
.form-group label {
  font-size: 0.85rem;
  color: var(--text-secondary);
}
.input-text {
  background: var(--bg-dark);
  border: 1px solid var(--border-color);
  color: var(--text-primary);
  padding: 0.5rem 0.75rem;
  border-radius: 6px;
  font-size: 0.9rem;
  outline: none;
}
.modal-actions {
  display: flex;
  justify-content: flex-end;
  gap: 0.75rem;
  margin-top: 1rem;
}
</style>
