<script setup lang="ts">
defineProps<{
  show: boolean;
  sasInput: string;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "update:sasInput", value: string): void;
  (e: "confirm", code: string): void;
  (e: "reject"): void;
}>();
</script>

<template>
  <div class="flatpak-modal-overlay" v-if="show" @click.self="emit('close')">
    <div class="flatpak-modal-card sas-card">
      <h3>Verify Security Code</h3>
      <p class="card-desc">Your Android device displays a short code. Type it here exactly:</p>
      <div class="input-wrapper">
        <input
          :value="sasInput"
          @input="emit('update:sasInput', ($event.target as HTMLInputElement).value)"
          type="text"
          placeholder="e.g. ABCDEFG"
          autocomplete="off"
          spellcheck="false"
          class="sas-code-input"
          @keyup.enter="emit('confirm', sasInput)"
        />
      </div>
      <p class="card-desc">If the code matches the one on your phone, pairing proceeds securely.</p>
      <div class="modal-actions">
        <button class="btn btn-danger" @click="emit('reject')">Don't Match</button>
        <button class="btn btn-primary" @click="emit('confirm', sasInput)">Verify & Pair</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.sas-card {
  max-width: 420px;
  text-align: center;
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin: 0.5rem 0;
}
.input-wrapper {
  margin: 1.5rem 0;
}
.sas-code-input {
  width: 100%;
  padding: 0.75rem 1rem;
  font-size: 1.1rem;
  text-align: center;
  letter-spacing: 0.25rem;
  text-transform: uppercase;
  background: var(--bg-dark);
  color: var(--text-primary);
  border: 1px solid var(--border-color, #2a3350);
  border-radius: 8px;
}
.modal-actions {
  display: flex;
  justify-content: center;
  gap: 0.75rem;
  margin-top: 1rem;
}
.btn-danger {
  background: rgba(220, 38, 38, 0.15);
  color: #f87171;
  border: 1px solid rgba(220, 38, 38, 0.4);
}
.btn-danger:hover {
  background: rgba(220, 38, 38, 0.3);
}
</style>
