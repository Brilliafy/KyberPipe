<script setup lang="ts">
defineProps<{
  show: boolean;
  localMethod: string;
  pairingQrUrl: string;
  pairingQrData: string;
}>();

const emit = defineEmits<{
  (e: "close"): void;
}>();
</script>

<template>
  <div class="flatpak-modal-overlay" v-if="show" @click.self="emit('close')">
    <div class="flatpak-modal-card qr-card">
      <h3>📱 Scan with Android</h3>
      <p class="card-desc">
        Open KyberPipe on your Android and scan this QR code to pair via <strong>{{ localMethod }}</strong>.
      </p>
      <div class="qr-container">
        <img v-if="pairingQrUrl" :src="pairingQrUrl" class="qr-img" alt="Pairing QR" />
      </div>
      <p class="qr-data-text">{{ pairingQrData }}</p>
      <div class="modal-actions">
        <button class="btn btn-primary" @click="emit('close')">Done</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.qr-card {
  max-width: 480px;
  text-align: center;
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin: 0.5rem 0;
}
.qr-container {
  background: white;
  border-radius: 12px;
  padding: 12px;
  margin: 1rem auto;
  width: 280px;
}
.qr-img {
  width: 100%;
  image-rendering: pixelated;
}
.qr-data-text {
  font-size: 0.7rem;
  color: var(--text-secondary);
  word-break: break-all;
  max-width: 100%;
}
.modal-actions {
  display: flex;
  justify-content: center;
  margin-top: 1rem;
}
</style>
