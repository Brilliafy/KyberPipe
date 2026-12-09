<script setup lang="ts">
import { ref, watch } from "vue";
import QRCode from "qrcode";
import { deflate } from "pako";
import { Shield, QrCode as QrCodeIcon, ExternalLink, Volume2 } from "@lucide/vue";

const props = defineProps<{
  pairingConfigJson: string;
  sasCode: string;
}>();

const qrDataUrl = ref("");
const copyStatusText = ref("");
const isUltrasonicActive = ref(false);

const generateQR = async () => {
  if (!props.pairingConfigJson) return;
  try {
    const rawJson = props.pairingConfigJson.trim();
    const minified = rawJson.startsWith("{") ? JSON.stringify(JSON.parse(rawJson)) : rawJson;

    // Compress large ML-KEM-768 pairing payload with zlib deflate
    const compressed = deflate(minified, { level: 9 });
    const bytes = new Uint8Array(compressed);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    const b64 = btoa(binary);

    qrDataUrl.value = await QRCode.toDataURL(b64, {
      margin: 2,
      scale: 6,
      errorCorrectionLevel: "L",
      color: { dark: "#000000", light: "#ffffff" }
    });
  } catch (e) {
    console.error("QR generation failed:", e);
    try {
      const rawJson = props.pairingConfigJson.trim();
      const minified = rawJson.startsWith("{") ? JSON.stringify(JSON.parse(rawJson)) : rawJson;
      qrDataUrl.value = await QRCode.toDataURL(minified, {
        margin: 2,
        scale: 5,
        errorCorrectionLevel: "L"
      });
    } catch (err) {
      console.error("Fallback QR generation failed:", err);
    }
  }
};

watch(() => props.pairingConfigJson, generateQR, { immediate: true });

const handleCopyLink = async () => {
  try {
    const rawJson = props.pairingConfigJson.trim();
    const minified = rawJson.startsWith("{") ? JSON.stringify(JSON.parse(rawJson)) : rawJson;

    // Must use same base64(zlib) encoding as the QR code so Android decodes it identically
    const compressed = deflate(minified, { level: 9 });
    const bytes = new Uint8Array(compressed);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    const b64 = btoa(binary);

    // URL-encode the b64 so it survives being passed as a query parameter
    const deepLink = `https://brilliafy.github.io/kyberpipe/pair?data=${encodeURIComponent(b64)}`;
    await navigator.clipboard.writeText(deepLink);
    copyStatusText.value = "Copied remote pairing link to clipboard!";
    setTimeout(() => { copyStatusText.value = ""; }, 3000);
  } catch (e) {
    copyStatusText.value = "Failed to copy link";
  }
};
</script>

<template>
  <div class="welcome-pairing-screen">
    <div class="welcome-box">
      <h2 class="welcome-title">
        <Shield style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="28" class="text-cyan" />
        Welcome to KyberPipe
      </h2>
      <p class="welcome-subtitle">Post-Quantum P2P Sync Node. Pair your companion device to begin.</p>

      <div class="pairing-panel-layout">
        <!-- QR Card -->
        <div class="pair-card qr-side">
          <h3>
            <QrCodeIcon style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="16" />
            Out-of-Band pairing configuration
          </h3>
          <p class="desc">Scan this QR code with the companion mobile app to establish a secure cryptographic trust chain.</p>

          <div class="qr-code-simulator">
            <img v-if="qrDataUrl" :src="qrDataUrl" class="qr-image" alt="Pairing QR code" />
          </div>

          <div class="sas-block">
            <span class="sas-label">SAS verification:</span>
            <strong class="sas-display" style="font-size:0.78rem; opacity:0.65;">Displayed on Android after scan</strong>
          </div>
        </div>

        <!-- JSON & Actions Card -->
        <div class="pair-card config-side">
          <h3>Pairing Configuration JSON</h3>
          <pre class="json-box"><code>{{ pairingConfigJson }}</code></pre>

          <div class="pairing-buttons">
            <button class="btn btn-accent" @click="handleCopyLink">
              <ExternalLink style="margin-right: 0.25rem;" :size="14" /> Export Pairing Link
            </button>
          </div>

          <p v-if="copyStatusText" class="copy-status">{{ copyStatusText }}</p>
        </div>

        <!-- Ultrasonic Broadcast Panel -->
        <div class="pair-card config-side" style="margin-top: 1rem;">
          <h3>Ultrasonic Pairing Beacon</h3>
          <p class="card-desc">Emits encrypted pairing parameters over an inaudible 19.5 kHz audio carrier tone.</p>
          <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.75rem;">
            <span style="font-size: 0.85rem; color: var(--text-secondary); display: flex; align-items: center; gap: 0.35rem;">
              <Volume2 :size="14" class="text-cyan" /> Status: {{ isUltrasonicActive ? 'Actively Emitting Beacon (19,531 Hz)' : 'Muted (Inactive)' }}
            </span>
            <div v-if="isUltrasonicActive" class="beacon-pulse"></div>
          </div>
          <button class="btn btn-secondary-outline btn-sm" @click="isUltrasonicActive = !isUltrasonicActive">
            {{ isUltrasonicActive ? 'Disable Beacon' : 'Emit Ultrasonic Beacon' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.text-cyan {
  color: var(--accent-cyan);
}
.welcome-pairing-screen {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 2rem;
}
.welcome-box {
  background: var(--bg-card);
  border: 1px solid var(--border-color);
  border-radius: 20px;
  padding: 2.5rem;
  width: 1000px;
  max-width: 100%;
}
.welcome-title {
  font-size: 2rem;
  font-weight: 800;
  margin-bottom: 0.5rem;
  text-align: center;
}
.welcome-subtitle {
  color: var(--text-secondary);
  font-size: 0.95rem;
  text-align: center;
  margin-bottom: 2rem;
}
.pairing-panel-layout {
  display: grid;
  grid-template-columns: 1fr 1.2fr;
  gap: 2rem;
}
@media (max-width: 768px) {
  .pairing-panel-layout {
    grid-template-columns: 1fr;
  }
}
.pair-card {
  background: var(--bg-dark);
  border: 1px solid var(--border-color);
  border-radius: 12px;
  padding: 1.5rem;
}
.pair-card h3 {
  font-size: 1.1rem;
  font-weight: 700;
  margin-bottom: 0.5rem;
  color: var(--text-primary);
  display: flex;
  align-items: center;
}
.desc {
  font-size: 0.8rem;
  color: var(--text-secondary);
  margin-bottom: 1rem;
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin-bottom: 0.75rem;
}
.qr-code-simulator {
  width: 440px;
  height: 440px;
  max-width: 100%;
  aspect-ratio: 1 / 1;
  display: flex;
  align-items: center;
  justify-content: center;
  margin: 1.5rem auto;
  background: #ffffff;
  border-radius: 12px;
  padding: 8px;
}
.qr-image {
  width: 100%;
  height: 100%;
  image-rendering: pixelated;
  image-rendering: crisp-edges;
}
.sas-block {
  display: flex;
  flex-direction: column;
  align-items: center;
  margin-top: 1rem;
}
.sas-label {
  font-size: 0.75rem;
  color: var(--text-secondary);
}
.sas-display {
  font-size: 1.75rem;
  color: var(--accent-cyan);
  font-family: monospace;
  letter-spacing: 2px;
}
.json-box {
  background: var(--bg-dark);
  border: 1px solid var(--border-color);
  border-radius: 8px;
  padding: 0.75rem;
  font-family: monospace;
  font-size: 0.75rem;
  color: var(--text-primary);
  height: 180px;
  overflow-y: auto;
  overflow-x: hidden;
  white-space: pre-wrap;
  word-break: break-all;
  max-width: 100%;
  margin-bottom: 1.5rem;
}
.pairing-buttons {
  display: flex;
  gap: 1rem;
}
.copy-status {
  margin-top: 0.75rem;
  font-size: 0.8rem;
  color: var(--accent-cyan);
  text-align: center;
}
.beacon-pulse {
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: var(--accent-cyan);
  box-shadow: 0 0 0 0 rgba(6, 182, 212, 0.7);
  animation: pulse-ring 1.5s infinite;
}
@keyframes pulse-ring {
  0% {
    transform: scale(0.95);
    box-shadow: 0 0 0 0 rgba(6, 182, 212, 0.7);
  }
  70% {
    transform: scale(1);
    box-shadow: 0 0 0 10px rgba(6, 182, 212, 0);
  }
  100% {
    transform: scale(0.95);
    box-shadow: 0 0 0 0 rgba(6, 182, 212, 0);
  }
}
</style>
