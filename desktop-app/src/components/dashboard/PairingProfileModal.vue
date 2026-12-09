<script setup lang="ts">
import { ref } from "vue";
import { Camera } from "@lucide/vue";

defineProps<{
  modelValue: boolean;
}>();

const emit = defineEmits<{
  (e: "update:modelValue", value: boolean): void;
  (e: "completePairing", name: string, pic: string): void;
}>();

const inputDeviceName = ref("");
const inputDevicePic = ref("");
const fileInputRef = ref<HTMLInputElement | null>(null);

const triggerFilePicker = () => {
  if (fileInputRef.value) {
    fileInputRef.value.click();
  }
};

const handleFileChange = (event: Event) => {
  const target = event.target as HTMLInputElement;
  if (target.files && target.files[0]) {
    const reader = new FileReader();
    reader.onload = (e) => {
      if (e.target?.result) {
        inputDevicePic.value = e.target.result as string;
      }
    };
    reader.readAsDataURL(target.files[0]);
  }
};

const submitPairingDetails = () => {
  emit("completePairing", inputDeviceName.value.trim() || "Android Phone", inputDevicePic.value);
  emit("update:modelValue", false);
};
</script>

<template>
  <div class="modal-overlay" v-if="modelValue" @click.self="emit('update:modelValue', false)">
    <div class="modal-content text-center">
      <h3>Secure Node Pairing Verified</h3>
      <p class="card-desc">Handshake successful! Please give this device a local nickname and profile avatar.</p>

      <div class="avatar-setup-block" style="margin: 1.5rem 0;">
        <div class="avatar-circle-picker mx-auto" @click="triggerFilePicker">
          <img 
            :src="inputDevicePic || 'data:image/svg+xml;utf8,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><circle cx=%2250%22 cy=%2250%22 r=%2250%22 fill=%22%2306B6D4%22/><text x=%2250%22 y=%2260%22 font-size=%2235%22 fill=%22white%22 text-anchor=%22middle%22 font-weight=%22bold%22>PH</text></svg>'" 
            alt="Device Avatar" 
          />
          <div class="picker-hover"><Camera :size="24" style="color:white;" /></div>
        </div>
        <input 
          type="file" 
          ref="fileInputRef" 
          style="display: none;" 
          accept="image/*" 
          @change="handleFileChange" 
        />
      </div>

      <div class="form-group" style="text-align: left; margin-bottom: 1.5rem;">
        <label>Companion Device nickname:</label>
        <input type="text" v-model="inputDeviceName" class="input-text" placeholder="e.g. My Personal Phone" />
      </div>

      <div class="modal-actions">
        <button class="btn btn-primary" @click="submitPairingDetails">
          Save Visual Profile & Connect
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.modal-overlay {
  position: fixed;
  top: 0; left: 0; right: 0; bottom: 0;
  background: rgba(0, 0, 0, 0.8);
  backdrop-filter: blur(8px);
  display: flex;
  justify-content: center;
  align-items: center;
  z-index: 1000;
}
.modal-content {
  background: var(--bg-card);
  border: 1px solid var(--border-color);
  border-radius: 16px;
  width: 450px;
  max-width: 90%;
  padding: 1.5rem;
  box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5);
}
.card-desc {
  font-size: 0.85rem;
  color: var(--text-secondary);
  margin-top: 0.5rem;
}
.avatar-circle-picker {
  position: relative;
  width: 80px;
  height: 80px;
  border-radius: 50%;
  overflow: hidden;
  border: 2px solid var(--accent-cyan);
  cursor: pointer;
}
.avatar-circle-picker img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
.picker-hover {
  position: absolute;
  top: 0; left: 0; right: 0; bottom: 0;
  background: rgba(0, 0, 0, 0.6);
  opacity: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 1.5rem;
  transition: opacity 0.2s ease;
}
.avatar-circle-picker:hover .picker-hover {
  opacity: 1;
}
.mx-auto {
  margin-left: auto;
  margin-right: auto;
}
.text-center {
  text-align: center;
}
.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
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
  justify-content: center;
  margin-top: 1rem;
}
</style>
