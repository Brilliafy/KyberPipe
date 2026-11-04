<script setup lang="ts">
import type { Component } from "vue";
import type { MediaState } from "../composables/useMedia";

defineProps<{
  isPaired: boolean;
  mediaState: MediaState | null;
  getMediaIcon: (title: string) => Component;
}>();

const emit = defineEmits<{
  (e: "mediaAction", actionIndex: number): void;
}>();
</script>

<template>
  <div 
    v-if="isPaired && mediaState && mediaState.title"
    class="persistent-media-bar"
  >
    <div class="media-art-container">
      <img 
        :src="mediaState.album_art || 'data:image/svg+xml;utf8,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><rect width=%22100%22 height=%22100%22 fill=%22%231e293b%22/><text x=%2250%22 y=%2255%22 font-size=%2230%22 fill=%22white%22 text-anchor=%22middle%22 font-family=%22sans-serif%22>🎵</text></svg>'" 
        class="media-art" 
        alt="Album Art" 
      />
    </div>
    <div class="media-info">
      <div class="media-title">{{ mediaState.title }}</div>
      <div class="media-artist">{{ mediaState.artist }}</div>
    </div>
    <div class="media-controls">
      <button 
        v-for="act in mediaState.actions"
        :key="act.index"
        class="media-control-btn"
        @click="emit('mediaAction', act.index)"
        :title="act.title"
      >
        <component 
          :is="getMediaIcon(act.title)" 
          :size="18" 
        />
      </button>
    </div>
  </div>
</template>

<style scoped>
.persistent-media-bar {
  display: flex;
  align-items: center;
  gap: 1.25rem;
  background: rgba(30, 41, 59, 0.7);
  backdrop-filter: blur(12px);
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-radius: 12px;
  padding: 0.75rem 1.25rem;
  margin: 1.5rem;
  position: sticky;
  bottom: 1.5rem;
  box-shadow: 0 10px 30px -10px rgba(0, 0, 0, 0.5);
  z-index: 100;
}
.media-art-container {
  width: 48px;
  height: 48px;
  border-radius: 8px;
  overflow: hidden;
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
  background: #0f172a;
  flex-shrink: 0;
}
.media-art {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
.media-info {
  flex: 1;
  min-width: 0;
}
.media-title {
  font-weight: 700;
  font-size: 0.95rem;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.media-artist {
  font-size: 0.8rem;
  color: #94a3b8;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 0.15rem;
}
.media-controls {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}
.media-control-btn {
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.08);
  color: #cbd5e1;
  width: 36px;
  height: 36px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: all 0.2s ease;
}
.media-control-btn:hover {
  background: rgba(255, 255, 255, 0.15);
  color: #ffffff;
  transform: scale(1.05);
}
.media-control-btn:active {
  transform: scale(0.95);
}
</style>
