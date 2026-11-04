<script setup lang="ts">
import { 
  Clipboard as ClipboardIcon, 
  Bell, 
  Sun, 
  FolderOpen, 
  CheckCircle 
} from "@lucide/vue";
import type { ClipboardRecord, UnifiedNotification } from "../../types";

defineProps<{
  pairedDeviceName: string;
  pairedDevicePicture: string;
  clipboardItems: ClipboardRecord[];
  displayNotifications: UnifiedNotification[];
  currentLux: number;
  fileAccessGrantedDesktop: boolean;
  fileAccessGrantedPhone: boolean;
  isConnected: boolean;
}>();

const emit = defineEmits<{
  (e: "navigate", tab: string): void;
}>();
</script>

<template>
  <div class="connected-dashboard">
    <div class="dashboard-header-profile">
      <div class="profile-info-block">
        <div class="avatar-block">
          <img 
            :src="pairedDevicePicture || 'data:image/svg+xml;utf8,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><circle cx=%2250%22 cy=%2250%22 r=%2250%22 fill=%22%2306B6D4%22/><text x=%2250%22 y=%2260%22 font-size=%2235%22 fill=%22white%22 text-anchor=%22middle%22 font-weight=%22bold%22>PH</text></svg>'" 
            alt="Companion avatar" 
          />
        </div>
        <div>
          <h2 style="font-weight: 800; color: white;">Connected Node: {{ pairedDeviceName }}</h2>
          <p style="color: var(--accent-cyan); font-size: 0.85rem; font-weight: 700; display: flex; align-items: center; gap: 0.25rem;">
            <CheckCircle :size="12" /> Secure Post-Quantum KEM Tunnel established
          </p>
        </div>
      </div>
      <button class="btn btn-secondary" @click="emit('navigate', 'settings')">
        Edit Profile
      </button>
    </div>

    <div class="dashboard-widgets-grid">
      <!-- Clipboard widget -->
      <div class="widget-card clipboard-widget" @click="emit('navigate', 'clipboard')">
        <div class="widget-header">
          <h4>
            <ClipboardIcon style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="16" />
            Live Sync Clipboard
          </h4>
          <span>View All &rarr;</span>
        </div>
        <div class="widget-body">
          <div class="mini-clipboard-list" v-if="clipboardItems.length > 0">
            <div v-for="item in clipboardItems.slice(0, 3)" :key="item.id" class="mini-item">
              <span class="source-lbl" :class="item.source">{{ item.source === 'pc' ? 'PC' : 'Mobile' }}</span>
              <p class="mini-text">{{ item.text }}</p>
            </div>
          </div>
          <p v-else class="empty-widget-text">No synced clipboard payloads yet.</p>
        </div>
      </div>

      <!-- Notifications widget -->
      <div class="widget-card notifications-widget" @click="emit('navigate', 'notifications')">
        <div class="widget-header">
          <h4>
            <Bell style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="16" />
            Active Notifications
          </h4>
          <span>View All &rarr;</span>
        </div>
        <div class="widget-body">
          <div class="mini-notif-list" v-if="displayNotifications.length > 0">
            <div v-for="notif in displayNotifications.slice(0, 3)" :key="notif.id" class="mini-item">
              <span class="source-lbl" :class="notif.type">{{ notif.type === 'local' ? 'PC' : 'Mobile' }}</span>
              <p class="mini-text"><strong>{{ notif.title }}</strong>: {{ notif.body }}</p>
            </div>
          </div>
          <p v-else class="empty-widget-text">No active notification events logged.</p>
        </div>
      </div>

      <!-- Ambient light gauge widget -->
      <div class="widget-card light-widget" @click="emit('navigate', 'light')">
        <div class="widget-header">
          <h4>
            <Sun style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="16" />
            Ambient Light Telemetry
          </h4>
          <span>Run Sandbox &rarr;</span>
        </div>
        <div class="widget-body text-center">
          <div class="lux-label-big">{{ currentLux }} <span style="font-size: 1.25rem;">lux</span></div>
          <div class="lux-range-indicator">
            <div class="lux-bar" :style="{ width: Math.min((currentLux / 1000) * 100, 100) + '%' }"></div>
          </div>
          <p class="card-desc">Real-time light level reported by companion light sensor</p>
        </div>
      </div>

      <!-- Files Manager widget -->
      <div class="widget-card files-widget" @click="emit('navigate', 'files')">
        <div class="widget-header">
          <h4>
            <FolderOpen style="display:inline-block; vertical-align:middle; margin-right:0.25rem;" :size="16" />
            P2P File Explorer
          </h4>
          <span>Explore &rarr;</span>
        </div>
        <div class="widget-body">
          <div class="files-status-block">
            <div class="status-indicator-pair">
              <span>PC Access:</span>
              <span class="badge" :class="{ ok: fileAccessGrantedDesktop }">
                {{ fileAccessGrantedDesktop ? 'Granted' : 'Pending' }}
              </span>
            </div>
            <div class="status-indicator-pair">
              <span>Phone Access:</span>
              <span class="badge" :class="{ ok: fileAccessGrantedPhone }">
                {{ fileAccessGrantedPhone ? 'Granted' : 'Pending' }}
              </span>
            </div>
          </div>
          <button class="btn btn-primary btn-sm btn-full" style="margin-top: 1rem;">
            Access Folder System
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.connected-dashboard {
  display: flex;
  flex-direction: column;
  gap: 1.5rem;
}
.dashboard-header-profile {
  background: var(--bg-card);
  border: 1px solid var(--border-color);
  padding: 1.5rem;
  border-radius: 16px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.profile-info-block {
  display: flex;
  align-items: center;
  gap: 1rem;
}
.avatar-block {
  width: 55px;
  height: 55px;
  border-radius: 50%;
  overflow: hidden;
  border: 2px solid var(--accent-cyan);
}
.avatar-block img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
.dashboard-widgets-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 1.5rem;
}
@media (max-width: 1024px) {
  .dashboard-widgets-grid {
    grid-template-columns: 1fr;
  }
}
.widget-card {
  background: var(--bg-card);
  border: 1px solid var(--border-color);
  padding: 1.5rem;
  border-radius: 16px;
  cursor: pointer;
  transition: all 0.3s ease;
}
.widget-card:hover {
  transform: translateY(-2px);
  border-color: var(--accent-cyan);
  box-shadow: 0 4px 20px rgba(6, 182, 212, 0.15);
}
.widget-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid var(--border-color);
  padding-bottom: 0.75rem;
  margin-bottom: 1rem;
}
.widget-header h4 {
  font-size: 1.05rem;
  font-weight: 800;
  color: var(--text-primary);
  display: flex;
  align-items: center;
}
.widget-header span {
  font-size: 0.8rem;
  color: var(--text-secondary);
}
.widget-body {
  min-height: 120px;
}
.mini-clipboard-list, .mini-notif-list {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.mini-item {
  display: flex;
  gap: 0.5rem;
  align-items: center;
  background: var(--bg-dark);
  padding: 0.5rem;
  border-radius: 6px;
}
.source-lbl {
  font-size: 0.65rem;
  font-weight: bold;
  padding: 0.1rem 0.35rem;
  border-radius: 3px;
}
.source-lbl.pc, .source-lbl.local {
  background: rgba(99, 102, 241, 0.2);
  color: var(--accent-indigo);
}
.source-lbl.phone, .source-lbl.remote {
  background: rgba(6, 182, 212, 0.2);
  color: var(--accent-cyan);
}
.mini-text {
  font-size: 0.8rem;
  color: var(--text-primary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  flex: 1;
}
.empty-widget-text {
  color: var(--text-secondary);
  font-size: 0.85rem;
  text-align: center;
  padding: 2.5rem 0;
}
.lux-label-big {
  font-size: 2.5rem;
  font-weight: 800;
  color: #f59e0b;
}
.lux-range-indicator {
  background: #334155;
  height: 8px;
  border-radius: 4px;
  width: 100%;
  margin: 0.75rem 0;
  overflow: hidden;
}
.lux-bar {
  background: #f59e0b;
  height: 100%;
  transition: width 0.3s ease;
}
.card-desc {
  font-size: 0.8rem;
  color: var(--text-secondary);
}
.files-status-block {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.status-indicator-pair {
  display: flex;
  justify-content: space-between;
  font-size: 0.85rem;
}
.badge {
  background: rgba(239, 68, 68, 0.15);
  color: #ef4444;
  font-weight: 700;
  padding: 0.1rem 0.4rem;
  border-radius: 4px;
  font-size: 0.75rem;
}
.badge.ok {
  background: rgba(34, 197, 94, 0.15);
  color: #22c55e;
}
.btn-full {
  width: 100%;
}
.text-center {
  text-align: center;
}
</style>
