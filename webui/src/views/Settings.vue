<template>
  <div class="settings-container">
    <div class="settings-nav glass">
      <div class="nav-scroll-wrapper">
        <button v-for="s in sections" :key="s.id" 
          class="nav-btn no-transition" :class="{ active: activeSection === s.id }"
          @click="activeSection = s.id">
          <component :is="s.iconComp" :size="18" /> {{ $t('settings.' + s.id) }}
        </button>
      </div>
    </div>

    <div class="settings-content glass">
      <!-- Transition wrapper for content -->
      <transition name="fade" mode="out-in">
        <div :key="activeSection">
          <!-- Server Settings -->
          <section v-if="activeSection === 'server'" class="config-section">
            <h3><Server :size="20" /> {{ $t('set.serverTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.serverBanner') }}</span>
            </div>
            <div class="form-grid">
              <div class="form-item">
                <label>{{ $t('set.host') }}</label>
                <input :value="serverConfig.host" disabled />
              </div>
              <div class="form-item">
                <label>{{ $t('set.port') }}</label>
                <input :value="serverConfig.port" disabled />
              </div>
              <div class="form-item">
                <label>{{ $t('set.dbPath') }}</label>
                <input :value="serverConfig.db_path" disabled />
              </div>
              <div class="form-item">
                <label>{{ $t('set.davRoot') }}</label>
                <input :value="serverConfig.dav_root" disabled />
              </div>
              <div class="form-item">
                <label>{{ $t('set.logLevel') }}</label>
                <select :value="serverConfig.log_level" disabled>
                  <option>DEBUG</option><option>INFO</option><option>WARNING</option><option>ERROR</option>
                </select>
              </div>
            </div>
          </section>

          <!-- Apple Device Config -->
          <section v-if="activeSection === 'apple-config'" class="config-section">
            <h3><Smartphone :size="20" /> {{ $t('set.appleTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.appleBanner') }}</span>
            </div>
            <div class="form-grid">
              <div class="form-item full">
                <label>{{ $t('set.serverAddress') }}</label>
                <input v-model="appleConfigHost" :placeholder="$t('set.serverAddressPlaceholder')" />
                <p class="help-text" style="color: var(--text-muted); font-size: 12px; margin-top: 4px;">{{ $t('set.serverAddressHelp') }}</p>
              </div>
              <div class="form-item full" style="margin-top: 8px;">
                <button class="btn-sm btn-primary" @click="downloadAppleConfig">
                  <Download :size="16" /> {{ $t('set.downloadConfig') }}
                </button>
              </div>
            </div>

            <div class="apple-qr-card">
              <div class="apple-qr-head">
                <h4>{{ $t('set.qrTitle') }}</h4>
                <p>{{ $t('set.qrDesc') }}</p>
              </div>
              <div class="apple-qr-body">
                <img v-if="appleConfigQr" :src="appleConfigQr" class="apple-qr-img" alt="Apple config QR" />
                <div v-else class="apple-qr-empty">{{ $t('set.qrEmpty') }}</div>
                <button class="btn-sm" @click="loadAppleConfigQr" :disabled="appleQrLoading">
                  <RotateCw :size="14" :class="{ spinning: appleQrLoading }" /> {{ appleConfigQr ? $t('set.refreshQr') : $t('set.generateQr') }}
                </button>
              </div>
              <p class="apple-qr-tip">{{ $t('set.qrTip') }}</p>
            </div>

            <div class="apple-guide">
              <h4>{{ $t('set.guideTitle') }}</h4>
              <ol>
                <li v-html="$t('set.guide1')"></li>
                <li>{{ $t('set.guide2') }}</li>
                <li>{{ $t('set.guide3') }}</li>
                <li v-html="$t('set.guide4')"></li>
              </ol>
            </div>
          </section>

          <!-- Reminder Presets -->
          <section v-if="activeSection === 'reminders'" class="config-section">
            <h3><Bell :size="20" /> {{ $t('set.remindersTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.remindersBanner') }}</span>
            </div>

            <div class="reminder-grid">
              <div class="reminder-card">
                <h4>{{ $t('set.presetsNormal') }}</h4>
                <div v-for="(p, i) in reminderPresets" :key="'p'+i" class="reminder-edit-row">
                  <input :value="presetLabel(p)" @change="reminderPresets[i] = presetRaw($event.target.value)" :placeholder="$t('set.presetPlaceholder')" />
                  <button class="btn-icon-danger" @click="reminderPresets.splice(i, 1)" :title="$t('set.delete')">×</button>
                </div>
                <button class="btn-sm" @click="reminderPresets.push('15分钟前')"><Plus :size="14" /> {{ $t('set.addPreset') }}</button>
              </div>

              <div class="reminder-card">
                <h4>{{ $t('set.presetsAllDay') }}</h4>
                <div v-for="(p, i) in reminderAlldayPresets" :key="'ap'+i" class="reminder-edit-row">
                  <input :value="presetLabel(p)" @change="reminderAlldayPresets[i] = presetRaw($event.target.value)" :placeholder="$t('set.presetAllDayPlaceholder')" />
                  <button class="btn-icon-danger" @click="reminderAlldayPresets.splice(i, 1)" :title="$t('set.delete')">×</button>
                </div>
                <button class="btn-sm" @click="reminderAlldayPresets.push('当天上午9点')"><Plus :size="14" /> {{ $t('set.addPreset') }}</button>
              </div>
            </div>

            <div class="reminder-grid" style="margin-top: 20px;">
              <div class="reminder-card">
                <h4>{{ $t('set.defaultsNormal') }}</h4>
                <label v-for="opt in defaultReminderOptions" :key="opt" class="reminder-check-row">
                  <input type="checkbox" :value="opt" v-model="defaultReminders" /> {{ $t(reminderOptionKeys[opt] || opt) }}
                </label>
              </div>
              <div class="reminder-card">
                <h4>{{ $t('set.defaultsAllDay') }}</h4>
                <label v-for="opt in defaultAlldayOptions" :key="opt" class="reminder-check-row">
                  <input type="checkbox" :value="opt" v-model="defaultAlldayReminders" /> {{ $t(reminderOptionKeys[opt] || opt) }}
                </label>
              </div>
            </div>

            <div class="reminder-card" style="margin-top: 20px;">
              <h4>{{ $t('set.browserReminders') }}</h4>
              <label class="reminder-check-row">
                <input type="checkbox" :checked="browserNotificationsEnabled"
                  @change="toggleBrowserNotifications" />
                {{ $t('set.browserRemindersDesc') }}
              </label>
              <p class="form-hint" style="margin: 6px 0 0;">
                {{ $t('set.browserRemindersHint') }}
              </p>
            </div>

            <button class="btn-sm btn-primary" style="margin-top: 24px;" @click="saveReminderSettings">{{ $t('set.saveReminders') }}</button>
          </section>

          <!-- Mount Settings -->
          <section v-if="activeSection === 'mounts'" class="config-section">
            <h3><FolderTree :size="20" /> {{ $t('set.mountsTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.mountsBanner') }}</span>
            </div>
            <div class="mount-list" v-if="mounts.length">
              <div class="mount-header">
                <span class="mh-name">{{ $t('set.mountName') }}</span>
                <span class="mh-path hide-mobile">{{ $t('set.fsPath') }}</span>
                <span class="mh-quota hide-mobile">{{ $t('set.quota') }}</span>
                <span class="mh-actions">{{ $t('set.actions') }}</span>
              </div>
              <div v-for="m in mounts" :key="m.name" class="mount-row" :class="{ editing: editingMount === m.name }">
                <span class="mh-name">{{ m.name }}</span>
                <span class="mh-path hide-mobile">{{ m.path }}</span>
                <span class="mh-quota hide-mobile">{{ m.quota_mb ? m.quota_mb + ' MB' : $t('set.deviceCapacity') }}</span>
                <span class="mh-actions">
                  <button class="btn-edit-sm" @click="startEditMount(m)"><Pencil :size="12" /> <span class="hide-mobile">{{ $t('set.edit') }}</span></button>
                  <button class="btn-edit-sm btn-danger" @click="doDeleteMount(m.name)"><Trash2 :size="12" /> <span class="hide-mobile">{{ $t('set.delete') }}</span></button>
                </span>
              </div>
            </div>
            <div v-else class="empty-logs">{{ $t('set.noMounts') }}</div>

            <!-- Add Mount Form -->
            <transition name="modal">
              <div class="mount-form glass no-transition" v-if="showMountForm">
                <h4>{{ editingMount ? $t('set.editMount') : $t('set.addMount') }}</h4>
                <div class="form-grid">
                  <div class="form-item">
                    <label>{{ $t('set.mountName') }}</label>
                    <input v-model="mountForm.name" :placeholder="$t('set.mountNamePlaceholder')" />
                  </div>
                  <div class="form-item full">
                    <label>{{ $t('set.fsPath') }}</label>
                    <input v-model="mountForm.path" :placeholder="$t('set.fsPathPlaceholder')" />
                  </div>
                  <div class="form-item full">
                    <label>{{ $t('set.quotaLabel') }}</label>
                    <input v-model="mountForm.quota_mb" type="number" min="1" :placeholder="$t('set.quotaPlaceholder')" />
                    <span class="form-hint">{{ $t('set.quotaHint') }}</span>
                  </div>
                </div>
                <div class="dialog-actions" style="display:flex; margin-top:16px; gap: 12px;">
                  <button class="btn-sm" @click="showMountForm = false; editingMount = null">{{ $t('set.cancel') }}</button>
                  <button class="btn-sm btn-primary" @click="saveMount" :disabled="!mountForm.name || !mountForm.path">{{ $t('set.saveMount') }}</button>
                </div>
              </div>
            </transition>
            <button class="btn-tool btn-primary" @click="showAddMountForm" style="margin-top:12px">
              <Plus :size="18" /> {{ $t('set.addMount') }}
            </button>
          </section>

          <!-- MCP Settings -->
          <section v-if="activeSection === 'mcp'" class="config-section">
            <h3><Bot :size="20" /> MCP (Model Context Protocol)</h3>
            <div class="form-grid">
              <div class="form-item full">
                <label class="checkbox-label">
                  <input type="checkbox" :checked="serverConfig.mcp_enabled" disabled />
                  {{ $t('set.mcpEnable') }}
                </label>
              </div>
              <div class="form-item">
                <label>{{ $t('set.mcpPort') }}</label>
                <input :value="serverConfig.mcp_port" disabled />
              </div>
              <div class="form-item">
                <label>{{ $t('set.mcpSafety') }}</label>
                <input :value="$t(mcpSafetyLabel)" disabled />
              </div>
              <div class="form-item full">
                <label class="checkbox-label">
                  <input type="checkbox" :checked="serverConfig.mcp_readonly" disabled />
                  {{ $t('set.mcpReadonly') }}
                </label>
              </div>
            </div>
            <div style="margin-top: 16px; border-top: 1px solid var(--border-base); padding-top: 12px;">
              <h4 style="font-size: 14px; display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">{{ $t('set.apiTokens') }} <span style="font-weight:400; font-size:12px; color:var(--text-muted);">{{ $t('set.apiTokensHint') }}</span></h4>

              <!-- 令牌列表 -->
              <div style="max-height: 250px; overflow-y: auto; padding-right: 8px;">
                <div v-for="t in apiTokens" :key="t.id" class="setting-row" style="padding: 6px 0;">
                  <div class="setting-info">
                    <div v-if="editingTokenId === t.id" style="display:flex; gap:8px; align-items:center; margin-right:16px;">
                      <input v-model="editingTokenNote" @keyup.enter="confirmUpdateTokenNote(t.id)" @keyup.esc="editingTokenId = null" style="flex:1; padding:4px 8px; border:1px solid var(--brand); border-radius:4px; font-size:13px;" ref="tokenNoteInput" />
                      <button class="btn-edit-sm" @click="confirmUpdateTokenNote(t.id)">{{ $t('set.save') }}</button>
                      <button class="btn-edit-sm" @click="editingTokenId = null">{{ $t('set.cancel') }}</button>
                    </div>
                    <div v-else style="font-size:13px; font-weight:500; display:flex; align-items:center; gap:8px;">
                      <span>{{ t.note || t.id.slice(0,8)+'…' }}</span>
                      <button class="btn-inline-edit" @click="startEditTokenNote(t)" :title="$t('set.editNote')"><Pencil :size="12" /></button>
                    </div>
                    <div style="font-size:11px; color:var(--text-muted); display:flex; gap:8px; flex-wrap:wrap;">
                      <span v-for="s in t.scopes" :key="s" class="scope-badge">{{ s }}</span>
                      <span v-if="t.expires_at" style="color:#e67e22;">{{ $t('set.expiresOn').replace('{date}', t.expires_at.slice(0,10)) }}</span>
                      <span v-else style="color:#27ae60;">{{ $t('set.neverExpires') }}</span>
                      <span v-if="t.last_used_at">{{ $t('set.lastUsed').replace('{date}', t.last_used_at.slice(0,10)) }}</span>
                    </div>
                  </div>
                  <div class="setting-control">
                    <button class="btn-sm btn-danger" @click="deleteApiToken(t.id)" style="border-color:#e74c3c; color:#e74c3c; padding:4px 10px; font-size:12px;">{{ $t('set.delete') }}</button>
                  </div>
                </div>
              </div>
              <div v-if="!apiTokens.length" style="padding:8px 0; font-size:13px; color:var(--text-muted);">{{ $t('set.noTokens') }}</div>

              <button class="btn-sm" @click="showCreateToken = true" style="margin-top:8px;">{{ $t('set.createToken') }}</button>

              <!-- 创建令牌弹窗 -->
              <transition name="modal">
                <div v-if="showCreateToken" class="modal-overlay" @click.self="closeTokenDialog()">
                  <div class="modal-dialog" style="max-width:560px;">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                      <h4 style="margin:0;">{{ $t('set.createTokenTitle') }}</h4>
                      <button class="btn-sm" @click="closeTokenDialog()" style="border:none; background:transparent; font-size:20px; cursor:pointer;">×</button>
                    </div>
                    <div v-if="!newTokenResult">
                      <p style="font-size:12px; color:var(--text-muted); margin-bottom:8px;">{{ $t('set.selectScopes') }}</p>
                      <div style="display:grid; grid-template-columns:1fr 1fr; gap:4px; max-height:240px; overflow-y:auto; margin-bottom:12px;">
                        <label v-for="(label, scope) in scopeOptions" :key="scope" class="scope-checkbox">
                          <input type="checkbox" :value="scope" v-model="tokenFormScopes" />
                          <span>{{ $t(label) }}</span>
                        </label>
                      </div>
                      <div style="display:flex; gap:20px; flex-wrap:wrap; margin-bottom:12px;">
                        <div style="display:flex; align-items:center; gap:8px;">
                          <label style="font-size:12px; color:var(--text-muted); white-space:nowrap;">{{ $t('set.note') }}</label>
                          <input v-model="tokenFormNote" :placeholder="$t('set.notePlaceholder')" style="width:200px; padding:6px; border:1px solid var(--border-base); border-radius:4px; font-size:13px;" />
                        </div>
                        <div style="display:flex; align-items:center; gap:8px;">
                          <label style="font-size:12px; color:var(--text-muted); white-space:nowrap;">{{ $t('set.expires') }}</label>
                          <select v-model="tokenFormExpires" style="padding:6px; border:1px solid var(--border-base); border-radius:4px; font-size:13px;">
                            <option value="">{{ $t('set.neverExpires') }}</option>
                            <option value="7">{{ $t('set.days7') }}</option>
                            <option value="30">{{ $t('set.days30') }}</option>
                            <option value="90">{{ $t('set.days90') }}</option>
                            <option value="365">{{ $t('set.year') }}</option>
                            <option value="custom">{{ $t('set.custom') }}</option>
                          </select>
                          <div v-if="tokenFormExpires==='custom'" style="display:flex; align-items:center; gap:4px;">
                             <input v-model="tokenFormCustomDate" type="number" min="1" style="width:60px; padding:4px; border:1px solid var(--border-base); border-radius:4px;" />
                             <span style="font-size:12px; color:var(--text-muted);">{{ $t('set.days') }}</span>
                          </div>
                        </div>
                      </div>
                      <button class="btn-sm btn-primary" @click="createApiToken" :disabled="!tokenFormScopes.length" style="background:var(--brand); color:white; border:none; padding:8px 20px;">{{ $t('set.generateToken') }}</button>
                    </div>
                    <div v-else>
                      <p style="font-size:13px; color:var(--text-muted); margin-bottom:8px;">{{ $t('set.tokenGenerated') }}</p>
                      <div style="display:flex; gap:8px; align-items:center; margin-bottom:12px;">
                        <input :value="newTokenResult.token" readonly style="flex:1; font-family:monospace; font-size:12px; padding:8px; border:1px solid var(--brand); border-radius:4px; background:var(--bg-hover);" @click="$event.target.select()" />
                        <button class="btn-sm" @click="copyToken(newTokenResult.token)" style="white-space:nowrap;">{{ $t('set.copy') }}</button>
                      </div>
                      <p style="font-size:11px; color:var(--text-muted);">{{ $t('set.permissions').replace('{scopes}', newTokenResult.scopes.join(', ')) }}</p>
                      <p v-if="newTokenResult.expires_at" style="font-size:11px; color:var(--text-muted);">{{ $t('set.expiresLabel').replace('{date}', newTokenResult.expires_at.slice(0,10)) }}</p>
                      <button class="btn-sm" @click="closeTokenDialog()" style="margin-top:8px;">{{ $t('set.close') }}</button>
                    </div>
                  </div>
                </div>
              </transition>
            </div>
          </section>

          <!-- App Settings -->
          <section v-if="activeSection === 'app'" class="config-section">
            <h3><Sliders :size="20" /> {{ $t('set.appTitle') }}</h3>
            <div class="settings-list">
              <div v-for="def in editableDefs" :key="def.key">
                <div v-if="!def.showIf || def.showIf(settings)" class="setting-row">
                  <div class="setting-info">
                    <div class="setting-label">{{ $t(def.label) }}</div>
                    <div class="setting-key">{{ def.key }}</div>
                  </div>
                  <div class="setting-control">
                    <template v-if="def.type === 'check'">
                      <input type="checkbox" v-model="settings[def.key]" @change="doUpdate(def.key, settings[def.key])" />
                    </template>
                    <template v-else-if="def.type === 'combo'">
                      <select v-model="settings[def.key]" @change="doUpdate(def.key, settings[def.key])">
                        <option v-for="opt in def.options" :key="opt.val" :value="opt.val">{{ $t(opt.text) }}</option>
                      </select>
                    </template>
                    <template v-else>
                      <div class="input-group">
                        <input v-if="editingKey === def.key" v-model="editValue" :type="def.inputType || 'text'" class="edit-input" />
                        <span v-else class="val-text">{{ settings[def.key] }}</span>
                        <button v-if="editingKey === def.key" class="btn-save-sm" @click="confirmUpdate(def)">{{ $t('set.save') }}</button>
                        <button v-if="editingKey === def.key" class="btn-cancel-sm" @click="editingKey = null">{{ $t('set.cancel') }}</button>
                        <button v-else class="btn-edit-sm" @click="startEdit(def.key, settings[def.key])">{{ $t('set.modify') }}</button>
                      </div>
                    </template>
                  </div>
                </div>
              </div>
            </div>
          </section>


          <!-- Plugins -->
          <section v-if="activeSection === 'plugins'" class="config-section">
            <h3><Puzzle :size="20" /> {{ $t('set.pluginsTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.pluginsBanner') }}</span>
            </div>
            <div class="section-header">
              <span class="plugin-count">{{ $t('set.pluginCount').replace('{n}', plugins.length) }}</span>
              <button class="btn-refresh" @click="loadPlugins" :disabled="pluginsLoading">
                <RotateCw :size="14" :class="{ spinning: pluginsLoading }" /> {{ $t('set.refresh') }}
              </button>
            </div>
            <div v-if="pluginsLoading" class="empty-logs">{{ $t('set.loadingPlugins') }}</div>
            <div v-else-if="!plugins.length" class="empty-logs">{{ $t('set.noPlugins') }}</div>
            <div v-else class="plugin-list">
              <div v-for="p in plugins" :key="p.id" class="plugin-row glass">
                <div class="plugin-info">
                  <b>{{ p.name || p.id }} <small>v{{ p.version || '0.0.0' }}</small></b>
                  <span class="plugin-desc">{{ p.description || $t('set.noDesc') }}</span>
                  <span class="plugin-meta">ID: {{ p.id }} · {{ $t('set.pluginPath') }}{{ p.directory }}</span>
                  <span v-if="p.error" class="plugin-error">{{ $t('set.loadFailed') }}{{ p.error }}</span>
                </div>
                <div class="plugin-actions">
                  <span class="status-tag" :class="{ off: !p.loaded }">
                    {{ p.loaded ? $t('set.loaded') : (p.enabled ? $t('set.notLoaded') : $t('set.disabled')) }}
                  </span>
                  <button class="btn-sm" @click="togglePlugin(p)">{{ p.enabled ? $t('set.disable') : $t('set.enable') }}</button>
                  <button class="btn-sm" @click="reloadPlugin(p)" :disabled="!p.enabled">{{ $t('set.reload') }}</button>
                </div>
              </div>
            </div>
          </section>

          <!-- Backup -->
          <section v-if="activeSection === 'backup'" class="config-section">
            <h3><Download :size="20" /> {{ $t('set.backupTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.backupBanner') }}</span>
            </div>
            <div class="form-grid backup-grid">
              <div class="form-item full">
                <label class="checkbox-label">
                  <input type="checkbox" v-model="backupForm.enabled" @change="saveBackupField('backup_enabled', backupForm.enabled ? 'True' : 'False')" />
                  {{ $t('set.backupEnable') }}
                </label>
              </div>
              <div class="form-item">
                <label>{{ $t('set.backupInterval') }}</label>
                <input type="number" min="1" v-model="backupForm.interval_hours" @change="saveBackupField('backup_interval_hours', backupForm.interval_hours)" />
              </div>
              <div class="form-item">
                <label>{{ $t('set.backupKeep') }}</label>
                <input type="number" min="1" v-model="backupForm.keep_count" @change="saveBackupField('backup_keep_count', backupForm.keep_count)" />
              </div>
              <div class="form-item full">
                <label>{{ $t('set.backupDir') }}</label>
                <input v-model="backupForm.dir" :placeholder="$t('set.backupDirPlaceholder')" @change="saveBackupField('backup_dir', backupForm.dir)" />
              </div>
              <div class="form-item full">
                <label>{{ $t('set.backupPassword') }}</label>
                <input type="password" v-model="backupForm.password" :placeholder="backupPasswordSet ? $t('set.backupPasswordSet') : $t('set.backupPasswordInput')" @change="saveBackupPassword('backup_password', backupForm.password)" />
              </div>
              <div class="form-item">
                <label>{{ $t('set.backupRemote') }}</label>
                <select v-model="backupForm.remote_type" @change="saveBackupField('backup_remote_type', backupForm.remote_type)">
                  <option value="">{{ $t('set.backupRemoteNone') }}</option>
                  <option value="webdav">WebDAV</option>
                  <option value="ftp">FTP / FTPS</option>
                  <option value="sftp">SFTP</option>
                  <option value="s3">{{ $t('set.backupS3Option') }}</option>
                </select>
              </div>
              <template v-if="backupForm.remote_type === 'webdav'">
                <div class="form-item full">
                  <label>{{ $t('set.backupWebdavUrl') }}</label>
                  <input v-model="backupForm.webdav_url" placeholder="https://dav.example.com/backups" @change="saveBackupField('backup_webdav_url', backupForm.webdav_url)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupWebdavUser') }}</label>
                  <input v-model="backupForm.webdav_username" @change="saveBackupField('backup_webdav_username', backupForm.webdav_username)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupWebdavPassword') }}</label>
                  <input type="password" v-model="backupForm.webdav_password" :placeholder="backupWebdavPasswordSet ? $t('set.backupPasswordSet') : $t('set.backupRemotePassword')" @change="saveBackupPassword('backup_webdav_password', backupForm.webdav_password)" />
                </div>
              </template>
              <template v-if="backupForm.remote_type === 'ftp'">
                <div class="form-item">
                  <label>{{ $t('set.backupFtpServer') }}</label>
                  <input v-model="backupForm.ftp_host" @change="saveBackupField('backup_ftp_host', backupForm.ftp_host)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupFtpPort') }}</label>
                  <input type="number" v-model="backupForm.ftp_port" @change="saveBackupField('backup_ftp_port', backupForm.ftp_port)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupFtpUser') }}</label>
                  <input v-model="backupForm.ftp_username" @change="saveBackupField('backup_ftp_username', backupForm.ftp_username)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupFtpPassword') }}</label>
                  <input type="password" v-model="backupForm.ftp_password" :placeholder="backupFtpPasswordSet ? $t('set.backupPasswordSet') : $t('set.backupFtpPassword')" @change="saveBackupPassword('backup_ftp_password', backupForm.ftp_password)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupFtpPath') }}</label>
                  <input v-model="backupForm.ftp_path" @change="saveBackupField('backup_ftp_path', backupForm.ftp_path)" />
                </div>
                <div class="form-item">
                  <label class="checkbox-label"><input type="checkbox" v-model="backupForm.ftp_tls" @change="saveBackupField('backup_ftp_tls', backupForm.ftp_tls ? 'True' : 'False')" /> {{ $t('set.backupFtpTls') }}</label>
                </div>
              </template>
              <template v-if="backupForm.remote_type === 'sftp'">
                <div class="form-item">
                  <label>{{ $t('set.backupSftpServer') }}</label>
                  <input v-model="backupForm.sftp_host" @change="saveBackupField('backup_sftp_host', backupForm.sftp_host)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupSftpPort') }}</label>
                  <input type="number" v-model="backupForm.sftp_port" @change="saveBackupField('backup_sftp_port', backupForm.sftp_port)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupSftpUser') }}</label>
                  <input v-model="backupForm.sftp_username" @change="saveBackupField('backup_sftp_username', backupForm.sftp_username)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupSftpPassword') }}</label>
                  <input type="password" v-model="backupForm.sftp_password" :placeholder="backupSftpPasswordSet ? $t('set.backupPasswordSet') : $t('set.backupSftpPassword')" @change="saveBackupPassword('backup_sftp_password', backupForm.sftp_password)" />
                </div>
                <div class="form-item">
                  <label>{{ $t('set.backupSftpPath') }}</label>
                  <input v-model="backupForm.sftp_path" @change="saveBackupField('backup_sftp_path', backupForm.sftp_path)" />
                </div>
              </template>
              <template v-if="backupForm.remote_type === 's3'">
                <div class="form-item full">
                  <label>{{ $t('set.backupS3Prefix') }}</label>
                  <input v-model="backupForm.s3_prefix" @change="saveBackupField('backup_s3_prefix', backupForm.s3_prefix)" />
                </div>
              </template>
            </div>
            <div class="backup-actions">
              <button class="btn-sm btn-primary" @click="runBackupNow" :disabled="backupRunning">
                <Download :size="14" /> {{ backupRunning ? $t('set.backingUp') : $t('set.runBackupNow') }}
              </button>
              <button class="btn-sm" @click="loadBackupStatus">
                <RotateCw :size="14" /> {{ $t('set.refreshStatus') }}
              </button>
              <span v-if="backupStatus.last_run" class="backup-last">{{ $t('set.lastBackup') }}{{ backupStatus.last_run.replace('T', ' ').split('.')[0] }}</span>
            </div>
            <div v-if="backupStatus.last_error" class="ffmpeg-error">{{ $t('set.backupError') }}{{ backupStatus.last_error }}</div>
            <div v-if="backupStatus.remote_status" class="backup-remote">{{ $t('set.remoteStatus') }}{{ backupStatus.remote_status }}</div>
            <div v-if="backupStatus.files && backupStatus.files.length" class="backup-files">
              <h4>{{ $t('set.recentBackups') }}</h4>
              <div v-for="f in backupStatus.files" :key="f.name" class="backup-file-row">
                <span>{{ f.name }}</span>
                <span class="backup-size">{{ (f.size / 1024).toFixed(1) }} KB · {{ (f.mtime || '').replace('T', ' ').split('.')[0] }}</span>
                <button class="btn-sm" @click="restoreBackupFile(f)">{{ $t('set.restore') }}</button>
              </div>
            </div>
          </section>

          <!-- Media tools -->
          <section v-if="activeSection === 'media'" class="config-section">
            <h3><Film :size="20" /> {{ $t('set.mediaTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.mediaBanner') }}</span>
            </div>

            <div class="ffmpeg-status-card glass">
              <div class="ffmpeg-status-head">
                <span class="status-dot" :class="ffmpegStatus.available ? 'ok' : 'fail'"></span>
                <strong>{{ ffmpegStatus.available ? $t('set.ffmpegReady') : $t('set.ffmpegMissing') }}</strong>
                <span v-if="ffmpegStatus.version" class="ffmpeg-version">{{ ffmpegStatus.version }}</span>
              </div>
              <div v-if="ffmpegStatus.path" class="ffmpeg-path">{{ $t('set.ffmpegPath') }}<code>{{ ffmpegStatus.path }}</code></div>
              <div v-if="ffmpegStatus.install && ffmpegStatus.install.status === 'downloading'" class="ffmpeg-install-line">
                {{ ffmpegStatus.install.message || $t('set.ffmpegDownloading') }}
                <span v-if="ffmpegStatus.install.progress">({{ ffmpegStatus.install.progress }}%)</span>
              </div>
              <div v-if="ffmpegStatus.install && ffmpegStatus.install.status === 'error'" class="ffmpeg-error">
                {{ $t('set.ffmpegDownloadError') }}{{ ffmpegStatus.install.error }}
              </div>
              <div class="ffmpeg-actions">
                <button class="btn-sm" @click="loadFFmpeg" :disabled="ffmpegChecking">
                  <RotateCw :size="14" :class="{ spinning: ffmpegChecking }" /> {{ $t('set.recheck') }}
                </button>
                <button v-if="!ffmpegStatus.available && ffmpegStatus.download_supported" class="btn-sm btn-primary"
                  @click="installFFmpeg" :disabled="ffmpegInstalling">
                  <Download :size="14" /> {{ ffmpegInstalling ? $t('set.downloading') : $t('set.autoDownload').replace('{n}', ffmpegStatus.download_size_mb || 150) }}
                </button>
                <span v-if="!ffmpegStatus.download_supported" class="ffmpeg-hint">{{ $t('set.manualInstallHint') }}</span>
              </div>
            </div>

            <div class="ffmpeg-form">
              <label>{{ $t('set.ffmpegPathLabel') }}</label>
              <div class="ffmpeg-path-input">
                <input v-model="ffmpegPath" :placeholder="$t('set.ffmpegPathPlaceholder')" />
                <button class="btn-sm" @click="saveFFmpegPath">{{ $t('set.saveAndDetect') }}</button>
              </div>
              <p class="ffmpeg-hint">
                {{ $t('set.ffmpegPathHint') }}
                <span v-if="ffmpegStatus.configured_path && !ffmpegStatus.configured_valid" class="ffmpeg-warn">
                  {{ $t('set.ffmpegInvalid') }}
                </span>
              </p>
              <label class="ffmpeg-check">
                <input type="checkbox" v-model="ffmpegAutoDownload" @change="saveFFmpegAutoDownload" />
                {{ $t('set.ffmpegAutoCheck') }}
              </label>
            </div>

            <div class="ffmpeg-guide">
              <h4>{{ $t('set.installGuide') }}</h4>
              <ul>
                <li v-for="(line, i) in (ffmpegStatus.guide || [])" :key="i">{{ line }}</li>
              </ul>
            </div>
          </section>

          <!-- Auth Logs -->
          <section v-if="activeSection === 'logs'" class="config-section">
            <div class="section-header">
              <h3><ShieldCheck :size="20" /> {{ $t('set.logsTitle') }}</h3>
              <button class="btn-refresh" @click="loadLogs"><RotateCw :size="14" :class="{spinning: loading}" /> {{ $t('set.refresh') }}</button>
            </div>
            <div class="logs-wrapper">
              <table v-if="authLogs.length" class="logs-table">
                <thead><tr><th>{{ $t('set.time') }}</th><th>{{ $t('set.protocol') }}</th><th class="hide-mobile">{{ $t('set.detail') }}</th><th>{{ $t('set.result') }}</th></tr></thead>
                <tbody>
                  <tr v-for="log in authLogs" :key="log.id" :class="{ 'log-fail': !log.success }">
                    <td class="nowrap">{{ log.time.replace('T', ' ').split(' ')[1].split('.')[0] }}</td>
                    <td><span class="proto-tag">{{ log.method }}</span></td>
                    <td :title="log.user_agent" class="hide-mobile">{{ log.detail }}</td>
                    <td>
                      <span class="status-dot" :class="log.success ? 'ok' : 'fail'"></span>
                      {{ log.success ? $t('set.passed') : $t('set.denied') }}
                    </td>
                  </tr>
                </tbody>
              </table>
              <div v-else class="empty-logs">{{ $t('set.noLogs') }}</div>
            </div>
          </section>

          <!-- System Logs -->
          <section v-if="activeSection === 'syslogs'" class="config-section">
            <div class="section-header">
              <h3><Terminal :size="20" /> {{ $t('set.syslogsTitle') }}</h3>
              <button class="btn-refresh" @click="loadSystemLogs"><RotateCw :size="14" :class="{spinning: loading}" /> {{ $t('set.refresh') }}</button>
            </div>
            <div class="syslogs-wrapper" ref="syslogContainer">
              <div v-for="(l, i) in systemLogs" :key="i" class="syslog-line" :class="'lv-' + l.level.toLowerCase()">
                <span class="sl-time">[{{ l.time.split('T')[1].split('.')[0] }}]</span>
                <span class="sl-lv">[{{ l.level }}]</span>
                <span class="sl-name">[{{ l.name }}]</span>
                <span class="sl-msg">{{ l.message }}</span>
              </div>
              <div v-if="!systemLogs.length" class="empty-logs">{{ $t('set.noSyslogs') }}</div>
            </div>
          </section>

          <!-- Theme -->
          <section v-if="activeSection === 'theme'" class="config-section">
            <h3><Palette :size="20" /> {{ $t('set.themeTitle') }}</h3>
            <div class="info-banner">
              <Info :size="16" />
              <span>{{ $t('set.themeBanner') }}</span>
            </div>

            <div class="theme-presets">
              <div class="preset-label">{{ $t('settings.language') }}</div>
              <select v-model="locale" class="lang-select" @change="changeLocale($event)">
                <option value="zh">{{ $t('lang.zh') }}</option>
                <option value="en">{{ $t('lang.en') }}</option>
              </select>
            </div>

            <div v-if="i18n.devMode" class="dev-i18n-panel glass">
              <div class="preset-label">{{ $t('dev.title') }} · {{ i18n.locale }}</div>
              <p class="dev-i18n-hint">{{ $t('dev.hint') }}</p>
              <div class="dev-i18n-actions">
                <button class="btn-sm" :class="{ 'btn-primary': i18n.fallback === 'en' }" @click="changeFallback('en')">{{ $t('dev.fallbackEn') }}</button>
                <button class="btn-sm" :class="{ 'btn-primary': i18n.fallback === 'zh' }" @click="changeFallback('zh')">{{ $t('dev.fallbackZh') }}</button>
                <button class="btn-sm" :class="{ 'btn-primary': i18n.fallback === 'raw' }" @click="changeFallback('raw')">{{ $t('dev.fallbackRaw') }}</button>
              </div>
              <div class="dev-i18n-sample">{{ $t('dev.sample') }}<code>{{ $t('demo.missing.key') }}</code></div>
            </div>

            <div class="theme-presets">
              <div class="preset-label">{{ $t('set.presets') }}</div>
              <div class="preset-grid">
                <button v-for="p in presets" :key="p.name"
                  class="preset-btn"
                  :class="{ active: isPresetActive(p) }"
                  :style="{ background: `hsl(${p.h}deg ${p.s}% ${p.l}%)` }"
                  @click="applyPreset(p)"
                  :title="p.name" />
              </div>
            </div>

            <div class="theme-custom">
              <h4>{{ $t('set.customColor') }}</h4>
              <div class="hsl-row">
                <label>{{ $t('set.hue') }} <span class="hsl-val">{{ themeH }}°</span></label>
                <div class="slider-track hue-track" :style="{ background: hueTrackBg }">
                  <input type="range" min="0" max="360" v-model.number="themeH" class="hsl-range" @input="applyCustom" />
                </div>
              </div>
              <div class="hsl-row">
                <label>{{ $t('set.saturation') }} <span class="hsl-val">{{ themeS }}%</span></label>
                <div class="slider-track" :style="{ background: `linear-gradient(to right, hsl(${themeH}deg 0% ${themeL}%), hsl(${themeH}deg 100% ${themeL}%))` }">
                  <input type="range" min="0" max="100" v-model.number="themeS" class="hsl-range" @input="applyCustom" />
                </div>
              </div>
              <div class="hsl-row">
                <label>{{ $t('set.lightness') }} <span class="hsl-val">{{ themeL }}%</span></label>
                <div class="slider-track" :style="{ background: `linear-gradient(to right, hsl(${themeH}deg ${themeS}% 0%), hsl(${themeH}deg ${themeS}% 100%))` }">
                  <input type="range" min="0" max="100" v-model.number="themeL" class="hsl-range" @input="applyCustom" />
                </div>
              </div>

              <div class="theme-preview glass">
                <div class="preview-label">{{ $t('set.brandPreview') }}</div>
                <div class="preview-block">
                  <div class="preview-swatch no-transition" :style="{ background: currentBrandColor }"></div>
                  <div class="preview-samples">
                    <div class="sample no-transition" :style="{ background: currentBrandColor }"></div>
                    <div class="sample sample-hover no-transition" :style="{ background: `hsl(${themeH}deg ${themeS}% ${Math.max(themeL-8,0)}%)` }"></div>
                    <div class="sample sample-soft no-transition" :style="{ background: `hsl(${themeH}deg ${Math.max(themeS-34,0)}% ${Math.min(themeL+43,100)}%)` }"></div>
                  </div>
                </div>
                <div class="preview-code">hsl({{ themeH }}deg {{ themeS }}% {{ themeL }}%)</div>
              </div>

              <button class="btn-sm" @click="resetTheme" style="margin-top:20px"><RotateCcw :size="14" /> {{ $t('set.resetBlue') }}</button>
            </div>
          </section>
        </div>
      </transition>
    </div>
  </div>
</template>

<script>
import { 
  Server, Sliders, FolderTree, Bot, ShieldCheck, 
  Terminal, Palette, Info, Pencil, Trash2, Plus, 
  RotateCw, RotateCcw, Download, Smartphone, Bell, Film, Puzzle
} from 'lucide-vue-next'
import api from '../api.js'
import { t as tr, getLocale, setLocale, setFallback, i18nState } from '../i18n.js'
import { presetLabel, presetRaw } from '../utils/reminderPresets.js'
import { isBrowserNotificationEnabled, setBrowserNotificationsEnabled } from '../services/reminder.js'

const PRESETS = [
  { name: tr('msg.classic_blue'), h: 210, s: 88, l: 52 },
  { name: tr('msg.deep_sea_blue'), h: 220, s: 85, l: 42 },
  { name: tr('msg.emerald_green'), h: 150, s: 80, l: 45 },
  { name: tr('msg.forest_green'), h: 130, s: 75, l: 38 },
  { name: tr('msg.sunset_orange'), h: 25, s: 90, l: 55 },
  { name: tr('msg.flame_red'), h: 0, s: 85, l: 55 },
  { name: tr('msg.lavender'), h: 265, s: 82, l: 58 },
  { name: tr('msg.cherry_pink'), h: 340, s: 80, l: 60 },
]

const REMINDER_OPTION_KEYS = {"15分钟前": "ui.15_minutes_before", "1天前": "ui.1_day_before", "1天前上午9点": "ui.9_am_1_day_before", "1小时前": "ui.1_hour_before", "2天前": "ui.2_days_before", "2天前上午9点": "ui.9_am_2_days_before", "2小时前": "ui.2_hours_before", "30分钟前": "ui.30_minutes_before", "3天前上午9点": "ui.9_am_3_days_before", "5分钟前": "ui.5_minutes_before", "5天前上午9点": "ui.9_am_5_days_before", "7天前": "ui.7_days_before", "7天前上午9点": "ui.9_am_7_days_before", "当天上午9点": "ui.9_am_on_the_day", "日程发生时": "ui.when_event_starts"}
const SETTING_DEFS = [
  { key: 'auto_start_server', label: 'ui.start_server_automatically', type: 'check' },
  { key: 'auto_check_update', label: 'ui.check_for_updates_automatically', type: 'check' },
  { key: 'ocr_enabled', label: 'ui.enable_business_card_ocr_optional_ocr_dependency_required', type: 'check' },
  { key: 'default_status', label: 'ui.default_event_status', type: 'combo', options: [
    { text: 'ui.confirmed', val: 'CONFIRMED' }, { text: 'ui.tentative', val: 'TENTATIVE' }, { text: 'ui.cancelled', val: 'CANCELLED' }
  ]},
  { key: 'default_priority', label: 'ui.default_priority_0_9', type: 'text', inputType: 'number', min: 0, max: 9 },
  { key: 'sync_interval', label: 'ui.sync_interval_minutes', type: 'text', inputType: 'number', min: 5 },
  { key: 'ftp_encoding', label: 'ui.ftp_file_encoding', type: 'combo', options: [
    { text: 'UTF-8', val: 'utf-8' }, { text: 'ui.gbk_chinese', val: 'gbk' }, { text: 'Big5', val: 'big5' }
  ]},
  { key: 'mqtt_broker', label: 'ui.mqtt_broker_address_mqtt_plugin', type: 'text' },
  { key: 'mqtt_port', label: 'ui.mqtt_port', type: 'text', inputType: 'number', min: 1 },
  { key: 'mqtt_topic', label: 'ui.mqtt_topic', type: 'text' },
  { key: 'mqtt_username', label: 'ui.mqtt_username', type: 'text' },
  { key: 'mqtt_password', label: 'ui.mqtt_password', type: 'text', inputType: 'password' },
  { key: 'mqtt_tls', label: 'ui.mqtt_use_tls', type: 'check' },
  { key: 's3_endpoint', label: 'ui.s3_endpoint_empty_aws', type: 'text' },
  { key: 's3_region', label: 'ui.s3_region', type: 'text' },
  { key: 's3_access_key', label: 'S3 Access Key', type: 'text' },
  { key: 's3_secret_key', label: 'S3 Secret Key', type: 'text', inputType: 'password' },
  { key: 's3_bucket', label: 'ui.s3_bucket', type: 'text' },
  { key: 's3_prefix', label: 'ui.s3_prefix', type: 'text' },
  { key: 'onedrive_client_id', label: 'OneDrive Client ID', type: 'text' },
  { key: 'onedrive_client_secret', label: 'OneDrive Client Secret', type: 'text', inputType: 'password' },
  { key: 'onedrive_refresh_token', label: 'OneDrive Refresh Token', type: 'text', inputType: 'password' },
  { key: 'onedrive_tenant_id', label: 'ui.onedrive_tenant_id_default_common', type: 'text' },
  { key: 'gdrive_client_id', label: 'Google Drive Client ID', type: 'text' },
  { key: 'gdrive_client_secret', label: 'Google Drive Client Secret', type: 'text', inputType: 'password' },
  { key: 'gdrive_refresh_token', label: 'Google Drive Refresh Token', type: 'text', inputType: 'password' },
  { key: 'file_version_limit', label: 'ui.file_version_history_limit', type: 'text', inputType: 'number', min: 1 },
  { key: 'file_version_total_mb', label: 'ui.file_version_total_size_limit_mb', type: 'text', inputType: 'number', min: 1 },
  { key: 'office_preview_mode', label: 'ui.office_document_preview', type: 'combo', options: [
    { text: 'ui.close', val: 'off' }, { text: 'ui.libreoffice_recommended', val: 'libreoffice' },
    { text: 'ONLYOFFICE（Docker）', val: 'onlyoffice' }, { text: 'ui.microsoft_office_online_public_ip_required', val: 'ms_online' },
    { text: 'ui.ask_every_time', val: 'ask' }
  ]},
  { key: 'trash_retention_days', label: 'ui.trash_retention_days', type: 'combo', options: [
    { text: 'ui.1_day', val: '1' }, { text: 'ui.3_days', val: '3' }, { text: 'ui.5_days', val: '5' },
    { text: 'ui.7_days', val: '7' }, { text: 'ui.14_days', val: '14' }, { text: 'ui.30_days_recommended', val: '30' },
    { text: 'ui.custom', val: 'custom' }
  ]},
  { key: 'trash_retention_custom', label: 'ui.custom_retention_days', type: 'text', inputType: 'number', min: 1, showIf: s => s.trash_retention_days === 'custom' },
  { key: 'onlyoffice_host', label: 'ui.onlyoffice_server_address', type: 'text', placeholder: 'http://192.168.1.100:8081' },
]

export default {
  components: { 
    Server, Sliders, FolderTree, Bot, ShieldCheck, 
    Terminal, Palette, Info, Pencil, Trash2, Plus, 
    RotateCw, RotateCcw, Download, Smartphone, Bell, Film, Puzzle
  },
  data: () => ({
    activeSection: 'server',
    sections: [
      { id: 'server', label: tr('msg.core_config'), iconComp: 'Server' },
      { id: 'app', label: tr('msg.general'), iconComp: 'Sliders' },
      { id: 'mounts', label: tr('msg.file_mounts'), iconComp: 'FolderTree' },
      { id: 'media', label: tr('msg.media_tools'), iconComp: 'Film' },
      { id: 'plugins', label: tr('msg.plugins'), iconComp: 'Puzzle' },
      { id: 'backup', label: tr('msg.backup'), iconComp: 'Download' },
      { id: 'reminders', label: tr('msg.reminders'), iconComp: 'Bell' },
      { id: 'apple-config', label: tr('msg.apple_config'), iconComp: 'Smartphone' },
      { id: 'mcp', label: tr('msg.ai_service'), iconComp: 'Bot' },
      { id: 'logs', label: tr('msg.audit_log'), iconComp: 'ShieldCheck' },
      { id: 'syslogs', label: tr('msg.system_log'), iconComp: 'Terminal' },
      { id: 'theme', label: tr('msg.appearance'), iconComp: 'Palette' },
    ],
    serverConfig: {},
    settings: {},
    authLogs: [],
    systemLogs: [],
    apiTokens: [],
    editingTokenId: null,
    editingTokenNote: '',
    showCreateToken: false,
    tokenFormScopes: [],
    tokenFormNote: '',
    tokenFormExpires: '',
    tokenFormCustomDate: '',
    newTokenResult: null,
    scopeOptions: {
      'contacts:read':'ui.contacts_read','contacts:create':'ui.contacts_create','contacts:update':'ui.contacts_update','contacts:delete':'ui.contacts_delete',
      'events:read':'ui.events_read','events:create':'ui.events_create','events:update':'ui.events_update','events:delete':'ui.events_delete',
      'files:read':'ui.files_read','files:upload':'ui.files_upload','files:rename':'ui.files_rename','files:delete':'ui.files_delete',
      'files:manage':'ui.file_mounts',
      'dav:read':'ui.dav_read','dav:write':'ui.dav_read_write',
      'settings:read':'ui.settings_read','settings:write':'ui.settings_write',
      'trash:read':'ui.trash_read','trash:write':'ui.trash_restore_empty',
      'logs:read':'ui.logs_read','stats:read':'ui.stats_read',
      'tokens:manage':'ui.api_tokens',
    },
    editingKey: null,
    editValue: '',
    editableDefs: SETTING_DEFS,
    reminderOptionKeys: REMINDER_OPTION_KEYS,
    _logTimer: null,
    mounts: [],
    showMountForm: false,
    editingMount: null,
    mountForm: { name: '', path: '', quota_mb: '' },
    appleConfigHost: window.location.hostname || 'localhost',
    appleConfigQr: '',
    appleQrLoading: false,
    reminderPresets: [],
    reminderAlldayPresets: [],
    defaultReminders: [],
    defaultAlldayReminders: [],
    browserNotificationsEnabled: false,
    defaultReminderOptions: ["日程发生时", "5分钟前", "15分钟前", "30分钟前", "1小时前", "2小时前", "1天前", "2天前", "7天前"],
    defaultAlldayOptions: ["当天上午9点", "1天前上午9点", "2天前上午9点", "3天前上午9点", "5天前上午9点", "7天前上午9点"],
    plugins: [],
    pluginsLoading: false,
    rawSettings: {},
    locale: getLocale(),
    i18n: i18nState,
    backupStatus: {},
    backupForm: {
      enabled: false, interval_hours: '24', keep_count: '5', dir: '', password: '',
      remote_type: '', webdav_url: '', webdav_username: '', webdav_password: '',
      ftp_host: '', ftp_port: '21', ftp_username: '', ftp_password: '', ftp_path: 'backups', ftp_tls: false,
      sftp_host: '', sftp_port: '22', sftp_username: '', sftp_password: '', sftp_path: 'backups',
      s3_prefix: 'backups',
    },
    backupPasswordSet: false,
    backupWebdavPasswordSet: false,
    backupFtpPasswordSet: false,
    backupSftpPasswordSet: false,
    backupRunning: false,
    ffmpegStatus: {},
    ffmpegPath: '',
    ffmpegAutoDownload: false,
    ffmpegChecking: false,
    ffmpegInstalling: false,
    _ffmpegTimer: null,
    presets: PRESETS,
    themeH: 210,
    themeS: 88,
    themeL: 52,
    _isCustom: false,
    loading: false
  }),
  computed: {
    mcpSafetyLabel() {
      const mode = this.serverConfig.mcp_safety_mode
      const map = { 'allow': 'ui.allow_all_operations', 'confirm': 'ui.require_confirmation', 'safe': 'ui.block_writes' }
      return map[mode] || mode
    },
    currentBrandColor() {
      return `hsl(${this.themeH}deg ${this.themeS}% ${this.themeL}%)`
    },
    hueTrackBg() {
      const stops = []
      for (let i = 0; i <= 360; i += 60) {
        stops.push(`hsl(${i}deg ${this.themeS}% ${this.themeL}%)`)
      }
      return `linear-gradient(to right, ${stops.join(', ')})`
    },
  },
  created() {
    const hashQuery = (window.location.hash.split('?')[1] || '')
    const wantedSection = new URLSearchParams(hashQuery).get('section') ||
      this.$route?.query?.section || localStorage.getItem('pdav-settings-section')
    if (wantedSection) {
      localStorage.removeItem('pdav-settings-section')
      if (this.sections.some(s => s.id === wantedSection)) this.activeSection = wantedSection
    }
  },
  async mounted() {
    this.browserNotificationsEnabled = isBrowserNotificationEnabled()
    this.loadTheme()
    await this.load()
    await this.loadMounts()
    this.loadFFmpeg()
    this.loadApiTokens()
    if (this.activeSection === 'backup') this.loadBackupStatus()
    if (this.activeSection === 'plugins') this.loadPlugins()
    this._logTimer = setInterval(() => {
      if (this.activeSection === 'syslogs') this.loadSystemLogs()
    }, 5000)
  },
  beforeUnmount() {
    clearInterval(this._logTimer)
    clearInterval(this._ffmpegTimer)
  },
  watch: {
    activeSection(n) {
      if (n === 'mounts') this.loadMounts()
      if (n === 'media') this.loadFFmpeg()
      if (n === 'plugins') this.loadPlugins()
      if (n === 'backup') this.loadBackupStatus()
    },
    '$route'(to) {
      const n = to?.query?.section
      if (n && this.sections.some(s => s.id === n)) this.activeSection = n
    },
  },
  methods: {
    presetLabel(raw) { return presetLabel(raw) },
    presetRaw(label) { return presetRaw(label) },
    async load() {
      this.loading = true
      try { this.serverConfig = await api.serverConfig() } catch(e) {}
      try { 
        const raw = await api.listSettings()
        const processed = { ...raw }
        this.rawSettings = raw
        this.backupForm = {
          enabled: String(raw.backup_enabled || 'False').toLowerCase() === 'true',
          interval_hours: raw.backup_interval_hours || '24',
          keep_count: raw.backup_keep_count || '5',
          dir: raw.backup_dir || '',
          password: '',
          remote_type: raw.backup_remote_type || '',
          webdav_url: raw.backup_webdav_url || '',
          webdav_username: raw.backup_webdav_username || '',
          webdav_password: '',
          ftp_host: raw.backup_ftp_host || '',
          ftp_port: raw.backup_ftp_port || '21',
          ftp_username: raw.backup_ftp_username || '',
          ftp_password: '',
          ftp_path: raw.backup_ftp_path || 'backups',
          ftp_tls: String(raw.backup_ftp_tls || 'False').toLowerCase() === 'true',
          sftp_host: raw.backup_sftp_host || '',
          sftp_port: raw.backup_sftp_port || '22',
          sftp_username: raw.backup_sftp_username || '',
          sftp_password: '',
          sftp_path: raw.backup_sftp_path || 'backups',
          s3_prefix: raw.backup_s3_prefix || 'backups',
        }
        this.backupPasswordSet = !!raw.backup_password && raw.backup_password !== '********'
        this.backupWebdavPasswordSet = !!raw.backup_webdav_password && raw.backup_webdav_password !== '********'
        this.backupFtpPasswordSet = !!raw.backup_ftp_password && raw.backup_ftp_password !== '********'
        this.backupSftpPasswordSet = !!raw.backup_sftp_password && raw.backup_sftp_password !== '********'
        if (processed.file_version_limit === undefined) processed.file_version_limit = '20'
        if (processed.file_version_total_mb === undefined) processed.file_version_total_mb = '1024'
        this.editableDefs.forEach(d => {
          if (d.type === 'check') processed[d.key] = raw[d.key] === 'True'
          else if (d.type === 'number') processed[d.key] = parseInt(raw[d.key]) || 0
        })
        this.settings = processed
        this.ffmpegPath = raw.ffmpeg_path || ''
        this.ffmpegAutoDownload = String(raw.ffmpeg_auto_download || 'False').toLowerCase() === 'true'
        this.loadReminderSettings(raw)
      } catch(e) {}
      await this.loadLogs()
      await this.loadSystemLogs()
      this.loading = false
    },
    changeLocale(event) {
      setLocale(event.target.value)
      this.locale = getLocale()
      window.showToast(this.locale === 'en' ? 'Language changed' : tr('msg.language_changed'), 'success')
    },
    changeFallback(mode) {
      setFallback(mode)
      window.showToast(i18nState.fallback === 'raw' ? 'Fallback: raw key' : 'Fallback: ' + i18nState.fallback, 'success')
    },
    async loadBackupStatus() {
      try {
        this.backupStatus = await api.backupStatus()
        this.backupPasswordSet = !!this.backupStatus.encrypted
      } catch (e) { /* ignore */ }
    },
    async saveBackupField(key, value) {
      try {
        await api.updateSetting(key, String(value ?? ''))
        window.showToast(tr('msg.backup_settings_saved'), 'success')
      } catch (e) { window.showToast(tr('msg.save_failed#1') + ((e && e.message) || e), 'error') }
    },
    async saveBackupPassword(key, value) {
      if (!value) return
      try {
        await api.updateSetting(key, value)
        if (key === 'backup_password') { this.backupPasswordSet = true; this.backupForm.password = '' }
        else if (key === 'backup_webdav_password') { this.backupWebdavPasswordSet = true; this.backupForm.webdav_password = '' }
        else if (key === 'backup_ftp_password') { this.backupFtpPasswordSet = true; this.backupForm.ftp_password = '' }
        else if (key === 'backup_sftp_password') { this.backupSftpPasswordSet = true; this.backupForm.sftp_password = '' }
        window.showToast(tr('msg.backup_password_saved'), 'success')
      } catch (e) { window.showToast(tr('msg.save_failed#1') + ((e && e.message) || e), 'error') }
    },
    async restoreBackupFile(f) {
      const ok = await window.showConfirm({
        title: tr('msg.restore_from_backup'),
        message: tr('msg.restore_backup_confirm', { name: f.name }),
        type: 'danger', confirmText: tr('common.restore'),
      })
      if (!ok) return
      try {
        await api.restoreBackup(f.name, '')
        window.showToast(tr('msg.data_restored_from_backup_refreshing'), 'success')
        setTimeout(() => location.reload(), 800)
      } catch (e) { window.showToast(tr('msg.restore_failed#1') + ((e && e.message) || e), 'error') }
    },
    async runBackupNow() {
      this.backupRunning = true
      try {
        const res = await api.runBackup()
        if (res.error) window.showToast(tr('msg.backup_failed') + res.error, 'error')
        else window.showToast(res.skipped ? tr('msg.no_changes_skipped') : tr('msg.backup_complete'), 'success')
        await this.loadBackupStatus()
      } catch (e) { window.showToast(tr('msg.backup_failed') + ((e && e.message) || e), 'error') }
      finally { this.backupRunning = false }
    },
    async loadPlugins() {
      this.pluginsLoading = true
      try {
        const res = await api.listPlugins()
        this.plugins = res.plugins || []
      } catch (e) {
        window.showToast(tr('msg.failed_to_load_plugins') + ((e && e.message) || e), 'error')
      } finally { this.pluginsLoading = false }
    },
    async togglePlugin(p) {
      try {
        if (p.enabled) await api.disablePlugin(p.id)
        else await api.enablePlugin(p.id)
        window.showToast(p.enabled ? tr('msg.plugin_disabled') : tr('msg.plugin_enabled'), 'success')
        await this.loadPlugins()
      } catch (e) { window.showToast((e && e.message) || tr('msg.operationFailed'), 'error') }
    },
    async reloadPlugin(p) {
      try {
        await api.reloadPlugin(p.id)
        window.showToast(tr('msg.plugin_reloaded'), 'success')
        await this.loadPlugins()
      } catch (e) { window.showToast((e && e.message) || tr('msg.reload_failed'), 'error') }
    },
    async loadFFmpeg() {
      this.ffmpegChecking = true
      try {
        const st = await api.ffmpegStatus()
        this.ffmpegStatus = st || {}
        this.ffmpegInstalling = st?.install?.status === 'downloading'
        if (this.ffmpegInstalling) this.startFFmpegPolling()
        else clearInterval(this._ffmpegTimer)
      } catch(e) {
        this.ffmpegStatus = { available: false, install: { status: 'error', error: e.message || String(e) }, guide: [] }
      } finally {
        this.ffmpegChecking = false
      }
    },
    startFFmpegPolling() {
      clearInterval(this._ffmpegTimer)
      this._ffmpegTimer = setInterval(async () => {
        try {
          const st = await api.ffmpegStatus()
          this.ffmpegStatus = st || {}
          const state = st?.install?.status
          this.ffmpegInstalling = state === 'downloading'
          if (state === 'ready' || state === 'error' || state === 'unsupported') {
            clearInterval(this._ffmpegTimer)
            if (state === 'ready') window.showToast(tr('msg.ffmpeg_is_ready_video_transcoding_is_available'), 'success')
            if (state === 'error') window.showToast(tr('msg.ffmpeg_download_failed') + (st.install.error || ''), 'error')
          }
        } catch(e) {
          clearInterval(this._ffmpegTimer)
          this.ffmpegInstalling = false
        }
      }, 1500)
    },
    async installFFmpeg() {
      this.ffmpegInstalling = true
      try {
        const st = await api.installFFmpeg()
        this.ffmpegStatus = { ...this.ffmpegStatus, install: st }
        this.ffmpegInstalling = st?.status === 'downloading'
        if (this.ffmpegInstalling) this.startFFmpegPolling()
        else await this.loadFFmpeg()
      } catch(e) {
        this.ffmpegInstalling = false
        window.showToast(tr('msg.failed_to_start_download') + (e.message || e), 'error')
      }
    },
    async saveFFmpegPath() {
      try {
        await api.updateSetting('ffmpeg_path', this.ffmpegPath.trim())
        await this.loadFFmpeg()
        window.showToast(tr('msg.ffmpeg_path_saved_and_checked'), 'success')
      } catch(e) { window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error') }
    },
    async saveFFmpegAutoDownload() {
      try {
        await api.updateSetting('ffmpeg_auto_download', this.ffmpegAutoDownload ? 'True' : 'False')
        await this.loadFFmpeg()
        window.showToast(this.ffmpegAutoDownload ? tr('msg.auto_download_enabled') : tr('msg.auto_download_disabled'), 'success')
      } catch(e) { window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error') }
    },
    loadReminderSettings(raw) {
      const parse = v => String(v || '').split(';').map(s => s.trim()).filter(Boolean)
      this.reminderPresets = parse(raw.preset_reminders)
      this.reminderAlldayPresets = parse(raw.preset_allday_reminders)
      this.defaultReminders = parse(raw.default_reminders)
      this.defaultAlldayReminders = parse(raw.default_allday_reminders)
    },
    async toggleBrowserNotifications(event) {
      const wanted = event.target.checked
      if (!wanted) {
        await setBrowserNotificationsEnabled(false)
        this.browserNotificationsEnabled = false
        window.showToast(tr('msg.browser_notifications_disabled'), 'info')
        return
      }
      if (!('Notification' in window)) {
        event.target.checked = false
        window.showToast(tr('msg.this_browser_does_not_support_system_notificatio'), 'warning')
        return
      }
      const result = await setBrowserNotificationsEnabled(true)
      if (result === 'granted') {
        this.browserNotificationsEnabled = true
        window.showToast(tr('msg.browser_reminders_enabled'), 'success')
      } else {
        await setBrowserNotificationsEnabled(false)
        this.browserNotificationsEnabled = false
        event.target.checked = false
        const message = result === 'denied'
          ? tr('msg.browser_denied_notification_permission_allow_it_')
          : tr('msg.browser_notification_permission_not_granted')
        window.showToast(message, 'warning')
      }
    },
    async saveReminderSettings() {
      const join = arr => arr.map(s => String(s || '').trim()).filter(Boolean).join(';')
      try {
        await api.updateSetting('preset_reminders', join(this.reminderPresets))
        await api.updateSetting('preset_allday_reminders', join(this.reminderAlldayPresets))
        await api.updateSetting('default_reminders', join(this.defaultReminders))
        await api.updateSetting('default_allday_reminders', join(this.defaultAlldayReminders))
        window.showToast(tr('msg.reminder_settings_saved'), 'success')
      } catch(e) { window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error') }
    },
    async loadLogs() {
      try { this.authLogs = await api.authLogs(30) } catch(e) {}
    },
    async loadApiTokens() {
      try {
        this.apiTokens = await api.listApiTokens()
      } catch(e) { /* not critical */ }
    },
    async createApiToken() {
      const scopes = this.tokenFormScopes
      if (!scopes.length) return window.showToast(tr('msg.select_at_least_one_scope'), 'warning')
      let expires_at = ''
      if (this.tokenFormExpires === 'custom') {
        if (!this.tokenFormCustomDate) return window.showToast(tr('msg.choose_custom_expiry_date'), 'warning')
        expires_at = this.tokenFormCustomDate + 'T23:59:59'
      } else if (this.tokenFormExpires) {
        const d = new Date()
        d.setDate(d.getDate() + parseInt(this.tokenFormExpires))
        expires_at = d.toISOString().slice(0, 19)
      }
      try {
        const res = await api.createApiToken(this.tokenFormScopes, this.tokenFormNote, expires_at)
        this.newTokenResult = res
        this.loadApiTokens()
      } catch(e) { window.showToast(tr('msg.create_failed') + (e.message || e), 'error') }
    },
    async deleteApiToken(id) {
      if (!await window.showConfirm({ message: tr('msg.delete_this_token'), type: 'danger' })) return
      try {
        await api.deleteApiToken(id)
        this.loadApiTokens()
        window.showToast(tr('msg.token_deleted'), 'success')
      } catch(e) { window.showToast(tr('msg.delete_failed') + (e.message || e), 'error') }
    },
    startEditTokenNote(t) {
      this.editingTokenId = t.id
      this.editingTokenNote = t.note || ''
      this.$nextTick(() => {
        if (this.$refs.tokenNoteInput && this.$refs.tokenNoteInput[0]) this.$refs.tokenNoteInput[0].focus()
      })
    },
    async confirmUpdateTokenNote(id) {
      try {
        await api.updateTokenNote(id, this.editingTokenNote)
        this.editingTokenId = null
        this.loadApiTokens()
        window.showToast(tr('msg.note_updated'), 'success')
      } catch(e) { window.showToast(tr('msg.update_failed') + (e.message || e), 'error') }
    },
    copyToken(raw) {
      navigator.clipboard.writeText(raw).then(() => {
        window.showToast(tr('msg.copied_new'), 'success')
      }).catch(() => {
        window.showToast(tr('msg.copy_failed'), 'error')
      })
    },
    closeTokenDialog() {
      this.showCreateToken = false
      this.newTokenResult = null
      this.tokenFormScopes = []
      this.tokenFormNote = ''
      this.tokenFormExpires = ''
      this.tokenFormCustomDate = ''
    },
    async loadSystemLogs() {
      try { 
        this.systemLogs = await api.systemLogs() 
        this.$nextTick(() => {
          const el = this.$refs.syslogContainer
          if (el) el.scrollTop = el.scrollHeight
        })
      } catch(e) {}
    },
    startEdit(key, value) {
      this.editingKey = key; this.editValue = value
    },
    async confirmUpdate(def) {
      let val = this.editValue
      if (def.inputType === 'number') {
        const n = parseInt(val)
        if (isNaN(n)) return window.showToast(tr('msg.enter_a_number'), 'warning')
        if (def.min !== undefined && n < def.min) return window.showToast(tr('msg.min_value_new', { min: def.min }), 'warning')
        if (def.max !== undefined && n > def.max) return window.showToast(tr('msg.max_value_new', { max: def.max }), 'warning')
        val = String(n)
      }
      await this.doUpdate(def.key, val)
      this.editingKey = null
    },
    async doUpdate(key, value) {
      try {
        const dbVal = typeof value === 'boolean' ? (value ? 'True' : 'False') : String(value)
        await api.updateSetting(key, dbVal)
        this.settings[key] = value
      } catch(e) { window.showToast(tr('msg.save_failed_short'), 'error') }
    },

    // Mounts
    async loadMounts() {
      try { this.mounts = await api.listMounts() } catch(e) { this.mounts = [] }
    },
    showAddMountForm() {
      this.editingMount = null
      this.mountForm = { name: '', path: '', quota_mb: '' }
      this.showMountForm = true
    },
    startEditMount(m) {
      this.editingMount = m.name
      this.mountForm = { name: m.name, path: m.path, quota_mb: m.quota_mb || '' }
      this.showMountForm = true
    },
    async saveMount() {
      const { name, path, quota_mb } = this.mountForm
      if (!name || !path) return
      const quota = quota_mb === '' || quota_mb === null ? null : Number(quota_mb)
      try {
        if (this.editingMount) {
          await api.updateMount(this.editingMount, name, path, quota)
        } else {
          await api.addMount(name, path, quota)
        }
        this.showMountForm = false
        this.editingMount = null
        await this.loadMounts()
      } catch(e) { window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error') }
    },
    async doDeleteMount(name) {
      if (!await window.showConfirm({ message: tr('msg.delete_mount_confirm', { name }), type: 'danger' })) return
      try {
        await api.deleteMount(name)
        await this.loadMounts()
      } catch(e) { window.showToast(tr('msg.delete_failed#1') + (e.message || e), 'error') }
    },

    // Theme
    async loadTheme() {
      try {
        const saved = localStorage.getItem('theme_hsl')
        if (saved) {
          const { h, s, l } = JSON.parse(saved)
          this.themeH = h; this.themeS = s; this.themeL = l
        }
        const custom = localStorage.getItem('theme_hsl_custom')
        if (custom === 'true') this._isCustom = true
      } catch(e) {}
      try {
        const res = await api.getSetting('theme_hsl')
        if (res && res.value) {
          const { h, s, l } = JSON.parse(res.value)
          this.themeH = h; this.themeS = s; this.themeL = l
          this.applyTheme(h, s, l)
        }
      } catch (e) { /* 服务器无主题色设置时保持本地值 */ }
    },
    async applyTheme(h, s, l) {
      const root = document.documentElement
      root.style.setProperty('--brand-hue', h + 'deg')
      root.style.setProperty('--brand-sat', s + '%')
      root.style.setProperty('--brand-lit', l + '%')
      localStorage.setItem('theme_hsl', JSON.stringify({ h, s, l }))
      try {
        await api.updateSetting('theme_hsl', JSON.stringify({ h, s, l }))
      } catch (e) { /* 离线时仅保存本地 */ }
    },
    applyPreset(p) {
      this.themeH = p.h; this.themeS = p.s; this.themeL = p.l
      this._isCustom = false
      localStorage.setItem('theme_hsl_custom', 'false')
      this.applyTheme(p.h, p.s, p.l)
    },
    applyCustom() {
      this._isCustom = true
      localStorage.setItem('theme_hsl_custom', 'true')
      this.applyTheme(this.themeH, this.themeS, this.themeL)
    },
    isPresetActive(p) {
      if (this._isCustom) return false
      return p.h === this.themeH && p.s === this.themeS && p.l === this.themeL
    },
    async resetTheme() {
      this.themeH = 210; this.themeS = 88; this.themeL = 52
      this._isCustom = false
      localStorage.removeItem('theme_hsl')
      localStorage.removeItem('theme_hsl_custom')
      const root = document.documentElement
      root.style.removeProperty('--brand-hue')
      root.style.removeProperty('--brand-sat')
      root.style.removeProperty('--brand-lit')
      try {
        await api.updateSetting('theme_hsl', '')
      } catch (e) {}
    },
    async downloadAppleConfig() {
      try {
        const host = this.appleConfigHost || window.location.hostname || 'localhost'
        await api.downloadAppleConfig(host)
        window.showToast(tr('msg.config_downloaded_open_it_in_safari_on_iphone_ip'), 'success')
      } catch(e) { window.showToast(tr('msg.download_failed') + (e.message || e), 'error') }
    },
    async loadAppleConfigQr() {
      this.appleQrLoading = true
      try {
        const host = this.appleConfigHost || window.location.hostname || 'localhost'
        if (this.appleConfigQr) URL.revokeObjectURL(this.appleConfigQr)
        this.appleConfigQr = await api.appleConfigQr(host)
      } catch(e) {
        window.showToast(tr('msg.qr_code_generation_failed') + (e.message || e), 'error')
      } finally {
        this.appleQrLoading = false
      }
    },
  },
}
</script>

<style scoped>
.settings-container { display: flex; height: 100%; gap: 24px; }

.settings-nav { width: 220px; display: flex; flex-direction: column; flex-shrink: 0; background: var(--bg-card); padding: 16px; border-radius: var(--radius-lg); border: 1px solid var(--border-base); box-shadow: var(--shadow-sm); height: fit-content; overflow: hidden; }
.nav-scroll-wrapper { display: flex; flex-direction: column; gap: 8px; }

.nav-btn { display: flex; align-items: center; gap: 12px; padding: 12px 16px; border: none; background: transparent; border-radius: var(--radius-md); cursor: pointer; text-align: left; font-size: 14px; font-weight: 500; color: var(--text-secondary); transition: .2s; white-space: nowrap; }
.nav-btn:hover { background: var(--bg-hover); color: var(--text-primary); }
.nav-btn.active { background: var(--brand); color: var(--text-inverse); box-shadow: 0 4px 12px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2); }

.settings-content { flex: 1; background: var(--bg-card); border-radius: var(--radius-lg); box-shadow: var(--shadow-sm); padding: 32px; overflow-y: auto; border: 1px solid var(--border-base); position: relative; }

.config-section h3 { margin: 0 0 24px; font-size: 20px; color: var(--text-primary); display: flex; align-items: center; gap: 10px; }
.info-banner { background: var(--bg-info); border: 1px solid hsla(var(--brand-hue), var(--brand-sat), var(--brand-lit), 0.1); color: var(--brand-hover); padding: 12px 16px; border-radius: var(--radius-md); font-size: 14px; margin-bottom: 32px; display: flex; align-items: center; gap: 10px; }

.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
.form-item { display: flex; flex-direction: column; gap: 10px; }
.form-item.full { grid-column: span 2; }
.form-item label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
.form-item input, .form-item select { padding: 12px; border: 1px solid var(--border-input); border-radius: var(--radius-md); background: #fafafa; font-size: 14px; transition: all .2s; }
.form-item input:disabled { color: var(--text-secondary); cursor: not-allowed; }

.checkbox-label { display: flex; align-items: center; gap: 12px; color: var(--text-primary) !important; cursor: pointer; font-weight: 500; }
.checkbox-label input { width: 18px; height: 18px; border-radius: 4px; border: 2px solid var(--border-input); cursor: pointer; }

.settings-list { display: flex; flex-direction: column; }
.setting-row { display: flex; align-items: center; justify-content: space-between; padding: 20px 0; border-bottom: 1px solid var(--border-base); }
.setting-info { flex: 1; }
.setting-label { font-size: 15px; font-weight: 600; color: var(--text-primary); }
.setting-key { font-size: 12px; color: var(--text-tertiary); font-family: monospace; margin-top: 4px; opacity: 0.8; }

.setting-control select { padding: 8px 16px; border-radius: var(--radius-sm); border: 1px solid var(--border-strong); background: white; cursor: pointer; }
.input-group { display: flex; align-items: center; gap: 10px; }
.val-text { color: var(--brand); font-weight: 700; font-size: 15px; }
.edit-input { width: 140px; padding: 8px 12px; border: 1px solid var(--brand); border-radius: var(--radius-sm); outline: none; box-shadow: 0 0 0 3px var(--brand-ring); }

.btn-tool { display: flex; align-items: center; gap: 8px; padding: 10px 20px; border-radius: var(--radius-md); cursor: pointer; font-size: 14px; font-weight: 600; transition: all 0.2s; border: none; }
.btn-tool.btn-primary { background: var(--brand); color: var(--text-inverse); box-shadow: 0 4px 12px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2); }
.btn-tool.btn-primary:hover { transform: translateY(-1px); box-shadow: 0 6px 16px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.3); }

.btn-sm { padding: 8px 20px; border-radius: var(--radius-sm); font-size: 13px; font-weight: 600; border: 1px solid var(--border-strong); background: white; cursor: pointer; transition: .2s; }
.btn-sm:hover { border-color: var(--brand); color: var(--brand); }
.btn-sm.btn-primary { background: var(--brand); color: var(--text-inverse); border: none; }

.btn-edit-sm, .btn-save-sm, .btn-cancel-sm { display: inline-flex; align-items: center; gap: 4px; padding: 6px 12px; border-radius: var(--radius-sm); font-size: 12px; font-weight: 600; cursor: pointer; border: 1px solid var(--border-strong); background: white; transition: .2s; }
.btn-save-sm { background: var(--brand); color: var(--text-inverse); border: none; }
.btn-edit-sm:hover { border-color: var(--brand); color: var(--brand); background: var(--bg-info); }

.section-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
.btn-refresh { border: none; background: transparent; color: var(--brand); cursor: pointer; font-size: 14px; font-weight: 600; display: flex; align-items: center; gap: 6px; padding: 8px; border-radius: var(--radius-sm); transition: .2s; }
.btn-refresh:hover { background: var(--bg-info); }

.spinning { animation: rotate 1s linear infinite; }
@keyframes rotate { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }

.logs-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.logs-table th { text-align: left; padding: 14px; border-bottom: 2px solid var(--border-base); color: var(--text-secondary); font-weight: 600; background: #fafafa; }
.logs-table td { padding: 14px; border-bottom: 1px solid var(--border-base); color: var(--text-secondary); }
.log-fail { background: var(--bg-danger); }
.proto-tag { background: white; border: 1px solid var(--border-strong); padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 700; color: var(--text-secondary); }
.status-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
.status-dot.ok { background: var(--success); box-shadow: 0 0 6px var(--success); }
.status-dot.fail { background: var(--danger); box-shadow: 0 0 6px var(--danger); }

.mount-list { border: 1px solid var(--border-base); border-radius: var(--radius-lg); overflow: hidden; box-shadow: var(--shadow-sm); }
.mount-header, .mount-row { display: flex; padding: 14px 20px; border-bottom: 1px solid var(--border-base); align-items: center; }
.mount-header { background: #fafafa; font-weight: 700; color: var(--text-secondary); font-size: 13px; }
.mount-row.editing { background: var(--bg-info); }
.mh-name { width: 30%; font-weight: 600; color: var(--text-primary); }
.mh-path { flex: 1; color: var(--text-secondary); font-family: monospace; font-size: 13px; opacity: 0.8; }
.mh-quota { width: 110px; text-align: right; color: var(--text-secondary); font-size: 13px; padding-right: 16px; }
.mh-actions { width: 160px; text-align: right; display: flex; gap: 8px; justify-content: flex-end; }
.form-hint { display: block; margin-top: 6px; color: var(--text-tertiary); font-size: 12px; }

.mount-form { margin-top: 24px; padding: 28px; background: #fafafa; border-radius: var(--radius-lg); border: 1px solid var(--border-base); }
.mount-form h4 { margin: 0 0 20px; font-size: 16px; }

.empty-logs { padding: 40px; text-align: center; color: var(--text-tertiary); font-size: 14px; background: #fafafa; border-radius: var(--radius-md); border: 2px dashed var(--border-base); }

.syslogs-wrapper { margin-top: 16px; background: #1a1a1a; color: #e0e0e0; padding: 20px; border-radius: var(--radius-lg); font-family: 'Fira Code', 'Courier New', monospace; font-size: 12px; height: 500px; overflow-y: auto; line-height: 1.6; border: 4px solid #2a2a2a; }
.syslog-line { margin-bottom: 4px; padding-bottom: 4px; border-bottom: 1px solid rgba(255,255,255,0.05); }
.sl-time { color: #666; margin-right: 12px; }
.sl-lv { font-weight: 700; margin-right: 12px; display: inline-block; min-width: 60px; }
.sl-name { color: #4fc3f7; margin-right: 12px; }
.lv-info .sl-lv { color: #4caf50; }
.lv-warning .sl-lv { color: #ffb300; }
.lv-error .sl-lv { color: #f44336; }

.theme-presets { margin-bottom: 32px; }
.preset-label { font-size: 15px; font-weight: 700; color: var(--text-primary); margin-bottom: 16px; }
.preset-grid { display: flex; gap: 14px; flex-wrap: wrap; }
.preset-btn { width: 40px; height: 40px; border-radius: 12px; border: 3px solid transparent; cursor: pointer; transition: transform 0.25s cubic-bezier(0.2, 0.8, 0.2, 1); outline: none; }
.preset-btn:hover { transform: scale(1.15) rotate(5deg); }
.preset-btn.active { border-color: var(--text-primary); box-shadow: 0 0 0 4px var(--bg-info); }

.hsl-row { margin-bottom: 24px; }
.hsl-row label { display: flex; justify-content: space-between; font-size: 14px; font-weight: 600; color: var(--text-secondary); margin-bottom: 8px; }
.hsl-val { font-family: monospace; font-size: 14px; color: var(--brand); font-weight: 700; }
.slider-track { height: 28px; border-radius: 14px; position: relative; overflow: hidden; border: 1px solid rgba(0,0,0,0.05); }
.hsl-range { -webkit-appearance: none; appearance: none; width: 100%; height: 28px; background: transparent; cursor: pointer; position: absolute; top: 0; left: 0; margin: 0; z-index: 2; }
.hsl-range::-webkit-slider-thumb { -webkit-appearance: none; appearance: none; width: 22px; height: 22px; border-radius: 50%; background: white; border: 3px solid var(--text-primary); cursor: pointer; box-shadow: 0 2px 6px rgba(0,0,0,0.2); }

.theme-preview { margin-top: 32px; padding: 24px; background: #fafafa; border-radius: var(--radius-lg); border: 1px solid var(--border-base); }
.preview-label { font-size: 14px; font-weight: 700; color: var(--text-primary); margin-bottom: 16px; }
.preview-block { display: flex; align-items: center; gap: 24px; }
.preview-swatch { width: 64px; height: 64px; border-radius: var(--radius-md); border: 2px solid white; box-shadow: var(--shadow-md); flex-shrink: 0; }

@media (max-width: 768px) {
  .settings-container { flex-direction: column; gap: 16px; }
  .settings-nav { width: 100%; padding: 10px; border-radius: var(--radius-md); box-sizing: border-box; }
  .nav-scroll-wrapper { 
    display: flex;
    flex-direction: row; 
    flex-wrap: wrap;
    gap: 6px;
    justify-content: center;
    overflow-x: auto;
    scrollbar-width: none;
  }
  .nav-scroll-wrapper::-webkit-scrollbar { display: none; }
  .nav-btn { 
    padding: 8px 10px; 
    font-size: 12px; 
    background: #fafafa;
    border: 1px solid var(--border-base);
    flex: 0 0 auto;
    justify-content: center;
    min-width: 0;
    white-space: nowrap;
  }
  .nav-btn.active { background: var(--brand); border-color: var(--brand); }
  .settings-content { padding: 20px; }
  .form-grid { grid-template-columns: 1fr; gap: 16px; }
  .hide-mobile { display: none; }
    .mount-header, .mount-row { flex-wrap: wrap; }
  .mh-name { width: auto; flex: 1; min-width: 0; }
  .mh-actions { width: auto; min-width: 0; }
  .form-item.full { grid-column: span 1; }
}
@media (max-width: 400px) {
  .nav-btn { font-size: 11px; padding: 6px 8px; gap: 6px; }
  .nav-btn svg { width: 14px; height: 14px; }
}
.scope-badge { display:inline-block; font-size:10px; background:var(--brand); color:white; padding:1px 6px; border-radius:3px; font-weight:600; }
.scope-checkbox { display:flex; align-items:center; gap:6px; font-size:13px; cursor:pointer; padding:4px; }
.scope-checkbox:hover { background:var(--bg-hover); border-radius:4px; }
.modal-overlay { position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.4); display:flex; align-items:center; justify-content:center; z-index:1000; }
.modal-dialog { background:white; border-radius:12px; padding:24px; box-shadow:0 20px 60px rgba(0,0,0,0.15); max-width:560px; width:90%; max-height:80vh; overflow-y:auto; }
.btn-primary { background:var(--brand); color:white; border:none; padding:8px 20px; border-radius:6px; cursor:pointer; font-size:14px; font-weight:600; transition:.2s; }
.btn-primary:hover { opacity:0.85; }
.btn-primary:disabled { opacity:0.4; cursor:not-allowed; }
.btn-inline-edit { background:transparent; border:none; color:var(--brand); cursor:pointer; padding:2px; display:inline-flex; align-items:center; opacity:0.6; transition:.2s; }
.btn-inline-edit:hover { opacity:1; background:var(--bg-hover); border-radius:4px; }

/* Modal Transitions */
.modal-enter-active .modal-overlay { transition: opacity 0.2s ease; }
.modal-enter-active .modal-dialog { transition: transform 0.25s, opacity 0.2s ease; }
.modal-leave-active .modal-overlay { transition: opacity 0.15s ease; }
.modal-leave-active .modal-dialog { transition: transform 0.15s ease, opacity 0.15s ease; }
.modal-enter-from .modal-overlay { opacity: 0; }
.modal-enter-from .modal-dialog { opacity: 0; transform: scale(0.95) }
.modal-leave-to .modal-overlay { opacity: 0; }
.modal-leave-to .modal-dialog { opacity: 0; transform: scale(0.95); }

/* Reminder presets */
.reminder-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
.reminder-card { background: #fafafa; border: 1px solid var(--border-base); border-radius: var(--radius-md); padding: 18px; }
.reminder-card h4 { margin: 0 0 14px; font-size: 15px; color: var(--text-primary); }
.reminder-edit-row { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
.reminder-edit-row input { flex: 1; padding: 8px 10px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); font-size: 14px; background: white; }
.btn-icon-danger { width: 30px; height: 30px; border: 1px solid var(--border-input); background: white; border-radius: var(--radius-sm); color: var(--danger, #d33); cursor: pointer; font-size: 18px; line-height: 1; }
.btn-icon-danger:hover { background: #fff1f0; border-color: var(--danger, #d33); }
.reminder-check-row { display: flex; align-items: center; gap: 8px; padding: 6px 0; font-size: 14px; color: var(--text-primary); cursor: pointer; }

/* Apple config QR and guide */
.dev-i18n-panel { margin: 0 0 24px; padding: 16px; border: 1px dashed var(--border-strong); border-radius: var(--radius-md); }
.dev-i18n-hint { font-size: 12px; color: var(--text-secondary); margin: 4px 0 10px; }
.dev-i18n-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
.dev-i18n-sample { font-size: 12px; color: var(--text-secondary); }
.dev-i18n-sample code { background: var(--bg-hover); padding: 2px 6px; border-radius: 4px; }
.lang-select { padding: 8px 12px; border-radius: var(--radius-sm); border: 1px solid var(--border-input); background: var(--bg-card); color: var(--text-primary); font-size: 13px; min-width: 160px; }
.backup-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
.backup-last { font-size: 12px; color: var(--text-secondary); }
.backup-remote { font-size: 12px; color: var(--text-secondary); margin-top: 6px; }
.backup-files { margin-top: 16px; border-top: 1px solid var(--border-subtle); padding-top: 12px; }
.backup-files h4 { margin: 0 0 8px; font-size: 13px; }
.backup-file-row { display: flex; justify-content: space-between; gap: 12px; padding: 6px 0; font-size: 12px; border-bottom: 1px dashed var(--border-subtle); }
.backup-size { color: var(--text-tertiary); flex-shrink: 0; }
.plugin-count { font-size: 13px; color: var(--text-secondary); }
.plugin-list { display: flex; flex-direction: column; gap: 10px; margin-top: 10px; }
.plugin-row { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 12px 14px; border-radius: var(--radius-md); border: 1px solid var(--border-subtle); }
.plugin-info { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.plugin-info b { font-size: 14px; }
.plugin-info small { color: var(--text-tertiary); font-weight: normal; margin-left: 4px; }
.plugin-desc { font-size: 12px; color: var(--text-secondary); }
.plugin-meta { font-size: 11px; color: var(--text-tertiary); word-break: break-all; }
.plugin-error { font-size: 12px; color: var(--danger); word-break: break-all; }
.plugin-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
@media (max-width: 700px) { .plugin-row { flex-direction: column; align-items: flex-start; } }

.apple-qr-card { margin-top: 28px; padding: 20px; border: 1px solid var(--border-base); border-radius: var(--radius-md); background: #fafafa; }
.apple-qr-head h4, .apple-guide h4 { margin: 0 0 6px; font-size: 15px; color: var(--text-primary); }
.apple-qr-head p { margin: 0 0 16px; font-size: 13px; color: var(--text-secondary); }
.apple-qr-body { display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
.apple-qr-img { width: 180px; height: 180px; background: white; border-radius: 8px; padding: 8px; border: 1px solid var(--border-base); }
.apple-qr-empty { width: 180px; height: 180px; display: flex; align-items: center; justify-content: center; text-align: center; color: var(--text-tertiary); font-size: 13px; background: white; border: 1px dashed var(--border-input); border-radius: 8px; }
.apple-qr-tip { margin: 14px 0 0; font-size: 12px; color: var(--text-tertiary); }
.apple-guide { margin-top: 20px; padding: 20px; border: 1px solid var(--border-base); border-radius: var(--radius-md); }
.apple-guide ol { margin: 10px 0 0; padding-left: 22px; color: var(--text-secondary); font-size: 13px; line-height: 1.9; }

/* Media tools */
.ffmpeg-status-card { margin-top: 18px; padding: 18px; border: 1px solid var(--border-base); border-radius: var(--radius-md); }
.ffmpeg-status-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ffmpeg-status-head strong { font-size: 15px; color: var(--text-primary); }
.ffmpeg-version { font-size: 12px; color: var(--text-tertiary); }
.ffmpeg-path { margin-top: 8px; font-size: 12px; color: var(--text-secondary); word-break: break-all; }
.ffmpeg-path code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; }
.ffmpeg-install-line { margin-top: 8px; font-size: 13px; color: var(--brand); }
.ffmpeg-error { margin-top: 8px; font-size: 12px; color: #d64545; word-break: break-all; }
.ffmpeg-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
.ffmpeg-form { margin-top: 22px; }
.ffmpeg-form > label, .ffmpeg-guide h4 { font-size: 13px; font-weight: 600; color: var(--text-primary); }
.ffmpeg-path-input { display: flex; gap: 8px; margin-top: 8px; }
.ffmpeg-path-input input { flex: 1; min-width: 0; padding: 8px 10px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: #fff; color: var(--text-primary); }
.ffmpeg-hint { margin-top: 8px; font-size: 12px; color: var(--text-tertiary); line-height: 1.6; }
.ffmpeg-warn { color: #d64545; }
.ffmpeg-check { display: flex; align-items: center; gap: 8px; margin-top: 14px; font-size: 13px; font-weight: 400 !important; color: var(--text-primary); }
.ffmpeg-guide { margin-top: 24px; padding-top: 16px; border-top: 1px solid var(--border-base); }
.ffmpeg-guide ul { margin: 8px 0 0; padding-left: 20px; font-size: 12px; color: var(--text-secondary); line-height: 1.8; }

@media (max-width: 768px) {
  .reminder-grid { grid-template-columns: 1fr; }
  .ffmpeg-path-input { flex-direction: column; }
}
</style>
