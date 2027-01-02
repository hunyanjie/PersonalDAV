<template>
  <div class="files-container">
    <div class="toolbar glass">
      <div class="breadcrumb-wrapper">
        <div class="breadcrumb-bar">
          <button class="btn-crumb" @click="cd('')"><Home :size="18" /> <span class="hide-mobile">{{ $t('files.root') }}</span></button>
          <template v-for="(seg, i) in breadcrumbs" :key="i">
            <ChevronRight :size="14" class="sep" />
            <button class="btn-crumb" :class="{ 'is-last': i === breadcrumbs.length - 1 }" @click="cd(seg.path)">
              {{ seg.name }}
            </button>
          </template>
        </div>
      </div>
      <div class="toolbar-actions">
        <button v-if="!isRemotePath" class="btn-tool" @click="showNewFolder = true" :title="$t('files.newFolderTitle')">
          <FolderPlus :size="18" /> <span class="hide-mobile">{{ $t('files.newFolder') }}</span>
        </button>
        <label v-if="!isRemotePath" class="btn-tool btn-primary" :title="$t('files.uploadTitle')">
          <Upload :size="18" /> <span class="hide-mobile">{{ $t('files.upload') }}</span>
          <input type="file" multiple @change="doUpload" hidden />
        </label>
        <div v-if="uploadProgress !== null" class="upload-progress">
          <div class="progress-bar">
            <div class="progress-fill" :style="{ width: uploadProgress + '%' }"></div>
          </div>
          <span class="progress-text">{{ uploadProgress }}%</span>
        </div>
        <button class="btn-tool" @click="openShareManager" :title="$t('files.shareManager')">
          <Share2 :size="18" /> <span class="hide-mobile">{{ $t('files.share') }}</span>
        </button>
        <button class="btn-tool" @click="load" :title="$t('files.refresh')">
          <RotateCw :size="18" :class="{ 'spinning': loading }" />
        </button>
      </div>
    </div>

    <div v-if="errorMsg" class="error-alert">
      <AlertCircle :size="18" /> {{ errorMsg }}
      <button class="btn-close" @click="errorMsg = ''">&times;</button>
    </div>

    <!-- Modals -->
    <transition name="modal">
      <div v-if="showNewFolder" class="inline-modal-overlay" @click.self="showNewFolder = false">
        <div class="inline-dialog glass no-transition">
          <h3>{{ $t('files.newFolderTitle') }}</h3>
          <input v-model="newFolderName" :placeholder="$t('files.folderNamePlaceholder')" @keyup.enter="doMkdir" autofocus />
          <div class="dialog-actions">
            <button class="btn-sm" @click="showNewFolder = false">{{ $t('files.cancel') }}</button>
            <button class="btn-sm btn-primary" @click="doMkdir">{{ $t('files.create') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- File history modal (v4.0) -->
    <div v-if="versionsModal" class="inline-modal-overlay" @click.self="versionsModal = false">
      <div class="share-dialog glass no-transition">
        <div class="share-dialog-head">
          <h3><History :size="18" /> {{ $t('files.history') }}</h3>
          <button class="btn-icon" @click="versionsModal = false"><X :size="16" /></button>
        </div>
        <p class="share-target">{{ versionsItem?.name }} · {{ versionsItem?.path }}</p>
        <div v-if="versionsLoading" class="share-empty">{{ $t('files.loading') }}</div>
        <div v-else-if="!versions.length" class="share-empty">{{ $t('files.noVersions') }}</div>
        <div v-else class="version-list">
          <div v-for="v in versions" :key="v.id" class="version-row">
            <div class="version-main">
              <b>{{ formatDate(v.created_at) }}</b>
              <span>{{ formatSize(v.size) }} · {{ v.note || $t('files.autoBackup') }}</span>
            </div>
            <div class="version-actions">
              <a class="btn-sm" :href="api().fileVersionDownloadUrl(v.id)" target="_blank" :title="$t('files.download')">
                <Download :size="14" /> {{ $t('files.download') }}
              </a>
              <button class="btn-sm" @click="restoreVersion(v)" :title="$t('files.restore')"><RotateCcw :size="14" /> {{ $t('files.restore') }}</button>
              <button class="btn-sm danger" @click="deleteVersion(v)" :title="$t('files.delete')"><Trash2 :size="14" /></button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Share create modal -->
    <div v-if="shareModal" class="inline-modal-overlay" @click.self="shareModal = false">
      <div class="share-dialog glass no-transition">
        <div class="share-dialog-head">
          <h3><Share2 :size="18" /> {{ $t('files.shareWith').replace('{name}', shareTarget?.name || '') }}</h3>
          <button class="btn-icon" @click="shareModal = false"><X :size="16" /></button>
        </div>
        <p class="share-target">{{ shareTarget?.path }}</p>
        <template v-if="!shareCreated">
          <div class="share-field">
            <label>{{ $t('files.shareType') }}</label>
            <select v-model="shareForm.kind">
              <option value="download">{{ $t('files.shareDownload') }}</option>
              <option v-if="shareTarget?.is_dir && !shareTarget?.remote" value="upload">{{ $t('files.shareUpload') }}</option>
            </select>
          </div>
          <div class="share-grid">
            <div class="share-field"><label>{{ $t('files.validDays') }}</label><input v-model="shareForm.expires_days" type="number" min="1" :placeholder="$t('files.foreverPlaceholder')" /></div>
            <div class="share-field"><label>{{ $t('files.maxUses') }}</label><input v-model="shareForm.max_uses" type="number" min="1" :placeholder="$t('files.unlimitedPlaceholder')" /></div>
          </div>
          <div class="share-field"><label>{{ $t('files.password') }}</label><input v-model="shareForm.password" type="text" :placeholder="$t('files.optional')" /></div>
          <div class="share-field"><label>{{ $t('files.note') }}</label><input v-model="shareForm.note" :placeholder="$t('files.optional')" /></div>
          <div class="share-dialog-actions">
            <button class="btn-sm" @click="shareModal = false">{{ $t('files.cancel') }}</button>
            <button class="btn-sm btn-primary" :disabled="shareCreating" @click="createShare">{{ shareCreating ? $t('files.creating') : $t('files.createShare') }}</button>
          </div>
        </template>
        <template v-else>
          <div class="share-result">
            <label>{{ $t('files.shareLinkPublic') }}</label>
            <div class="share-link-row">
              <input :value="shareFullUrl(shareCreated)" readonly @focus="$event.target.select()" />
              <button class="btn-sm btn-primary" @click="copyText(shareFullUrl(shareCreated))"><Copy :size="14" /> {{ $t('files.copy') }}</button>
            </div>
            <p class="share-hint">{{ shareCreated.kind === 'upload' ? $t('files.shareUploadHint') : $t('files.shareDownloadHint') }}{{ $t('files.shareManageHint') }}</p>
          </div>
          <div class="share-dialog-actions">
            <button class="btn-sm" @click="shareCreated = null">{{ $t('files.createAnother') }}</button>
            <button class="btn-sm btn-primary" @click="shareModal = false">{{ $t('files.done') }}</button>
          </div>
        </template>
      </div>
    </div>

    <!-- Share manager modal -->
    <div v-if="shareManagerOpen" class="inline-modal-overlay" @click.self="shareManagerOpen = false">
      <div class="share-dialog glass no-transition">
        <div class="share-dialog-head">
          <h3><Link2 :size="18" /> {{ $t('files.myShares') }}</h3>
          <button class="btn-icon" @click="shareManagerOpen = false"><X :size="16" /></button>
        </div>
        <div v-if="shareManagerLoading" class="share-empty">{{ $t('files.loading') }}</div>
        <div v-else-if="!shares.length" class="share-empty">{{ $t('files.noShares') }}</div>
        <div v-else class="version-list">
          <div v-for="s in shares" :key="s.id" class="version-row">
            <div class="version-main">
              <b>{{ s.kind === 'upload' ? $t('files.uploadRequest') : $t('files.downloadLink') }} · {{ s.path }}</b>
              <span>{{ s.use_count }}{{ s.max_uses ? '/' + s.max_uses : '' }} {{ $t('files.times') }} · {{ s.expires_at ? $t('files.expiresAt') + formatDate(s.expires_at) : $t('files.permanent') }}{{ s.note ? ' · ' + s.note : '' }}</span>
            </div>
            <div class="version-actions">
              <button class="btn-sm" @click="copyText(shareFullUrl(s))" :title="$t('files.copyLink')"><Copy :size="14" /></button>
              <button class="btn-sm danger" @click="revokeShare(s)" :title="$t('files.revoke')"><Trash2 :size="14" /></button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div v-if="dragOver" class="dropzone-overlay"
      @dragenter.prevent @dragover.prevent @dragleave.prevent="dragOver = false"
      @drop.prevent="onDrop">
      <div class="dropzone-content glass">
        <div class="drop-icon"><Upload :size="48" /></div>
        <p>{{ $t('files.dropToUpload') }}</p>
      </div>
    </div>

    <transition name="modal">
      <div v-if="renaming" class="inline-modal-overlay" @click.self="renaming = null">
        <div class="inline-dialog glass no-transition">
          <h3>{{ $t('files.rename') }}</h3>
          <input v-model="renameName" :placeholder="$t('files.newNamePlaceholder')" @keyup.enter="doRename" autofocus />
          <div class="dialog-actions">
            <button class="btn-sm" @click="renaming = null">{{ $t('files.cancel') }}</button>
            <button class="btn-sm btn-primary" @click="doRename">{{ $t('files.rename') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <transition name="modal">
      <div v-if="showPreviewSelector" class="inline-modal-overlay" @click.self="showPreviewSelector = false">
        <div class="inline-dialog glass no-transition" style="max-width: 480px;">
          <h3>{{ $t('files.previewModeTitle') }}</h3>
          <p style="font-size: 14px; color: var(--text-secondary); margin-bottom: 20px;">{{ $t('files.previewModeChoose').replace('{name}', previewSelectorItem?.name || '') }}</p>
          <div class="selector-options">
            <button class="selector-btn" @click="selectPreviewMode('ms_online')">
              <div class="opt-icon" style="background: var(--bg-info); color: var(--brand);"><ExternalLink :size="20" /></div>
              <div class="opt-text">
                <div class="opt-title">{{ $t('files.officeOnline') }}</div>
                <div class="opt-desc">{{ $t('files.officeOnlineDesc') }}</div>
              </div>
            </button>
            <button class="selector-btn" @click="selectPreviewMode('local')">
              <div class="opt-icon" style="background: var(--bg-success); color: var(--success);"><Eye :size="20" /></div>
              <div class="opt-text">
                <div class="opt-title">{{ $t('files.localConvert') }}</div>
                <div class="opt-desc">{{ $t('files.localConvertDesc') }}</div>
              </div>
            </button>
          </div>
          <div class="dialog-actions">
            <button class="btn-sm" @click="showPreviewSelector = false">{{ $t('files.cancel') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Text / code editor -->
    <transition name="modal">
      <div v-if="textItem" class="preview-overlay" @click.self="closeText">
        <div class="preview-dialog glass no-transition editor-dialog">
          <div class="preview-header">
            <h3><Code2 :size="18" /> {{ textItem.name }}<span v-if="textDirty" class="dirty-dot">●</span></h3>
            <div class="editor-header-actions">
              <button class="btn-icon-soft" @click="textPickerOpen = !textPickerOpen" :title="$t('files.openAnother')">＋</button>
              <button class="btn-icon-soft" :class="{ active: textSidebarOpen }" @click="toggleTextSidebar" :title="$t('files.outline')"><ListTree :size="17" /></button>
              <button class="btn-icon-soft" :class="{ active: textLineNumbers }" @click="textLineNumbers = !textLineNumbers" :title="$t('files.lineNumbers')">123</button>
              <button class="btn-icon-soft" @click="textFontSize = Math.max(10, textFontSize - 1)" :title="$t('files.fontSmaller')">A-</button>
              <button class="btn-icon-soft" @click="textFontSize = Math.min(28, textFontSize + 1)" :title="$t('files.fontLarger')">A+</button>
              <button class="btn-icon-soft" :class="{ active: textWrap }" @click="textWrap = !textWrap" :title="$t('files.wrap')"><WrapText :size="17" /></button>
              <button class="btn-icon-soft" :class="{ active: textFindOpen }" @click="openTextFind" :title="$t('files.findReplace')"><Search :size="17" /></button>
              <button v-if="!textEditing && !textItem.remote" class="btn-icon-soft" @click="textEditing = true" :title="$t('files.edit')"><Pencil :size="17" /></button>
              <button class="btn-icon-soft" @click="closeText" :title="$t('files.closeTab')"><X :size="18" /></button>
            </div>
          </div>
          <div class="editor-menubar" @click.stop>
            <div v-for="(label, key) in editorMenuLabels" :key="key" class="editor-menu"
              :class="{ open: editorMenu === key }">
              <button class="editor-menu-trigger" :class="{ active: editorMenu === key }"
                @click.stop="toggleEditorMenu(key)">{{ $t(label) }}</button>
              <div v-if="editorMenu === key" class="editor-menu-dropdown">
                <template v-for="(item, index) in menuItems(key)" :key="key + '-' + index">
                  <div v-if="item.type === 'sep'" class="editor-menu-sep"></div>
                  <button v-else class="editor-menu-entry" :class="{ disabled: menuItemDisabled(item) }"
                    @click.stop="runEditorMenu(item)">
                    <span class="editor-menu-check">{{ menuItemChecked(item) ? '✓' : '' }}</span>
                    <span class="editor-menu-label">{{ $t(item.label) }}</span>
                    <span class="editor-menu-shortcut">{{ item.shortcut || '' }}</span>
                  </button>
                </template>
              </div>
            </div>
          </div>
          <div v-if="hashResult" class="hash-bar">
            <span class="hash-label">{{ hashResult.label }}</span>
            <code class="hash-value">{{ hashResult.value }}</code>
            <button class="btn-sm" @click="copyHashResult">{{ $t('files.copy') }}</button>
            <button class="btn-icon-soft" @click="hashResult = null" :title="$t('files.close')"><X :size="14" /></button>
          </div>
          <div v-if="textTabs.length" class="editor-tabs">
            <button v-for="(tab, i) in textTabs" :key="tab.item.path" class="editor-tab"
              :class="{ active: i === activeTextIndex }" @click="activateTextTab(i)">
              <span class="tab-name">{{ tab.item.name }}</span>
              <span v-if="tab.dirty" class="tab-dirty">●</span>
              <span class="tab-close" @click.stop="closeTextTab(i)">×</span>
            </button>
            <select v-if="textPickerOpen" class="editor-open-select" @change="openTextFromPicker">
              <option value="">{{ $t('files.openFile') }}</option>
              <option v-for="file in textOpenCandidates" :key="file.path" :value="file.path">{{ file.name }}</option>
            </select>
          </div>
          <div class="editor-workspace">
            <div class="editor-main">
              <div v-if="textFindOpen" class="find-bar">
                <div class="find-row">
                  <input v-model="textFind" class="find-input find-input-main" :placeholder="$t('files.findPlaceholder')" @keyup.enter="findNext" />
                  <input v-model="textReplace" class="find-input" :placeholder="$t('files.replacePlaceholder')" @keyup.enter="replaceOne" />
                  <span class="find-count">{{ $t('files.matches').replace('{n}', textMatchCount) }}</span>
                  <button class="btn-icon-soft" @click="textFindOpen = false"><X :size="15" /></button>
                </div>
                <div class="find-row find-options-row">
                  <label class="find-option"><input v-model="textFindCase" type="checkbox" /> {{ $t('files.findCase') }}</label>
                  <label class="find-option"><input v-model="textFindWhole" type="checkbox" :disabled="textFindRegex" /> {{ $t('files.findWhole') }}</label>
                  <label class="find-option"><input v-model="textFindRegex" type="checkbox" /> {{ $t('files.findRegex') }}</label>
                  <button class="btn-sm" @click="findPrev">{{ $t('files.findPrev') }}</button>
                  <button class="btn-sm" @click="findNext">{{ $t('files.findNext') }}</button>
                  <button class="btn-sm" @click="replaceOne">{{ $t('files.replace') }}</button>
                  <button class="btn-sm" @click="replaceAll">{{ $t('files.replaceAll') }}</button>
                </div>
              </div>
              <div v-if="textGotoOpen" class="goto-bar">
                <span>{{ $t('files.gotoLine') }}</span>
                <input v-model="textGotoLine" type="number" min="1" :placeholder="$t('files.gotoLinePlaceholder')" @keyup.enter="gotoLine" />
                <button class="btn-sm btn-primary" @click="gotoLine">{{ $t('files.goto') }}</button>
                <button class="btn-icon-soft" @click="textGotoOpen = false"><X :size="15" /></button>
              </div>
              <div class="editor-body" :class="{ 'wrap-lines': textWrap }">
                <div v-if="textLoading" class="preview-error">{{ $t('files.readingFileShort') }}</div>
                <div v-else-if="textError" class="preview-error">{{ textError }}</div>
                <template v-else>
                  <div v-if="textEditing && textLineNumbers" ref="lineNumbers" class="line-numbers"
                    :style="{ fontSize: textFontSize + 'px' }">{{ lineNumbersText }}</div>
                  <textarea v-if="textEditing" ref="codeTextarea" v-model="textContent" class="code-textarea" spellcheck="false"
                    :style="{ fontSize: textFontSize + 'px' }"
                    @input="onTextInput" @select="onTextSelect" @keyup="onTextSelect"
                    @mouseup="onTextSelect" @click="onTextSelect" @scroll="syncTextScroll"
                    @keydown="onTextKeydown"
                    @keydown.ctrl.s.prevent="saveText" @keydown.ctrl.f.prevent="openTextFind"
                    @keydown.ctrl.h.prevent="openTextFind" @keydown.esc="closeTextTab(activeTextIndex)"></textarea>
                  <div v-else class="code-lines" :style="{ fontSize: textFontSize + 'px' }"
                    @mouseup="onPreviewSelection" @keyup="onPreviewSelection">
                    <div v-for="line in textVisibleCodeLines" :key="line.index" class="code-line"
                      :class="{ folded: line.folded }" :data-line="line.index">
                      <span v-if="textLineNumbers" class="code-line-number">{{ line.number }}</span>
                      <button v-if="line.foldable" class="code-fold-toggle" @click.stop="toggleFold(line.index)"
                        :title="line.folded ? $t('files.fold') : $t('files.unfold')">
                        <ChevronRight v-if="line.folded" :size="13" />
                        <ChevronDown v-else :size="13" />
                      </button>
                      <span v-else class="code-fold-spacer"></span>
                      <code class="code-line-text" v-html="highlightLine(line.text)"></code>
                    </div>
                  </div>
                </template>
              </div>
            </div>
            <aside v-if="textSidebarOpen" class="editor-sidebar">
              <div class="editor-sidebar-head">
                <button class="sidebar-tab" :class="{ active: textSidebarTab === 'outline' }"
                  @click="textSidebarTab = 'outline'"><ListTree :size="14" /> {{ $t('files.outline') }}</button>
                <button class="sidebar-tab" :class="{ active: textSidebarTab === 'functions' }"
                  @click="textSidebarTab = 'functions'"><Braces :size="14" /> {{ $t('files.functions') }}</button>
                <button class="btn-icon-soft sidebar-close" @click="textSidebarOpen = false" :title="$t('files.closeSidebar')"><X :size="14" /></button>
              </div>
              <div class="editor-sidebar-body">
                <template v-if="textSidebarTab === 'outline'">
                  <button v-for="item in textOutline" :key="'h' + item.line" class="sidebar-item sidebar-outline-item"
                    :style="{ paddingLeft: (8 + (item.level - 1) * 14) + 'px' }" @click="jumpToTextLine(item.line)">
                    <span class="sidebar-item-name">{{ item.title }}</span>
                    <span class="sidebar-item-line">{{ item.line }}</span>
                  </button>
                  <p v-if="!textOutline.length" class="sidebar-empty">{{ $t('files.noHeadings') }}</p>
                </template>
                <template v-else>
                  <button v-for="item in textFunctions" :key="'f' + item.line" class="sidebar-item"
                    @click="jumpToTextLine(item.line)">
                    <Braces :size="12" class="sidebar-item-icon" />
                    <span class="sidebar-item-name">{{ item.name }}</span>
                    <span class="sidebar-item-line">{{ item.line }}</span>
                  </button>
                  <p v-if="!textFunctions.length" class="sidebar-empty">{{ $t('files.noFunctions') }}</p>
                </template>
              </div>
            </aside>
          </div>
          <div class="preview-footer editor-footer">
            <span class="editor-meta">
              <select v-model="textEncoding" class="encoding-select" :title="$t('files.saveEncoding')">
                <option v-for="enc in textEncodings" :key="enc" :value="enc">{{ encodingLabel(enc) }}</option>
              </select>
              · {{ $t(textLanguageLabel) }} · {{ textContent.length }} {{ $t('files.charsUnit') }} · {{ textContent.split('\n').length }} {{ $t('files.linesUnit') }} · {{ textLineEnding }}
            </span>
            <span v-if="textItem.remote" class="editor-meta">{{ $t('files.remoteReadonly') }}</span>
            <button v-if="textEditing" class="btn-sm btn-primary" @click="saveText" :disabled="textSaving">
              <Save :size="14" /> {{ textSaving ? $t('files.saving') : $t('files.save') }}
            </button>
            <button v-if="textEditing" class="btn-sm" @click="textEditing = false">{{ $t('files.preview') }}</button>
            <button v-else-if="!textItem.remote" class="btn-sm" @click="textEditing = true"><Pencil :size="14" /> {{ $t('files.edit') }}</button>
            <button class="btn-sm" @click="closeText">{{ $t('files.close') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Video / audio player -->
    <transition name="modal">
      <div v-if="videoItem" class="preview-overlay" @click.self="closeVideo">
        <div class="preview-dialog glass no-transition video-dialog">
          <div class="preview-header">
            <h3><FileVideo :size="18" /> {{ videoItem.name }}</h3>
            <button class="btn-icon-soft" @click="closeVideo" :title="$t('files.close')"><X :size="18" /></button>
          </div>
          <div class="preview-body video-body">
            <template v-if="videoMode === 'flash'">
              <div class="flash-wrap">
                <object :data="videoSrc" type="application/x-shockwave-flash" class="flash-object">
                  <div class="flash-fallback">
                    <p>{{ $t('files.flashFallback1') }}</p>
                    <p>{{ $t('files.flashFallback2') }}</p>
                  </div>
                </object>
                <p class="flash-note">
                  {{ $t('files.flashNote') }}
                </p>
              </div>
            </template>
            <video v-else-if="videoMode === 'native' || videoMode === 'hls'" ref="videoEl" class="media-player" controls autoplay playsinline
              :src="videoMode === 'native' ? videoSrc : undefined" @error="onVideoError"></video>
            <div v-else class="video-status">
              <Loader2 v-if="videoStatus === 'loading' || videoTranscoding" :size="26" class="spin" />
              <Wand2 v-else :size="26" />
              <p>{{ videoError || videoStatusText }}</p>
              <button v-if="videoInfo && videoInfo.ffmpeg === false" class="btn-sm btn-primary"
                @click="goMediaSettings">{{ $t('files.openMediaSettings') }}</button>
            </div>
          </div>
          <div class="preview-footer">
            <span class="video-meta">{{ videoInfo ? formatSize(videoInfo.size) : '' }}<template v-if="videoInfo"> · {{ videoInfo.mime }}</template></span>
            <button v-if="videoInfo && videoInfo.ext === '.swf' && videoMode !== 'flash'" class="btn-sm"
              @click="playFlashInteractive">
              <ExternalLink :size="14" /> {{ $t('files.flashInteractive') }}
            </button>
            <button v-if="videoMode === 'flash'" class="btn-sm"
              @click="openFlashWindow">
              <ExternalLink :size="14" /> {{ $t('files.openNewWindow') }}
            </button>
            <button v-if="videoMode !== 'native' && videoMode !== 'hls' && videoInfo && !videoInfo.native && videoInfo.ffmpeg" class="btn-sm btn-primary"
              @click="startVideoTranscode" :disabled="videoTranscoding">
              <Wand2 :size="14" /> {{ videoTranscoding ? $t('files.preparing') : (videoInfo?.ext === '.swf' ? $t('files.transcodeFrames') : $t('files.transcodePlay')) }}
            </button>
            <button class="btn-sm" @click="api().downloadFile(videoItem.path)">{{ $t('files.download') }}</button>
            <button class="btn-sm" @click="closeVideo">{{ $t('files.close') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Audio player with playlist -->
    <transition name="modal">
      <div v-if="audioItem" class="preview-overlay audio-overlay" @click.self="closeAudio">
        <div class="preview-dialog glass no-transition audio-dialog">
          <div class="preview-header audio-header">
            <h3><FileMusic :size="18" /> {{ audioItem.name }}</h3>
            <button class="btn-icon-soft audio-close" @click="closeAudio" :title="$t('files.close')"><X :size="18" /></button>
          </div>
          <div class="audio-body">
            <div class="audio-main">
              <div class="audio-art" :class="{ playing: audioPlaying }">
                <FileMusic :size="54" />
                <div class="audio-wave" aria-hidden="true">
                  <span v-for="n in 18" :key="n" :style="{ height: (12 + (n * 13) % 34) + 'px' }"></span>
                </div>
              </div>
              <h2 class="audio-title">{{ audioItem.name }}</h2>
              <div class="audio-sub">
                {{ audioInfo?.mime || $t('files.audio') }} · {{ formatSize(audioItem.size) }}
                <span v-if="audioInfo?.ext"> · {{ audioInfo.ext.replace('.', '').toUpperCase() }}</span>
              </div>

              <audio ref="audioEl" preload="metadata" class="audio-el"
                :src="audioMode === 'native' ? audioSrc : undefined"
                @timeupdate="onAudioTimeUpdate" @loadedmetadata="onAudioLoaded"
                @play="audioPlaying = true" @pause="audioPlaying = false"
                @ended="onAudioEnded" @error="onAudioError"></audio>

              <input class="audio-seek" type="range" min="0" max="100" step="0.1"
                :value="audioProgress" @input="seekAudio" :aria-label="$t('files.playProgress')" />
              <div class="audio-times">
                <span>{{ formatTime(audioCurrentTime) }}</span>
                <span>{{ audioDuration > 0 ? formatTime(audioDuration) : '--:--' }}</span>
              </div>

              <div class="audio-controls">
                <button class="audio-ctrl" :class="{ active: audioShuffle }" @click="toggleAudioShuffle"
                  :title="audioShuffle ? $t('files.shuffleOff') : $t('files.shuffleOn')"><Shuffle :size="17" /></button>
                <button class="audio-ctrl" @click="prevAudio" :title="$t('files.prevTrack')"><SkipBack :size="20" /></button>
                <button class="audio-play-main" @click="toggleAudioPlay"
                  :title="audioPlaying ? $t('files.pause') : $t('files.play')">
                  <Pause v-if="audioPlaying" :size="24" />
                  <Play v-else :size="24" />
                </button>
                <button class="audio-ctrl" @click="nextAudio" :title="$t('files.nextTrack')"><SkipForward :size="20" /></button>
                <button class="audio-ctrl" :class="{ active: audioRepeat !== 'off' }" @click="cycleAudioRepeat"
                  :title="audioRepeat === 'off' ? $t('files.repeatOff') : (audioRepeat === 'all' ? $t('files.repeatAll') : $t('files.repeatOne'))">
                  <Repeat1 v-if="audioRepeat === 'one'" :size="18" />
                  <Repeat v-else :size="18" />
                </button>
                <span class="audio-repeat-label">{{ audioRepeat === 'off' ? '' : (audioRepeat === 'all' ? $t('files.loopAll') : $t('files.loopOne')) }}</span>
                <div class="audio-volume">
                  <button class="audio-ctrl" @click="toggleAudioMute" :title="audioVolume ? $t('files.mute') : $t('files.unmute')">
                    <VolumeX v-if="!audioVolume" :size="17" />
                    <Volume2 v-else :size="17" />
                  </button>
                  <input type="range" min="0" max="1" step="0.05" :value="audioVolume"
                    @input="setAudioVolume" :aria-label="$t('files.volume')" />
                </div>
              </div>

              <div v-if="audioLoading" class="audio-status"><Loader2 :size="20" class="spin" /> {{ $t('files.loadingAudio') }}</div>
              <div v-else-if="audioError || audioStatus === 'transcode-available' || audioStatus === 'processing' || audioStatus === 'unavailable'" class="audio-status">
                <p>{{ audioError || audioStatusText }}</p>
                <button v-if="audioInfo?.ffmpeg && !audioTranscoding" class="btn-sm btn-primary"
                  @click="startAudioTranscode"><Wand2 :size="14" /> {{ $t('files.transcodePlay') }}</button>
                <button v-if="audioInfo?.ffmpeg === false" class="btn-sm btn-primary"
                  @click="goMediaSettings">{{ $t('files.openMediaSettings') }}</button>
              </div>
            </div>

            <aside class="audio-playlist">
              <div class="audio-playlist-head">
                <span><ListMusic :size="15" /> {{ $t('files.playlist') }}</span>
                <span>{{ $t('files.tracks').replace('{n}', audioPlaylist.length) }}</span>
              </div>
              <div class="audio-playlist-body">
                <button v-for="(track, index) in audioPlaylist" :key="track.path"
                  class="audio-track" :class="{ active: index === audioIndex }"
                  @click="playAudioAt(index)">
                  <span class="audio-track-index">{{ index === audioIndex && audioPlaying ? '▶' : index + 1 }}</span>
                  <span class="audio-track-name">{{ track.name }}</span>
                  <span class="audio-track-size">{{ formatSize(track.size) }}</span>
                </button>
              </div>
            </aside>
          </div>
          <div class="preview-footer audio-footer">
            <span class="audio-footer-hint">{{ $t('files.audioHint') }}</span>
            <button class="btn-sm" @click="api().downloadFile(audioItem.path)">{{ $t('files.download') }}</button>
            <button class="btn-sm" @click="closeAudio">{{ $t('files.close') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Archive browser -->
    <transition name="modal">
      <div v-if="archiveItem" class="preview-overlay" @click.self="closeArchive">
        <div class="preview-dialog glass no-transition archive-dialog">
          <div class="preview-header">
            <h3><Archive :size="18" /> {{ archiveItem.name }}</h3>
            <button class="btn-icon-soft" @click="closeArchive" :title="$t('files.close')"><X :size="18" /></button>
          </div>
          <div class="archive-toolbar">
            <input v-model="archiveFilter" class="archive-filter" :placeholder="$t('files.archiveFilter')" />
            <span class="archive-count">{{ $t('files.items').replace('{n}', archiveEntries.length) }}</span>
            <span v-if="archiveNeedsPassword" class="archive-lock"><Lock :size="13" /> {{ $t('files.encrypted') }}</span>
            <button v-if="archiveNeedsPassword || archivePasswordTried" class="btn-sm" @click="askArchivePassword('list', null)">{{ $t('files.enterPassword') }}</button>
          </div>
          <div class="archive-body">
            <div class="archive-list">
              <div v-if="archiveLoading" class="preview-error">{{ $t('files.readingArchive') }}</div>
              <div v-else-if="archiveError" class="preview-error">{{ archiveError }}</div>
              <div v-else-if="!filteredArchiveEntries.length" class="preview-error">{{ $t('files.emptyArchive') }}</div>
              <div v-for="entry in filteredArchiveEntries" :key="entry.name"
                class="archive-entry" :class="{ selected: archiveEntry?.name === entry.name, dir: entry.is_dir }"
                @click="previewArchiveEntry(entry)">
                <component :is="entry.is_dir ? 'Folder' : 'File'" :size="15" />
                <span class="archive-name" :title="entry.name">{{ entry.name }}</span>
                <Lock v-if="entry.encrypted" :size="12" class="entry-lock" />
                <span v-if="!entry.is_dir" class="archive-size">{{ formatArchiveSize(entry.size) }}</span>
              </div>
            </div>
            <div class="archive-preview">
              <div v-if="archivePreviewLoading" class="preview-error">{{ $t('files.readingContent') }}</div>
              <div v-else-if="!archiveEntry" class="archive-placeholder">{{ $t('files.chooseFile') }}</div>
              <div v-else-if="archiveEntry.is_dir" class="archive-placeholder">{{ $t('files.isFolder') }}</div>
              <div v-else-if="archivePreview?.error" class="preview-error">{{ archivePreview.error }}</div>
              <img v-else-if="archivePreview?.data_url" :src="archivePreview.data_url" class="archive-image" />
              <pre v-else-if="archivePreview?.is_text" class="archive-text">{{ archivePreview.content }}</pre>
              <div v-else-if="archivePreview" class="archive-placeholder">{{ $t('files.unsupportedExtract') }}</div>
              <div v-else class="archive-placeholder">{{ $t('files.chooseFile') }}</div>
            </div>
          </div>
          <div class="preview-footer">
            <button v-if="archiveEntry && !archiveEntry.is_dir" class="btn-sm btn-primary" @click="extractArchiveEntry(archiveEntry)">
              {{ $t('files.extractHere') }}
            </button>
            <button class="btn-sm" @click="closeArchive">{{ $t('files.close') }}</button>
          </div>
          <div v-if="archivePrompt" class="archive-password-overlay">
            <div class="archive-password-box glass">
              <h4><Lock :size="16" /> {{ $t('files.passwordTitle') }}</h4>
              <p>{{ $t('files.passwordDesc') }}</p>
              <p v-if="archivePrompt.message" class="archive-prompt-error">{{ archivePrompt.message }}</p>
              <input v-model="archivePrompt.value" class="archive-password-input" type="password"
                :placeholder="$t('files.archivePasswordPlaceholder')" @keyup.enter="confirmArchivePassword" />
              <div class="dialog-actions">
                <button class="btn-sm" @click="archivePrompt = null">{{ $t('files.cancel') }}</button>
                <button class="btn-sm btn-primary" @click="confirmArchivePassword">{{ $t('files.confirm') }}</button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </transition>

    <!-- Contact / calendar card -->
    <transition name="modal">
      <div v-if="cardItem" class="preview-overlay" @click.self="closeCard">
        <div class="preview-dialog glass no-transition card-dialog">
          <div class="preview-header">
            <h3>
              <component :is="cardKind === 'contact' ? 'Contact' : 'CalendarClock'" :size="18" />
              {{ cardItem.name }}
            </h3>
            <button class="btn-icon-soft" @click="closeCard" :title="$t('files.close')"><X :size="18" /></button>
          </div>
          <div class="preview-body card-body">
            <div v-if="cardLoading" class="preview-error">{{ $t('files.parsingCard') }}</div>
            <div v-else-if="cardError" class="preview-error">{{ cardError }}</div>
            <div v-else-if="cardData" class="card-form">
              <template v-if="cardKind === 'contact'">
                <label>{{ $t('files.fieldName') }}<input v-model="cardData.full_name" /></label>
                <label>{{ $t('files.fieldEmail') }}<input v-model="cardData.email" /></label>
                <label>{{ $t('files.fieldPhone') }}<input v-model="cardData.phone" /></label>
                <label>{{ $t('files.fieldGroups') }}<input v-model="cardData.groups" /></label>
                <label>{{ $t('files.fieldOrg') }}<input v-model="cardData.org" /></label>
                <label>{{ $t('files.fieldAddress') }}<input v-model="cardData.address" /></label>
                <label class="full">{{ $t('files.fieldNote') }}<textarea v-model="cardData.note" rows="4"></textarea></label>
              </template>
              <template v-else>
                <label class="full">{{ $t('files.fieldTitle') }}<input v-model="cardData.summary" /></label>
                <label>{{ $t('files.fieldStart') }}<input v-model="cardData.dtstart" placeholder="2026-11-24T10:00" /></label>
                <label>{{ $t('files.fieldEnd') }}<input v-model="cardData.dtend" placeholder="2026-11-24T11:00" /></label>
                <label>{{ $t('files.fieldLocation') }}<input v-model="cardData.location" /></label>
                <label>{{ $t('files.fieldCategories') }}<input v-model="cardData.categories" /></label>
                <label class="full">{{ $t('files.fieldNote') }}<textarea v-model="cardData.description" rows="4"></textarea></label>
                <label class="full">{{ $t('files.fieldRepeat') }}<input v-model="cardData.rrule" :placeholder="$t('files.repeatPlaceholder')" /></label>
              </template>
            </div>
          </div>
          <div class="preview-footer">
            <span v-if="cardItem && cardItem.remote" class="editor-meta">{{ $t('files.remoteReadonly') }}</span>
            <button v-if="cardData && (!cardItem || !cardItem.remote)" class="btn-sm btn-primary" @click="saveCard" :disabled="cardSaving">
              <Save :size="14" /> {{ cardSaving ? $t('files.saving') : $t('files.save') }}
            </button>
            <button v-if="cardData && (!cardItem || !cardItem.remote)" class="btn-sm" @click="editCardRaw">{{ $t('files.rawTextEdit') }}</button>
            <button class="btn-sm" @click="closeCard">{{ $t('files.close') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Preview Modal (FIXED CSS) -->
    <transition name="modal">
      <div v-if="previewItem" class="preview-overlay" @click.self="previewItem = null">
        <div class="preview-dialog glass no-transition">
          <div class="preview-header">
            <h3>{{ previewItem.name }}</h3>
            <button class="btn-close-preview" @click="previewItem = null"><X :size="20" /></button>
          </div>
          <div class="preview-body">
            <template v-if="previewSrc">
              <div v-if="_isImage" class="img-viewport" ref="imgViewport"
                @wheel.prevent="onImgWheel"
                @mousedown="onImgDown" @mousemove="onImgMove" @mouseup="onImgUp" @mouseleave="onImgUp"
                @touchstart="onImgTouchStart" @touchmove="onImgTouchMove" @touchend="onImgTouchEnd">
                <img :src="previewSrc" :style="imgStyle" class="preview-img" :class="{ dragging: _isPanning }" draggable="false" @error="onPreviewImageError" />
                <div class="img-zoom-bar">
                  <button @click="zoomOut" class="zoom-btn" :title="$t('files.zoomOut')">−</button>
                  <span class="zoom-label">{{ Math.round(_zoom * 100) }}%</span>
                  <button @click="zoomIn" class="zoom-btn" :title="$t('files.zoomIn')">+</button>
                  <button @click="zoomReset" class="zoom-btn" :title="$t('files.fitWindow')"><RefreshCw :size="14" /></button>
                </div>
              </div>
              <iframe v-else :src="previewSrc" class="preview-iframe" />
            </template>
            <div v-else class="preview-error">{{ previewError || $t('files.unsupportedPreview') }}</div>
          </div>
          <div class="preview-footer">
              <button class="btn-sm btn-primary" @click="api().downloadFile(previewItem.path)">{{ $t('files.download') }}</button>
            <button class="btn-sm" @click="previewItem = null">{{ $t('files.close') }}</button>
          </div>
        </div>
      </div>
    </transition>

    <!-- Tab bar: 文件 | 回收站 -->
    <div class="tab-bar">
      <button class="tab-btn" :class="{ active: tab === 'files' }" @click="switchTab('files')"><File :size="16" /> {{ $t('files.tabFiles') }}</button>
      <button class="tab-btn" :class="{ active: tab === 'trash' }" @click="switchTab('trash')"><Trash2 :size="16" /> {{ $t('files.tabTrash') }}</button>
    </div>

    <div v-if="tab === 'files'" class="files-list-wrapper glass">
      <div v-if="sortedItems.length" class="table-container">
        <table class="files-table">
          <thead>
            <tr>
              <th class="col-name sortable" @click="toggleSort('name')">
                {{ $t('files.name') }}
                <span v-if="sortField === 'name'" class="sort-indicator">
                  <ChevronUp v-if="sortDir === 'asc'" :size="12" />
                  <ChevronDown v-else :size="12" />
                </span>
              </th>
              <th class="col-size sortable hide-mobile" @click="toggleSort('size')">
                {{ $t('files.size') }}
                <span v-if="sortField === 'size'" class="sort-indicator">
                  <ChevronUp v-if="sortDir === 'asc'" :size="12" />
                  <ChevronDown v-else :size="12" />
                </span>
              </th>
              <th class="col-time sortable hide-tablet" @click="toggleSort('modified_at')">
                {{ $t('files.modifiedAt') }}
                <span v-if="sortField === 'modified_at'" class="sort-indicator">
                  <ChevronUp v-if="sortDir === 'asc'" :size="12" />
                  <ChevronDown v-else :size="12" />
                </span>
              </th>
              <th class="col-actions">{{ $t('files.actions') }}</th>
            </tr>
          </thead>
          <transition-group tag="tbody" name="list">
            <tr v-for="item in sortedItems" :key="item.path" class="file-row"
              :class="{ 'swipe-open': _swipePath === item.path, 'menu-active': _menuPath === item.path }"
              @touchstart="swipeStart(item.path, $event)"
              @touchmove="swipeMove($event)"
              @touchend="swipeEnd(item.path)">
              <td class="col-name">
                <div class="file-main-info" @click="item.is_dir ? cd(item.path) : null" @dblclick="!item.is_dir && canPreview(item.name) && doPreview(item)">
                  <component :is="getFileIconComponent(item)" class="file-icon-comp" :class="{ 'dir-icon': item.is_dir }" :size="20" />
                  <div class="file-text-wrapper">
                    <span class="file-name" :class="{ 'is-dir': item.is_dir }">{{ item.name }}</span>
                    <span v-if="item.remote" class="remote-badge">{{ item.protocol || $t('files.remote') }}</span>
                    <div class="mobile-meta">
                      <span class="meta-time">{{ formatDate(item.modified_at) }}</span>
                      <span class="meta-sep">·</span>
                      <span class="meta-size">{{ item.is_dir ? $t('files.directory') : formatSize(item.size) }}</span>
                    </div>
                  </div>
                </div>
              </td>
              <td class="col-size hide-mobile">{{ item.is_dir ? '-' : formatSize(item.size) }}</td>
              <td class="col-time hide-tablet">{{ formatDate(item.modified_at) }}</td>
              <td class="col-actions">
                <button class="btn-icon btn-more-trigger" @click.stop="toggleMenu(item.path)" :title="$t('files.more')">
                  <MoreHorizontal :size="20" />
                </button>
                <div class="row-actions-main" :style="swipeStyle(item.path)">
                  <button v-if="!item.is_dir && canPreview(item.name)" class="btn-icon" @touchstart.stop @click.stop="doPreview(item)" :title="$t('files.preview')"><Eye :size="16" /></button>
                  <button v-if="!item.is_dir" class="btn-icon" @touchstart.stop @click.stop="api().downloadFile(item.path)" :title="$t('files.download')"><Download :size="16" /></button>
                  <button v-if="!item.remote" class="btn-icon" @touchstart.stop @click.stop="startRename(item)" :title="$t('files.rename')"><Pencil :size="16" /></button>
                  <button v-if="!item.remote" class="btn-icon btn-danger" @touchstart.stop @click.stop="doDelete(item)" :title="$t('files.delete')"><Trash2 :size="16" /></button>
                </div>
                <transition name="pop">
                  <div v-if="_menuPath === item.path" class="ctx-menu-popover glass" @click.stop>
                    <div v-if="!item.is_dir && canPreview(item.name)" class="ctx-item" @click="doPreview(item); _menuPath = null"><Eye :size="16" /> {{ $t('files.previewFile') }}</div>
                    <div v-if="!item.is_dir" class="ctx-item" @click="api().downloadFile(item.path); _menuPath = null"><Download :size="16" /> {{ $t('files.downloadFile') }}</div>
                    <div v-if="!item.is_dir && !item.remote" class="ctx-item" @click="openVersions(item); _menuPath = null"><History :size="16" /> {{ $t('files.history') }}</div>
                    <div class="ctx-item" @click="openShareCreate(item); _menuPath = null"><Share2 :size="16" /> {{ $t('files.share') }}</div>
                    <div class="ctx-divider" />
                    <template v-if="!item.remote">
                      <div class="ctx-item" @click="startRename(item); _menuPath = null"><Pencil :size="16" /> {{ $t('files.renameItem') }}</div>
                      <div class="ctx-divider" />
                      <div class="ctx-item danger" @click="doDelete(item); _menuPath = null"><Trash2 :size="16" /> {{ $t('files.deleteItem') }}</div>
                    </template>
                  </div>
                </transition>
              </td>
            </tr>
          </transition-group>
        </table>
      </div>
      <div v-else-if="!loading" class="empty-state">
        <div class="empty-icon"><FolderOpen :size="48" /></div>
        <p>{{ $t('files.emptyDir') }}</p>
      </div>
      <div v-if="loading && !items.length" class="loading-state">{{ $t('files.loadingList') }}</div>
    </div>

    <!-- Trash view -->
    <div v-if="tab === 'trash'" class="files-list-wrapper glass">
      <div class="trash-toolbar">
        <span class="trash-count">{{ $t('files.trashCount').replace('{n}', trashItems.length) }}</span>
        <button class="btn-sm btn-danger" @click="purgeTrash" :disabled="!trashItems.length">{{ $t('files.emptyTrash') }}</button>
      </div>
      <div v-if="trashItems.length" class="table-container">
        <table class="files-table">
          <thead>
            <tr>
              <th class="col-name">{{ $t('files.originalPath') }}</th>
              <th class="col-size hide-mobile">{{ $t('files.size') }}</th>
              <th class="col-time hide-tablet">{{ $t('files.deletedAt') }}</th>
              <th class="col-actions">{{ $t('files.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in trashItems" :key="item.uuid" class="file-row">
              <td class="col-name">
                <div class="file-main-info">
                  <component :is="item.is_dir ? 'Folder' : 'File'" class="file-icon-comp" :size="20" />
                  <span class="file-name">{{ item.original_path }}</span>
                </div>
              </td>
              <td class="col-size hide-mobile">{{ item.is_dir ? $t('files.directory') : formatSize(item.size) }}</td>
              <td class="col-time hide-tablet">{{ formatDate(item.deleted_at) }}</td>
              <td class="col-actions">
              <div style="display: flex; justify-content: flex-end; gap: 6px;">
              <button class="btn-icon" @click="restoreFromTrash(item)" :title="$t('files.restore')"><RefreshCw :size="16" /></button>
              <button class="btn-icon btn-danger" @click="deleteFromTrash(item)" :title="$t('files.permanentDelete')"><Trash2 :size="16" /></button>
              </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty-state">
        <div class="empty-icon"><Trash2 :size="48" /></div>
        <p>{{ $t('files.emptyTrashHint') }}</p>
      </div>
    </div>
  </div>
</template>

<script>
import { t as tr } from '../i18n.js'
import { 
  Home, ChevronRight, ChevronUp, ChevronDown, FolderPlus, Upload, 
  RotateCw, AlertCircle, X, Eye, Download, Pencil, Trash2, 
  File, FileImage, FileText, FileArchive, FileMusic, FileVideo, 
  FileQuestion, Folder, FolderOpen, RefreshCw, MoreHorizontal,
  ExternalLink, Lock, Save, WrapText, Code2, Archive, Contact, CalendarClock,
  Play, Pause, Loader2, Wand2, Search, Shuffle, SkipBack, SkipForward,
  Repeat, Repeat1, Volume2, VolumeX, ListMusic, ListTree, Braces,
  History, Share2, Link2, Copy, RotateCcw
} from 'lucide-vue-next'
import api from '../api.js'
import { hashText as digestText } from '../utils/hash.js'
import 'highlight.js/styles/github.css'
import hljs from 'highlight.js/lib/core'
import javascript from 'highlight.js/lib/languages/javascript'
import typescript from 'highlight.js/lib/languages/typescript'
import python from 'highlight.js/lib/languages/python'
import java from 'highlight.js/lib/languages/java'
import markdown from 'highlight.js/lib/languages/markdown'
import json from 'highlight.js/lib/languages/json'
import xml from 'highlight.js/lib/languages/xml'
import css from 'highlight.js/lib/languages/css'
import sql from 'highlight.js/lib/languages/sql'
import bash from 'highlight.js/lib/languages/bash'
import yaml from 'highlight.js/lib/languages/yaml'
import ini from 'highlight.js/lib/languages/ini'
import cpp from 'highlight.js/lib/languages/cpp'
import csharp from 'highlight.js/lib/languages/csharp'
import go from 'highlight.js/lib/languages/go'
import rust from 'highlight.js/lib/languages/rust'
import php from 'highlight.js/lib/languages/php'

for (const [name, lang] of Object.entries({
  javascript, typescript, python, java, markdown, json, xml, css, sql,
  bash, yaml, ini, cpp, csharp, go, rust, php,
})) hljs.registerLanguage(name, lang)

const TEXT_EXTS = ['txt', 'md', 'markdown', 'json', 'xml', 'yaml', 'yml', 'csv', 'log', 'ini', 'conf', 'cfg', 'py', 'java', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'html', 'htm', 'css', 'scss', 'less', 'sql', 'sh', 'ps1', 'bat', 'cmd', 'c', 'h', 'cpp', 'hpp', 'cs', 'go', 'rs', 'php', 'rb', 'toml', 'properties', 'gitignore', 'env', 'text', 'mobileconfig', 'plist']
const ARCHIVE_EXTS = ['zip', 'tar', 'gz', 'tgz', 'bz2', 'tbz2', 'xz', 'txz', '7z', 'rar']
const CARD_EXTS = ['vcf', 'vcs', 'ics', 'ical']
const IMAGE_EXTS = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'ico', 'tif', 'tiff', 'tga', 'avif']
const VIDEO_EXTS = ['mp4', 'm4v', 'webm', 'ogv', 'mov', 'mkv', 'avi', 'wmv', 'flv', 'mpg', 'mpeg', 'm2ts', 'mts', 'ts', '3gp', '3g2', 'vob', 'rm', 'rmvb', 'swf']
const AUDIO_EXTS = ['mp3', 'm4a', 'm4r', 'aac', 'wav', 'flac', 'opus', 'oga', 'ogg', 'wma', 'ac3', 'dts', 'mp2', 'mmf', 'wv', 'amr', 'aif', 'aiff', 'ape']
const MEDIA_EXTS = [...VIDEO_EXTS, ...AUDIO_EXTS]
const PREVIEW_EXTS = [...IMAGE_EXTS, 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', ...TEXT_EXTS, ...ARCHIVE_EXTS, ...CARD_EXTS, ...MEDIA_EXTS]
const OFFICE_EXTS = ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx']
const LANG_MAP = {
  js: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript',
  ts: 'typescript', tsx: 'typescript', vue: 'xml', html: 'xml', htm: 'xml',
  py: 'python', java: 'java', md: 'markdown', markdown: 'markdown',
  json: 'json', xml: 'xml', css: 'css', scss: 'css', less: 'css',
  sql: 'sql', sh: 'bash', ps1: 'bash', bat: 'bash', cmd: 'bash',
  yaml: 'yaml', yml: 'yaml', ini: 'ini', conf: 'ini', cfg: 'ini', toml: 'ini',
  c: 'cpp', h: 'cpp', cpp: 'cpp', hpp: 'cpp', cs: 'csharp', go: 'go', rs: 'rust', php: 'php',
}
const EDITOR_LANGUAGES = [
  { value: 'auto', label: 'ui.auto_by_extension' },
  { value: 'plain', label: 'ui.plain_text' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'python', label: 'Python' },
  { value: 'java', label: 'Java' },
  { value: 'json', label: 'JSON' },
  { value: 'xml', label: 'XML / HTML' },
  { value: 'css', label: 'CSS / SCSS / LESS' },
  { value: 'markdown', label: 'Markdown' },
  { value: 'yaml', label: 'YAML' },
  { value: 'ini', label: 'INI / TOML' },
  { value: 'sql', label: 'SQL' },
  { value: 'bash', label: 'Shell / PowerShell' },
  { value: 'cpp', label: 'C / C++' },
  { value: 'csharp', label: 'C#' },
  { value: 'go', label: 'Go' },
  { value: 'rust', label: 'Rust' },
  { value: 'php', label: 'PHP' },
]
const ENCODING_LABELS = {
  'utf-8': 'UTF-8',
  'utf-8-sig': 'UTF-8 BOM',
  'utf-16': tr('msg.utf_16_auto_byte_order'),
  'utf-16-le': 'UTF-16 LE',
  'utf-16-be': 'UTF-16 BE',
  'gb18030': 'ANSI（GB18030）',
  'big5': 'Big5',
  'shift_jis': 'Shift-JIS',
  'latin-1': 'Latin-1',
  'cp1252': 'Windows-1252',
}
const EDITOR_MENU_LABELS = {
  edit: 'files.menuEdit',
  search: 'files.menuSearch',
  view: 'files.menuView',
  encoding: 'files.menuEncoding',
  language: 'files.menuLanguage',
  tools: 'files.menuTools',
}

export default {
  components: { 
    Home, ChevronRight, ChevronUp, ChevronDown, FolderPlus, Upload, 
    RotateCw, AlertCircle, X, Eye, Download, Pencil, Trash2, 
    File, FileImage, FileText, FileArchive, FileMusic, FileVideo, 
    FileQuestion, Folder, FolderOpen, RefreshCw, MoreHorizontal,
    ExternalLink, Lock, Save, WrapText, Code2, Archive, Contact, CalendarClock,
    Play, Pause, Loader2, Wand2, Search, Shuffle, SkipBack, SkipForward,
    Repeat, Repeat1, Volume2, VolumeX, ListMusic, ListTree, Braces,
    History, Share2, Link2, Copy, RotateCcw
  },
  data: () => ({
    items: [], 
    currentPath: '/', 
    breadcrumbs: [],
    showNewFolder: false, 
    newFolderName: '',
    renaming: null, 
    renameName: '',
    loading: false,
    uploadProgress: null,
    _swipePath: null, _swipeOffset: 0, _swipeStartX: 0, _swipeStartY: 0,
    _menuPath: null, _isDragging: false,
    errorMsg: '',
    sortField: 'name',
    sortDir: 'asc',
    previewItem: null,
    _previewSrc: null,
    _previewError: '',
    _previewBlobUrl: '',
    _isImage: false,
    _zoom: 1,
    _panX: 0,
    _panY: 0,
    _isPanning: false,
    _panStartX: 0,
    _panStartY: 0,
    _panStartPx: 0,
    _panStartPy: 0,
    dragOver: false,
    tab: 'files',
    trashItems: [],
    // File versions / shares (v4.0)
    versionsModal: false, versionsItem: null, versions: [], versionsLoading: false,
    shareModal: false, shareTarget: null, shareCreated: null, shareCreating: false,
    shareForm: { kind: 'download', expires_days: '', max_uses: '', password: '', note: '' },
    shareManagerOpen: false, shares: [], shareManagerLoading: false,
    _officeMode: 'off',
    showPreviewSelector: false,
    previewSelectorItem: null,
    // Video player
    videoItem: null, videoInfo: null, videoSrc: '', videoMode: '', videoStatus: '',
    videoError: '', videoTranscoding: false, _hls: null, _videoPoll: null,
    // Audio player
    audioItem: null, audioInfo: null, audioSrc: '', audioMode: '', audioStatus: '',
    audioError: '', audioLoading: false, audioTranscoding: false,
    audioPlaying: false, audioCurrentTime: 0, audioDuration: 0, audioVolume: 0.8,
    audioPlaylist: [], audioIndex: -1, audioShuffle: false, audioRepeat: 'off',
    _audioHls: null, _audioPoll: null, _audioLastVolume: 0.8,
    // Text editor
    textItem: null, textContent: '', textEncoding: 'utf-8', textMtime: null, textLineEnding: 'LF',
    textLoading: false, textSaving: false, textWrap: true, textEditing: false,
    textError: '', textDirty: false, textTabs: [], activeTextIndex: -1,
    textFindOpen: false, textFind: '', textReplace: '',
    textFindCase: false, textFindWhole: false, textFindRegex: false,
    textSidebarOpen: false, textSidebarTab: 'outline',
    textFoldedStarts: [],
    textGotoOpen: false, textGotoLine: '',
    textLineNumbers: false, textFontSize: 13, textPickerOpen: false,
    editorMenu: '', textSelectionStart: 0, textSelectionEnd: 0,
    previewSelectionText: '', textLanguageOverride: null, hashResult: null,
    textUndoStack: [], textRedoStack: [],
    textEncodings: ['utf-8', 'utf-8-sig', 'utf-16', 'utf-16-le', 'utf-16-be', 'gb18030', 'big5', 'shift_jis', 'latin-1', 'cp1252'],
    editorMenuLabels: EDITOR_MENU_LABELS,
    editorMenuDefs: {
      edit: [
        { label: 'ui.undo', shortcut: 'Ctrl+Z', action: 'undoText', needEdit: true },
        { label: 'ui.redo', shortcut: 'Ctrl+Y', action: 'redoText', needEdit: true },
        { type: 'sep' },
        { label: 'ui.cut', shortcut: 'Ctrl+X', action: 'cutText', needEdit: true },
        { label: 'ui.copy', shortcut: 'Ctrl+C', action: 'copyText', needEdit: true },
        { label: 'ui.paste', shortcut: 'Ctrl+V', action: 'pasteText', needEdit: true },
        { label: 'ui.delete_selection', shortcut: 'Del', action: 'deleteSelection', needEdit: true },
        { label: 'ui.select_all', shortcut: 'Ctrl+A', action: 'selectAllText', needEdit: true },
        { type: 'sep' },
        { label: 'ui.indent', shortcut: 'Tab', action: 'indentText', needEdit: true },
        { label: 'ui.outdent', shortcut: 'Shift+Tab', action: 'outdentText', needEdit: true },
        { label: 'ui.to_uppercase', action: 'upperText', needSelection: true },
        { label: 'ui.to_lowercase', action: 'lowerText', needSelection: true },
        { type: 'sep' },
        { label: 'ui.duplicate_line', action: 'duplicateLine', needEdit: true },
        { label: 'ui.delete_line', action: 'deleteLine', needEdit: true },
        { label: 'ui.move_line_up', action: 'moveLineUp', needEdit: true },
        { label: 'ui.move_line_down', action: 'moveLineDown', needEdit: true },
        { label: 'ui.sort_selected_lines_ascending', action: 'sortLinesAsc', needSelection: true },
        { label: 'ui.sort_selected_lines_descending', action: 'sortLinesDesc', needSelection: true },
        { type: 'sep' },
        { label: 'ui.toggle_comment', shortcut: 'Ctrl+/', action: 'toggleComment', needEdit: true },
        { type: 'sep' },
        { label: 'ui.reload_file', action: 'reloadText', needEdit: true },
      ],
      search: [
        { label: 'ui.find_replace', shortcut: 'Ctrl+F', action: 'openTextFind' },
        { label: 'ui.find_next', shortcut: 'F3', action: 'findNext' },
        { label: 'ui.find_previous', shortcut: 'Shift+F3', action: 'findPrev' },
        { type: 'sep' },
        { label: 'ui.match_case', action: 'toggleFindCase', checkedKey: 'textFindCase' },
        { label: 'ui.whole_word', action: 'toggleFindWhole', checkedKey: 'textFindWhole' },
        { label: 'ui.regex', action: 'toggleFindRegex', checkedKey: 'textFindRegex' },
        { label: 'ui.clear_find', action: 'clearFind' },
        { type: 'sep' },
        { label: 'ui.go_to_line', shortcut: 'Ctrl+G', action: 'openGoto' },
      ],
      view: [
        { label: 'ui.word_wrap', action: 'toggleTextWrap', checkedKey: 'textWrap' },
        { label: 'ui.show_line_numbers', action: 'toggleLineNumbers', checkedKey: 'textLineNumbers' },
        { label: 'ui.show_outline_functions', action: 'toggleTextSidebar', checkedKey: 'textSidebarOpen' },
        { type: 'sep' },
        { label: 'ui.enlarge_font', shortcut: 'Ctrl++', action: 'zoomIn' },
        { label: 'ui.shrink_font', shortcut: 'Ctrl+-', action: 'zoomOut' },
        { label: 'ui.reset_font_size', action: 'zoomReset' },
      ],
      tools: [
        { label: 'ui.md5_current_content', action: 'hashContent', hashAlgo: 'MD5' },
        { label: 'ui.sha_1_current_content', action: 'hashContent', hashAlgo: 'SHA-1' },
        { label: 'ui.sha_256_current_content', action: 'hashContent', hashAlgo: 'SHA-256' },
        { label: 'ui.sha_512_current_content', action: 'hashContent', hashAlgo: 'SHA-512' },
        { type: 'sep' },
        { label: 'ui.md5_selection_copy', action: 'hashSelection', hashAlgo: 'MD5', needAnySelection: true },
        { label: 'ui.sha_256_selection_copy', action: 'hashSelection', hashAlgo: 'SHA-256', needAnySelection: true },
      ],
    },
    // Archive browser
    archiveItem: null, archiveEntries: [], archiveLoading: false, archiveError: '',
    archivePassword: '', archiveNeedsPassword: false, archiveNamesEncrypted: false,
    archiveEntry: null, archivePreview: null, archivePreviewLoading: false,
    archiveFilter: '', archivePrompt: null, archivePasswordTried: false,
    // Card viewer/editor
    cardItem: null, cardKind: '', cardData: null, cardLoading: false,
    cardSaving: false, cardError: '',
  }),
  mounted() { 
    this.updateBreadcrumbs()
    this.load()
    this._loadOfficeMode()
    document.addEventListener('dragenter', this.onDragEnter)
    document.addEventListener('click', this._closeMenu)
  },
  beforeUnmount() {
    this.closeVideo()
    document.removeEventListener('dragenter', this.onDragEnter)
    document.removeEventListener('click', this._closeMenu)
  },
  computed: {
    sortedItems() {
      const arr = [...this.items]
      const dir = this.sortDir === 'asc' ? 1 : -1
      arr.sort((a, b) => {
        if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1
        if (this.sortField === 'size') return (a.size - b.size) * dir
        if (this.sortField === 'modified_at') {
          const da = new Date(a.modified_at || 0), db = new Date(b.modified_at || 0)
          return (da - db) * dir
        }
        return a.name.localeCompare(b.name, 'zh-CN') * dir
      })
      return arr
    },
    previewSrc() { return this._previewSrc },
    previewError() { return this._previewError },
    isRemotePath() {
      const path = this.currentPath || ''
      return path.startsWith('/@')
    },
    videoStatusText() {
      if (this.videoStatus === 'loading') return tr('msg.reading_media_info')
      if (this.videoStatus === 'transcode-available') {
        if (this.videoInfo?.ext === '.swf') {
          return tr('msg.this_is_a_flash_file_install_a_flash_plugin_or_r')
        }
        return tr('msg.this_format_cannot_play_directly_in_the_browser_')
      }
      if (this.videoTranscoding) return tr('msg.transcoding_playback_will_start_automatically_fi')
      if (this.videoStatus === 'unavailable') return tr('msg.ffmpeg_is_not_installed_on_the_server_this_forma')
      return this.videoStatus || tr('msg.preparing_playback')
    },
    audioProgress() {
      if (!this.audioDuration || !Number.isFinite(this.audioDuration)) return 0
      return Math.min(100, Math.max(0, (this.audioCurrentTime / this.audioDuration) * 100))
    },
    audioStatusText() {
      if (this.audioStatus === 'processing' || this.audioTranscoding) return tr('msg.preparing_audio_playback_will_start_automaticall')
      if (this.audioStatus === 'transcode-available') return tr('msg.this_audio_format_cannot_play_directly_transcode')
      if (this.audioStatus === 'unavailable') return tr('msg.ffmpeg_is_not_installed_on_the_server_this_audio')
      return ''
    },
    imgStyle() {
      if (!this._isImage) return {}
      return { transform: `translate(${this._panX}px, ${this._panY}px) scale(${this._zoom})` }
    },
    textLanguage() {
      if (this.textLanguageOverride && this.textLanguageOverride !== 'auto') {
        return this.textLanguageOverride === 'plain' ? null : this.textLanguageOverride
      }
      const ext = this.textItem?.name?.split('.').pop()?.toLowerCase() || ''
      return LANG_MAP[ext] || null
    },
    textLanguageLabel() {
      const selected = this.textLanguageOverride || 'auto'
      return EDITOR_LANGUAGES.find(l => l.value === selected)?.label || 'ui.auto_by_extension'
    },
    textHasSelection() {
      return this.textEditing && this.textSelectionEnd > this.textSelectionStart
    },
    textHasPreviewSelection() {
      return !!this.previewSelectionText
    },
    encodingMenuItems() {
      return this.textEncodings.map(enc => ({
        label: this.encodingLabel(enc),
        action: 'setTextEncoding',
        encoding: enc,
        checked: this.textEncoding === enc,
      }))
    },
    languageMenuItems() {
      return EDITOR_LANGUAGES.map(item => ({
        label: this.$t(item.label),
        action: 'setTextLanguage',
        language: item.value,
        checked: (this.textLanguageOverride || 'auto') === item.value,
      }))
    },
    highlightedText() {
      const code = this.textContent || ''
      try {
        if (this.textLanguage) return hljs.highlight(code, { language: this.textLanguage }).value
      } catch (e) { /* 回退到纯文本 */ }
      return code.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    },
    textCodeLines() {
      return (this.textContent || '').split('\n').map((text, index) => ({
        index,
        number: index + 1,
        text,
      }))
    },
    textFoldRanges() {
      const lines = this.textCodeLines
      const ranges = new Map()
      const indentWidth = (line) => {
        let width = 0
        for (const ch of line) {
          if (ch === ' ') width++
          else if (ch === '\t') width += 4
          else break
        }
        return width
      }
      const nextNonEmpty = (start) => {
        for (let j = start; j < lines.length; j++) {
          if (lines[j].text.trim()) return j
        }
        return -1
      }
      for (let i = 0; i < lines.length; i++) {
        const text = lines[i].text
        if (!text.trim()) continue
        let end = i

        // Markdown：标题折叠到下一个同级或更高级标题之前
        const heading = /^(#{1,6})\s+/.exec(text)
        if (heading) {
          const level = heading[1].length
          let last = i
          for (let j = i + 1; j < lines.length; j++) {
            const next = /^(#{1,6})\s+/.exec(lines[j].text)
            if (next && next[1].length <= level) break
            last = j
          }
          end = Math.max(end, last)
        }

        // 缩进块（Python、YAML 等）
        const firstChild = nextNonEmpty(i + 1)
        if (firstChild >= 0 && indentWidth(lines[firstChild].text) > indentWidth(text)) {
          let last = firstChild
          for (let j = firstChild; j < lines.length; j++) {
            if (lines[j].text.trim() && indentWidth(lines[j].text) <= indentWidth(text)) break
            last = j
          }
          end = Math.max(end, last)
        }

        // 花括号/方括号/圆括号块
        const openCount = (text.match(/[\[{(]/g) || []).length
        const closeCount = (text.match(/[\]})]/g) || []).length
        if (openCount > closeCount) {
          let depth = openCount - closeCount
          let last = i
          for (let j = i + 1; j < lines.length; j++) {
            const opens = (lines[j].text.match(/[\[{(]/g) || []).length
            const closes = (lines[j].text.match(/[\]})]/g) || []).length
            depth += opens - closes
            last = j
            if (depth <= 0) break
          }
          end = Math.max(end, last)
        }

        if (end > i) {
          const old = ranges.get(i)
          if (!old || end > old) ranges.set(i, end)
        }
      }
      return Array.from(ranges, ([start, end]) => ({ start, end })).sort((a, b) => a.start - b.start)
    },
    textVisibleCodeLines() {
      const lines = this.textCodeLines
      const ranges = new Map(this.textFoldRanges.map(r => [r.start, r]))
      const hidden = new Set()
      const starts = new Set(this.textFoldedStarts)
      for (const start of this.textFoldedStarts) {
        const range = ranges.get(start)
        if (!range) continue
        for (let i = range.start + 1; i <= range.end; i++) hidden.add(i)
      }
      return lines
        .filter(line => !hidden.has(line.index))
        .map(line => {
          const range = ranges.get(line.index)
          return {
            ...line,
            foldable: !!range,
            folded: starts.has(line.index),
            foldEnd: range?.end,
          }
        })
    },
    textOutline() {
      const items = []
      for (const line of this.textCodeLines) {
        const match = /^(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line.text)
        if (!match) continue
        items.push({
          line: line.number,
          level: match[1].length,
          title: match[2].trim(),
        })
      }
      return items
    },
    textFunctions() {
      if (this.textLanguage === 'markdown') return []
      const patterns = [
        /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/,
        /^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)/,
        /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/,
        /^\s*def\s+([A-Za-z_]\w*)/,
        /^\s*class\s+([A-Za-z_]\w*)/,
        /^\s*(?:func|fn)\s+([A-Za-z_]\w*)/,
        /^\s*(?:public|private|protected|internal|static|final|synchronized|abstract|override|virtual|async|inline|constexpr|extern|unsafe|new)\s+(?:[\w<>\[\],.?]+\s+)+([A-Za-z_]\w*)\s*\(/,
        /^\s*([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$/,
      ]
      const ignored = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'class', 'constructor', 'else', 'do', 'try', 'with'])
      const items = []
      for (const line of this.textCodeLines) {
        for (const pattern of patterns) {
          const match = pattern.exec(line.text)
          if (!match || !match[1] || ignored.has(match[1])) continue
          items.push({ line: line.number, name: match[1], source: line.text.trim() })
          break
        }
        if (items.length >= 300) break
      }
      return items
    },
    textOpenCandidates() {
      const open = new Set(this.textTabs.map(t => t.item.path))
      return this.items.filter(item => {
        if (item.is_dir || open.has(item.path)) return false
        const ext = item.name.includes('.') ? item.name.split('.').pop().toLowerCase() : ''
        return TEXT_EXTS.includes(ext) || !ext
      })
    },
    textMatchCount() {
      if (!this.textFind) return 0
      return this._findIndices(this.textContent || '', this.textFind).length
    },
    lineNumbersText() {
      return Array.from({ length: Math.max(1, (this.textContent || '').split('\n').length) }, (_, i) => i + 1).join('\n')
    },
    filteredArchiveEntries() {
      const q = this.archiveFilter.trim().toLowerCase()
      if (!q) return this.archiveEntries
      return this.archiveEntries.filter((e) => e.name.toLowerCase().includes(q))
    },
  },
  methods: {
    api() { return api },
    switchTab(t) {
      this.tab = t
      if (t === 'trash') this.loadTrash()
    },
    async loadTrash() {
      try {
        const res = await api.listTrash()
        this.trashItems = res.items || []
      } catch(e) { window.showToast(tr('msg.failed_to_load_trash'), 'error'); this.trashItems = [] }
    },
    async restoreFromTrash(item) {
      this.doTrashOp(item.uuid, 'restore', item.absolute_path || item.original_path.replace(/^\/+/, ''))
    },
    deleteFromTrash(item) {
      this.doTrashOp(item.uuid, 'delete', item.absolute_path || item.original_path.replace(/^\/+/, ''))
    },
    async doTrashOp(uuid, op, targetPath = null, conflictStrategy = 'error') {
      try {
        if (op === 'restore') {
          await api.restoreTrash(uuid, targetPath, conflictStrategy)
          window.showToast(tr('msg.restored'), 'success')
        } else {
          await api.deleteTrashItem(uuid)
          window.showToast(tr('msg.deleted'), 'success')
        }
        this.loadTrash()
      } catch(e) { 
        if (e.status === 409) {
          const action = await window.showConfirm({ 
            message: tr('msg.file_conflict_error_choose_overwrite_ok_rename_c', { error: e.message || tr('common.fileExists') }), 
            type: 'warning',
            confirmText: tr('msg.overwrite'),
            cancelText: tr('common.rename')
          })
          if (action === true) {
            this.doTrashOp(uuid, 'restore', targetPath, 'overwrite')
            return
          } else if (action === false) {
            const newPath = await window.showPrompt({ 
              title: tr('common.rename'), 
              message: tr('msg.enter_a_new_save_path'), 
              initialValue: targetPath 
            })
            if (newPath) this.doTrashOp(uuid, 'restore', newPath, 'error')
            return
          }
        }
        window.showToast(op === 'restore' ? tr('msg.restore_failed') : tr('msg.delete_failed'), 'error') 
      }
    },
    async purgeTrash() {
      if (!window.showConfirm) { this.doPurge(); return }
      const ok = await window.showConfirm({ message: tr('msg.empty_all_trash_permanently_this_cannot_be_undon'), type: 'danger' })
      if (!ok) return
      try {
        await api.purgeTrash(0)
        this.loadTrash()
        window.showToast(tr('msg.trash_emptied'), 'success')
      } catch(e) { window.showToast(tr('msg.empty_failed'), 'error') }
    },
    toggleSort(field) {
      if (this.sortField === field) this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc'
      else { this.sortField = field; this.sortDir = 'asc' }
    },
    canPreview(name) {
      const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : ''
      return PREVIEW_EXTS.includes(ext) || (!ext && name !== '.')
    },
    async doPreview(item) {
      const ext = item.name.includes('.') ? item.name.split('.').pop().toLowerCase() : ''
      if (ARCHIVE_EXTS.includes(ext)) return this.openArchive(item)
      if (CARD_EXTS.includes(ext)) return this.openCard(item)
      if (AUDIO_EXTS.includes(ext)) return this.openAudio(item)
      if (VIDEO_EXTS.includes(ext)) return this.openVideo(item)
      if (TEXT_EXTS.includes(ext) || !ext) return this.openText(item)

      this._previewSrc = null
      this._previewError = ''
      this._isImage = IMAGE_EXTS.includes(ext)

      // 图片和 PDF 直接交给浏览器流式加载，避免把大文件先读成 Blob。
      if (this._isImage || ext === 'pdf') {
        this._zoom = 1
        this._panX = 0
        this._panY = 0
        this._isPanning = false
        this._previewSrc = api.withToken(api.previewUrl(item.path))
        this.previewItem = item
        return
      }

      // Office files
      if (OFFICE_EXTS.includes(ext)) {
        const mode = this._officeMode || 'off'
        if (mode === 'ms_online') {
          const absUrl = window.location.origin + '/api' + api.previewUrl(item.path).split('/api').pop()
          window.open(`https://view.officeapps.live.com/op/view.aspx?src=${encodeURIComponent(absUrl)}`, '_blank')
          this.previewItem = null
          return
        } else if (mode === 'libreoffice' || mode === 'onlyoffice') {
          // Use backend conversion preview
          try {
            this._previewSrc = await api.previewFile(item.path)
          } catch(e) {
            this._previewError = tr('msg.preview_failed_check_whether_libreoffice_is_inst')
          }
        } else if (mode === 'ask') {
          this.previewSelectorItem = item
          this.showPreviewSelector = true
          return
        } else {
          this._previewError = tr('msg.preview_not_supported_enable_office_preview_in_s')
        }
        this.previewItem = item
        return
      }

      this._zoom = 1
      this._panX = 0
      this._panY = 0
      this._isPanning = false
      try {
        this._previewSrc = await api.previewFile(item.path)
      } catch (e) {
        this._previewError = tr('msg.preview_failed') + (e.message || e)
      }
      this.previewItem = item
    },
    onPreviewImageError() {
      this._previewSrc = null
      this._previewError = tr('msg.preview_failed_browser_cannot_display_this_image')
    },
    async selectPreviewMode(mode) {
      const item = this.previewSelectorItem
      this.showPreviewSelector = false
      this.previewSelectorItem = null
      
      if (mode === 'ms_online') {
        const absUrl = window.location.origin + '/api' + api.previewUrl(item.path).split('/api').pop()
        window.open(`https://view.officeapps.live.com/op/view.aspx?src=${encodeURIComponent(absUrl)}`, '_blank')
      } else {
        // local
        this._previewSrc = null
        this._previewError = ''
        this.previewItem = item
        this._zoom = 1
        this._panX = 0
        this._panY = 0
        this._isPanning = false
        try {
          this._previewSrc = await api.previewFile(item.path)
        } catch(e) {
          this._previewError = tr('msg.preview_failed_check_whether_libreoffice_onlyoff')
        }
      }
    },
    async _loadOfficeMode() {
      try { const r = await api.getSetting('office_preview_mode'); this._officeMode = r.value || 'off'
      } catch(e) { this._officeMode = 'off' }
    },

    // ── Video / audio player ──
    async openVideo(item) {
      this.closeVideo()
      this.videoItem = item
      this.videoStatus = 'loading'
      this.videoError = ''
      this.videoInfo = null
      this.videoTranscoding = false
      try {
        const info = await api.mediaInfo(item.path)
        this.videoInfo = info
        if (info.native) {
          this.playVideoNative()
        } else if (info.hls_ready && info.hls_url) {
          this.playVideoHls(info.hls_url, item.path)
        } else {
          this.videoStatus = 'transcode-available'
        }
      } catch (e) {
        this.videoError = tr('msg.cannot_read_media_info') + (e.message || e)
        this.videoStatus = 'error'
      }
    },
    playVideoNative() {
      if (!this.videoItem) return
      this.videoMode = 'native'
      this.videoSrc = api.mediaUrl(this.videoItem.path)
      this.videoStatus = ''
      this.videoError = ''
      this.$nextTick(() => {
        const video = this.$refs.videoEl
        if (video) video.play().catch(() => {})
      })
    },
    goMediaSettings() {
      this.$router.push({ path: '/settings', query: { section: 'media' } })
    },
    async startVideoTranscode() {
      if (!this.videoItem || this.videoTranscoding) return
      this.videoTranscoding = true
      this.videoError = ''
      this.videoStatus = 'processing'
      try {
        const result = await api.startMediaHls(this.videoItem.path)
        if (result.status === 'ready' && result.hls_url) {
          this.videoTranscoding = false
          this.playVideoHls(result.hls_url, this.videoItem.path)
        } else if (result.status === 'processing') {
          this.pollVideoHls()
        } else {
          this.videoTranscoding = false
          this.videoStatus = result.status || 'error'
          this.videoError = result.error || tr('msg.transcoding_failed')
        }
      } catch (e) {
        this.videoTranscoding = false
        this.videoError = tr('msg.transcoding_failed#1') + (e.message || e)
        this.videoStatus = 'error'
      }
    },
    pollVideoHls() {
      if (this._videoPoll) clearInterval(this._videoPoll)
      const path = this.videoItem?.path
      this._videoPoll = setInterval(async () => {
        if (!this.videoItem || this.videoItem.path !== path) return this.closeVideo()
        try {
          const result = await api.mediaHlsStatus(path)
          if (result.status === 'ready' && result.hls_url) {
            clearInterval(this._videoPoll)
            this._videoPoll = null
            this.videoTranscoding = false
            this.playVideoHls(result.hls_url, path)
          } else if (result.status === 'error' || result.status === 'unavailable' || result.status === 'busy') {
            clearInterval(this._videoPoll)
            this._videoPoll = null
            this.videoTranscoding = false
            this.videoStatus = result.status
            this.videoError = result.error || tr('msg.transcoding_failed')
          }
        } catch (e) { /* 网络抖动时继续轮询 */ }
      }, 1000)
    },
    async playVideoHls(hlsUrl, path) {
      this.videoMode = 'hls'
      this.videoStatus = ''
      this.videoError = ''
      await this.$nextTick()
      const video = this.$refs.videoEl
      if (!video) return
      const url = api.withToken(hlsUrl)
      if (this._hls) { this._hls.destroy(); this._hls = null }
      if (video.canPlayType('application/vnd.apple.mpegurl')) {
        video.src = url
        video.play().catch(() => {})
        return
      }
      try {
        // hls.js 只在需要转码播放时加载，避免拖慢普通文件页面。
        const { default: Hls } = await import('hls.js')
        if (!Hls.isSupported()) throw new Error('unsupported')
        const hls = new Hls({ enableWorker: true, lowLatencyMode: false })
        hls.loadSource(url)
        hls.attachMedia(video)
        hls.on(Hls.Events.MANIFEST_PARSED, () => video.play().catch(() => {}))
        hls.on(Hls.Events.ERROR, (_event, data) => {
          if (data.fatal) {
            this.videoError = tr('msg.hls_playback_failed') + (data.details || tr('msg.unknown_error'))
            this.videoStatus = 'error'
          }
        })
        this._hls = hls
      } catch (e) {
        this.videoError = tr('msg.this_browser_does_not_support_hls_use_chrome_edg')
        this.videoStatus = 'error'
      }
    },
    playFlashInteractive() {
      if (!this.videoItem) return
      if (this._videoPoll) { clearInterval(this._videoPoll); this._videoPoll = null }
      if (this._hls) { this._hls.destroy(); this._hls = null }
      const video = this.$refs.videoEl
      if (video) { try { video.pause() } catch (e) {} }
      this.videoMode = 'flash'
      this.videoSrc = api.mediaUrl(this.videoItem.path)
      this.videoStatus = ''
      this.videoError = ''
      this.videoTranscoding = false
    },
    openFlashWindow() {
      if (!this.videoItem) return
      window.open(api.mediaUrl(this.videoItem.path), '_blank', 'noopener')
    },
    onVideoError() {
      if (this.videoMode === 'native' && !this.videoTranscoding) {
        this.videoMode = ''
        this.videoStatus = 'transcode-available'
        this.videoError = this.videoInfo?.ffmpeg
          ? tr('msg.this_browser_cannot_play_this_codec_switching_to')
          : tr('msg.this_browser_cannot_play_this_codec_and_ffmpeg_i')
        if (this.videoInfo?.ffmpeg) this.startVideoTranscode()
      } else if (!this.videoError) {
        this.videoError = tr('msg.playback_failed_download_and_play_the_file_inste')
      }
    },
    closeVideo() {
      if (this._videoPoll) { clearInterval(this._videoPoll); this._videoPoll = null }
      if (this._hls) { this._hls.destroy(); this._hls = null }
      const video = this.$refs.videoEl
      if (video) { try { video.pause() } catch (e) {} }
      this.videoItem = null; this.videoInfo = null; this.videoSrc = ''
      this.videoMode = ''; this.videoStatus = ''; this.videoError = ''
      this.videoTranscoding = false
    },

    // ── Audio player ──
    isAudioFile(name) {
      const ext = (name || '').split('.').pop().toLowerCase()
      return AUDIO_EXTS.includes(ext)
    },
    formatTime(seconds) {
      if (!Number.isFinite(seconds) || seconds < 0) return '0:00'
      const total = Math.floor(seconds)
      const h = Math.floor(total / 3600)
      const m = Math.floor((total % 3600) / 60)
      const s = total % 60
      return h ? `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
        : `${m}:${String(s).padStart(2, '0')}`
    },
    _destroyAudioHls() {
      if (this._audioHls) {
        try { this._audioHls.destroy() } catch (e) {}
        this._audioHls = null
      }
    },
    _stopAudioPlayback() {
      if (this._audioPoll) { clearInterval(this._audioPoll); this._audioPoll = null }
      this._destroyAudioHls()
      const el = this.$refs.audioEl
      if (el) {
        try { el.pause() } catch (e) {}
        try { el.removeAttribute('src'); el.load() } catch (e) {}
      }
    },
    openAudio(item) {
      this.closeVideo()
      this._stopAudioPlayback()
      const playlist = (this.items || [])
        .filter(f => !f.is_dir && this.isAudioFile(f.name))
        .slice()
      if (!playlist.some(f => f.path === item.path)) playlist.push(item)
      const index = playlist.findIndex(f => f.path === item.path)
      this.audioPlaylist = playlist
      this.audioIndex = Math.max(0, index)
      this.audioItem = item
      this.loadAudio(item, true)
    },
    async loadAudio(item, autoplay = true) {
      const path = item.path
      this._stopAudioPlayback()
      this.audioItem = item
      this.audioInfo = null
      this.audioSrc = ''
      this.audioMode = ''
      this.audioStatus = 'loading'
      this.audioError = ''
      this.audioLoading = true
      this.audioPlaying = false
      this.audioCurrentTime = 0
      this.audioDuration = 0
      try {
        const info = await api.mediaInfo(path)
        if (this.audioItem?.path !== path) return
        this.audioInfo = info
        if (info.native) {
          await this.playAudioNative(autoplay)
        } else if (info.hls_ready && info.hls_url) {
          await this.playAudioHls(info.hls_url, autoplay)
        } else {
          this.audioStatus = 'transcode-available'
        }
      } catch (e) {
        if (this.audioItem?.path === path) {
          this.audioError = tr('msg.cannot_read_audio_info') + (e.message || e)
          this.audioStatus = 'error'
        }
      } finally {
        if (this.audioItem?.path === path) this.audioLoading = false
      }
    },
    async playAudioNative(autoplay = true) {
      if (!this.audioItem) return
      this._destroyAudioHls()
      this.audioMode = 'native'
      this.audioSrc = api.mediaUrl(this.audioItem.path)
      this.audioStatus = ''
      this.audioError = ''
      await this.$nextTick()
      const el = this.$refs.audioEl
      if (!el) return
      el.volume = this.audioVolume
      if (autoplay) el.play().catch(() => {})
    },
    async playAudioHls(hlsUrl, autoplay = true) {
      if (!this.audioItem) return
      this.audioMode = 'hls'
      this.audioSrc = ''
      this.audioStatus = ''
      this.audioError = ''
      await this.$nextTick()
      const el = this.$refs.audioEl
      if (!el) return
      this._destroyAudioHls()
      const url = api.withToken(hlsUrl)
      if (el.canPlayType('application/vnd.apple.mpegurl')) {
        el.src = url
        if (autoplay) el.play().catch(() => {})
        return
      }
      try {
        const { default: Hls } = await import('hls.js')
        if (!Hls.isSupported()) throw new Error('unsupported')
        const hls = new Hls({ enableWorker: true, lowLatencyMode: false })
        hls.loadSource(url)
        hls.attachMedia(el)
        hls.on(Hls.Events.MANIFEST_PARSED, () => {
          if (autoplay) el.play().catch(() => {})
        })
        hls.on(Hls.Events.ERROR, (_event, data) => {
          if (data.fatal) {
            this.audioError = tr('msg.audio_playback_failed') + (data.details || tr('msg.unknown_error'))
            this.audioStatus = 'error'
          }
        })
        this._audioHls = hls
      } catch (e) {
        this.audioError = tr('msg.this_browser_does_not_support_hls_audio_download')
        this.audioStatus = 'error'
      }
    },
    async startAudioTranscode() {
      if (!this.audioItem || this.audioTranscoding) return
      this.audioTranscoding = true
      this.audioError = ''
      this.audioStatus = 'processing'
      try {
        const result = await api.startMediaHls(this.audioItem.path)
        if (result.status === 'ready' && result.hls_url) {
          this.audioTranscoding = false
          await this.playAudioHls(result.hls_url, true)
        } else if (result.status === 'processing') {
          this.pollAudioHls()
        } else {
          this.audioTranscoding = false
          this.audioStatus = result.status || 'error'
          this.audioError = result.error || tr('msg.audio_transcoding_failed')
        }
      } catch (e) {
        this.audioTranscoding = false
        this.audioError = tr('msg.audio_transcoding_failed#1') + (e.message || e)
        this.audioStatus = 'error'
      }
    },
    pollAudioHls() {
      if (this._audioPoll) clearInterval(this._audioPoll)
      const path = this.audioItem?.path
      this._audioPoll = setInterval(async () => {
        if (!this.audioItem || this.audioItem.path !== path) {
          clearInterval(this._audioPoll)
          this._audioPoll = null
          return
        }
        try {
          const result = await api.mediaHlsStatus(path)
          if (result.status === 'ready' && result.hls_url) {
            clearInterval(this._audioPoll)
            this._audioPoll = null
            this.audioTranscoding = false
            await this.playAudioHls(result.hls_url, true)
          } else if (['error', 'unavailable', 'busy'].includes(result.status)) {
            clearInterval(this._audioPoll)
            this._audioPoll = null
            this.audioTranscoding = false
            this.audioStatus = result.status
            this.audioError = result.error || tr('msg.audio_transcoding_failed')
          }
        } catch (e) { /* 网络抖动时继续轮询 */ }
      }, 1000)
    },
    toggleAudioPlay() {
      const el = this.$refs.audioEl
      if (this.audioMode && el) {
        if (el.paused) el.play().catch(() => {})
        else el.pause()
        return
      }
      if (this.audioStatus === 'transcode-available') this.startAudioTranscode()
    },
    seekAudio(event) {
      const el = this.$refs.audioEl
      const pct = Number(event.target.value)
      if (!el || !this.audioDuration) return
      el.currentTime = (pct / 100) * this.audioDuration
      this.audioCurrentTime = el.currentTime
    },
    onAudioTimeUpdate() {
      const el = this.$refs.audioEl
      if (!el) return
      this.audioCurrentTime = el.currentTime || 0
      if (Number.isFinite(el.duration)) this.audioDuration = el.duration
    },
    onAudioLoaded() {
      const el = this.$refs.audioEl
      if (el && Number.isFinite(el.duration)) this.audioDuration = el.duration
    },
    onAudioError() {
      if (this.audioMode === 'native' && this.audioInfo?.ffmpeg && !this.audioTranscoding) {
        this.audioMode = ''
        this.audioStatus = 'transcode-available'
        this.audioError = tr('msg.this_browser_cannot_play_this_audio_switching_to')
        this.startAudioTranscode()
      } else if (!this.audioError) {
        this.audioError = tr('msg.audio_playback_failed_download_and_play_it_inste')
      }
    },
    setAudioVolume(event) {
      const value = Math.min(1, Math.max(0, Number(event.target.value)))
      this.audioVolume = value
      const el = this.$refs.audioEl
      if (el) el.volume = value
    },
    toggleAudioMute() {
      if (this.audioVolume > 0) {
        this._audioLastVolume = this.audioVolume
        this.audioVolume = 0
      } else {
        this.audioVolume = this._audioLastVolume || 0.8
      }
      const el = this.$refs.audioEl
      if (el) el.volume = this.audioVolume
    },
    toggleAudioShuffle() {
      this.audioShuffle = !this.audioShuffle
    },
    cycleAudioRepeat() {
      this.audioRepeat = this.audioRepeat === 'off' ? 'all' : (this.audioRepeat === 'all' ? 'one' : 'off')
    },
    _nextAudioIndex(manual = false) {
      const n = this.audioPlaylist.length
      if (!n) return -1
      if (this.audioShuffle) {
        if (n === 1) return 0
        let next = this.audioIndex
        while (next === this.audioIndex) next = Math.floor(Math.random() * n)
        return next
      }
      if (this.audioIndex + 1 < n) return this.audioIndex + 1
      return (manual || this.audioRepeat === 'all') ? 0 : -1
    },
    playAudioAt(index) {
      const item = this.audioPlaylist[index]
      if (!item) return
      this.audioIndex = index
      this.loadAudio(item, true)
    },
    nextAudio() {
      const next = this._nextAudioIndex(true)
      if (next >= 0) this.playAudioAt(next)
    },
    prevAudio() {
      const el = this.$refs.audioEl
      if (el && el.currentTime > 3) {
        el.currentTime = 0
        this.audioCurrentTime = 0
        return
      }
      const n = this.audioPlaylist.length
      if (!n) return
      const prev = this.audioIndex <= 0 ? n - 1 : this.audioIndex - 1
      this.playAudioAt(prev)
    },
    onAudioEnded() {
      if (this.audioRepeat === 'one') {
        const el = this.$refs.audioEl
        if (el) {
          el.currentTime = 0
          el.play().catch(() => {})
        }
        return
      }
      const next = this._nextAudioIndex(false)
      if (next >= 0) this.playAudioAt(next)
      else this.audioPlaying = false
    },
    closeAudio() {
      this._stopAudioPlayback()
      this.audioItem = null
      this.audioInfo = null
      this.audioSrc = ''
      this.audioMode = ''
      this.audioStatus = ''
      this.audioError = ''
      this.audioLoading = false
      this.audioPlaying = false
      this.audioCurrentTime = 0
      this.audioDuration = 0
    },

    // ── Text editor menus ──
    toggleEditorMenu(key) {
      this.editorMenu = this.editorMenu === key ? '' : key
    },
    menuItems(key) {
      if (key === 'encoding') return this.encodingMenuItems
      if (key === 'language') return this.languageMenuItems
      return this.editorMenuDefs[key] || []
    },
    menuItemDisabled(item) {
      if (item.type === 'sep') return false
      if (item.needEdit && !this.textEditing) return true
      if (item.needSelection && (!this.textEditing || !this.textHasSelection)) return true
      if (item.needAnySelection && !this.textHasSelection && !this.textHasPreviewSelection) return true
      return false
    },
    menuItemChecked(item) {
      if (!item.checkedKey) return !!item.checked
      return !!this[item.checkedKey]
    },
    runEditorMenu(item) {
      if (!item || item.type === 'sep' || this.menuItemDisabled(item)) return
      this.editorMenu = ''
      const fn = this[item.action]
      if (!fn) return
      if (item.encoding) return fn(item.encoding)
      if (item.language) return fn(item.language)
      if (item.hashAlgo) return fn(item.hashAlgo)
      return fn()
    },
    encodingLabel(enc) {
      return ENCODING_LABELS[enc] || enc
    },

    // ── Text editor helpers ──
    _textarea() {
      return this.$refs.codeTextarea || null
    },
    highlightLine(text) {
      const line = text || ' '
      try {
        if (this.textLanguage) return hljs.highlight(line, { language: this.textLanguage }).value
      } catch (e) { /* 回退到纯文本 */ }
      return line.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    },
    toggleFold(index) {
      const position = this.textFoldedStarts.indexOf(index)
      if (position >= 0) this.textFoldedStarts.splice(position, 1)
      else this.textFoldedStarts.push(index)
    },
    toggleTextSidebar() { this.textSidebarOpen = !this.textSidebarOpen },
    showTextSidebarTab(tab) {
      this.textSidebarTab = tab
      this.textSidebarOpen = true
    },
    jumpToTextLine(lineNumber) {
      const targetLine = Math.max(1, Number(lineNumber) || 1)
      if (this.textEditing) {
        const el = this._textarea()
        if (!el) return
        const content = this.textContent || ''
        const lines = content.split('\n')
        let offset = 0
        for (let i = 0; i < Math.min(targetLine - 1, lines.length); i++) offset += lines[i].length + 1
        el.focus()
        el.setSelectionRange(offset, offset)
        el.scrollTop = Math.max(0, (targetLine - 3) * this.textFontSize * 1.7)
        this._captureSelection()
        return
      }
      const targetIndex = targetLine - 1
      this.textFoldedStarts = this.textFoldedStarts.filter(start => {
        const range = this.textFoldRanges.find(r => r.start === start)
        return !range || !(targetIndex > range.start && targetIndex <= range.end)
      })
      this.$nextTick(() => {
        const line = this.$el.querySelector(`.code-line[data-line="${targetIndex}"]`)
        if (line) line.scrollIntoView({ block: 'center', behavior: 'smooth' })
      })
    },
    onTextInput() {
      // 手动输入交给浏览器原生撤销；清掉菜单操作的自定义历史，避免两类历史混在一起。
      this.textUndoStack = []
      this.textRedoStack = []
      this.textFoldedStarts = []
      this._markTextDirty()
      this._captureSelection()
    },
    _markTextDirty() {
      this.textDirty = true
      const tab = this.textTabs[this.activeTextIndex]
      if (tab) tab.dirty = true
    },
    onTextSelect() {
      this._captureSelection()
    },
    onTextKeydown(event) {
      const mod = event.ctrlKey || event.metaKey
      if (mod && event.key.toLowerCase() === 'z' && !event.shiftKey && this.textUndoStack.length) {
        event.preventDefault()
        return this.undoText()
      }
      if (mod && event.key.toLowerCase() === 'z' && event.shiftKey && this.textRedoStack.length) {
        event.preventDefault()
        return this.redoText()
      }
      if (mod && event.key.toLowerCase() === 'y' && this.textRedoStack.length) {
        event.preventDefault()
        return this.redoText()
      }
      if (event.key === 'F3') {
        event.preventDefault()
        return event.shiftKey ? this.findPrev() : this.findNext()
      }
      if (mod && event.key.toLowerCase() === 'g') {
        event.preventDefault()
        return this.openGoto()
      }
      if (mod && event.key === '/') {
        event.preventDefault()
        return this.toggleComment()
      }
      if (mod && event.key.toLowerCase() === 'd') {
        event.preventDefault()
        return this.duplicateLine()
      }
      if (event.altKey && event.key === 'ArrowUp') {
        event.preventDefault()
        return this.moveLineUp()
      }
      if (event.altKey && event.key === 'ArrowDown') {
        event.preventDefault()
        return this.moveLineDown()
      }
      if (event.key === 'Tab') {
        event.preventDefault()
        return this._changeIndent(!event.shiftKey)
      }
    },
    _captureSelection() {
      const el = this._textarea()
      if (!el) return
      this.textSelectionStart = el.selectionStart || 0
      this.textSelectionEnd = el.selectionEnd || 0
    },
    _syncTextValue() {
      const el = this._textarea()
      if (el) this.textContent = el.value
    },
    _selectedText() {
      const el = this._textarea()
      if (el && el.selectionEnd > el.selectionStart) {
        return el.value.slice(el.selectionStart, el.selectionEnd)
      }
      if (!this.textEditing) {
        return this._previewSelectionText()
      }
      return this.textContent.slice(this.textSelectionStart, this.textSelectionEnd)
    },
    onPreviewSelection() {
      this.previewSelectionText = this._previewSelectionText()
    },
    _previewSelectionText() {
      const sel = window.getSelection?.()
      if (!sel || !sel.rangeCount || sel.isCollapsed) return ''
      const dialog = this.$el?.querySelector('.editor-dialog')
      const node = sel.anchorNode
      if (!dialog || !node || !dialog.contains(node)) return ''
      return sel.toString()
    },
    _applyContent(content, start, end) {
      const old = this.textContent || ''
      if (old !== content) {
        this.textUndoStack.push({
          content: old,
          start: this.textSelectionStart,
          end: this.textSelectionEnd,
        })
        if (this.textUndoStack.length > 50) this.textUndoStack.shift()
        this.textRedoStack = []
      }
      this._setContentDirect(content, start, end)
    },
    _setContentDirect(content, start, end) {
      this.textContent = content
      this.textFoldedStarts = []
      this.previewSelectionText = ''
      this._markTextDirty()
      this.textEditing = true
      const el = this._textarea()
      if (el) {
        el.value = content
        el.focus()
      }
      this.$nextTick(() => {
        const box = this._textarea()
        if (!box) return
        const s = Math.max(0, Math.min(start ?? 0, content.length))
        const e = Math.max(s, Math.min(end ?? s, content.length))
        box.setSelectionRange(s, e)
        box.focus()
        this._captureSelection()
      })
    },
    _replaceSelection(replacement) {
      const el = this._textarea()
      if (!el) return
      const start = el.selectionStart || 0
      const end = el.selectionEnd || 0
      this._applyContent(
        this.textContent.slice(0, start) + replacement + this.textContent.slice(end),
        start + replacement.length,
        start + replacement.length,
      )
    },
    _lineBlock() {
      const content = this.textContent || ''
      const el = this._textarea()
      const start = el ? el.selectionStart : this.textSelectionStart
      const end = el ? el.selectionEnd : this.textSelectionEnd
      let lineStart = content.lastIndexOf('\n', Math.max(0, start - 1)) + 1
      let blockEnd = content.indexOf('\n', end)
      if (blockEnd === -1) blockEnd = content.length
      const firstLine = content.slice(0, lineStart).split('\n').length - 1
      const lastLine = content.slice(0, blockEnd).split('\n').length - 1
      return { content, start, end, lineStart, blockEnd, firstLine, lastLine }
    },
    _lineOffset(content, lineIndex) {
      const lines = content.split('\n')
      let offset = 0
      for (let i = 0; i < lineIndex && i < lines.length; i++) offset += lines[i].length + 1
      return offset
    },
    _wordChar(ch) {
      return !!ch && /[A-Za-z0-9_$\u4e00-\u9fff]/.test(ch)
    },
    _findIndices(text, needle, caseSensitive = this.textFindCase, whole = this.textFindWhole, regex = this.textFindRegex) {
      if (!needle) return []
      if (regex) {
        let re
        try { re = new RegExp(needle, caseSensitive ? 'g' : 'gi') } catch (e) { return [] }
        const result = []
        let match
        while ((match = re.exec(text)) !== null) {
          if (match[0] === '') {
            re.lastIndex++
            continue
          }
          result.push({ index: match.index, start: match.index, end: match.index + match[0].length })
        }
        return result
      }
      const hay = caseSensitive ? text : text.toLowerCase()
      const target = caseSensitive ? needle : needle.toLowerCase()
      const result = []
      let pos = 0
      while (pos <= hay.length) {
        const index = hay.indexOf(target, pos)
        if (index < 0) break
        const before = index > 0 ? hay[index - 1] : ''
        const after = hay[index + target.length] || ''
        if (!whole || (!this._wordChar(before) && !this._wordChar(after))) {
          result.push({ index, start: index, end: index + target.length })
        }
        pos = index + Math.max(1, target.length)
      }
      return result
    },
    _regexFlags(extra = '') {
      return (this.textFindCase ? '' : 'i') + extra
    },
    _validateRegex() {
      if (!this.textFindRegex) return true
      try {
        new RegExp(this.textFind)
        return true
      } catch (e) {
        window.showToast(tr('msg.invalid_regular_expression#1') + (e.message || e), 'error')
        return false
      }
    },
    _focusTextarea() {
      this.textEditing = true
      this.previewSelectionText = ''
      this.$nextTick(() => {
        const el = this._textarea()
        if (el) {
          el.focus()
          this._captureSelection()
        }
      })
    },
    focusTextarea() { this._focusTextarea() },
    undoText() {
      if (this.textUndoStack.length) {
        this.textRedoStack.push({
          content: this.textContent || '',
          start: this.textSelectionStart,
          end: this.textSelectionEnd,
        })
        const snapshot = this.textUndoStack.pop()
        this._setContentDirect(snapshot.content, snapshot.start, snapshot.end)
        return
      }
      this._focusTextarea()
      try {
        document.execCommand('undo')
        this._syncTextValue()
        this._markTextDirty()
        this._captureSelection()
      } catch (e) { window.showToast(tr('msg.browser_does_not_support_undo'), 'error') }
    },
    redoText() {
      if (this.textRedoStack.length) {
        const current = {
          content: this.textContent || '',
          start: this.textSelectionStart,
          end: this.textSelectionEnd,
        }
        const snapshot = this.textRedoStack.pop()
        this.textUndoStack.push(current)
        this._setContentDirect(snapshot.content, snapshot.start, snapshot.end)
        return
      }
      this._focusTextarea()
      try {
        document.execCommand('redo')
        this._syncTextValue()
        this._markTextDirty()
        this._captureSelection()
      } catch (e) { window.showToast(tr('msg.browser_does_not_support_redo'), 'error') }
    },
    async copyText() {
      const text = this._selectedText()
      if (!text) return window.showToast(tr('msg.select_content_to_copy_first'), 'info')
      try {
        await navigator.clipboard.writeText(text)
        window.showToast(tr('msg.copied_new'), 'success')
      } catch (e) { window.showToast(tr('msg.copy_failed_use_ctrl_c'), 'error') }
    },
    async cutText() {
      const text = this._selectedText()
      if (!text) return window.showToast(tr('msg.select_content_to_cut_first'), 'info')
      try {
        await navigator.clipboard.writeText(text)
        this._replaceSelection('')
        window.showToast(tr('msg.cut'), 'success')
      } catch (e) { window.showToast(tr('msg.cut_failed_use_ctrl_x'), 'error') }
    },
    async pasteText() {
      try {
        const text = await navigator.clipboard.readText()
        this._replaceSelection(text)
      } catch (e) { window.showToast(tr('msg.cannot_read_clipboard_use_ctrl_v'), 'error') }
    },
    deleteSelection() {
      const el = this._textarea()
      if (!el || el.selectionEnd === el.selectionStart) {
        return window.showToast(tr('msg.select_content_to_delete_first'), 'info')
      }
      this._replaceSelection('')
    },
    selectAllText() {
      this._focusTextarea()
      this.$nextTick(() => {
        const el = this._textarea()
        if (el) {
          el.select()
          this._captureSelection()
        }
      })
    },
    indentText() { this._changeIndent(true) },
    outdentText() { this._changeIndent(false) },
    _changeIndent(add) {
      const block = this._lineBlock()
      const segment = block.content.slice(block.lineStart, block.blockEnd)
      const lines = segment.split('\n')
      const changed = lines.map(line => {
        if (add) return '  ' + line
        return line.replace(/^(\t| {1,2})/, '')
      })
      const next = changed.join('\n')
      const delta = next.length - segment.length
      this._applyContent(
        block.content.slice(0, block.lineStart) + next + block.content.slice(block.blockEnd),
        block.lineStart,
        Math.max(block.lineStart, block.blockEnd + delta),
      )
    },
    upperText() { this._changeCase(true) },
    lowerText() { this._changeCase(false) },
    _changeCase(upper) {
      const text = this._selectedText()
      if (!text) return window.showToast(tr('msg.select_content_to_convert_first'), 'info')
      this._replaceSelection(upper ? text.toUpperCase() : text.toLowerCase())
    },
    duplicateLine() {
      const block = this._lineBlock()
      const segment = block.content.slice(block.lineStart, block.blockEnd)
      const insert = block.content.slice(block.lineStart, block.blockEnd) + '\n'
      const next = block.content.slice(0, block.blockEnd) + '\n' + segment + block.content.slice(block.blockEnd)
      this._applyContent(next, block.blockEnd + 1, block.blockEnd + 1 + segment.length)
    },
    deleteLine() {
      const block = this._lineBlock()
      let end = block.blockEnd
      if (block.content[end] === '\n') end += 1
      const length = end - block.lineStart
      this._applyContent(block.content.slice(0, block.lineStart) + block.content.slice(end), block.lineStart, block.lineStart)
      if (length <= 0) window.showToast(tr('msg.current_line_is_empty'), 'info')
    },
    _moveLine(direction) {
      const block = this._lineBlock()
      const lines = block.content.split('\n')
      if (direction < 0 && block.firstLine === 0) return
      if (direction > 0 && block.lastLine >= lines.length - 1) return
      const segment = lines.splice(block.firstLine, block.lastLine - block.firstLine + 1)
      lines.splice(block.firstLine + direction, 0, ...segment)
      const next = lines.join('\n')
      const start = this._lineOffset(next, block.firstLine + direction)
      const end = this._lineOffset(next, block.lastLine + direction) + (lines[block.lastLine + direction] || '').length
      this._applyContent(next, start, end)
    },
    moveLineUp() { this._moveLine(-1) },
    moveLineDown() { this._moveLine(1) },
    _sortLines(descending) {
      const block = this._lineBlock()
      const segment = block.content.slice(block.lineStart, block.blockEnd)
      const sorted = segment.split('\n').sort((a, b) => descending ? b.localeCompare(a) : a.localeCompare(b))
      const next = sorted.join('\n')
      this._applyContent(
        block.content.slice(0, block.lineStart) + next + block.content.slice(block.blockEnd),
        block.lineStart,
        block.lineStart + next.length,
      )
    },
    sortLinesAsc() { this._sortLines(false) },
    sortLinesDesc() { this._sortLines(true) },
    _commentStyle() {
      const lang = this.textLanguage
      if (lang === 'python' || lang === 'bash' || lang === 'yaml' || lang === 'ini') {
        return { prefix: '#', suffix: '' }
      }
      if (lang === 'sql') return { prefix: '--', suffix: '' }
      if (lang === 'xml' || lang === 'markdown') return { prefix: '<!--', suffix: '-->' }
      if (lang === 'css') return { prefix: '/*', suffix: '*/' }
      return { prefix: '//', suffix: '' }
    },
    toggleComment() {
      const block = this._lineBlock()
      const segment = block.content.slice(block.lineStart, block.blockEnd)
      const lines = segment.split('\n')
      const { prefix, suffix } = this._commentStyle()
      const filled = lines.filter(line => line.trim())
      if (!filled.length) return window.showToast(tr('msg.nothing_to_comment_on_this_line'), 'info')
      const allCommented = filled.every(line => {
        const text = line.trim()
        return text.startsWith(prefix) && (!suffix || text.endsWith(suffix))
      })
      const changed = lines.map(line => {
        if (!line.trim()) return line
        const indent = line.slice(0, line.search(/\S/))
        if (allCommented) {
          let body = line.trim().slice(prefix.length)
          if (suffix && body.endsWith(suffix)) body = body.slice(0, -suffix.length)
          return indent + body.trimStart()
        }
        const body = line.trimStart()
        return indent + prefix + ' ' + body + (suffix ? ' ' + suffix : '')
      })
      const next = changed.join('\n')
      this._applyContent(
        block.content.slice(0, block.lineStart) + next + block.content.slice(block.blockEnd),
        block.lineStart,
        block.lineStart + next.length,
      )
    },
    async reloadText() {
      if (!this.textItem) return
      if (this.textDirty) {
        const ok = await window.showConfirm({ message: tr('msg.the_file_has_unsaved_changes_reloading_discards_'), type: 'danger' })
        if (!ok) return
      }
      try {
        const r = await api.readText(this.textItem.path)
        this.textContent = (r.content || '').replace(/\r\n?/g, '\n')
        this.textEncoding = r.encoding || 'utf-8'
        this.textMtime = r.mtime
        this.textLineEnding = r.line_ending || 'LF'
        this.textDirty = false
        this.textUndoStack = []
        this.textRedoStack = []
        this._syncTextTab()
        window.showToast(tr('msg.file_reloaded'), 'success')
      } catch (e) { window.showToast(tr('msg.read_failed') + (e.message || e), 'error') }
    },

    // ── Text editor search / view ──
    toggleFindCase() { this.textFindCase = !this.textFindCase },
    toggleFindWhole() { this.textFindWhole = !this.textFindWhole },
    toggleFindRegex() { this.textFindRegex = !this.textFindRegex },
    toggleTextSidebar() { this.textSidebarOpen = !this.textSidebarOpen },
    toggleTextWrap() { this.textWrap = !this.textWrap },
    toggleLineNumbers() { this.textLineNumbers = !this.textLineNumbers },
    zoomIn() { this.textFontSize = Math.min(28, this.textFontSize + 1) },
    zoomOut() { this.textFontSize = Math.max(10, this.textFontSize - 1) },
    zoomReset() { this.textFontSize = 13 },
    clearFind() {
      this.textFind = ''
      this.textReplace = ''
      this.textFindOpen = false
    },
    _ensureEditingAndFind() {
      if (!this.textEditing) this._focusTextarea()
      this.textFindOpen = true
    },
    async findNext() {
      this._ensureEditingAndFind()
      if (!this.textFind) return
      if (!this._validateRegex()) return
      if (!this._textarea()) await this.$nextTick()
      const el = this._textarea()
      if (!el) return
      const matches = this._findIndices(this.textContent || '', this.textFind)
      if (!matches.length) return window.showToast(tr('msg.no_matches_found'), 'info')
      const from = el.selectionEnd || 0
      const hit = matches.find(m => m.index >= from) || matches[0]
      el.focus()
      el.setSelectionRange(hit.start, hit.end)
      this._captureSelection()
    },
    async findPrev() {
      this._ensureEditingAndFind()
      if (!this.textFind) return
      if (!this._validateRegex()) return
      if (!this._textarea()) await this.$nextTick()
      const el = this._textarea()
      if (!el) return
      const matches = this._findIndices(this.textContent || '', this.textFind)
      if (!matches.length) return window.showToast(tr('msg.no_matches_found'), 'info')
      const from = el.selectionStart || 0
      const before = matches.filter(m => m.end <= from)
      const hit = before.length ? before[before.length - 1] : matches[matches.length - 1]
      el.focus()
      el.setSelectionRange(hit.start, hit.end)
      this._captureSelection()
    },
    openGoto() {
      this._focusTextarea()
      this.textGotoOpen = true
      this.$nextTick(() => {
        const input = this.$el.querySelector('.goto-bar input')
        if (input) input.focus()
      })
    },
    gotoLine() {
      const line = parseInt(this.textGotoLine, 10)
      if (!Number.isFinite(line) || line < 1) return window.showToast(tr('msg.enter_a_valid_line_number'), 'info')
      this._focusTextarea()
      this.$nextTick(() => {
        const el = this._textarea()
        if (!el) return
        const total = (this.textContent || '').split('\n').length
        const targetLine = Math.min(line, total)
        const offset = this._lineOffset(this.textContent || '', targetLine - 1)
        el.setSelectionRange(offset, offset)
        el.focus()
        el.scrollTop = Math.max(0, (targetLine - 3) * this.textFontSize * 1.7)
        this._captureSelection()
        this.textGotoOpen = false
      })
    },

    // ── Text editor language / encoding / hash ──
    setTextLanguage(language) {
      this.textLanguageOverride = language
      const tab = this.textTabs[this.activeTextIndex]
      if (tab) tab.language = language
      this.editorMenu = ''
    },
    setTextEncoding(encoding) {
      this.textEncoding = encoding
      this.textDirty = true
      const tab = this.textTabs[this.activeTextIndex]
      if (tab) {
        tab.encoding = encoding
        tab.dirty = true
      }
      this.editorMenu = ''
      window.showToast(tr('msg.will_save_as_encoding_click_save', { encoding: this.encodingLabel(encoding) }), 'info')
    },
    async hashContent(algorithm) {
      try {
        const value = await digestText(this.textContent || '', algorithm)
        this.hashResult = { label: tr('msg.algorithm_current_content', { algorithm }), value }
      } catch (e) { window.showToast(tr('msg.digest_failed') + (e.message || e), 'error') }
    },
    async hashSelection(algorithm) {
      const text = this._selectedText()
      if (!text) return window.showToast(tr('msg.select_content_to_hash_first'), 'info')
      try {
        const value = await digestText(text, algorithm)
        this.hashResult = { label: tr('msg.algorithm_selection', { algorithm }), value }
        try {
          await navigator.clipboard.writeText(value)
          window.showToast(tr('msg.digest_copied_to_clipboard'), 'success')
        } catch (e) { /* 浏览器不允许自动复制时保留结果栏 */ }
      } catch (e) { window.showToast(tr('msg.digest_failed') + (e.message || e), 'error') }
    },
    async copyHashResult() {
      if (!this.hashResult) return
      try {
        await navigator.clipboard.writeText(this.hashResult.value)
        window.showToast(tr('msg.copied_new'), 'success')
      } catch (e) { window.showToast(tr('msg.copy_failed'), 'error') }
    },

    // ── Text editor ──
    _syncTextTab() {
      const tab = this.textTabs[this.activeTextIndex]
      if (!tab) return
      tab.content = this.textContent
      tab.encoding = this.textEncoding
      tab.mtime = this.textMtime
      tab.lineEnding = this.textLineEnding
      tab.language = this.textLanguageOverride
      tab.editing = this.textEditing
      tab.wrap = this.textWrap
      tab.dirty = this.textDirty
    },
    _applyTextTab(tab) {
      this.textItem = tab.item
      this.textContent = tab.content || ''
      this.textEncoding = tab.encoding || 'utf-8'
      this.textMtime = tab.mtime
      this.textLineEnding = tab.lineEnding || 'LF'
      this.textLanguageOverride = tab.language || null
      this.textEditing = !!tab.editing
      this.textWrap = tab.wrap !== false
      this.textDirty = !!tab.dirty
      this.textSelectionStart = 0
      this.textSelectionEnd = 0
      this.previewSelectionText = ''
      this.textUndoStack = []
      this.textRedoStack = []
      this.textFoldedStarts = []
      this.textError = ''
      this.textLoading = false
    },
    async openText(item) {
      this.editorMenu = ''
      this._syncTextTab()
      const existing = this.textTabs.findIndex(t => t.item.path === item.path)
      if (existing >= 0) return this.activateTextTab(existing)
      const tab = {
        item, content: '', encoding: 'utf-8', mtime: null, lineEnding: 'LF', language: null,
        editing: false, wrap: true, dirty: false,
      }
      this.textTabs.push(tab)
      this.activeTextIndex = this.textTabs.length - 1
      this._applyTextTab(tab)
      this.textLoading = true
      try {
        const r = await api.readText(item.path)
        // textarea 会把 CRLF 规范成 LF；编辑器内部统一用 LF，保存时后端再还原原换行格式。
        tab.content = (r.content || '').replace(/\r\n?/g, '\n')
        tab.encoding = r.encoding || 'utf-8'
        tab.mtime = r.mtime
        tab.lineEnding = r.line_ending || 'LF'
        this.textContent = tab.content
        this.textEncoding = tab.encoding
        this.textMtime = tab.mtime
        this.textLineEnding = tab.lineEnding
        if (/\.md$/i.test(item.name) && this.textOutline.length) {
          this.textSidebarOpen = true
          this.textSidebarTab = 'outline'
        }
      } catch (e) {
        this.textError = e.message || String(e)
      } finally {
        this.textLoading = false
      }
    },
    activateTextTab(index) {
      if (index === this.activeTextIndex) return
      this.editorMenu = ''
      this._syncTextTab()
      this.activeTextIndex = index
      this._applyTextTab(this.textTabs[index])
    },
    async closeTextTab(index) {
      this.editorMenu = ''
      if (index !== this.activeTextIndex) {
        this.textTabs.splice(index, 1)
        if (index < this.activeTextIndex) this.activeTextIndex--
        return
      }
      this._syncTextTab()
      const tab = this.textTabs[index]
      if (tab?.dirty) {
        const ok = await window.showConfirm({ message: tr('msg.name_has_unsaved_changes_close_anyway', { name: tab.item.name }), type: 'danger' })
        if (!ok) return
      }
      this.textTabs.splice(index, 1)
      if (!this.textTabs.length) {
        this.textItem = null
        this.activeTextIndex = -1
        this.textContent = ''
        this.textDirty = false
        this.textSelectionStart = 0
        this.textSelectionEnd = 0
        this.textUndoStack = []
        this.textRedoStack = []
        this.editorMenu = ''
        this.hashResult = null
        return
      }
      this.activeTextIndex = Math.min(index, this.textTabs.length - 1)
      this._applyTextTab(this.textTabs[this.activeTextIndex])
    },
    closeText() {
      if (this.activeTextIndex >= 0) this.closeTextTab(this.activeTextIndex)
    },
    async saveText() {
      if (!this.textItem) return
      this.textSaving = true
      try {
        const r = await api.saveText(this.textItem.path, this.textContent, this.textEncoding, this.textMtime)
        if (r.mtime) this.textMtime = r.mtime
        else {
          try { const fresh = await api.readText(this.textItem.path); this.textMtime = fresh.mtime } catch (e) {}
        }
        this.textEditing = false
        this.textDirty = false
        this._syncTextTab()
        window.showToast(tr('msg.saved_new'), 'success')
        this.load()
      } catch (e) {
        window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error')
      } finally {
        this.textSaving = false
      }
    },
    openTextFromPicker(event) {
      const path = event.target.value
      event.target.value = ''
      this.textPickerOpen = false
      const item = this.items.find(i => i.path === path)
      if (item) this.openText(item)
    },
    openTextFind() {
      this.textFindOpen = true
      if (!this.textEditing) this.textEditing = true
      this.$nextTick(() => {
        const input = this.$el.querySelector('.find-bar input')
        if (input) input.focus()
      })
    },
    async replaceOne() {
      if (!this.textFind) return
      this._ensureEditingAndFind()
      if (!this._textarea()) await this.$nextTick()
      const box = this._textarea()
      if (!box) return
      const start = box.selectionStart
      const selected = this.textContent.slice(start, box.selectionEnd)
      if (!this._validateRegex()) return
      let matched = false
      let replacement = this.textReplace
      if (this.textFindRegex) {
        try {
          const re = new RegExp('^(?:' + this.textFind + ')$', this._regexFlags())
          matched = re.test(selected)
          if (matched) replacement = selected.replace(re, this.textReplace)
        } catch (e) { matched = false }
      } else {
        const target = this.textFindCase ? selected : selected.toLowerCase()
        const needle = this.textFindCase ? this.textFind : this.textFind.toLowerCase()
        matched = target === needle
      }
      if (matched) {
        this._replaceSelection(replacement)
        this.$nextTick(() => this.findNext())
      } else {
        this.findNext()
      }
    },
    replaceAll() {
      if (!this.textFind) return
      if (!this._validateRegex()) return
      const content = this.textContent || ''
      const matches = this._findIndices(content, this.textFind)
      if (!matches.length) return window.showToast(tr('msg.no_matches_found'), 'info')
      let result
      if (this.textFindRegex) {
        try {
          result = content.replace(new RegExp(this.textFind, this._regexFlags('g')), this.textReplace)
        } catch (e) { return window.showToast(tr('msg.invalid_regular_expression'), 'error') }
      } else {
        let cursor = 0
        result = ''
        for (const match of matches) {
          result += content.slice(cursor, match.start) + this.textReplace
          cursor = match.end
        }
        result += content.slice(cursor)
      }
      this._applyContent(result, 0, 0)
      window.showToast(tr('msg.replaced_n_matches', { n: matches.length }), 'success')
    },
    syncTextScroll(event) {
      if (this.textLineNumbers && this.$refs.lineNumbers) {
        this.$refs.lineNumbers.scrollTop = event.target.scrollTop
      }
    },

    // ── Archive browser ──
    _archivePasswordCache() {
      try { return JSON.parse(sessionStorage.getItem('pdav-archive-passwords') || '{}') }
      catch (e) { return {} }
    },
    archivePasswordFor(path) {
      return this._archivePasswordCache()[path] || ''
    },
    rememberArchivePassword(path, password) {
      if (!password) return
      const cache = this._archivePasswordCache()
      cache[path] = password
      try { sessionStorage.setItem('pdav-archive-passwords', JSON.stringify(cache)) } catch (e) {}
    },
    async openArchive(item) {
      this.archiveItem = item
      this.archiveEntries = []
      this.archiveEntry = null
      this.archivePreview = null
      this.archiveError = ''
      this.archiveFilter = ''
      this.archivePassword = this.archivePasswordFor(item.path)
      this.archivePasswordTried = false
      await this.loadArchive()
    },
    async loadArchive(password = null) {
      if (!this.archiveItem) return
      this.archiveLoading = true
      this.archiveError = ''
      const pwd = password === null ? this.archivePassword : password
      try {
        const r = await api.archiveList(this.archiveItem.path, pwd)
        this.archiveEntries = r.entries || []
        this.archiveNamesEncrypted = !!r.names_encrypted
        this.archiveNeedsPassword = !!r.password_required
        if (pwd) this.rememberArchivePassword(this.archiveItem.path, pwd)
        this.archivePassword = pwd
        if (r.names_encrypted && !this.archiveEntries.length) {
          if (pwd) {
            this.archivePasswordTried = true
            this.archiveError = tr('msg.wrong_password_or_archive_cannot_be_read')
          } else {
            this.askArchivePassword('list', null)
          }
        }
      } catch (e) {
        this.archiveError = e.message || String(e)
        if (e.status === 401 || e.status === 403 || e.status === 423) {
          if (pwd) {
            this.archivePasswordTried = true
            this.archiveError = tr('msg.wrong_password_or_archive_cannot_be_read')
          } else {
            this.askArchivePassword('list', null)
          }
        }
      } finally {
        this.archiveLoading = false
      }
    },
    askArchivePassword(action, entry, message = '') {
      this.archivePrompt = { action, entry, value: '', message }
      this.$nextTick(() => {
        const el = this.$el?.querySelector('.archive-password-input')
        if (el) el.focus()
      })
    },
    confirmArchivePassword() {
      const prompt = this.archivePrompt
      if (!prompt) return
      const pwd = (prompt.value || '').trim()
      this.archivePrompt = null
      if (!pwd) return
      this.rememberArchivePassword(this.archiveItem.path, pwd)
      this.archivePassword = pwd
      if (prompt.action === 'list') this.loadArchive(pwd)
      else if (prompt.action === 'preview') this.previewArchiveEntry(prompt.entry, pwd)
      else if (prompt.action === 'extract') this.extractArchiveEntry(prompt.entry, pwd)
    },
    async previewArchiveEntry(entry, password = null) {
      this.archiveEntry = entry
      this.archivePreview = null
      if (entry.is_dir) return
      this.archivePreviewLoading = true
      const pwd = password === null ? this.archivePassword : password
      try {
        this.archivePreview = await api.archivePreview(this.archiveItem.path, entry.name, pwd)
        if (pwd) this.rememberArchivePassword(this.archiveItem.path, pwd)
      } catch (e) {
        if (e.status === 401 || e.status === 403 || e.status === 423) {
          this.askArchivePassword('preview', entry, pwd ? tr('msg.wrong_password_try_again') : '')
        } else {
          this.archivePreview = { error: e.message || String(e) }
        }
      } finally {
        this.archivePreviewLoading = false
      }
    },
    async extractArchiveEntry(entry, password = null) {
      if (!entry || entry.is_dir) return
      const target = this.archiveItem.path.includes('/')
        ? this.archiveItem.path.slice(0, this.archiveItem.path.lastIndexOf('/')) || '/'
        : '/'
      const pwd = password === null ? this.archivePassword : password
      try {
        const r = await api.archiveExtract(this.archiveItem.path, entry.name, target, pwd, false)
        if (pwd) this.rememberArchivePassword(this.archiveItem.path, pwd)
        window.showToast(tr('msg.extracted_name', { name: r.name }), 'success')
        this.load()
      } catch (e) {
        if (e.status === 401 || e.status === 403 || e.status === 423) {
          this.askArchivePassword('extract', entry, pwd ? tr('msg.wrong_password_try_again') : '')
        } else {
          window.showToast(tr('msg.extraction_failed') + (e.message || e), 'error')
        }
      }
    },
    closeArchive() {
      this.archiveItem = null; this.archiveEntries = []; this.archiveEntry = null
      this.archivePreview = null; this.archivePrompt = null; this.archiveError = ''
    },
    archivePreviewText() {
      return this.archivePreview?.is_text ? this.archivePreview.content : ''
    },
    formatArchiveSize(size) { return this.formatSize(size) },

    // ── Contact / calendar card ──
    async openCard(item) {
      this.cardItem = item
      this.cardData = null
      this.cardKind = ''
      this.cardError = ''
      this.cardLoading = true
      try {
        const r = await api.readCard(item.path)
        this.cardKind = r.kind
        this.cardData = { ...(r.data || {}) }
      } catch (e) {
        this.cardError = e.message || String(e)
      } finally {
        this.cardLoading = false
      }
    },
    async saveCard() {
      if (!this.cardItem || !this.cardData) return
      this.cardSaving = true
      try {
        const r = await api.saveCard(this.cardItem.path, this.cardKind, this.cardData, this.cardData.uid || '')
        window.showToast(tr('msg.card_saved'), 'success')
        this.cardData = { ...this.cardData }
        this.load()
        if (r.raw) this.closeCard()
      } catch (e) {
        window.showToast(tr('msg.save_failed#1') + (e.message || e), 'error')
      } finally {
        this.cardSaving = false
      }
    },
    closeCard() { this.cardItem = null; this.cardData = null; this.cardKind = ''; this.cardError = '' },
    async editCardRaw() {
      const item = this.cardItem
      this.closeCard()
      if (item) await this.openText(item)
    },
    zoomIn() { this._zoom = Math.min(4, +(this._zoom * 1.5).toFixed(2)) },
    zoomOut() { this._zoom = Math.max(0.25, +(this._zoom / 1.5).toFixed(2)) },
    zoomReset() { this._zoom = 1; this._panX = 0; this._panY = 0 },
    onImgWheel(e) {
      if (e.deltaY < 0) this.zoomIn(); else this.zoomOut()
    },
    onImgDown(e) {
      if (this._zoom <= 1) return
      this._isPanning = true
      this._panStartX = e.clientX
      this._panStartY = e.clientY
      this._panStartPx = this._panX
      this._panStartPy = this._panY
    },
    onImgMove(e) {
      if (!this._isPanning) return
      this._panX = this._panStartPx + (e.clientX - this._panStartX)
      this._panY = this._panStartPy + (e.clientY - this._panStartY)
    },
    onImgUp() { this._isPanning = false },
    onImgTouchStart(e) {
      if (this._zoom <= 1) return
      this._isPanning = true
      const t = e.touches[0]
      this._panStartX = t.clientX
      this._panStartY = t.clientY
      this._panStartPx = this._panX
      this._panStartPy = this._panY
    },
    onImgTouchMove(e) {
      if (!this._isPanning) return
      const t = e.touches[0]
      this._panX = this._panStartPx + (t.clientX - this._panStartX)
      this._panY = this._panStartPy + (t.clientY - this._panStartY)
    },
    onImgTouchEnd() { this._isPanning = false },
    async load() {
      this.loading = true
      this.errorMsg = ''
      try {
        const res = await api.listFiles(this.currentPath)
        if (Array.isArray(res)) {
          this.items = res
        } else {
          this.items = []
          this.errorMsg = tr('msg.failed_to_list_files_invalid_server_response')
        }
      } catch(e) { 
        this.items = [] 
        this.errorMsg = tr('msg.failed_to_load_files') + (e.message || tr('msg.unknown_error'))
      } finally {
        this.loading = false
      }
    },
    cd(path) {
      this.currentPath = path || '/'
      this.updateBreadcrumbs()
      this.$nextTick(() => this.scrollBreadcrumbEnd())
      this.load()
    },
    scrollBreadcrumbEnd() {
      const el = this.$el?.querySelector('.breadcrumb-wrapper')
      if (el) el.scrollLeft = el.scrollWidth
    },
    updateBreadcrumbs() {
      const parts = this.currentPath.replace(/^\/|\/$/g, '').split('/').filter(Boolean)
      const crumbs = []
      let acc = ''
      for (const p of parts) {
        acc += '/' + p
        crumbs.push({ name: p, path: acc })
      }
      this.breadcrumbs = crumbs
    },
    async doUpload(e) {
      const files = e.target.files
      if (!files.length) return
      this.uploadProgress = 0
      for (const file of files) {
        let uploadFile = file
        let newFilename = null
        let overwrite = false

        if (this.items.some(i => i.name === file.name)) {
          const action = await window.showConfirm({ 
            message: tr('msg.name_already_exists', { name: file.name }), 
            type: 'warning',
            confirmText: tr('msg.overwrite'),
            cancelText: tr('common.cancel'),
            extraText: tr('common.rename'),
            showCancel: true
          })
          
          if (action === 'confirm') { // 覆盖
            overwrite = true
          } else if (action === 'extra') { // 重命名
             let name = file.name
             let ext = ''
             const lastDot = name.lastIndexOf('.')
             if (lastDot > 0) {
                 ext = name.substring(lastDot)
                 name = name.substring(0, lastDot)
             }
             let counter = 1
             let newName = `${name}(${counter})${ext}`
             while (this.items.some(i => i.name === newName)) {
                 counter++
                 newName = `${name}(${counter})${ext}`
             }
             newFilename = newName
          } else { // 取消或关闭
             window.showToast(tr('msg.upload_cancelled_name', { name: file.name }), 'info')
             continue 
          }
        }

        try {
          await api.uploadFileWithProgress(uploadFile, this.currentPath, pct => { this.uploadProgress = pct }, overwrite, newFilename)
          window.showToast(tr('msg.uploaded_name', { name: newFilename || file.name }), 'success')
        } catch(e) {
          window.showToast(tr('msg.upload_failed_name_error', { name: file.name, error: e.message || e }), 'error')
        }
      }
      setTimeout(() => {
        this.uploadProgress = null
      }, 1000)
      e.target.value = '' // 重置输入框
      this.load()
    },
    async doMkdir() {
      const name = this.newFolderName.trim()
      if (!name) return
      try {
        await api.mkdir(this.currentPath.replace(/\/$/, '') + '/' + name)
        this.newFolderName = ''
        this.showNewFolder = false
        this.load()
      } catch(e) { window.showToast(tr('msg.create_failed#1') + (e.message || e), 'error') }
    },
    async openVersions(item) {
      this.versionsItem = item
      this.versions = []
      this.versionsModal = true
      this.versionsLoading = true
      try {
        const res = await api.listFileVersions(item.path)
        this.versions = res.versions || []
      } catch (e) {
        window.showToast?.((e && e.message) || tr('msg.failed_to_load_versions'), 'error')
      } finally { this.versionsLoading = false }
    },
    fileVersionUrl(id) {
      return api.fileVersionDownloadUrl(id)
    },
    async restoreVersion(v) {
      if (!await window.showConfirm({ message: tr('msg.restore_name_to_this_version_current_content_wil', { name: this.versionsItem?.name }), type: 'warning' })) return
      try {
        await api.restoreFileVersion(v.id, this.versionsItem.path)
        window.showToast?.(tr('msg.version_restored'), 'success')
        await this.openVersions(this.versionsItem)
        await this.load()
      } catch (e) { window.showToast?.((e && e.message) || tr('msg.restore_failed'), 'error') }
    },
    async deleteVersion(v) {
      if (!await window.showConfirm({ message: tr('msg.delete_this_version_this_cannot_be_undone'), type: 'danger' })) return
      try {
        await api.deleteFileVersion(v.id)
        this.versions = this.versions.filter(x => x.id !== v.id)
        window.showToast?.(tr('msg.version_deleted'), 'success')
      } catch (e) { window.showToast?.((e && e.message) || tr('msg.delete_failed'), 'error') }
    },
    openShareCreate(item) {
      this.shareTarget = item
      this.shareCreated = null
      this.shareForm = { kind: 'download', expires_days: '', max_uses: '', password: '', note: '' }
      this.shareModal = true
    },
    async createShare() {
      this.shareCreating = true
      try {
        const data = {
          kind: this.shareForm.kind,
          path: this.shareTarget.path,
          note: this.shareForm.note || '',
          password: this.shareForm.password || '',
          expires_days: this.shareForm.expires_days ? Number(this.shareForm.expires_days) : null,
          max_uses: this.shareForm.max_uses ? Number(this.shareForm.max_uses) : null,
        }
        this.shareCreated = await api.createShare(data)
      } catch (e) { window.showToast?.((e && e.message) || tr('msg.failed_to_create_share'), 'error') }
      finally { this.shareCreating = false }
    },
    shareFullUrl(link) {
      if (!link) return ''
      const url = link.url || `/api/public/${link.kind === 'upload' ? 'upload' : 'share'}/${link.token || ''}`
      return window.location.origin + url
    },
    async copyText(text) {
      try {
        await navigator.clipboard.writeText(text)
        window.showToast?.(tr('msg.link_copied'), 'success')
      } catch { window.showToast?.(tr('msg.copy_failed_copy_manually'), 'error') }
    },
    async openShareManager() {
      this.shareManagerOpen = true
      this.shareManagerLoading = true
      try {
        this.shares = await api.listShares()
      } catch (e) { window.showToast?.((e && e.message) || tr('msg.failed_to_load_shares'), 'error') }
      finally { this.shareManagerLoading = false }
    },
    async revokeShare(s) {
      if (!await window.showConfirm({ message: tr('msg.revoke_this_share_link_it_will_stop_working_imme'), type: 'danger' })) return
      try {
        await api.revokeShare(s.id)
        this.shares = this.shares.filter(x => x.id !== s.id)
        window.showToast?.(tr('msg.share_revoked'), 'success')
      } catch (e) { window.showToast?.((e && e.message) || tr('msg.undo_failed'), 'error') }
    },
    startRename(item) {
      this.renaming = item; this.renameName = item.name
    },
    swipeStart(path, e) {
      if (window.innerWidth > 768) return
      if (this._swipePath === path && this._swipeOffset === 160) return
      if (e.target.closest('.col-actions, .btn-more-trigger, .ctx-menu-popover')) return
      this._swipePath = path
      this._swipeStartX = e.touches[0].clientX
      this._swipeStartY = e.touches[0].clientY
      this._swipeOffset = 0
      this._isDragging = false
    },
    swipeMove(e) {
      if (!this._swipePath) return
      const dx = this._swipeStartX - e.touches[0].clientX
      const dy = Math.abs(this._swipeStartY - e.touches[0].clientY)
      if (dy > 40) { this.closeSwipe(); return }
      if (Math.abs(dx) > 30) {
        this._isDragging = true
        e.stopPropagation()
        this._swipeOffset = Math.max(0, Math.min(160, dx))
      }
    },
    swipeEnd(path) {
      const wasDragging = this._isDragging
      this._isDragging = false
      if (this._swipePath !== path) return
      if (wasDragging && this._swipeOffset > 80) {
        this._swipeOffset = 160
      } else if (wasDragging) {
        this.closeSwipe()
      }
    },
    closeSwipe() { this._swipePath = null; this._swipeOffset = 0; this._isDragging = false },
    toggleMenu(path) { this._menuPath = this._menuPath === path ? null : path },
    _closeMenu() { this._menuPath = null; this.editorMenu = '' },
    swipeStyle(path) {
      if (window.innerWidth > 768) return {}
      if (this._swipePath !== path) return { transform: 'translateX(100%)' }
      const offset = 160 - this._swipeOffset
      const style = { transform: `translateX(${offset}px)` }
      if (this._isDragging) style.transition = 'none'
      else style.transition = 'transform 0.4s cubic-bezier(0.2, 0.8, 0.2, 1)'
      return style
    },
    async doRename() {
      const newName = this.renameName.trim()
      if (!newName || !this.renaming) return
      try {
        await api.renameFile(this.renaming.path, newName)
        this.renaming = null; this.renameName = ''
        this.load()
      } catch(e) { window.showToast(tr('msg.rename_failed') + (e.message || e), 'error') }
    },
    async doDelete(item) {
      if (!await window.showConfirm({ message: tr('msg.delete_name_this_cannot_be_undone', { name: item.name }), type: 'danger' })) return
      try { 
        await api.deleteFile(item.path)
        this.load() 
      } catch(e) { window.showToast(tr('msg.delete_failed#1') + (e.message || e), 'error') }
    },
    formatSize(s) {
      if (!s) return '0 B'
      if (s < 1024) return s + ' B'
      if (s < 1024*1024) return (s/1024).toFixed(1) + ' KB'
      if (s < 1024*1024*1024) return (s/1024/1024).toFixed(1) + ' MB'
      return (s/1024/1024/1024).toFixed(1) + ' GB'
    },
    formatDate(d) {
      if (!d) return ''
      return d.replace('T', ' ').substring(0, 16)
    },
    getFileIconComponent(item) {
      if (item.is_dir) return 'Folder'
      const ext = item.name.split('.').pop().toLowerCase()
      const map = {
        pdf: 'FileText',
        txt: 'FileText',
        md: 'FileText',
        json: 'FileText',
        jpg: 'FileImage',
        jpeg: 'FileImage',
        png: 'FileImage',
        gif: 'FileImage',
        webp: 'FileImage',
        zip: 'FileArchive',
        rar: 'FileArchive',
        '7z': 'FileArchive',
        vcf: 'Contact',
        vcs: 'Contact',
        ics: 'CalendarClock',
        ical: 'CalendarClock',
        mp3: 'FileMusic',
        wav: 'FileMusic',
        mp4: 'FileVideo',
        mkv: 'FileVideo',
      }
      return map[ext] || 'File'
    },

    // Drag & Drop
    onDragEnter(e) {
      if (e.dataTransfer.types?.includes('Files')) {
        this.dragOver = true
      }
    },
    async onDrop(e) {
      this.dragOver = false
      const files = e.dataTransfer.files
      if (!files.length) return
      this.uploadProgress = 0
      for (const file of files) {
        let uploadFile = file
        let newFilename = null
        let overwrite = false

        if (this.items.some(i => i.name === file.name)) {
          const action = await window.showConfirm({ 
            message: tr('msg.name_already_exists', { name: file.name }), 
            type: 'warning',
            confirmText: tr('msg.overwrite'),
            cancelText: tr('common.cancel'),
            extraText: tr('common.rename'),
            showCancel: true
          })

          if (action === 'confirm') {
            overwrite = true
          } else if (action === 'extra') {
            let name = file.name
            let ext = ''
            const lastDot = name.lastIndexOf('.')
            if (lastDot > 0) {
              ext = name.substring(lastDot)
              name = name.substring(0, lastDot)
            }
            let counter = 1
            let newName = `${name}(${counter})${ext}`
            while (this.items.some(i => i.name === newName)) {
              counter++
              newName = `${name}(${counter})${ext}`
            }
            newFilename = newName
          } else {
            window.showToast(tr('msg.upload_cancelled_name', { name: file.name }), 'info')
            continue
          }
        }

        try {
          await api.uploadFileWithProgress(uploadFile, this.currentPath, pct => { this.uploadProgress = pct }, overwrite, newFilename)
          window.showToast(tr('msg.uploaded_name', { name: newFilename || file.name }), 'success')
        } catch(e) {
          window.showToast(tr('msg.upload_failed_name_error', { name: file.name, error: e.message || e }), 'error')
        }
      }
      this.uploadProgress = null
      this.load()
    },
  },
}
</script>

<style scoped>
.files-container { height: 100%; display: flex; flex-direction: column; gap: 16px; }

.tab-bar { display: flex; gap: 4px; background: var(--bg-card); border-radius: var(--radius-lg); padding: 4px; box-shadow: var(--shadow-sm); border: 1px solid var(--border-base); }
.tab-btn { flex: 1; border: none; background: transparent; padding: 8px 16px; border-radius: var(--radius-md); cursor: pointer; font-size: 14px; font-weight: 600; color: var(--text-secondary); display: flex; align-items: center; justify-content: center; gap: 6px; transition: all 0.2s; }
.tab-btn.active { background: var(--brand); color: white; }
.tab-btn:hover:not(.active) { background: var(--bg-hover); }

.trash-toolbar { display: flex; align-items: center; justify-content: space-between; padding: 8px 16px; border-bottom: 1px solid var(--border-base); }
.trash-count { font-size: 13px; color: var(--text-muted); }

.toolbar { 
  display: flex; 
  align-items: center; 
  justify-content: space-between; 
  background: var(--bg-card); 
  padding: 12px 20px; 
  border-radius: var(--radius-lg); 
  box-shadow: var(--shadow-sm); 
  border: 1px solid var(--border-base);
  gap: 16px;
}
.breadcrumb-wrapper { flex: 1; overflow-x: auto; scrollbar-width: none; min-width: 0; }
.breadcrumb-wrapper::-webkit-scrollbar { display: none; }

.breadcrumb-bar { display: flex; align-items: center; min-width: max-content; font-size: 14px; }
.btn-crumb { 
  border: none; 
  background: transparent; 
  padding: 8px 12px; 
  color: var(--brand); 
  cursor: pointer; 
  border-radius: var(--radius-sm); 
  transition: all 0.2s; 
  white-space: nowrap; 
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 500;
}
.btn-crumb:hover { background: var(--bg-info); }
.btn-crumb.is-last { color: var(--text-primary); font-weight: 700; cursor: default; pointer-events: none; }
.sep { color: var(--text-quaternary); margin: 0 2px; opacity: 0.5; flex-shrink: 0; }

.toolbar-actions { display: flex; gap: 10px; flex-shrink: 0; }
.upload-progress { display: flex; align-items: center; gap: 8px; }
.progress-bar { width: 80px; height: 6px; background: var(--bg-hover); border-radius: 3px; overflow: hidden; }
.progress-fill { height: 100%; background: var(--brand); border-radius: 3px; transition: width 0.3s ease; }
.progress-text { font-size: 12px; font-weight: 700; color: var(--brand); min-width: 36px; }
.btn-tool { 
  display: flex; 
  align-items: center; 
  gap: 8px; 
  padding: 10px 16px; 
  border: 1px solid var(--border-strong); 
  background: var(--bg-card); 
  border-radius: var(--radius-md); 
  cursor: pointer; 
  font-size: 14px; 
  transition: all 0.2s; 
  color: var(--text-secondary);
  font-weight: 500;
}
.btn-tool:hover { border-color: var(--brand); color: var(--brand); background: var(--bg-info); }
.btn-tool.btn-primary { background: var(--brand); color: var(--text-inverse); border-color: var(--brand); }
.btn-tool.btn-primary:hover { opacity: 0.9; box-shadow: 0 4px 12 hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2); }

.spinning { animation: spin 1s linear infinite; }
@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }

.error-alert { background: var(--bg-danger); border: 1px solid var(--danger-border); color: var(--danger-text); padding: 12px 16px; border-radius: var(--radius-md); display: flex; align-items: center; gap: 12px; }
.btn-close { margin-left: auto; border: none; background: transparent; cursor: pointer; font-size: 18px; color: var(--text-tertiary); }

.dropzone-overlay { position: fixed; inset: 0; z-index: 5000; background: rgba(0,0,0,0.2); display: flex; align-items: center; justify-content: center; backdrop-filter: blur(4px); }
.dropzone-content { display: flex; flex-direction: column; align-items: center; gap: 16px; padding: 60px 80px; background: white; border-radius: var(--radius-xl); box-shadow: var(--shadow-xl); border: 3px dashed var(--brand); }
.drop-icon { color: var(--brand); opacity: 0.3; }

.files-list-wrapper { 
  flex: 1; 
  background: var(--bg-card); 
  border-radius: var(--radius-lg); 
  box-shadow: var(--shadow-sm); 
  overflow: visible; 
  border: 1px solid var(--border-base);
  display: flex;
  flex-direction: column;
}
.table-container { flex: 1; overflow: auto; }
.files-table { width: 100%; border-collapse: collapse; min-width: 600px; table-layout: fixed; }
.files-table th { background: var(--bg-table-header); padding: 16px 20px; text-align: left; font-size: 13px; font-weight: 600; color: var(--text-secondary); border-bottom: 1px solid var(--border-base); user-select: none; position: sticky; top: 0; z-index: 10; }
.files-table th.sortable { cursor: pointer; transition: color .2s; }
.files-table th.sortable:hover { color: var(--brand); }
.sort-indicator { margin-left: 4px; vertical-align: middle; color: var(--brand); }
.files-table td { padding: 14px 20px; border-bottom: 1px solid var(--border-base); font-size: 14px; color: var(--text-primary); }

.col-name { width: auto; min-width: 250px; }
.col-size { width: 120px; }
.col-time { width: 180px; }
.col-actions { width: 160px; text-align: right !important; position: relative; }

.file-row { transition: background .15s, z-index 0s; position: relative; }
.file-row:hover { background: var(--bg-table-header); }
.file-row.menu-active .col-actions { overflow: visible !important; }
.file-row.menu-active { z-index: 100 !important; }

.file-main-info { display: flex; align-items: center; gap: 12px; transition: color .2s; cursor: pointer; }
.file-main-info:hover .file-name { color: var(--brand); }
.file-icon-comp { color: var(--text-tertiary); flex-shrink: 0; }
.dir-icon { color: var(--brand); opacity: 0.8; }
.file-text-wrapper { display: flex; flex-direction: column; min-width: 0; }
.file-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500; }
.file-name.is-dir { color: var(--text-primary); }

.mobile-meta { display: none; gap: 6px; font-size: 12px; color: var(--text-tertiary); margin-top: 2px; }
.meta-sep { opacity: 0.5; }

.actions { 
  display: flex; gap: 6px; justify-content: flex-end; align-items: center; 
  transition: transform 0.4s cubic-bezier(0.2, 0.8, 0.2, 1); 
  width: 160px; position: relative;
}
.row-actions-main { display: flex; justify-content: flex-end; gap: 6px; }

.btn-icon { width: 34px; height: 34px; display: inline-flex; align-items: center; justify-content: center; border: 1px solid var(--border-strong); border-radius: var(--radius-sm); background: white; cursor: pointer; text-decoration: none; color: var(--text-secondary); transition: all 0.2s; }
.btn-icon:hover { border-color: var(--brand); color: var(--brand); box-shadow: var(--shadow-sm); transform: translateY(-1px); }
.btn-icon.btn-danger:hover { color: var(--danger); background: var(--bg-danger); border-color: var(--danger-border); }
.btn-more-trigger { display: none; }

.inline-dialog { background: var(--bg-card); width: 90vw; max-width: 400px; border-radius: var(--radius-lg); padding: 24px; box-shadow: var(--shadow-xl); }
.inline-dialog h3 { margin: 0 0 16px; font-size: 16px; color: var(--text-primary); }
.inline-dialog input { width: 100%; padding: 10px 14px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); font-size: 14px; box-sizing: border-box; outline: none; }
.inline-dialog input:focus { border-color: var(--brand); box-shadow: 0 0 0 3px var(--brand-ring); }
.inline-dialog .dialog-actions { display: flex; justify-content: flex-end; gap: 12px; margin-top: 16px; }
.inline-modal-overlay { position: fixed; inset: 0; background: #0009; display: flex; align-items: center; justify-content: center; z-index: 3000; backdrop-filter: blur(8px); }

.empty-state, .loading-state { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 80px; color: var(--text-tertiary); }
.empty-icon { color: var(--border-strong); margin-bottom: 16px; opacity: 0.5; }

/* 预览选择器样式 */
.selector-options { display: flex; flex-direction: column; gap: 12px; margin-bottom: 24px; }
.selector-btn {
  display: flex; align-items: center; gap: 16px; padding: 16px;
  background: var(--bg-card); border: 1px solid var(--border-base);
  border-radius: var(--radius-md); cursor: pointer; text-align: left;
  transition: all .2s;
}
.selector-btn:hover { border-color: var(--brand); background: var(--bg-info); transform: translateY(-2px); box-shadow: var(--shadow-md); }
.opt-icon { width: 40px; height: 40px; border-radius: 10px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.opt-text { flex: 1; }
.opt-title { font-weight: 700; font-size: 15px; color: var(--text-primary); margin-bottom: 2px; }
.opt-desc { font-size: 12px; color: var(--text-muted); line-height: 1.4; }

/* 弹出菜单样式 */
.ctx-menu-popover {
  position: absolute; right: 54px; top: 50%; z-index: 2000;
  background: white; border: 1px solid var(--border-base); border-radius: var(--radius-md);
  box-shadow: var(--shadow-lg); min-width: 160px; padding: 6px;
  transform: translateY(-50%);
  transform-origin: right center;
}
.ctx-menu-popover .ctx-item {
  display: flex; align-items: center; gap: 10px; padding: 10px 14px;
  font-size: 14px; cursor: pointer; border-radius: var(--radius-sm);
  color: var(--text-secondary); text-decoration: none; transition: .2s;
}
.ctx-menu-popover .ctx-item:hover { background: var(--bg-info); color: var(--brand); }
.ctx-menu-popover .ctx-item.danger:hover { background: var(--bg-danger); color: var(--danger); }
.ctx-divider { height: 1px; background: var(--border-base); margin: 4px 6px; }

/* v4.0 file versions & share dialogs */
.share-dialog { width: min(720px, calc(100vw - 32px)); max-height: 86vh; overflow: auto; border-radius: var(--radius-lg); padding: 20px 22px; display: flex; flex-direction: column; gap: 12px; }
.share-dialog-head { display: flex; align-items: center; justify-content: space-between; }
.share-dialog-head h3 { margin: 0; display: flex; align-items: center; gap: 8px; font-size: 17px; }
.share-target { margin: 0; color: var(--text-secondary); font-size: 12px; word-break: break-all; }
.share-empty { padding: 26px 12px; text-align: center; color: var(--text-tertiary); font-size: 13px; }
.version-list { display: flex; flex-direction: column; gap: 8px; }
.version-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 11px 12px; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); background: var(--bg-card); }
.version-main { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.version-main b { font-size: 13px; }
.version-main span { font-size: 12px; color: var(--text-tertiary); word-break: break-all; }
.version-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
.version-actions .btn-sm, .share-dialog .btn-sm { display: inline-flex; align-items: center; gap: 4px; padding: 6px 9px; border: 1px solid var(--border-base); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-secondary); cursor: pointer; font-size: 12px; text-decoration: none; }
.version-actions .btn-sm:hover, .share-dialog .btn-sm:hover { border-color: var(--brand); color: var(--brand); }
.version-actions .btn-sm.danger:hover { border-color: var(--danger); color: var(--danger); }
.share-dialog .btn-primary { background: var(--brand); color: var(--text-inverse); border-color: var(--brand); }
.share-field { display: flex; flex-direction: column; gap: 5px; }
.share-field label { font-size: 12px; color: var(--text-secondary); font-weight: 600; }
.share-field input, .share-field select { padding: 8px 9px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-primary); font-size: 13px; }
.share-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.share-dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
.share-result { display: flex; flex-direction: column; gap: 8px; }
.share-result label { font-size: 12px; color: var(--text-secondary); font-weight: 600; }
.share-link-row { display: flex; gap: 8px; }
.share-link-row input { flex: 1; min-width: 0; padding: 8px 9px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--bg-hover); color: var(--text-primary); font-size: 12px; }
.share-hint { margin: 0; color: var(--text-tertiary); font-size: 12px; line-height: 1.6; }
@media (max-width: 640px) { .version-row { align-items: flex-start; flex-direction: column; } .share-grid { grid-template-columns: 1fr; } }

/* 预览叠加层与对话框 */
.preview-overlay { position: fixed; inset: 0; z-index: 3000; background: rgba(0,0,0,0.6); display: flex; align-items: center; justify-content: center; backdrop-filter: blur(8px); }
.preview-dialog { background: var(--bg-card); width: 90vw; height: 85vh; max-width: 1100px; border-radius: var(--radius-lg); display: flex; flex-direction: column; overflow: hidden; box-shadow: var(--shadow-xl); border: 1px solid var(--glass-border); position: relative; }
.preview-header { display: flex; justify-content: space-between; align-items: center; padding: 16px 24px; border-bottom: 1px solid var(--border-base); background: #fafafa; }
.preview-header h3 { margin: 0; font-size: 16px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.btn-close-preview { border: none; background: transparent; cursor: pointer; color: var(--text-tertiary); padding: 4px; border-radius: 50%; display: flex; transition: .2s; }
.btn-close-preview:hover { background: var(--bg-hover); color: var(--text-primary); transform: rotate(90deg); }
.preview-body { flex: 1; overflow: hidden; background: #f0f0f0; display: flex; align-items: center; justify-content: center; }
.preview-iframe { width: 100%; height: 100%; border: none; background: white; }
.img-viewport { width: 100%; height: 100%; overflow: hidden; display: flex; align-items: center; justify-content: center; position: relative; }
.preview-img { max-width: 95%; max-height: 95%; cursor: grab; user-select: none; transition: transform 0.1s ease-out; filter: drop-shadow(0 10px 30px rgba(0,0,0,0.1)); }
.preview-img.dragging { cursor: grabbing; transition: none; }
.img-zoom-bar { position: absolute; bottom: 24px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,0.7); border-radius: 30px; display: flex; align-items: center; gap: 4px; padding: 6px 12px; backdrop-filter: blur(8px); z-index: 10; }
.zoom-btn { border: none; background: transparent; color: #fff; width: 32px; height: 32px; border-radius: 50%; cursor: pointer; font-size: 18px; display: flex; align-items: center; justify-content: center; transition: background-color .2s; }
.zoom-btn:hover { background: rgba(255,255,255,0.2); }
.zoom-label { color: #fff; font-size: 13px; min-width: 50px; text-align: center; font-weight: 500; }
.preview-footer { padding: 16px 24px; border-top: 1px solid var(--border-base); background: #fafafa; display: flex; justify-content: flex-end; gap: 12px; }

/* Video / audio player */
.video-dialog { max-width: 1200px; background: #111; }
.video-dialog .preview-header { background: #1b1b1b; color: #fff; border-bottom-color: #333; }
.video-dialog .preview-header h3 { display: flex; align-items: center; gap: 8px; color: #fff; }
.video-body { background: #000; min-height: 240px; }
.media-player { width: 100%; height: 100%; max-height: 75vh; background: #000; outline: none; }
.video-status { display: flex; flex-direction: column; align-items: center; gap: 12px; color: #d7d7d7; padding: 32px; text-align: center; }
.video-status p { max-width: 620px; line-height: 1.7; margin: 0; }
.flash-wrap { width: 100%; height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; padding: 18px; box-sizing: border-box; }
.flash-object { width: 100%; height: calc(100% - 42px); min-height: 260px; border: 1px solid #333; background: #000; }
.flash-fallback { color: #bbb; padding: 24px; line-height: 1.7; text-align: center; }
.flash-fallback p { margin: 6px 0; }
.flash-note { color: #999; font-size: 12px; text-align: center; line-height: 1.6; margin: 0; }
.video-meta { margin-right: auto; color: var(--text-tertiary); font-size: 12px; }
.video-dialog .preview-footer { background: #1b1b1b; border-top-color: #333; }
.spin { animation: spin 1s linear infinite; }

/* Audio player */
.audio-dialog { max-width: 980px; height: 78vh; max-height: 680px; min-height: 440px; background: #14161c; border-color: #2b303b; }
.audio-header { background: #1b1e26; color: #fff; border-bottom-color: #2b303b; }
.audio-header h3 { display: flex; align-items: center; gap: 8px; color: #fff; }
.audio-close { color: #aaa; }
.audio-close:hover { color: #fff; background: #2a2f3a; }
.audio-body { flex: 1; min-height: 0; display: flex; overflow: hidden; background: radial-gradient(circle at 25% 20%, #25202c 0, #14161c 46%, #101217 100%); }
.audio-main { flex: 1; min-width: 0; padding: 22px 26px; display: flex; flex-direction: column; align-items: center; overflow: auto; }
.audio-art { width: 148px; height: 148px; flex: 0 0 148px; border-radius: 26px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px; color: #e7c6ff; background: radial-gradient(circle at 35% 25%, #8b5cf6 0, #4c1d95 42%, #241033 100%); box-shadow: 0 20px 50px rgba(124, 58, 237, .28), inset 0 1px 0 rgba(255,255,255,.18); }
.audio-art.playing { box-shadow: 0 20px 60px rgba(124, 58, 237, .5), inset 0 1px 0 rgba(255,255,255,.22); }
.audio-wave { display: flex; align-items: flex-end; gap: 3px; height: 42px; margin-top: 4px; }
.audio-wave span { width: 4px; border-radius: 3px; background: rgba(255,255,255,.6); transform-origin: bottom; }
.audio-art.playing .audio-wave span { animation: audio-wave-pulse .75s ease-in-out infinite alternate; }
.audio-wave span:nth-child(3n) { animation-delay: .15s; }
.audio-wave span:nth-child(4n) { animation-delay: .3s; }
@keyframes audio-wave-pulse { from { transform: scaleY(.35); opacity: .55; } to { transform: scaleY(1); opacity: 1; } }
.audio-title { color: #f7f3ff; font-size: 18px; font-weight: 650; line-height: 1.4; text-align: center; margin: 18px 0 4px; max-width: 100%; overflow-wrap: anywhere; }
.audio-sub { color: #858b9b; font-size: 12px; text-align: center; }
.audio-el { display: none; }
.audio-seek { width: 100%; max-width: 620px; margin-top: 20px; accent-color: #a78bfa; cursor: pointer; }
.audio-times { width: 100%; max-width: 620px; display: flex; justify-content: space-between; color: #858b9b; font-size: 11px; font-variant-numeric: tabular-nums; margin-top: 4px; }
.audio-controls { width: 100%; max-width: 620px; display: flex; align-items: center; justify-content: center; gap: 10px; margin-top: 10px; }
.audio-ctrl { width: 38px; height: 38px; border: 1px solid transparent; border-radius: 50%; background: transparent; color: #c8cbd5; display: inline-flex; align-items: center; justify-content: center; cursor: pointer; transition: .18s; }
.audio-ctrl:hover, .audio-ctrl.active { color: #ddd0ff; background: rgba(167,139,250,.16); border-color: rgba(167,139,250,.28); }
.audio-play-main { width: 56px; height: 56px; border: 0; border-radius: 50%; background: linear-gradient(135deg, #a78bfa, #7c3aed); color: #fff; display: inline-flex; align-items: center; justify-content: center; cursor: pointer; box-shadow: 0 8px 24px rgba(124,58,237,.4); transition: transform .18s, filter .18s; }
.audio-play-main:hover { transform: scale(1.06); filter: brightness(1.1); }
.audio-repeat-label { color: #a78bfa; font-size: 10px; width: 22px; }
.audio-volume { margin-left: auto; display: flex; align-items: center; gap: 2px; }
.audio-volume input { width: 74px; accent-color: #a78bfa; cursor: pointer; }
.audio-status { margin-top: 12px; color: #c8cbd5; text-align: center; font-size: 12px; line-height: 1.6; display: flex; flex-direction: column; align-items: center; gap: 6px; }
.audio-status p { margin: 0; max-width: 500px; }
.audio-playlist { width: 290px; flex: 0 0 290px; border-left: 1px solid #2b303b; background: rgba(17,19,25,.82); display: flex; flex-direction: column; min-height: 0; }
.audio-playlist-head { padding: 16px 16px 10px; display: flex; justify-content: space-between; align-items: center; color: #d9dce5; font-size: 12px; font-weight: 600; }
.audio-playlist-head span:first-child { display: inline-flex; align-items: center; gap: 6px; }
.audio-playlist-head span:last-child { color: #858b9b; font-weight: 400; }
.audio-playlist-body { flex: 1; overflow: auto; padding: 0 8px 10px; }
.audio-track { width: 100%; display: flex; align-items: center; gap: 9px; border: 1px solid transparent; border-radius: 9px; background: transparent; color: #aeb3c0; padding: 9px 8px; text-align: left; cursor: pointer; font-size: 12px; }
.audio-track:hover { background: rgba(255,255,255,.05); color: #fff; }
.audio-track.active { background: rgba(167,139,250,.14); border-color: rgba(167,139,250,.25); color: #e9e3ff; }
.audio-track-index { width: 18px; flex: 0 0 18px; text-align: center; color: #777f91; font-variant-numeric: tabular-nums; }
.audio-track.active .audio-track-index { color: #b9a6ff; }
.audio-track-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.audio-track-size { color: #6f7584; font-size: 10px; white-space: nowrap; }
.audio-footer { background: #1b1e26; border-top-color: #2b303b; align-items: center; }
.audio-footer .btn-sm { background: #2a2f3a; color: #e6e8ef; border-color: #3a4050; }
.audio-footer .btn-sm:hover { background: #353b49; }
.audio-footer-hint { margin-right: auto; color: #7c8292; font-size: 11px; }
@media (max-width: 760px) {
  .audio-dialog { width: 100vw; height: 92vh; max-height: none; border-radius: 0; }
  .audio-body { flex-direction: column; }
  .audio-main { padding: 18px 16px; }
  .audio-art { width: 110px; height: 110px; flex-basis: 110px; border-radius: 20px; }
  .audio-playlist { width: 100%; flex: 0 0 190px; border-left: none; border-top: 1px solid #2b303b; }
  .audio-footer-hint { display: none; }
}

/* Text editor */
.editor-dialog { max-width: 1200px; }
.editor-menubar { display: flex; align-items: center; gap: 2px; padding: 4px 10px; background: #f7f7f9; border-bottom: 1px solid var(--border-base); position: relative; z-index: 30; flex: 0 0 auto; flex-wrap: wrap; overflow: visible; }
.editor-menu { position: relative; flex: 0 0 auto; }
.editor-menu-trigger { border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: 12px; padding: 3px 9px; border-radius: 5px; cursor: pointer; }
.editor-menu-trigger:hover, .editor-menu-trigger.active { color: var(--brand); background: var(--bg-info); border-color: rgba(99,102,241,.18); }
.editor-menu-dropdown { position: absolute; top: calc(100% + 4px); left: 0; min-width: 260px; max-height: min(50vh, 420px); overflow: auto; background: #fff; border: 1px solid var(--border-base); border-radius: 9px; box-shadow: 0 14px 36px rgba(15,23,42,.16); padding: 4px; z-index: 60; }
.editor-menu-entry { display: flex; align-items: center; width: 100%; gap: 4px; border: 0; background: transparent; color: var(--text-secondary); font-size: 12px; padding: 7px 8px; border-radius: 5px; text-align: left; cursor: pointer; white-space: nowrap; }
.editor-menu-entry:hover { background: var(--bg-info); color: var(--text-primary); }
.editor-menu-entry.disabled { opacity: .38; cursor: default; background: transparent; }
.editor-menu-check { width: 14px; flex: 0 0 14px; color: var(--brand); text-align: center; }
.editor-menu-label { flex: 1; }
.editor-menu-shortcut { color: var(--text-tertiary); font-size: 11px; margin-left: 20px; }
.editor-menu-sep { height: 1px; background: var(--border-base); margin: 4px 5px; }
.hash-bar { display: flex; align-items: center; gap: 8px; padding: 7px 12px; background: #f0f7ff; border-bottom: 1px solid var(--border-base); font-size: 12px; overflow-x: auto; flex: 0 0 auto; }
.hash-label { color: var(--text-secondary); white-space: nowrap; }
.hash-value { flex: 1; min-width: 0; color: var(--text-primary); font: 12px Consolas, "Cascadia Code", monospace; overflow-wrap: anywhere; }
.goto-bar { display: flex; align-items: center; gap: 8px; padding: 8px 16px; background: #f8f8f8; border-bottom: 1px solid var(--border-base); font-size: 12px; color: var(--text-secondary); flex: 0 0 auto; }
.goto-bar input { width: 100px; padding: 6px 8px; border: 1px solid var(--border-base); border-radius: 6px; outline: none; }
.find-option { display: inline-flex; align-items: center; gap: 4px; color: var(--text-secondary); font-size: 11px; white-space: nowrap; user-select: none; }
.find-option input { accent-color: var(--brand); margin: 0; }

.dirty-dot { color: var(--warning, #f59e0b); margin-left: 6px; font-size: 10px; }
.editor-tabs { display: flex; gap: 2px; padding: 0 16px; background: #f3f3f3; border-bottom: 1px solid var(--border-base); overflow-x: auto; }
.editor-tab { display: inline-flex; align-items: center; gap: 6px; border: 1px solid transparent; border-bottom: none; background: transparent; padding: 8px 12px; cursor: pointer; font-size: 12px; color: var(--text-secondary); white-space: nowrap; border-radius: 8px 8px 0 0; }
.editor-tab.active { background: #fff; border-color: var(--border-base); color: var(--text-primary); }
.tab-dirty { color: var(--warning, #f59e0b); }
.tab-close { opacity: .55; padding: 0 2px; }
.tab-close:hover { opacity: 1; color: var(--danger); }
.editor-open-select { margin: 5px 8px; border: 1px solid var(--border-base); border-radius: 6px; font-size: 12px; background: #fff; }
.find-bar { display: flex; flex-direction: column; gap: 6px; padding: 7px 14px; background: #f8f8f8; border-bottom: 1px solid var(--border-base); }
.find-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.find-input { flex: 1; min-width: 120px; padding: 6px 10px; border: 1px solid var(--border-base); border-radius: 6px; outline: none; font-size: 12px; }
.find-input-main { min-width: 150px; }
.find-options-row { gap: 10px; }
.find-count { color: var(--text-tertiary); font-size: 12px; white-space: nowrap; }
.line-numbers { width: 52px; flex: 0 0 52px; padding: 20px 8px; text-align: right; background: #f6f6f6; border-right: 1px solid var(--border-base); color: #999; font: 13px/1.7 Consolas, "Cascadia Code", monospace; white-space: pre; overflow: hidden; user-select: none; }
.encoding-select { border: 1px solid var(--border-base); border-radius: 4px; background: #fff; font-size: 12px; padding: 2px 4px; }
.remote-badge { display: inline-block; margin-left: 6px; padding: 1px 6px; border-radius: 999px; background: var(--bg-info); color: var(--brand); font-size: 10px; vertical-align: middle; }
.editor-header-actions { display: flex; align-items: center; gap: 6px; }
.btn-icon-soft { border: 1px solid transparent; background: transparent; color: var(--text-secondary); width: 32px; height: 32px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center; cursor: pointer; }
.btn-icon-soft:hover, .btn-icon-soft.active { background: var(--bg-info); color: var(--brand); border-color: var(--border-base); }
.editor-workspace { flex: 1; min-height: 0; display: flex; }
.editor-main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.editor-body { flex: 1; min-height: 0; background: #fff; overflow: hidden; display: flex; }
.editor-body.wrap-lines { overflow-x: hidden; }
.code-view, .code-textarea { flex: 1; min-width: 0; margin: 0; padding: 20px 24px; font: 13px/1.7 Consolas, "Cascadia Code", monospace; tab-size: 4; white-space: pre; overflow: auto; min-height: 100%; box-sizing: border-box; }
.code-lines { flex: 1; min-width: 0; overflow: auto; padding: 14px 0; background: #fff; font-family: Consolas, "Cascadia Code", monospace; line-height: 1.7; }
.code-line { display: flex; align-items: flex-start; min-height: 1.7em; white-space: pre; }
.code-line:hover { background: #f7f8fb; }
.code-line.folded { background: #f1f3ff; }
.code-line-number { width: 46px; flex: 0 0 46px; padding-right: 9px; text-align: right; color: #a0a4ae; font-size: 11px; line-height: 1.7; user-select: none; }
.code-fold-toggle { width: 18px; height: 18px; flex: 0 0 18px; margin-top: 1px; border: 0; border-radius: 4px; background: transparent; color: #8b93a5; display: inline-flex; align-items: center; justify-content: center; cursor: pointer; padding: 0; }
.code-fold-toggle:hover { color: var(--brand); background: var(--bg-info); }
.code-fold-spacer { width: 18px; flex: 0 0 18px; }
.code-line-text { flex: 1; min-width: 0; padding-right: 22px; font: inherit; white-space: pre; tab-size: 4; }
.code-line-text .hljs { padding: 0; background: transparent; }
.editor-body.wrap-lines .code-line { white-space: normal; }
.editor-body.wrap-lines .code-line-text { white-space: pre-wrap; overflow-wrap: anywhere; }
.editor-sidebar { width: 252px; flex: 0 0 252px; min-height: 0; border-left: 1px solid var(--border-base); background: #fbfbfc; display: flex; flex-direction: column; }
.editor-sidebar-head { display: flex; align-items: center; gap: 2px; padding: 5px 6px; border-bottom: 1px solid var(--border-base); background: #f7f7f9; }
.sidebar-tab { display: inline-flex; align-items: center; gap: 5px; border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: 11px; padding: 4px 7px; border-radius: 5px; cursor: pointer; }
.sidebar-tab:hover, .sidebar-tab.active { color: var(--brand); background: var(--bg-info); border-color: rgba(99,102,241,.18); }
.sidebar-close { margin-left: auto; width: 26px; height: 26px; }
.editor-sidebar-body { flex: 1; min-height: 0; overflow: auto; padding: 5px; }
.sidebar-item { width: 100%; display: flex; align-items: center; gap: 6px; border: 0; border-radius: 5px; background: transparent; color: var(--text-secondary); padding: 6px 8px; text-align: left; font-size: 11px; cursor: pointer; }
.sidebar-item:hover { background: var(--bg-info); color: var(--text-primary); }
.sidebar-item-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sidebar-item-line { color: var(--text-tertiary); font-size: 10px; font-variant-numeric: tabular-nums; }
.sidebar-item-icon { flex: 0 0 auto; color: var(--brand); }
.sidebar-empty { color: var(--text-tertiary); font-size: 11px; line-height: 1.6; padding: 14px 10px; margin: 0; text-align: center; }
.editor-body.wrap-lines .code-view, .editor-body.wrap-lines .code-textarea { white-space: pre-wrap; overflow-wrap: anywhere; }
.code-textarea { width: 100%; height: 100%; border: 0; outline: none; resize: none; background: #fff; color: var(--text-primary); }
.editor-footer { align-items: center; }
.editor-meta { margin-right: auto; color: var(--text-tertiary); font-size: 12px; }
.code-view .hljs { background: transparent; padding: 0; }

/* Archive browser */
.archive-dialog { max-width: 1200px; }
.archive-toolbar { display: flex; align-items: center; gap: 12px; padding: 10px 20px; border-bottom: 1px solid var(--border-base); background: #fafafa; }
.archive-filter { flex: 1; min-width: 120px; padding: 8px 12px; border: 1px solid var(--border-base); border-radius: 8px; outline: none; }
.archive-count, .archive-lock { color: var(--text-tertiary); font-size: 12px; display: inline-flex; align-items: center; gap: 4px; }
.archive-body { flex: 1; min-height: 0; display: flex; background: #fff; }
.archive-list { width: 42%; max-width: 460px; overflow: auto; border-right: 1px solid var(--border-base); background: #fafafa; }
.archive-entry { display: flex; align-items: center; gap: 8px; padding: 9px 14px; cursor: pointer; font-size: 13px; border-bottom: 1px solid rgba(0,0,0,0.04); }
.archive-entry:hover { background: #f0f7ff; }
.archive-entry.selected { background: var(--bg-info); color: var(--brand); }
.archive-entry.dir { font-weight: 600; }
.archive-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.archive-size { color: var(--text-tertiary); font-size: 11px; flex-shrink: 0; }
.entry-lock { color: var(--warning); flex-shrink: 0; }
.archive-preview { flex: 1; overflow: auto; min-width: 0; }
.archive-text { margin: 0; padding: 16px 20px; font: 13px/1.65 Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
.archive-image { max-width: 100%; max-height: 100%; object-fit: contain; display: block; margin: auto; }
.archive-placeholder { height: 100%; display: flex; align-items: center; justify-content: center; color: var(--text-tertiary); font-size: 14px; }
.archive-password-overlay { position: absolute; inset: 0; background: rgba(0,0,0,0.45); display: flex; align-items: center; justify-content: center; z-index: 2; }
.archive-password-box { width: 380px; max-width: 90%; padding: 22px; border-radius: var(--radius-lg); background: var(--bg-card); box-shadow: var(--shadow-xl); }
.archive-password-box h4 { margin: 0 0 10px; display: flex; align-items: center; gap: 8px; }
.archive-password-box p { color: var(--text-secondary); font-size: 13px; line-height: 1.6; margin: 0 0 14px; }
.archive-password-box .archive-prompt-error { color: var(--danger); margin-top: -4px; }
.archive-password-input { width: 100%; padding: 10px 12px; border: 1px solid var(--border-base); border-radius: 8px; box-sizing: border-box; margin-bottom: 14px; }
.archive-password-box .dialog-actions { display: flex; justify-content: flex-end; gap: 10px; width: 100%; }

/* Contact / calendar card */
.card-dialog { max-width: 640px; height: auto; max-height: 88vh; }
.card-body { display: block; background: #fff; overflow: auto; }
.card-form { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; padding: 22px 26px; }
.card-form label { display: flex; flex-direction: column; gap: 6px; font-size: 12px; font-weight: 600; color: var(--text-secondary); }
.card-form label.full { grid-column: 1 / -1; }
.card-form input, .card-form textarea { padding: 9px 11px; border: 1px solid var(--border-base); border-radius: 8px; font-size: 13px; font-family: inherit; box-sizing: border-box; resize: vertical; }
.card-form input:focus, .card-form textarea:focus { outline: none; border-color: var(--brand); }

.pop-enter-active, .pop-leave-active { transition: all 0.25s cubic-bezier(0.34, 1.56, 0.64, 1); }
.pop-enter-from, .pop-leave-to { opacity: 0; transform: translateY(-50%) scale(0.9) translateX(10px); }

.list-move, .list-enter-active { transition: all 0.3s ease; }
.list-enter-from { opacity: 0; transform: translateX(-10px); }
.list-leave-active { transition: opacity 0.25s ease; }
.list-leave-to { opacity: 0; }

@media (max-width: 768px) {
  .hide-mobile { display: none !important; }
  .mobile-meta { display: flex; }
  .toolbar { padding: 10px 16px; gap: 8px; flex-direction: column; align-items: stretch; }
  .breadcrumb-wrapper { width: 100%; overflow-x: auto; }
  
  .files-table { min-width: 0 !important; width: 100% !important; display: block; }
  .files-table thead { display: none !important; }
  .files-table tbody { display: block; width: 100%; }

  .file-row { position: relative; overflow: visible; display: flex; background: var(--bg-card); border-radius: var(--radius-md); margin-bottom: 8px; border: 1px solid var(--border-base); align-items: center; width: 100%; box-sizing: border-box; }
  .file-row td { display: block; border: none; padding: 12px; vertical-align: middle; }
  .col-name { flex: 1; min-width: 0; overflow: hidden; }
  .col-size, .col-time { display: none !important; }
  .file-name { font-weight: 700; font-size: 15px; }
  
  .col-actions { 
    display: flex; align-items: center; justify-content: center; width: 48px; height: 100%; padding: 0;
    border-left: 1px solid var(--border-base); background: #fafafa; flex: 0 0 48px !important;
    position: relative; overflow: hidden;
  }
  .file-row.swipe-open .col-actions,
  .file-row.menu-active .col-actions { overflow: visible !important; }
  .btn-more-trigger { display: inline-flex; border: none; background: transparent; color: var(--text-tertiary); }
  
  /* 移动端专属侧滑层 */
  .row-actions-main { 
    position: absolute; right: 0; top: 0; bottom: 0; width: 160px; 
    background: var(--bg-card); display: flex; gap: 8px; padding: 0 12px; 
    border-left: 1px solid var(--brand); box-shadow: -4px 0 12px rgba(0,0,0,0.05); 
    z-index: 10; align-items: center;
    transform: translateX(calc(100% + 8px));
    transition: transform 0.4s cubic-bezier(0.2, 0.8, 0.2, 1);
  }
  .file-row.swipe-open .row-actions-main { transform: translateX(0); }
  .file-row.swipe-open .btn-more-trigger { opacity: 0; pointer-events: none; }

  .btn-icon { width: 42px; height: 42px; }
  .preview-dialog { height: 95vh; width: 100vw; border-radius: 0; }
}

@media (max-width: 1024px) {
  .hide-tablet { display: none !important; }
}
</style>
