<!-- Files of the CRS in use that were edited on this host: a switch of the version leaves the edits behind (0.5.63).
     items: crsupdate.local_edits(); to: the version switched to ('' when none is ready). -->
<template>
  <div class="alert warn crsedits" role="status">
    <p><Icon name="warn" /> {{ to ? t('crsedits.intro_to', { v: to }) : t('crsedits.intro') }}</p>
    <ul>
      <li v-for="i in items" :key="i.file"><span class="mono breakall">{{ safeText(i.file, 200) }}</span>
        <span class="muted small gapl">{{ t('crsedits.at', { at: fmtTime(i.at) }) }}</span>
        <div v-if="i.gone" class="small">{{ t('crsedits.gone') }}</div>
        <div v-if="i.back_n" class="small">{{ t('crsedits.back', { n: String(i.back_n) }) }}
          <span v-for="(l, k) in i.back" :key="k" class="chip mono">{{ safeText(l, 80) }}</span></div>
        <div v-if="i.lost_n" class="small">{{ t('crsedits.lost', { n: String(i.lost_n) }) }}
          <span v-for="(l, k) in i.lost" :key="k" class="chip mono">{{ safeText(l, 80) }}</span></div></li>
    </ul>
    <p class="small">{{ t('crsedits.advice') }}</p>
  </div>
</template>

<script setup>
import { t } from '../i18n.js'
import { fmtTime, safeText } from '../util.js'
import Icon from './Icon.vue'

defineProps({ items: { type: Array, required: true }, to: { type: String, default: '' } })
</script>

<style scoped>
.crsedits { display: block; }
.crsedits p { margin: 0 0 6px; }
.crsedits ul { margin: 0 0 6px; padding-left: 20px; }
.crsedits li { margin: 4px 0; }
</style>
