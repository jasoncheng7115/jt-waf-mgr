<!-- Quick time ranges, a row of buttons like Graylog's "last 5 minutes ... 30 days" (user, 2026-12-11): one click
     applies the range at once, and the range stays relative (a refresh moves it along with the clock).
     v-model is the range key ("" = no time condition). -->
<template>
  <div class="quickrange" role="group" :aria-label="t('range.label')">
    <span class="qr-label"><Icon name="timer" />{{ t('range.label') }}</span>
    <button v-for="r in RANGES" :key="r.key" type="button" class="qr-btn" :class="{ on: modelValue === r.key }"
            :aria-pressed="modelValue === r.key ? 'true' : 'false'" :title="t('range.title', { range: text(r) })"
            @click="$emit('update:modelValue', r.key)">{{ text(r) }}</button>
    <button v-if="allowAll" type="button" class="qr-btn" :class="{ on: allOn }" :aria-pressed="allOn ? 'true' : 'false'"
            @click="$emit('update:modelValue', '')">{{ t('range.all') }}</button>
  </div>
</template>

<script setup>
import { t } from '../i18n.js'
import Icon from './Icon.vue'
import { RANGES } from '../timeRange.js'

defineProps({ modelValue: { type: String, default: '' }, allowAll: { type: Boolean, default: true }, allOn: { type: Boolean, default: false } })
defineEmits(['update:modelValue'])

function text(r) {
  if (r.unit === 'm') return t('range.min', { n: r.n })
  if (r.unit === 'h') return r.n === 1 ? t('range.hour') : t('range.hours', { n: r.n })
  return r.n === 1 ? t('range.day') : t('range.days', { n: r.n })
}
</script>
