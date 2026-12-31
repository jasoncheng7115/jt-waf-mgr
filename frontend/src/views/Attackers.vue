<!-- /attackers: who attacks. Outside sources that ask for the same list of probes are one group; the program counts what
     they do, the local LLM says what they are after. Approvers block chosen addresses for a time. Paths come from the
     attacker and the summary from the model: both are shown as text only. -->
<template>
  <div class="page">
    <div class="pagehead">
      <h1>{{ t('attackers.title') }}</h1>
      <button type="button" class="btn small ghost" :disabled="loading" @click="load"><Icon name="refresh" />{{ t('common.refresh') }}</button>
      <RouterLink v-if="isAdmin" class="btn small ghost" to="/admin/settings"><Icon name="settings" />{{ t('traffic.to_settings') }}</RouterLink>
    </div>
    <p class="muted">{{ t('attackers.intro') }}</p>
    <ErrorBox :error="error" />
    <Loading v-if="loading && !data" />
    <template v-if="data">
      <p v-if="!data.analyst" class="alert info"><Icon name="info" /> {{ t('attackers.analyst_off') }}</p>
      <p v-else-if="data.llm_not_ready_reason" class="alert info"><Icon name="info" /> {{ t('attackers.no_llm') }}</p>
      <p class="alert info attauto"><Icon :name="data.auto ? 'verify' : 'info'" /> {{ data.auto ? t('attackers.auto_on', { n: data.min_probes }) : t('attackers.auto_off') }}</p>
      <div class="seg" role="group" :aria-label="t('overview.range')">
        <button v-for="d in DAYS" :key="d" type="button" :class="{ on: days === d }" :aria-pressed="days === d ? 'true' : 'false'" @click="days = d; load()">
          <Icon :name="d === 1 ? 'timer' : 'calendar'" />{{ d === 1 ? t('range.day') : t('range.days', { n: d }) }}</button>
      </div>
      <div class="tiles">
        <div class="tile stat"><div class="tl"><Icon name="users" />{{ t('attackers.groups') }}</div><div class="tv">{{ fmtNum(data.items.length) }}</div>
          <div class="ts"><span class="tsub">{{ t('attackers.sources_n', { n: fmtNum(total((g) => g.sources)) }) }}</span></div></div>
        <div class="tile stat"><div class="tl"><Icon name="ai" />{{ t('attackers.confirmed') }}</div><div class="tv">{{ fmtNum(data.items.filter((g) => g.block).length) }}</div>
          <div class="ts"><span class="tsub">{{ t('attackers.adaptive_n', { n: fmtNum(data.items.filter((g) => g.adaptive).length) }) }}</span></div></div>
        <div class="tile stat"><div class="tl"><Icon name="lock" />{{ t('attackers.blocked') }}</div><div class="tv">{{ fmtNum(total((g) => g.blocked)) }}</div>
          <div class="ts"><RouterLink class="tsub" to="/blocks">{{ t('nav.blocks') }}</RouterLink></div></div>
      </div>
      <DataTable id="attackers" :columns="cols" :rows="data.items" :row-key="(r) => r.id" :page-size="25" :expanded="open" :default-sort="{ key: 'events', dir: -1 }"
                 :row-class="(r) => (r.state === 'ignored' ? 'att-dim' : null)" :empty="t('attackers.none')">
        <template #cell-last_seen="{ row }"><span class="nowrap">{{ fmtShortTime(row.last_seen) }}</span></template>
        <template #cell-kind="{ row }"><div class="attkind">
          <span class="badge" :class="KIND_BADGE[row.kind] || 'b-logged'">{{ kindText(row) }}</span>
          <span v-if="row.adaptive" class="badge b-warn" :title="t('attackers.adaptive_hint')"><Icon name="ai" />{{ t('attackers.adaptive') }}</span>
          <span v-if="row.state === 'ignored'" class="badge b-logged">{{ t('attackers.state_ignored') }}</span>
        </div></template>
        <template #cell-summary="{ row }"><TruncText v-if="row.summary" :text="row.summary" :max="220" /><span v-else class="muted">—</span>
          <div class="atttraits"><span v-for="x in row.traits" :key="x" class="badge b-logged" :title="t('attackers.trait_hint.' + x)">{{ t('attackers.trait.' + x) }}</span></div></template>
        <template #cell-blocked="{ row }">{{ fmtNum(row.blocked) }} / {{ fmtNum(row.sources) }}</template>
        <template #cell-act="{ row }"><button type="button" class="btn tiny" :aria-expanded="open === row.id ? 'true' : 'false'" @click="toggle(row)">
          <Icon :name="open === row.id ? 'hide' : 'show'" />{{ open === row.id ? t('attackers.close') : t('attackers.details') }}</button></template>
        <template #expand="{ row }">
          <div class="attdetail">
            <p v-if="row.summary">{{ safeText(row.summary, 500) }}
              <span class="muted small">{{ t('attackers.by_model', { model: safeText(row.model, 80), p: Math.round((row.confidence || 0) * 100), at: fmtShortTime(row.judged_at) }) }}</span></p>
            <p class="muted small">{{ t('attackers.facts', { days: row.days || 1, probes: fmtNum(maxOf(row, 'probes')), re: fmtNum(row.respelled || 0) }) }}
              <template v-if="row.gap"> {{ t('attackers.gap', { s: fmtNum(row.gap) }) }}</template></p>
            <p v-if="row.served" class="alert warn small"><Icon name="warning" /> {{ t('attackers.served', { n: fmtNum(row.served) }) }}</p>
            <div class="attcols">
              <div><h3 class="charthead">{{ t('attackers.sites') }}</h3>
                <ul class="plain"><li v-for="s in row.sites" :key="s.host"><span class="mono">{{ safeText(s.host, 80) }}</span> <span class="muted">×{{ fmtNum(s.events) }}</span></li></ul></div>
              <div><h3 class="charthead">{{ t('attackers.examples') }}</h3>
                <ul class="plain"><li v-for="(p, i) in row.examples" :key="i"><TruncText :text="p" :max="100" mono /></li></ul></div>
            </div>
            <DataTable id="attack-members" :columns="memberCols" :rows="row.members" :row-key="(m) => m.ip" :page-size="25" :select="selectMembers">
              <template #cell-sel="{ row: m }"><input type="checkbox" class="attpick" :disabled="m.blocked" :checked="picked.has(m.ip)" :aria-label="t('attackers.pick', { ip: m.ip })"
                       @change="setPicked([m], !picked.has(m.ip))" /></template>
              <template #cell-ip="{ row: m }"><RouterLink class="mono" :to="'/lookup/' + encodeURIComponent(m.ip)">{{ safeText(m.ip, 64) }}</RouterLink> <GeoTag :geo="m.geo" compact /></template>
              <template #cell-user="{ row: m }"><span class="badge" :class="m.user === true ? 'b-warn' : 'b-logged'">{{ userText(m) }}</span></template>
              <template #cell-blocked="{ row: m }"><span v-if="m.blocked" class="badge b-blocked"><Icon name="lock" />{{ t('attackers.is_blocked') }}</span><span v-else class="muted">—</span></template>
              <template #cell-last="{ row: m }"><span class="nowrap">{{ fmtShortTime(m.last) }}</span></template>
            </DataTable>
            <template v-if="canAct">
              <p v-if="pickedUsers(row)" class="alert warn small"><Icon name="warning" /> {{ t('attackers.user_warn', { n: pickedUsers(row) }) }}</p>
              <div class="attact">
                <label for="att-ttl">{{ t('blocks.for') }}</label>
                <SelectBox id="att-ttl" v-model="ttl" :options="ttlOpts" />
                <button type="button" class="btn primary danger attblock" :disabled="busy || !picked.size || !data.blocks_enabled" @click="block(row)">
                  <Spinner v-if="busy" /><Icon v-else name="lock" />{{ t('attackers.block', { n: picked.size }) }}</button>
                <span v-if="!data.blocks_enabled" class="muted small">{{ t('blocks.off') }}</span>
              </div>
              <div class="attact">
                <template v-if="row.state === 'open'">
                  <input v-model.trim="note" class="attnote" maxlength="300" :placeholder="t('attackers.note')" :aria-label="t('attackers.note')">
                  <button type="button" class="btn small ghost" :disabled="busy || !note" @click="setState(row, 'ignored')"><Icon name="hide" />{{ t('attackers.ignore') }}</button>
                </template>
                <template v-else><span class="muted small">{{ t('attackers.ignored_by', { who: safeText(row.state_by, 64), note: safeText(row.note, 300) }) }}</span>
                  <button type="button" class="btn small ghost" :disabled="busy" @click="setState(row, 'open')"><Icon name="show" />{{ t('attackers.reopen') }}</button></template>
              </div>
            </template>
            <ErrorBox :error="actError" />
            <p v-if="result" class="alert info attresult" role="status"><Icon name="verify" /> {{ t('attackers.done', { n: result.blocked.length }) }}
              <template v-for="x in result.refused" :key="x.ip"><br><span class="mono">{{ safeText(x.ip, 64) }}</span> {{ tOr('error.' + x.reason, x.reason) }}</template></p>
          </div>
        </template>
      </DataTable>
      <p class="muted small"><Icon name="lock" /> {{ t('attackers.privacy') }}</p>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { get, post } from '../api.js'
import { t, tOr } from '../i18n.js'
import { hasRole } from '../store.js'
import { fmtNum, fmtShortTime, safeText } from '../util.js'
import ErrorBox from '../components/ErrorBox.vue'
import Loading from '../components/Loading.vue'
import Spinner from '../components/Spinner.vue'
import Icon from '../components/Icon.vue'
import DataTable from '../components/DataTable.vue'
import SelectBox from '../components/SelectBox.vue'
import TruncText from '../components/TruncText.vue'
import GeoTag from '../components/GeoTag.vue'

const DAYS = [1, 7, 30, 90]
const KIND_BADGE = { secrets: 'b-blocked', webshell: 'b-blocked', exploit: 'b-blocked', scanner: 'b-blocked', login: 'b-blocked', user: 'b-ok', crawler: 'b-ok' }
const data = ref(null)
const loading = ref(false)
const error = ref(null)
const actError = ref(null)
const days = ref(7)
const open = ref(null)
const picked = ref(new Set())
const note = ref('')
const busy = ref(false)
const result = ref(null)
const ttl = ref(86400)
const isAdmin = computed(() => hasRole('admin'))
const canAct = computed(() => hasRole('approver'))

function total(f) { return data.value.items.reduce((s, g) => s + (f(g) || 0), 0) }
function maxOf(row, k) { return Math.max(0, ...row.members.map((m) => m[k] || 0)) }
function kindText(row) { return row.kind ? t('attackers.kind.' + row.kind) : t('attackers.kind.unread') }
function userText(m) { return t(m.user === true ? 'attackers.user_yes' : m.user === false ? 'attackers.user_no' : 'attackers.user_unknown') }
function dur(s) { return s % 86400 === 0 ? t('blocks.days', { n: s / 86400 }) : t('blocks.hours', { n: s / 3600 }) }
const ttlOpts = computed(() => [3600, 6 * 3600, 86400, 3 * 86400, 7 * 86400, 30 * 86400].filter((s) => s <= data.value.max_ttl).map((s) => ({ value: s, label: dur(s) })))

// what is ticked when a group opens: the addresses the evidence speaks against (never one somebody uses normally)
function suggested(row) {
  return row.block && row.state === 'open' ? row.members.filter((m) => !m.blocked && m.user === false && !m.served && m.strong >= data.value.min_probes).map((m) => m.ip) : []
}
function toggle(row) {
  open.value = open.value === row.id ? null : row.id
  picked.value = new Set(open.value ? suggested(row) : [])
  note.value = ''
  result.value = null
  actError.value = null
}
function setPicked(rows, on) {
  const s = new Set(picked.value)
  rows.forEach((m) => { if (on) s.add(m.ip); else s.delete(m.ip) })
  picked.value = s
}
const selectMembers = { can: (m) => !m.blocked, has: (m) => picked.value.has(m.ip), set: setPicked }
function pickedUsers(row) { return row.members.filter((m) => picked.value.has(m.ip) && (m.user !== false || m.served)).length }

function put(g) { data.value.items = data.value.items.map((x) => (x.id === g.id ? { ...g, members: g.members.map((m) => ({ ...m, geo: (x.members.find((y) => y.ip === m.ip) || {}).geo })) } : x)) }
async function act(fn) {
  busy.value = true
  actError.value = null
  result.value = null
  try { await fn() } catch (e) { actError.value = e } finally { busy.value = false }
}
const block = (row) => act(async () => {
  const r = await post('/attackers/' + row.id + '/block', { ips: [...picked.value], ttl: ttl.value })
  put(r.group)
  picked.value = new Set()
  result.value = r
})
const setState = (row, state) => act(async () => { put(await post('/attackers/' + row.id, { state, note: note.value })); note.value = ''; picked.value = new Set() })

const num = (k, label) => ({ key: k, label, align: 'num', nowrap: true, value: (r) => r[k] || 0 })
const cols = computed(() => [
  { key: 'kind', label: t('attackers.col.kind'), required: true, value: kindText },
  { key: 'summary', label: t('attackers.col.summary'), class: 'c-fill', sortable: false, text: (r) => r.summary + ' ' + r.traits.map((x) => t('attackers.trait.' + x)).join(' ') },
  num('sources', t('attackers.col.sources')),
  num('events', t('attackers.col.events')),
  { key: 'sites', label: t('attackers.col.sites'), align: 'num', nowrap: true, value: (r) => r.sites.length },
  { key: 'blocked', label: t('attackers.col.blocked'), align: 'num', nowrap: true, value: (r) => r.blocked },
  { key: 'last_seen', label: t('attackers.col.last'), nowrap: true, text: (r) => fmtShortTime(r.last_seen) },
  { key: 'act', label: '', sortable: false, required: true, text: () => '' },
])
const memberCols = computed(() => [
  ...(canAct.value ? [{ key: 'sel', label: '', sortable: false, required: true, nowrap: true, text: () => '' }] : []),
  { key: 'ip', label: t('blocks.ip'), required: true, nowrap: true, text: (m) => m.ip + ' ' + ((m.geo && m.geo.cc) || '') },
  num('events', t('attackers.col.events')),
  num('probes', t('attackers.col.probes')),
  num('days', t('attackers.col.days')),
  { key: 'user', label: t('attackers.col.user'), hint: t('attackers.user_hint'), nowrap: true, value: userText },
  { key: 'blocked', label: t('attackers.col.blocked'), nowrap: true, value: (m) => (m.blocked ? 1 : 0), text: (m) => (m.blocked ? t('attackers.is_blocked') : '') },
  { key: 'last', label: t('attackers.col.last'), nowrap: true, text: (m) => fmtShortTime(m.last) },
])

async function load() {
  loading.value = true
  error.value = null
  try { data.value = await get('/attackers', { days: days.value }) } catch (e) { error.value = e } finally { loading.value = false }
}
onMounted(load)
</script>

<style scoped>
.attauto { margin: 0 0 12px; }
.attkind { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; }
.atttraits { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.attdetail { padding: 6px 4px 10px; min-width: 0; }
.attcols { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(280px, 100%), 1fr)); gap: 8px 24px; margin: 8px 0 12px; }
.attcols > div { min-width: 0; }
.plain { list-style: none; margin: 0; padding: 0; }
.attact { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; margin: 10px 0 0; }
.attnote { flex: 1 1 260px; max-width: 480px; }
:deep(.att-dim) { opacity: .6; }
</style>
