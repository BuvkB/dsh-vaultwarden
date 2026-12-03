/**
 * Browser half of dsh-vaultwarden.
 *
 * One surface: the entry browser (设置 → 密码库), registered into the host's
 * `settings.section` slot. It reads the vault through the `/api` connection
 * RPC channel — `connection.rpc.call('/api', 'vw/<method>', { args })` — which
 * carries the operator's authenticated session; the plugin serves no HTTP
 * route of its own.
 *
 * The configuration form is not drawn here: the host derives it from the
 * plugin's `Config` schema (serverUrl / email / master password / API key /
 * sync options / accessMode), so this half only builds the vault browser.
 *
 * The bundle is a hand-written CJS module in the client module-loader format:
 * `require('react')` comes from the platform seed table, everything else is
 * plain DOM, so no bundler or build step is involved. Styling uses only
 * `--dsw-alias-*` theme tokens (with literal fallbacks), so light and dark
 * both follow the host; text is never dimmed with opacity, and the `state-*`
 * tokens are used for dots and borders rather than body text.
 */
window.__ModuleLoader__.load({
  id: 'dsh-vaultwarden',
  factory: (require) => {
    const module = { exports: {} }
    const exports = module.exports
    const react = require('react')
    const h = react.createElement
    const { useCallback, useEffect, useLayoutEffect, useRef, useState } = react

    /**
     * Cache that outlives the component.
     *
     * The host unmounts the panel whenever the settings dialog closes, so
     * reopening it used to re-run the whole chain — config, session, list and a
     * status probe that costs a network round trip. Holding the last successful
     * result here lets a reopen paint immediately and refresh in the background.
     * It lives at module scope because component state dies with the unmount.
     */
    const openCache = {
      /** @type {{key: string, list: object, report: object, at: number} | null} */
      vault: null,
      /** @type {{config: object, at: number} | null} */
      config: null,
      /**
       * The sidebar's own read: one call gives every section's count, so the
       * navigation is drawn from the host's numbers rather than from guesses
       * about the vault.
       * @type {{key: string, overview: object, at: number} | null}
       */
      overview: null,
      /**
       * What each section's list looked like when it was last read, keyed by
       * account and section. Stepping back into a section the reader just left
       * must not go back to the host for the same rows — that is the whole
       * point of the menu (see openSection).
       * @type {Map<string, {list: object, offset: number, at: number}>}
       */
      sections: new Map(),
    }
    /** Identity a cached vault belongs to; anything else must not reuse it. */
    const cacheKey = (config) => `${config?.serverUrl ?? ''}\u0000${config?.email ?? ''}`

    /**
     * Did a call fail because the host simply does not have that remote
     * method? That is the one failure a fallback can act on: every other
     * failure means the host answered and rejected the request, so the panel
     * must show that instead of pretending the call never happened.
     */
    const missingMethod = (failure) => {
      const code = String(failure?.code ?? '')
      const message = String(failure?.message ?? '')
      // The gateway's own words for "this host has no such method" (a host
      // older than this bundle). It names them `gateway/*-unavailable` and
      // never says "unknown", so prose alone would miss all three.
      if (/^gateway\/(invocation|method|definition)-unavailable$/.test(code)) return true
      // Anything else that reports it in prose — but ONLY when the failure
      // carries no code of its own: a classified business failure (an HTTP
      // 404 from the server, say) must not be mistaken for a host that
      // predates this method.
      if (code) return false
      return /unknown|unregistered|not found|no such|method.*missing|missing.*method|not defined|is not a function/i.test(message)
    }

    /** Test hook: drop everything remembered across mounts. */
    /**
     * Forget the account a cached config belongs to.
     *
     * Called wherever the panel deliberately drops a session — sign-out, a
     * credential change, the manual reset. The config cache exists so a
     * section switch does not re-ask the host what it already knows, and that
     * shortcut is only sound while the account behind it is still the one
     * signed in.
     */
    const forgetConfig = () => {
      openCache.config = null
    }
    const resetOpenCache = () => {
      openCache.vault = null
      openCache.config = null
      openCache.overview = null
      openCache.sections.clear()
      forgetSnapshot()
    }
    /** How long a reopen may paint from cache before refreshing anyway. */
    const REOPEN_CACHE_MS = 5 * 60_000
    /** First page size: small enough to paint a large vault quickly. */
    const PAGE_SIZE = 50
    /** The full-read fallback, matching the old single read's ceiling. */
    const FULL_LIMIT = 200
    /** Distance from the bottom that triggers loading the next page. */
    const SCROLL_TRIGGER_PX = 240
    // @vw-mark: constants the browser test reads, so it can never drift from
    // the bundle by hard-coding a sentinel of its own.
    /**
     * The sidebar's places, one per host `section` kind.
     *
     * A section is a place in the vault, not a refinement of a list: the host
     * narrows the pool before it scores and pages, so the count on a row and the
     * rows behind it are the same number by construction. That is why they
     * travel to the read (section / sectionValue) rather than filtering a served
     * window here — a folder narrowed on this side would make the badge and the
     * pager describe a list nobody is looking at.
     */
    const SECTION_ALL = 'all'
    const SECTION_TOTP = 'totp'
    const SECTION_TYPE = 'type'
    const SECTION_FOLDER = 'folder'
    const SECTION_UNFILED = 'unfiled'
    const SECTION_FAVORITES = 'favorites'
    const SECTION_ARCHIVE = 'archive'
    const SECTION_TRASH = 'trash'
    /** Where the panel opens, and where a place it cannot name falls back to. */
    const DEFAULT_SECTION = { kind: SECTION_ALL, value: '' }
    /**
     * The panel's two pages.
     *
     * The vault reads left-to-right (places, rows, the entry); the trail reads
     * time-first about ONE entry, so it cannot be a section of the same column
     * — it replaces the entry column instead. Which page is open is UI state
     * and nothing else: the reads behind both are the same list read, and the
     * trail page is a placeholder for now.
     */
    const TAB_PASSWORDS = 'passwords'
    const TAB_TRAIL = 'trail'
    /** The strip's order — also its keyboard order (Home/End/Arrow walk this). */
    const PANEL_TABS = [TAB_PASSWORDS, TAB_TRAIL]
    /** A section's identity: the cache key, and the row's own attribute. */
    const sectionKeyOf = (section) => {
      const kind = section?.kind ?? SECTION_ALL
      if (kind === SECTION_TYPE || kind === SECTION_FOLDER) return `${kind}:${section?.value ?? ''}`
      return kind
    }
    /** Field-wise comparison, so a fresh object never causes a re-render. */
    const sameSection = (left, right) => sectionKeyOf(left) === sectionKeyOf(right)
    /** What the host has to be told for a section: its kind, and its id. */
    const sectionFields = (section) => ({ section: section?.kind ?? SECTION_ALL, sectionValue: String(section?.value ?? '') })
    /** The server's "no icon" answer is a 19px globe: anything smaller is none. */
    const ICON_MIN_PX = 24
    /** How long a place the reader left keeps painting before it re-reads. */
    const SECTION_CACHE_MS = 5 * 60_000
    /** `lastSessionEvent.kind` → dictionary key (see lib/vault.js #noteSessionEvent). */
    const SESSION_EVENT_KEYS = {
      relogin: 'sessionEventRelogin',
      login_failed: 'sessionEventReloginFailed',
      refresh_rejected: 'sessionEventRejected',
      two_factor_required: 'sessionEventTwoFactor',
    }
    /** The host's entry `type` → dictionary key, for the detail badge. */
    const TYPE_LABEL_KEYS = {
      login: 'typeLogin',
      secureNote: 'typeSecureNote',
      card: 'typeCard',
      identity: 'typeIdentity',
      sshKey: 'typeSshKey',
    }
    /**
     * Which identity fields are folded into which labelled row. Whatever the
     * server sent but this list does not name is still shown, under its own key
     * name — an identity card must not lose a field just because the panel had
     * no translation for it.
     */
    const IDENTITY_LABELS = [
      ['identityName', ['firstName', 'middleName', 'lastName']],
      ['identityEmail', ['email']],
      ['identityPhone', ['phone']],
      ['identityAddress', ['address1', 'address2', 'address3', 'city', 'state', 'postalCode', 'country']],
    ]
    // The same set, built once. It was rebuilt inside the detail pane on every
    // render — an eight-element array flattened into a Set, for a question
    // ("is this field already labelled?") whose answer never changes.
    const IDENTITY_FIELD_NAMES = new Set(IDENTITY_LABELS.flatMap(([, fieldNames]) => fieldNames))
    // Identity fields that are credential-grade even though the label table
    // above does not fold them into a pretty row. They take the same hidden
    // row treatment as a card number or a private key.
    const IDENTITY_SECRET_FIELDS = new Set([
      'ssn',
      'passportNumber',
      'licenseNumber',
      'bankAccountNumber',
      'routingNumber',
      'nationalId',
    ])
    // Which sentence a "this class of secret exists but has not been fetched"
    // placeholder row uses. Hoisted for the same reason: it is a constant that
    // was being allocated on every render of the detail pane.
    const HINT_KEYS = { card: 'hasCardHint', identity: 'hasIdentityHint', sshKey: 'hasSshKeyHint', secureNote: 'hasSecureNoteHint' }
    /**
     * What the host has to be told besides the section: whether archived rows
     * come along, and whether this read means to see soft-deleted ones.
     *
     * Archived entries are retired credentials and they already have a place of
     * their own: they belong to the 归档 row, whose count is exactly them, so
     * folding them into every other list would put a badge out of step with the
     * rows under it. The trash is the one place whose pool *is* the deleted
     * half, so that read has to say it meant to read them.
     */
    const listFieldsFor = (section) => {
      const fields = sectionFields(section)
      return {
        section: fields.section,
        sectionValue: fields.sectionValue,
        includeArchived: false,
        includeTrashed: fields.section === SECTION_TRASH,
      }
    }
    // @vw-mark-end
    /**
     * Where the next page starts, according to the host. A page reports the
     * window it actually served (`offset` plus the rows it returned), which is
     * not always the window that was asked for: an overlapping page would
     * otherwise make the overlap permanent and skip rows behind it. Hosts that
     * predate paging omit both fields, so the fallback stands for them.
     */
    /**
 * Set once a host has refused a page read (`gateway/arguments-invalid`): a host
 * that predates paging rejects the extra `offset` field outright, and it will
 * do so for every read, so later opens go straight for the whole vault instead
 * of paying for a page that cannot be served. Session-scoped: a host restart
 * brings a new bundle.
 */
let pagingRefused = false
const PAGING_REFUSAL_TTL_MS = 10 * 60_000
/** When the refusal was recorded; a stale one is retried rather than kept. */
let pagingRefusedAt = 0
const markPagingRefused = () => {
  pagingRefused = true
  pagingRefusedAt = Date.now()
}
/**
 * Has a page read been refused recently?
 *
 * This used to be permanent for the life of the page, which turned one refusal
 * into a whole session's worth of limit=FULL_LIMIT reads: a host that cannot
 * page serves a full answer on every open — more bytes, more rows to render and
 * a heavier first paint — because of a single failure earlier on. A refusal is
 * a fact about the host, so it is remembered, but only for long enough to spare
 * the reader a doomed read on the next few opens.
 */
const pagingIsRefused = () => pagingRefused && Date.now() - pagingRefusedAt < PAGING_REFUSAL_TTL_MS

const nextOffsetOf = (payload, fallback) => {
      const start = Number(payload?.offset)
      const count = Array.isArray(payload?.items) ? payload.items.length : 0
      return Number.isFinite(start) ? start + count : fallback
    }
    /** Where the last successful read survives a page reload. */
    const SNAPSHOT_KEY = 'dsh-vaultwarden:snapshot'
    /**
     * Where the last applied access tier survives, per account. A boot that
     * takes seconds (or never answers) used to leave the panel at its initial
     * 'readonly' for the whole wait, so the create button flickered out of
     * existence on slow opens. The previous open's confirmed answer paints
     * immediately; the real boot still confirms or corrects it below.
     */
    const ACCESS_MODE_KEY = 'dsh-vaultwarden:accessMode'
    const readStoredAccessMode = (expectedKey) => {
      try {
        const stored = JSON.parse(globalThis.localStorage?.getItem(ACCESS_MODE_KEY) ?? 'null')
        // The stored tier belongs to the account it was confirmed for (the
        // writer records the account key); another account's first paint must
        // not inherit it.
        if (!expectedKey || stored?.key !== expectedKey) return 'readonly'
        return stored?.accessMode === 'ask' || stored?.accessMode === 'auto' ? stored.accessMode : 'readonly'
      } catch {
        return 'readonly'
      }
    }

    /**
     * A reload costs the module scope (the bundle is re-evaluated), and that is
     * the common case here: the settings dialog shells out to a host that
     * remounts the app when it closes. So the last read is also kept in
     * localStorage, and the next open paints it before any round trip.
     *
     * What is stored is what the host's `summary()` already returns for the
     * list — name, type, username, URIs, folder, favourite/totp/notes flags —
     * and never a password or a TOTP secret, so the snapshot exposes nothing
     * the panel does not already show. It is dropped the moment the host says
     * the session is gone.
     *
     * A record that has aged out is ERASED, not merely ignored: localStorage
     * outlives the tab, the browser and the reboot, so an expired snapshot
     * left in place is a list of the reader's account names and usernames
     * sitting on disk indefinitely — readable from the profile of a stolen
     * laptop without any password. It names its account (`key`), and a caller
     * that knows a different one erases it instead of painting it.
     */
    const readSnapshot = () => {
      try {
        const raw = globalThis.localStorage?.getItem(SNAPSHOT_KEY)
        if (!raw) return null
        const parsed = JSON.parse(raw)
        // `report` may legitimately be null: the list often lands before the
        // status probe. Rejecting that snapshot deleted the first-paint cache
        // on the most common cold-start timing. The list is what the snapshot
        // exists to paint; a missing report only means the sync chip fills in
        // a moment later.
        if (!parsed?.list || !Object.prototype.hasOwnProperty.call(parsed, 'report')) {
          forgetSnapshot()
          return null
        }
        if (!Number.isFinite(parsed.at) || Date.now() - parsed.at > REOPEN_CACHE_MS) {
          forgetSnapshot()
          return null
        }
        // The sidebar's counts travel with it: a reload that painted the rows
        // but not the menu would make the reader wait a round trip to see the
        // places those rows came from.
        return parsed
      } catch {
        return null // no storage (private mode): the module cache still works
      }
    }

    // The last payload handed to storage, so a refresh that changed nothing
    // (a poll tick answering the same list) skips the serialize-and-write.
    let lastSnapshotPayload = null
    const writeSnapshot = (snapshot) => {
      try {
        const stable = JSON.stringify({ key: snapshot.key, overview: snapshot.overview, list: snapshot.list, report: snapshot.report })
        if (stable === lastSnapshotPayload) {
          // Payload unchanged — skip the serialize-and-write, but still move
          // the stored timestamp: readSnapshot expires the record by age, and
          // a long-idle panel would otherwise come back to a wiped cache and
          // lose the first-paint optimization entirely.
          const stored = JSON.parse(globalThis.localStorage?.getItem(SNAPSHOT_KEY) ?? 'null')
          if (stored && stored.at !== snapshot.at) {
            globalThis.localStorage?.setItem(SNAPSHOT_KEY, JSON.stringify({ ...stored, at: snapshot.at }))
          }
          return
        }
        lastSnapshotPayload = stable
        globalThis.localStorage?.setItem(SNAPSHOT_KEY, JSON.stringify(snapshot))
      } catch {
        // Storage blocked or full: painting simply falls back to the network.
      }
    }

    /** Drop the cached read: a signed-out panel must show nothing. */
    const forgetSnapshot = () => {
      lastSnapshotPayload = null
      openCache.vault = null
      // The per-section and overview caches describe the same dropped read;
      // left behind they repainted the old account's rows and counts on the
      // next open straight from memory, after the snapshot itself was gone.
      openCache.overview = null
      openCache.sections.clear()
      try {
        globalThis.localStorage?.removeItem(SNAPSHOT_KEY)
        // The remembered tier belongs to the dropped read too: a signed-out
        // panel must not offer writes on its next open because its last
        // session could.
        globalThis.localStorage?.removeItem(ACCESS_MODE_KEY)
      } catch {
        // Nothing to remove, or storage is unreachable: either way it is gone.
      }
    }

    /**
     * Which read to paint right now, newest first: the module cache (same
     * page) then localStorage (after a reload). The caller compares the
     * snapshot's key with the live config, because only the host knows which
     * account is signed in — a snapshot from a different account is dropped
     * rather than shown.
     */
    const freshSnapshot = () => {
      if (openCache.vault && Date.now() - openCache.vault.at < REOPEN_CACHE_MS) return openCache.vault
      return readSnapshot()
    }

    /**
     * The sidebar's own read, remembered across mounts.
     *
     * The panel is unmounted whenever the settings dialog closes, so without
     * this every reopen would spend a round trip on numbers that describe a
     * vault the reader may not have touched. Same age rule as the rows: past it
     * the answer is only good enough to paint while the fresh one is read.
     */
    const freshOverview = (identity) => {
      if (!openCache.overview || openCache.overview.key !== identity) return null
      if (Date.now() - openCache.overview.at > REOPEN_CACHE_MS) return null
      return openCache.overview.overview
    }

    /**
     * Which icon the server has for a host, once asked.
     *
     * `null` means "not asked yet", 'ok' keeps the URL in the row for good, and
     * 'none' keeps the letter tile — so a host without a favicon is asked about
     * exactly once per page load, not once per render.
     */
    const iconCache = new Map()
    /**
     * Bumped whenever a probe answers. It is what re-renders the rows: the map
     * lives at module scope, where React cannot see it change, so the version
     * is read on every render and the answer arrives as a re-render instead.
     */
    let iconVersion = 0
    /** A queued icon notification, so a burst of answers costs one re-render (see bumpIcons). */
    let iconFlush = null
    /**
     * Announce that a probe answered.
     *
     * The version alone is not enough: React cannot see a module-scope
     * variable change, so a row that asked about a host would keep the letter
     * tile it was rendered with until something unrelated re-rendered it —
     * the icon only appeared when the reader happened to type. The
     * subscribers are the panels currently mounted; notifying them is what
     * turns the probe's answer into a re-render.
     */
    const bumpIcons = () => {
      iconVersion += 1
      // Batched into one microtask on purpose. A first page carries up to 50
      // rows and roughly as many hosts, and every answer used to re-render the
      // whole panel on the spot: 50 favicons arriving together meant 50 full
      // list re-renders while the reader was already reading it. The answers
      // land in the same tick anyway, so one re-render shows all of them.
      if (iconFlush !== null) return
      iconFlush = Promise.resolve().then(() => {
        iconFlush = null
        iconSubscribers.forEach((notify) => notify())
      })
    }
    /**
     * Wipe what the probes learned. A bump is part of it: the rows that asked
     * earlier are only holding the answer they were rendered with, so they have
     * to be rendered again for the new map to mean anything.
     */
    const resetIconCache = () => {
      iconCache.clear()
      probedIconHosts.clear()
      pendingIconHosts.clear()
      // Straight through, not batched: the caller has already changed what the
      // rows should draw and expects the next render to show it.
      iconVersion += 1
      iconFlush = null
      iconSubscribers.forEach((notify) => notify())
    }
    /** Panels currently rendered, to wake them when the hooks above change. */
    const iconSubscribers = new Set()
    /** Test hook: preset what the probe would have found. */
    const setIcons = (entries) => {
      resetIconCache()
      for (const [host, state] of Object.entries(entries ?? {})) iconCache.set(host, state === 'ok' ? 'ok' : 'none')
    }

    const NS = 'bitwarden'
    const SECTION_ID = 'vaultwarden'
    const SECTION_ORDER = 30

    /** Shown if the host cannot report the manifest's repository field. */
    const REPO_FALLBACK = 'https://github.com/BuvkB/dsh-vaultwarden'
    /**
     * The build this bundle was packed from, and the repo it lives in.
     *
     * Two sources, on purpose. A browser bundle cannot read package.json, and
     * asking the host means changing the NODE half — which only takes effect
     * after a restart. So the heading must survive both states: an older host
     * that never reports `plugin` on `boot` still shows a correct version
     * here, and a current host overrides it with the manifest's own value.
     *
     * `scripts/build.sh` stamps both constants from package.json on every
     * build, so this fallback is never hand-maintained and cannot drift.
     */
    const BUILD_VERSION = '0.18.1'
    const BUILD_REPOSITORY = 'https://github.com/BuvkB/dsh-vaultwarden'
    /**
     * Turn a package.json repository url into something a browser can open.
     *
     * The manifest holds npm's shorthand (`git+https://github.com/owner/repo.git`),
     * which a browser treats as an unknown scheme. Strip the `git+` prefix, the
     * trailing `.git`, and anything after a `#` fragment, and leave a plain
     * https URL behind.
     */
    const normalizeRepoUrl = (url) => {
      const text = String(url ?? '').trim()
      if (!text) return REPO_FALLBACK
      const cleaned = text.replace(/^git\+/, '').replace(/#.*$/, '').replace(/\.git$/, '')
      return /^https?:\/\//.test(cleaned) ? cleaned : REPO_FALLBACK
    }

    // ── dictionaries (zh first; en mirrors the same keys) ─────────────────────
    const DICT_ZH = {
      panelTitle: '密码库',
      // The heading is now three parts: a 密码库 badge (its own key, shared with
      // the settings nav), the package name, then the version and repo link in
      // small type.
      packageLabel: 'dsh-vaultwarden',
      versionLabel: 'v{version}',
      repoLabel: 'GitHub',
      repoTitle: '在 GitHub 上查看源码',
      panelNav: '密码库',
      search: '搜索条目',
      // Short on purpose: the long version was truncated mid-word on a phone.
      searchPlaceholder: '搜索名称、用户名或网址',
      // The keyboard shortcuts moved out of the placeholder into the tooltip.
      searchHint: '按 / 或 ⌘K 聚焦搜索框，Esc 清空或退出，↑↓ 移动选中',
      refresh: '同步并刷新',
      listEmpty: '没有匹配的条目',
      listHint: '换个关键词，或确认条目存在于该账户',
      loadFailed: '读取失败',
      retry: '重试',
      username: '用户名',
      password: '密码',
      totp: '动态码',
      totpRingTip: '动态码剩余 {seconds} 秒',
      // v0.6.0: the sidebar's places, and the code list
      navSections: '密码库分区',
      sectionAll: '全部条目',
      sectionFavorites: '收藏',
      sectionTotp: '验证码',
      sectionTypes: '类型',
      sectionFolders: '文件夹',
      sectionUnfiled: '未归类',
      sectionArchive: '归档',
      sectionTrash: '回收站',
      totpCopyTip: '复制动态码',
      // The code list is a read surface too, so a gated entry must say why it
      // shows a dash instead of a code rather than looking broken.
      totpGated: '需重新验证',
      totpGatedTip: '该条目开启了重新验证：到「全部条目」里打开它并输入主密码后才能读取动态码。',
      notes: '备注',
      customFields: '自定义字段',
      // A field whose value is empty has no label to print; its name is the
      // only content it carries, so the pane shows it as the secret under
      // this neutral title instead of printing it as a caption.
      customFieldContent: '字段内容',
      folder: '目录',
      uris: '网址',
      copy: '复制',
      copied: '已复制',
      copyFailed: '复制失败',
      // The row island's two controls. They copy a value the panel does not
      // show, so the tooltip has to name which one, not just say 复制.
      copyUsername: '复制用户名',
      copyPassword: '复制密码',
      show: '显示',
      hide: '隐藏',
      repromptLocked: '该条目在 Bitwarden 中开启了「重新验证」',
      repromptHint: '读取明文需要本人在此输入主密码；验证一次后短时间内不必重复输入。',
      confirmRead: '输入主密码解锁',
      repromptPasswordPlaceholder: '主密码',
      repromptGrantedBadge: '已解锁 {n} 分钟',
      repromptWrong: '主密码不对',
      revealThisField: '读取这一项',
      hasCardHint: '含银行卡',
      hasIdentityHint: '含身份信息',
      hasSshKeyHint: '含 SSH 私钥',
      hasSecureNoteHint: '含安全笔记',
      favorite: '收藏',
      syncWebsocket: '实时同步',
      untitled: '（未命名）',
      noMeta: '无用户名/网址',
      backToList: '返回列表',
      loadMore: '还有 {n} 条，点击继续显示',
      moreBlocked: '本机只同步到 {shown}/{total} 条，其余 {n} 条请在 Bitwarden 网页端查看',
      loadingMore: '正在加载…',
      hasTotp: '该条目包含两步验证码',
      listPasskeyBadge: '通行密钥',
      listCustomFieldsBadge: '自定义',
      listCustomFieldsTip: '包含 {n} 个自定义字段',
      archived: '已归档',
      archivedTip: '该条目已归档；搜索时默认不返回，可用 includeArchived 查看',
      syncNow: '同步中…',
      syncedItems: '同步 {n} 条',
      syncTipClick: '同步状态；用右侧「同步并刷新」立即同步',
      syncTipMode: '同步方式：{mode}',
      syncTipConnected: 'WebSocket 已连接：{state}',
      syncTipInterval: '轮询间隔：{seconds} 秒',
      syncTipLastSync: '上次同步：{time}',
      syncTipLastSignal: '上次收到变更信号：{time}',
      syncTipError: '上次错误：{error}',
      syncTipSession: '登录已保存：闲置 {days} 天内免密登录',
      syncTipYes: '是',
      syncTipNo: '否',
      syncPolling: '轮询同步',
      syncOff: '未同步',
      syncLoading: '正在读取…',
      refreshing: '正在刷新…',
      // setup form
      setupTitle: '连接 Vaultwarden',
      setupHint: '填写服务器、邮箱与主密码，保存后立即同步。',
      setupMethod: '登录方式',
      setupMethodPassword: '主密码（两步验证账号需动态码）',
      setupMethodApiKey: 'API 密钥（可绕过两步验证）',
      setupMethodPasswordHint: '邮箱 + 主密码登录；启用两步验证时需动态码。',
      setupApiKeyHint: '免动态码；密钥在 Vaultwarden「设置 → 安全 → 密钥」获取。',
      setupApiKeyId: 'API 密钥 client_id',
      setupApiKeySecret: 'API 密钥 client_secret',
      setupApiKeySecretPlaceholder: '粘贴 client_secret',
      setupApiKeyKeep: '留空表示不修改',
      setupApiKeySecretHint: '权限等同账号、绕过两步验证；只存本机，不回显。',
      setupMasterHint: '仅存本机，用于解密保险库。',
      setupServer: '服务器地址',
      setupServerPlaceholder: 'https://vault.example.com 或 http://192.168.1.10',
      setupEmail: '登录邮箱',
      setupMaster: '主密码',
      setupMasterPlaceholder: '已保存则留空',
      setupSave: '保存并连接',
      setupSaveShort: '保存',
      setupSaving: '正在连接…',
      setupSaved: '已保存，正在同步…',
      setupFailed: '保存失败',
      setupConfigFailed: '未能读取已保存的配置，请手动填写',
      twoFactorTitle: '需要两步验证码',
      twoFactorHint: '该账户启用了两步验证。请打开你的验证器（或邮箱/恢复码），填入验证码继续登录。',
      twoFactorCode: '验证码',
      twoFactorPlaceholder: '6 位动态码或恢复码',
      twoFactorSubmit: '提交验证码',
      twoFactorSubmitting: '正在验证…',
      signInTitle: '登录 Vaultwarden',
      signInHint: '先用账号与主密码验证身份；该账户若启用两步验证，验证通过后再输入动态码。',
      signInSubmit: '验证并登录',
      signInConnecting: '正在验证…',
      twoFactorRestart: '返回设置，重新填写',
      backToSetup: '返回设置，重新填写',
      openSetup: '设置',
      setupCancel: '返回',
      twoFactorRemember: '记住此设备',
      twoFactorRememberYes: '是（本机信任一段时间）',
      twoFactorRememberOnce: '否，每次都验证',
      restartHint: '验证码过期或账号填错时，点此清除会话重新登录。',
      twoFactorProviders: '可用方式：{n}',
      timeJustNow: '刚刚',
      timeMinutes: '{n} 分钟前',
      timeHours: '{n} 小时前',
      timeDays: '{n} 天前',
      // The list subtitle closes with when the entry last moved. Its tooltip
      // carries the exact stamp: the relative form is what the eye scans, but
      // the timestamp is what a person actually wants when two entries share
      // a name.
      listMetaTimeTip: '最后更新：{time}',
      // v0.5.0: trash
      trashTip: '显示回收站条目（软删除，可恢复）',
      trashBadge: '回收站',
      trashEmpty: '回收站是空的',
      // Still used by the move step and a row with no folder.
      folderUnfiled: '未归类',
      // v0.5.0: entry types
      typeLogin: '登录',
      typeSecureNote: '安全笔记',
      typeCard: '银行卡',
      typeIdentity: '身份信息',
      typeSshKey: 'SSH 密钥',
      secureNoteBody: '笔记内容',
      cardNumber: '卡号',
      cardholderName: '持卡人',
      cardBrand: '品牌',
      cardExpiry: '有效期',
      cardCode: '安全码',
      identityName: '姓名',
      identityEmail: '邮箱',
      identityPhone: '电话',
      identityAddress: '地址',
      sshPublicKey: '公钥',
      sshFingerprint: '指纹',
      sshPrivateKey: '私钥',
      // v0.5.0: extra projections
      hasFido2: '含通行密钥',
      hasFido2Tip: '该条目包含通行密钥（Passkey）；写回时会原样保留',
      passkeys: '通行密钥（{n}）',
      passkeyLoading: '加载中…',
      passkeyNone: '该条目没有可用的通行密钥',
      passkeyExport: '导出',
      passkeyExportHint: '导出文件含通行密钥私钥（0600 权限），用于受控的浏览器自动化；含 cdp 块（resident 凭据另有 playwright 块）。用后请删除。模型工具的导出受 accessMode 控制（ask 需对话确认、auto 直接执行）。',
      passkeyExported: '已导出：{path}',
      passkeyDiscoverable: '可发现',
      passkeyDeviceBound: '仅本设备',
      passkeyCreated: '创建于 {time}',
      permissionTitle: '插件权限',
      permissionDesc: '模型可直接写库、调用通行密钥，不再逐次确认。',
      permissionDescAsk: '写库与通行密钥调用前逐次确认；读取不受影响。',
      permissionDescReadonly: '模型只能读取，不能写入或调用通行密钥。',
      permissionHostHintAuto: '请将 DSH 对话权限调整为「完全权限」，否则工作区内修改仍会触发审批。',
      permissionHostHintAsk: '请将 DSH 对话权限调整为「工作区内修改」，否则「完全权限」会在约 1ms 内自动拒绝审批。',
      permissionReadonly: '只读',
      permissionAsk: '每次确认',
      permissionAuto: '完全权限',
      permissionGrant: '授予完全权限',
      permissionRevoke: '收回为每次确认',
      permissionConfirmTitle: '确认授予完全权限？',
      permissionConfirmDesc: '模型将自动写入密码库、调用通行密钥，不再确认。',
      permissionConfirm: '确认开启',
      permissionSaved: '权限已更新',
      permissionFailed: '权限更新失败',
      maskTitle: '插件脱敏',
      maskBadgeOn: '已开启',
      maskBadgeOff: '已关闭',
      maskDescOn: '密码、TOTP、卡号等只以 {{BW_*}} 占位符返回模型。',
      maskDescOff: '密码、TOTP、卡号等将以明文进入模型上下文和会话日志。',
      maskDisable: '关闭插件脱敏',
      maskEnable: '开启插件脱敏',
      maskConfirmTitle: '确认关闭插件脱敏？',
      maskConfirmDesc: '密码、TOTP、卡号等将以明文进入会话记录和本地日志。除非本机已有其它脱敏服务，否则不要关闭。',
      maskConfirm: '仍然关闭',
      maskSaved: '脱敏设置已保存',
      maskFailed: '脱敏设置保存失败',
      attachments: '附件（{n}）',
      attachmentNoDownload: '面板只显示附件信息，不下载内容',
      passwordHistory: '历史密码（{n}）',
      historyLastUsed: '最近使用：{time}',
      trashedBanner: '该条目在回收站中（软删除）',
      // v0.8.0: editor
      newEntry: '新建条目',
      edit: '编辑',
      editTitle: '编辑条目',
      createTitle: '新建条目',
      editorType: '类型',
      editorName: '名称',
      editorNamePlaceholder: '例如：GitHub 工作账号',
      editorNameRequired: '请填写条目名称',
      editorUsername: '用户名',
      editorPassword: '密码',
      editorTotpSeed: '验证码密钥（otpauth:// 或 Base32）',
      editorTotpHint: '当前条目已有验证码；此项留空即保留原设置。',
      editorUris: '网址',
      editorNotes: '备注',
      editorFavorite: '收藏',
      editorReprompt: '需要重新验证',
      editorRepromptHint: '开启后读取该条目前必须输入主密码。',
      editorFolder: '文件夹',
      editorFolderNone: '未归类',
      editorCustomFields: '自定义字段',
      editorFieldName: '字段名',
      editorFieldValue: '值',
      editorAddField: '添加字段',
      editorRemoveField: '删除字段',
      editorCard: '银行卡',
      editorCardholderName: '持卡人',
      editorBrand: '品牌',
      editorNumber: '卡号',
      editorExpMonth: '到期月',
      editorExpYear: '到期年',
      editorCode: '安全码',
      editorIdentity: '身份信息',
      editorIdentityTitle: '称谓',
      editorFirstName: '名',
      editorMiddleName: '中间名',
      editorLastName: '姓',
      editorIdentityEmail: '邮箱',
      editorIdentityPhone: '电话',
      editorCompany: '公司',
      editorSsn: '身份证号',
      editorPassportNumber: '护照号',
      editorLicenseNumber: '驾照号',
      editorAddress1: '地址行 1',
      editorAddress2: '地址行 2',
      editorAddress3: '地址行 3',
      editorCity: '城市',
      editorState: '省/州',
      editorPostalCode: '邮编',
      editorCountry: '国家/地区',
      editorSshKey: 'SSH 密钥',
      editorPrivateKey: '私钥',
      editorPublicKey: '公钥',
      editorKeyFingerprint: '指纹',
      editorSave: '保存',
      editorSaving: '正在保存…',
      editorCancel: '取消',
      editorSaved: '已保存',
      editorSaveFailed: '保存失败',
      // A write that never reached the host looks the same as one the host
      // refused, but the reader can act differently: a dropped connection only
      // means "try again". Said in the reader's own terms.
      editorSaveOffline: '保存未送达：与 DSH 的连接中断了，条目没有改动，请重试。',
      editorSynced: '已同步到服务器',
      // The old wording ("已保存，但同步未完成") had the meaning backwards: the
      // write did reach the server — it is the panel's own list that has not
      // been read again yet.
      editorSyncWarning: '已保存到服务器；本地列表尚未刷新：{reason}',
      editorNoChanges: '没有改动',
      editorStale: '该条目已被其他客户端修改，请重新打开编辑器。',
      // ── the transcript's bitwarden_* rows (see BitwardenToolRow) ──────────
      // The row exists to show WHAT was asked and answered without putting the
      // answer's secrets on screen. It does not announce that it hid anything:
      // the dots in the expanded body say it, and a badge on every row would be
      // noise on the rows that had nothing to hide.
      toolRunning: '调用中…',
      toolFailed: '调用失败',
      toolArgs: '参数',
      toolResult: '输出',
      toolError: '错误',
      toolDone: '已完成',
      toolHits: '{n} 条',
      editorRepromptLocked: '该条目开启了「重新验证」，需要先输入主密码解锁。',
      editorUnmodelled: '以下内容本表单不处理，保存时会原样保留：通行密钥、附件、密码历史。',
      editorFido2Note: '该条目含通行密钥（Passkey），保存时原样保留。',
      // v0.5.0: write actions
      actionArchive: '归档',
      actionUnarchive: '取消归档',
      actionRestore: '恢复',
      actionTrash: '移入回收站',
      actionMoveFolder: '移动到文件夹',
      // The badges carry a glyph and a word; the tooltip is where the action's
      // consequence is spelled out, since the label can only name it.
      actionEditTip: '编辑条目：改名称、用户名、密码、网址与备注',
      actionArchiveTip: '归档：条目留在库里，但模型搜索默认不再返回它',
      actionUnarchiveTip: '取消归档：让该条目重新参与模型搜索',
      actionRestoreTip: '恢复：把条目从回收站放回列表',
      actionTrashTip: '移入回收站：软删除，之后仍可恢复',
      actionMoveFolderTip: '移动到文件夹：把条目归到另一个目录下',
      moveNone: '不移动',
      confirmArchive: '确认归档该条目？归档后模型搜索默认不再返回它。',
      confirmUnarchive: '取消归档，让该条目重新参与搜索？',
      confirmRestore: '确认从回收站恢复该条目？',
      confirmTrash: '确认把该条目移入回收站？可在回收站中恢复。',
      writeNote: '面板操作不受 accessMode 门禁保护，请谨慎操作。',
      writeBlockedReadonly: '当前为只读模式（accessMode=readonly），面板不显示写操作。',
      confirmMoveFolder: '把该条目移动到「{folder}」？',
      writeSaving: '正在写入…',
      writeDone: '已完成，正在刷新…',
      writeFailed: '操作失败',
      cancel: '取消',
      confirm: '确认',
      // v0.5.0: session events
      syncTipSessionEvent: '最近会话事件：{event}',
      sessionEventRelogin: '后台重新登录成功',
      sessionEventReloginFailed: '后台重新登录失败',
      sessionEventRejected: '后台重新登录被拒绝',
      sessionEventTwoFactor: '后台重新登录需要两步验证',
      // v0.11.0: panel views. The panel now has two pages behind the same
      // heading — the vault itself, and the trail of where its secrets were
      // masked out of a session. The strip that switches them is the host's
      // own tab (see the stylesheet's .vw-tabs), so these are just its words.
      tabsAria: '密码库视图',
      tabPasswords: '密码列表',
      tabTrail: '脱敏轨迹',
      // The trail page is an overview, not a per-entry page: one headline
      // number, the two rails that split it (which conversation asked, which
      // model answered), and the ledger behind them.
      trailCountSuffix: '处已脱敏',
      // The board's own heading. It is the claim the page exists to make: the
      // provider received the request, but never the value inside it.
      trailBoardTitle: '敏感信息防泄漏',
      // Deliberately silent about *where* this runs. One build serves a laptop,
      // a container, and a host several people share; naming any of them makes
      // the sentence false for the others. "发出前" is the part that holds in
      // every case — the plaintext never reaches the wire, whatever it leaves
      // from, so the sentence survives being deployed anywhere.
      trailTagline: '每次请求自动脱敏，安全隔离厂商模型',
      trailRangeAria: '时间范围',
      trailRange7: '7 天',
      trailRange30: '30 天',
      // The axis's right-hand end. Left-hand labels are plain MM-DD, which
      // needs no dictionary: the panel already writes absolute times that way.
      trailToday: '今天',
      trailBarsAria: '脱敏量随时间的分布',
      trailMetricValues: '不同的值',
      trailMetricRequests: '请求',
      trailSessions: '会话',
      trailModels: '模型',
      trailGateHint: '只放行脱敏后的请求',
      trailFlowAria: '脱敏去向：最忙的会话经过门禁到最忙的模型',
      trailOtherSessions: '另外 {count} 个会话',
      trailOtherModels: '另外 {count} 个模型',
      // The board's rows are switches: clicking one narrows the ledger below to
      // that conversation or model. The row's tooltip says what clicking does;
      // the chip the ledger grows is the way back out.
      trailFlowFilterHint: '只看它产生的脱敏流水',
      trailFilterChipSession: '按会话筛选',
      trailFilterChipModel: '按模型筛选',
      trailFilterClear: '清除筛选，恢复全部流水',
      trailRailEmpty: '暂无记录',
      // Reads the session logs, so the first open on a cold machine has real
      // work to do: 300 MB of them cannot be unpacked inside one call. The
      // index fills in across calls and the page says so rather than showing a
      // partial number as final.
      trailPending: '正在读取会话日志…',
      trailPendingMore: '已读 {done}/{total} 个日志，还在继续。',
      trailError: '暂时读不到会话日志。',
      trailUnattributed: '未记录模型',
      trailUnnamedSession: '未命名会话',
      trailLedgerTitle: '脱敏流水',
      trailColTime: '时间',
      trailColSession: '会话',
      trailColModel: '模型',
      // One row is one burst: several placeholders leaving together read as a
      // single event with a count, not as forty identical lines.
      trailColCount: '次数',
      trailLedgerEmpty: '还没有任何脱敏记录。',
      // The ledger is longer than one page, so it says how long it is and
      // offers the rest. A count of the whole window is the only way a reader
      // can tell a short window from a page they have not opened yet.
      trailPageTotal: '共 {total} 条',
      trailPagerAria: '脱敏流水分页',
      trailPrev: '上一页',
      trailNext: '下一页',
      trailPageOf: '第 {page}/{pages} 页',
      trailPageAria: '第 {page} 页',
      trailNote: '脱敏数字来自会话日志（每处占位符/标记计一次）；通行密钥调用记录来自审计日志，不含私钥。',
      trailPasskeyTitle: '通行密钥调用',
      trailPasskeyEmpty: '还没有调用记录。',
      trailPasskeyColTime: '时间',
      trailPasskeyColActor: '来源',
      trailPasskeyColSite: '站点',
      trailPasskeyColEntry: '条目',
      trailPasskeyColMode: '权限',
      trailPasskeyActorModel: '模型',
      trailPasskeyActorPanel: '面板',
      trailPasskeyModeAuto: '完全权限',
      trailPasskeyModeAsk: '每次确认',
      trailPasskeyModeDisabled: '只读',
      trailPasskeyPagerAria: '通行密钥调用分页',
      // ── the detail page ───────────────────────────────────────────────
      // The ledger's row is a handle and this is what it opens: the same burst,
      // taken apart. Every word below is a claim the data can support — none of
      // them names the original value, because the index never held it.
      trailRowOpen: '查看这条的详情',
      trailDetailBack: '脱敏流水',
      trailDetailBackAria: '返回脱敏流水',
      trailDetailStepAria: '相邻的脱敏记录',
      trailDetailPrev: '上一条',
      trailDetailNext: '下一条',
      trailDetailOf: '第 {index}/{total} 条',
      trailDetailStep1: '接收请求',
      trailDetailStep2: '识别 {count} 个敏感值',
      trailDetailStep3: '完成 {count} 处脱敏',
      trailDetailStep4: '转发至模型',
      trailDetailStep5: '模型响应',
      trailDetailRestoredYes: '返回 {count} 处',
      trailDetailRestoredNo: '未收到模型回复',
      trailDetailChanged: '请求内容',
      trailDetailChangedHint: '仅展示脱敏变更片段，其余内容已折叠。',
      trailDetailNoInk: '这些指纹在日志里已经找不到上下文了。',
      trailDetailLogGone: '对应的会话日志已经不在了，只剩下指纹。',
      trailDetailGone: '这一条已经不在当前窗口里了，可能是会话被删掉或者已经超过这个天数。',
      trailDetailTruncated: '这一分钟的日志太长，只读到了前面一部分。',
      trailDetailLoading: '正在读取这一条…',
      trailDetailError: '这一条暂时读不到。',
      trailDetailRetry: '重试',
      trailDetailHow: '脱敏明细',
      trailDetailHowEmpty: '没有可显示的值。',
      trailDetailKindPrefix: '敏感类型：',
      trailDetailKindUnknown: '脱敏标记',
      trailDetailKindUnknownHint: '原始字段未知，仅保留脱敏标记与上下文。',
      trailDetailMarkerHint: '原值已被日志擦除，这里显示的是擦除标记。',
      trailDetailPlaces: '命中位置：',
      trailDetailValueCount: '匹配次数：{count}',
      trailDetailOriginHint: '保险库里还留着的值，只显示前几位。',
      trailKindPassword: '密码',
      trailKindTotp: '验证码',
      trailKindNotes: '备注',
      trailKindField: '自定义字段',
      trailKindCard: '银行卡',
      trailKindIdentity: '身份信息',
      trailKindSshKey: 'SSH 私钥',
      trailKindSecureNote: '安全笔记',
      trailKindHistory: '历史密码',
      trailKindValue: '值',
      trailDetailFoldMore: '还有 {count} 处，展开',
      trailDetailFoldLess: '收起',
      trailDetailInkRepeat: '同段落 · {count} 次',
      trailPlaceInput: '输入',
      trailPlaceToolCall: '工具调用',
      trailPlaceToolResult: '工具结果',
      trailPlaceReply: '回复',
      trailPlaceOther: '其他',
    }
    const DICT_EN = {
      panelTitle: 'Passwords',
      packageLabel: 'dsh-vaultwarden',
      versionLabel: 'v{version}',
      repoLabel: 'GitHub',
      repoTitle: 'View the source on GitHub',
      panelNav: 'Passwords',
      search: 'Search entries',
      searchPlaceholder: 'Name, username or URL',
      searchHint: 'Press / or ⌘K to focus, Esc to clear or step back, ↑↓ to move the selection',
      refresh: 'Sync & refresh',
      listEmpty: 'No matching entries',
      listHint: 'Try another keyword, or confirm the entry exists in this account',
      loadFailed: 'Load failed',
      retry: 'Retry',
      username: 'Username',
      password: 'Password',
      totp: 'TOTP',
      totpRingTip: 'Code expires in {seconds}s',
      // v0.6.0: the sidebar's places, and the code list
      navSections: 'Password vault sections',
      sectionAll: 'All items',
      sectionFavorites: 'Favorites',
      sectionTotp: 'TOTP',
      sectionTypes: 'Types',
      sectionFolders: 'Folders',
      sectionUnfiled: 'Unfiled',
      sectionArchive: 'Archive',
      sectionTrash: 'Trash',
      totpCopyTip: 'Copy code',
      // The code list is a read surface too, so a gated entry must say why it
      // shows a dash instead of a code rather than looking broken.
      totpGated: 'Re-auth needed',
      totpGatedTip: 'This entry has re-prompt enabled: open it under All items and enter the master password before its code can be read.',
      notes: 'Notes',
      customFields: 'Custom fields',
      customFieldContent: 'Field contents',
      folder: 'Folder',
      uris: 'URLs',
      copy: 'Copy',
      copied: 'Copied',
      copyFailed: 'Copy failed',
      copyUsername: 'Copy username',
      copyPassword: 'Copy password',
      show: 'Show',
      hide: 'Hide',
      repromptLocked: 'This entry has Bitwarden’s re-prompt enabled',
      repromptHint: 'Reading the plaintext needs your master password here; one check covers the next few minutes.',
      confirmRead: 'Unlock with master password',
      repromptPasswordPlaceholder: 'Master password',
      repromptGrantedBadge: 'Unlocked for {n} min',
      repromptWrong: 'That master password is not right',
      revealThisField: 'Read this one',
      hasCardHint: 'holds a bank card',
      hasIdentityHint: 'holds an identity',
      hasSshKeyHint: 'holds an SSH private key',
      hasSecureNoteHint: 'holds a secure note',
      favorite: 'Favorite',
      syncWebsocket: 'Live sync',
      untitled: '(untitled)',
      noMeta: 'No username or URL',
      backToList: 'Back to list',
      loadMore: 'Show {n} more',
      moreBlocked: 'Only {shown} of {total} entries synced · the other {n} are only in the Bitwarden web vault',
      loadingMore: 'Loading more…',
      hasTotp: 'This entry has a two-factor code',
      listPasskeyBadge: 'Passkey',
      listCustomFieldsBadge: 'Custom',
      listCustomFieldsTip: 'This entry has {n} custom fields',
      archived: 'Archived',
      archivedTip: 'This entry is archived; searches skip it unless includeArchived is set',
      syncNow: 'Syncing…',
      syncedItems: 'Synced {n}',
      syncTipClick: 'Sync status; use “Sync & refresh” on the right to sync now',
      syncTipMode: 'Sync mode: {mode}',
      syncTipConnected: 'WebSocket connected: {state}',
      syncTipInterval: 'Poll interval: {seconds}s',
      syncTipLastSync: 'Last sync: {time}',
      syncTipLastSignal: 'Last change signal: {time}',
      syncTipError: 'Last error: {error}',
      syncTipSession: 'Session saved: no password needed for {days} idle days',
      syncTipYes: 'yes',
      syncTipNo: 'no',
      syncPolling: 'Polling',
      syncOff: 'Not syncing',
      syncLoading: 'Loading…',
      refreshing: 'Refreshing…',
      setupTitle: 'Connect to Vaultwarden',
      setupHint: 'Enter the server, email and master password; saving syncs immediately.',
      setupMethod: 'Sign-in method',
      setupMethodPassword: 'Master password (2FA accounts need a code)',
      setupMethodApiKey: 'API key (skips two-factor)',
      setupMethodPasswordHint: 'Email + master password; two-factor accounts are asked for a code.',
      setupApiKeyHint: 'No code needed; find the key in Vaultwarden under Settings → Security → Keys.',
      setupApiKeyId: 'API key client_id',
      setupApiKeySecret: 'API key client_secret',
      setupApiKeySecretPlaceholder: 'Paste the client_secret',
      setupApiKeyKeep: 'Leave empty to keep it',
      setupApiKeySecretHint: 'Same rights as your account and skips two-factor; stored locally, never shown.',
      setupMasterHint: 'Stored locally to decrypt the vault.',
      setupServer: 'Server URL',
      setupServerPlaceholder: 'https://vault.example.com or http://192.168.1.10',
      setupEmail: 'Login email',
      setupMaster: 'Master password',
      setupMasterPlaceholder: 'Leave empty to keep it',
      setupSave: 'Save and connect',
      setupSaveShort: 'Save',
      setupSaving: 'Connecting…',
      setupSaved: 'Saved, syncing…',
      setupFailed: 'Save failed',
      setupConfigFailed: 'Could not read the saved configuration — fill it in manually',
      twoFactorTitle: 'Two-factor code required',
      twoFactorHint: 'This account uses two-factor authentication. Enter the code from your authenticator (or a recovery code) to finish signing in.',
      twoFactorCode: 'Code',
      twoFactorPlaceholder: '6-digit code or recovery code',
      twoFactorSubmit: 'Submit code',
      twoFactorSubmitting: 'Verifying…',
      signInTitle: 'Sign in to Vaultwarden',
      signInHint: 'Credentials are verified first; when the account uses two-step login you are asked for the code afterwards.',
      signInSubmit: 'Verify and sign in',
      signInConnecting: 'Verifying…',
      twoFactorRestart: 'Back to settings',
      backToSetup: 'Back to settings',
      openSetup: 'Settings',
      setupCancel: 'Back',
      twoFactorRemember: 'Remember this device',
      twoFactorRememberYes: 'Yes (trust this machine for a while)',
      twoFactorRememberOnce: 'No, ask every time',
      restartHint: 'When a code expired or the account is wrong, clear the session here and sign in again.',
      twoFactorProviders: 'Available methods: {n}',
      timeJustNow: 'just now',
      timeMinutes: '{n} min ago',
      timeHours: '{n} h ago',
      timeDays: '{n} d ago',
      listMetaTimeTip: 'Last updated: {time}',
      // v0.5.0: trash
      trashTip: 'Show soft-deleted entries (restorable)',
      trashBadge: 'Trash',
      trashEmpty: 'The trash is empty',
      // Still used by the move step and a row with no folder.
      folderUnfiled: 'Unfiled',
      // v0.5.0: entry types
      typeLogin: 'Login',
      typeSecureNote: 'Secure note',
      typeCard: 'Card',
      typeIdentity: 'Identity',
      typeSshKey: 'SSH key',
      secureNoteBody: 'Note',
      cardNumber: 'Number',
      cardholderName: 'Cardholder',
      cardBrand: 'Brand',
      cardExpiry: 'Expires',
      cardCode: 'Security code',
      identityName: 'Name',
      identityEmail: 'Email',
      identityPhone: 'Phone',
      identityAddress: 'Address',
      sshPublicKey: 'Public key',
      sshFingerprint: 'Fingerprint',
      sshPrivateKey: 'Private key',
      // v0.5.0: extra projections
      hasFido2: 'Passkey',
      hasFido2Tip: 'This entry holds a passkey; write-back keeps it intact',
      passkeys: 'Passkeys ({n})',
      passkeyLoading: 'Loading…',
      passkeyNone: 'This entry has no usable passkey',
      passkeyExport: 'Export',
      passkeyExportHint: 'The exported file contains the passkey private key (mode 0600) for a controlled browser automation step; it carries a cdp block (resident credentials also get a playwright block). Delete it after use. Model-driven export follows accessMode (ask prompts, auto runs unattended).',
      passkeyExported: 'Exported: {path}',
      passkeyDiscoverable: 'Discoverable',
      passkeyDeviceBound: 'Device-bound',
      passkeyCreated: 'Created {time}',
      permissionTitle: 'Plugin permission',
      permissionDesc: 'The model can write to the vault and use passkeys without asking.',
      permissionDescAsk: 'Writes and passkey use ask first; reads run directly.',
      permissionDescReadonly: 'The model can read but cannot write or use passkeys.',
      permissionHostHintAuto: 'Set the DSH conversation permission to "Full access"; otherwise Workspace write still triggers approval.',
      permissionHostHintAsk: 'Set the DSH conversation permission to "Workspace write"; otherwise "Full access" rejects the approval in about 1 ms.',
      permissionReadonly: 'Read-only',
      permissionAsk: 'Ask every time',
      permissionAuto: 'Full access',
      permissionGrant: 'Grant full access',
      permissionRevoke: 'Revoke to ask every time',
      permissionConfirmTitle: 'Grant full access?',
      permissionConfirmDesc: 'The model will write to the vault and use passkeys without asking.',
      permissionConfirm: 'Enable',
      permissionSaved: 'Permission updated',
      permissionFailed: 'Could not update permission',
      maskTitle: 'Plugin masking',
      maskBadgeOn: 'On',
      maskBadgeOff: 'Off',
      maskDescOn: 'Passwords, TOTP codes and cards reach the model only as {{BW_*}} placeholders.',
      maskDescOff: 'Passwords, TOTP codes and cards reach the model context and session logs as plaintext.',
      maskDisable: 'Turn off plugin masking',
      maskEnable: 'Turn on plugin masking',
      maskConfirmTitle: 'Turn off plugin masking?',
      maskConfirmDesc: 'Passwords, TOTP codes and cards will enter the conversation and local logs as plaintext. Keep it on unless another local masking service is in use.',
      maskConfirm: 'Turn off anyway',
      maskSaved: 'Masking setting saved',
      maskFailed: 'Could not save the masking setting',
      attachments: 'Attachments ({n})',
      attachmentNoDownload: 'The panel lists attachment metadata only; it never downloads content',
      passwordHistory: 'Password history ({n})',
      historyLastUsed: 'Last used: {time}',
      trashedBanner: 'This entry is in the trash (soft-deleted)',
      // v0.5.0: write actions
      actionArchive: 'Archive',
      actionUnarchive: 'Unarchive',
      actionRestore: 'Restore',
      actionTrash: 'Move to trash',
      actionMoveFolder: 'Move to folder',
      actionEditTip: 'Edit this entry: name, username, password, URIs and notes',
      actionArchiveTip: 'Archive: stays in the vault, but model searches stop returning it',
      actionUnarchiveTip: 'Unarchive: let model searches return this entry again',
      actionRestoreTip: 'Restore: put this entry back from the trash',
      actionTrashTip: 'Move to trash: a soft delete, still recoverable',
      actionMoveFolderTip: 'Move to folder: file this entry under another folder',
      moveNone: 'Do not move',
      confirmArchive: 'Archive this entry? Model searches will stop returning it by default.',
      confirmUnarchive: 'Unarchive this entry so it takes part in searches again?',
      confirmRestore: 'Restore this entry from the trash?',
      confirmTrash: 'Move this entry to the trash? It can be restored from there.',
      writeNote: 'Panel actions are not covered by the accessMode gate — take care.',
      writeBlockedReadonly: 'Read-only mode (accessMode=readonly): the panel hides write actions.',
      confirmMoveFolder: 'Move this entry into "{folder}"?',
      writeSaving: 'Writing…',
      writeDone: 'Done, refreshing…',
      writeFailed: 'Action failed',
      cancel: 'Cancel',
      confirm: 'Confirm',
      // v0.8.0: editor
      newEntry: 'New entry',
      edit: 'Edit',
      editTitle: 'Edit entry',
      createTitle: 'New entry',
      editorType: 'Type',
      editorName: 'Name',
      editorNamePlaceholder: 'e.g. GitHub work account',
      editorNameRequired: 'A name is required',
      editorUsername: 'Username',
      editorPassword: 'Password',
      editorTotpSeed: 'Authenticator key (otpauth:// or Base32)',
      editorTotpHint: 'This entry already has an authenticator key; leave empty to keep it.',
      editorUris: 'URIs',
      editorNotes: 'Notes',
      editorFavorite: 'Favorite',
      editorReprompt: 'Require re-authentication',
      editorRepromptHint: 'When on, reading this entry asks for the master password.',
      editorFolder: 'Folder',
      editorFolderNone: 'No folder',
      editorCustomFields: 'Custom fields',
      editorFieldName: 'Field name',
      editorFieldValue: 'Value',
      editorAddField: 'Add field',
      editorRemoveField: 'Remove field',
      editorCard: 'Card',
      editorCardholderName: 'Cardholder',
      editorBrand: 'Brand',
      editorNumber: 'Number',
      editorExpMonth: 'Expiry month',
      editorExpYear: 'Expiry year',
      editorCode: 'Security code',
      editorIdentity: 'Identity',
      editorIdentityTitle: 'Title',
      editorFirstName: 'First name',
      editorMiddleName: 'Middle name',
      editorLastName: 'Last name',
      editorIdentityEmail: 'Email',
      editorIdentityPhone: 'Phone',
      editorCompany: 'Company',
      editorSsn: 'SSN',
      editorPassportNumber: 'Passport number',
      editorLicenseNumber: 'License number',
      editorAddress1: 'Address 1',
      editorAddress2: 'Address 2',
      editorAddress3: 'Address 3',
      editorCity: 'City',
      editorState: 'State',
      editorPostalCode: 'Postal code',
      editorCountry: 'Country',
      editorSshKey: 'SSH key',
      editorPrivateKey: 'Private key',
      editorPublicKey: 'Public key',
      editorKeyFingerprint: 'Fingerprint',
      editorSave: 'Save',
      editorSaving: 'Saving…',
      editorCancel: 'Cancel',
      editorSaved: 'Saved',
      editorSaveFailed: 'Save failed',
      editorSaveOffline: 'Not saved: the connection to DSH dropped, so the entry is unchanged. Please try again.',
      editorSynced: 'Synced to the server',
      // See the zh dictionary: the write landed, the list is what lags.
      editorSyncWarning: 'Saved to the server; the local list has not refreshed yet: {reason}',
      editorNoChanges: 'No changes',
      editorStale: 'This entry was changed elsewhere. Reopen the editor to continue.',
      toolRunning: 'Running…',
      toolFailed: 'Failed',
      toolArgs: 'Arguments',
      toolResult: 'Output',
      toolError: 'Error',
      toolDone: 'Done',
      toolHits: '{n} hits',
      editorRepromptLocked: 'This entry requires re-authentication. Unlock it with the master password first.',
      editorUnmodelled: 'Not handled by this form and kept as-is on save: passkeys, attachments, password history.',
      editorFido2Note: 'This entry has a passkey; it is kept as-is on save.',
      // v0.5.0: session events
      syncTipSessionEvent: 'Last session event: {event}',
      sessionEventRelogin: 'background re-login succeeded',
      sessionEventReloginFailed: 'background re-login failed',
      sessionEventRejected: 'background re-login rejected',
      sessionEventTwoFactor: 'background re-login needs a two-factor code',
      // v0.11.0: panel views (mirrors the zh block above).
      tabsAria: 'Password vault views',
      tabPasswords: 'Password list',
      tabTrail: 'Masking trail',
      // Mirrors the zh block above.
      trailCountSuffix: 'masked',
      trailBoardTitle: 'Sensitive data leak prevention',
      trailTagline: 'Every request is automatically masked; provider models stay isolated',
      trailRangeAria: 'Time range',
      trailRange7: '7 days',
      trailRange30: '30 days',
      trailToday: 'Today',
      trailBarsAria: 'Masks over time',
      trailMetricValues: 'distinct values',
      trailMetricRequests: 'requests',
      trailSessions: 'Conversations',
      trailModels: 'Models',
      trailGateHint: 'Only masked requests pass',
      trailFlowAria: 'Where masks went: the busiest conversations through the gate to the busiest models',
      trailOtherSessions: '{count} more conversations',
      trailOtherModels: '{count} more models',
      trailFlowFilterHint: 'Show only the masks it accounts for',
      trailFilterChipSession: 'Session filter',
      trailFilterChipModel: 'Model filter',
      trailFilterClear: 'Clear the filter and show every row again',
      trailRailEmpty: 'No records yet',
      trailPending: 'Reading the session logs…',
      trailPendingMore: '{done}/{total} logs read, still going.',
      trailError: 'The session logs cannot be read right now.',
      trailUnattributed: 'model not recorded',
      trailUnnamedSession: 'Untitled conversation',
      trailLedgerTitle: 'Masking log',
      trailColTime: 'Time',
      trailColSession: 'Conversation',
      trailColModel: 'Model',
      trailColCount: 'Masks',
      trailLedgerEmpty: 'Nothing has been masked yet.',
      trailPageTotal: '{total} rows',
      trailPagerAria: 'Masking log pages',
      trailPrev: 'Previous page',
      trailNext: 'Next page',
      trailPageOf: 'Page {page} of {pages}',
      trailPageAria: 'Page {page}',
      trailNote: 'Masking counts come from session logs (one per placeholder or marker); passkey usage records come from the audit log and never include a private key.',
      trailPasskeyTitle: 'Passkey usage',
      trailPasskeyEmpty: 'No usage records yet.',
      trailPasskeyColTime: 'Time',
      trailPasskeyColActor: 'Actor',
      trailPasskeyColSite: 'Site',
      trailPasskeyColEntry: 'Entry',
      trailPasskeyColMode: 'Access',
      trailPasskeyActorModel: 'Model',
      trailPasskeyActorPanel: 'Panel',
      trailPasskeyModeAuto: 'Full access',
      trailPasskeyModeAsk: 'Ask',
      trailPasskeyModeDisabled: 'Read-only',
      trailPasskeyPagerAria: 'Passkey usage pages',
      // ── the detail page ───────────────────────────────────────────────
      trailRowOpen: 'Open this row',
      trailDetailBack: 'Masking trail',
      trailDetailBackAria: 'Back to the masking trail',
      trailDetailStepAria: 'Neighbouring records',
      trailDetailPrev: 'Previous',
      trailDetailNext: 'Next',
      trailDetailOf: '{index} of {total}',
      trailDetailStep1: 'Request received',
      trailDetailStep2: 'Identified {count} sensitive values',
      trailDetailStep3: 'Masked {count} spots',
      trailDetailStep4: 'Forwarded to model',
      trailDetailStep5: 'Model response',
      trailDetailRestoredYes: '{count} returned',
      trailDetailRestoredNo: 'No model response',
      trailDetailChanged: 'Request',
      trailDetailChangedHint: 'Only masked passages are shown; the rest is collapsed.',
      trailDetailNoInk: 'No context for these fingerprints survives in the logs.',
      trailDetailLogGone: 'The session log behind this row is gone; only the fingerprints remain.',
      trailDetailGone: 'This row is no longer in the current window — the session was deleted, or it has aged past this many days.',
      trailDetailTruncated: 'This minute of log is long — only the first part was read.',
      trailDetailLoading: 'Reading this record…',
      trailDetailError: 'This record cannot be read right now.',
      trailDetailRetry: 'Retry',
      trailDetailHow: 'Masking details',
      trailDetailHowEmpty: 'No values to show.',
      trailDetailKindPrefix: 'Sensitive type: ',
      trailDetailKindUnknown: 'Redaction placeholder',
      trailDetailKindUnknownHint: 'The original field is unknown; only the placeholder and context remain.',
      trailDetailPlaces: 'Matched in: ',
      trailDetailValueCount: 'Matches: {count}',
      trailDetailOriginHint: 'The value the vault still holds — only the first characters are shown.',
      trailKindPassword: 'Password',
      trailKindTotp: 'Code',
      trailKindNotes: 'Note',
      trailKindField: 'Custom field',
      trailKindCard: 'Card',
      trailKindIdentity: 'Identity',
      trailKindSshKey: 'SSH key',
      trailKindSecureNote: 'Secure note',
      trailKindHistory: 'Previous password',
      trailKindValue: 'Value',
      trailDetailFoldMore: '{count} more — show them',
      trailDetailFoldLess: 'Show less',
      trailDetailInkRepeat: 'same passage · {count} times',
      trailPlaceInput: 'input',
      trailPlaceToolCall: 'tool call',
      trailPlaceToolResult: 'tool result',
      trailPlaceReply: 'reply',
      trailPlaceOther: 'other',

    }

    // ── theme tokens (the only color source; fallbacks keep the page readable
    //    outside the harness). `--vw-*` are plugin-local semantic aliases over
    //    the host theme, in the shape dsh-vault uses. ──────────────────────────
    // The skeleton's ink, and the one colour here that is NOT a theme token.
    // Every candidate token failed for the same reason: the host's border
    // aliases are alpha inks (#0000000a for l1, #0000001a for l2), so both are
    // near-white once composited on a white panel — and the shared pulse then
    // halves them again. The placeholder read as empty space, which is the bug
    // the skeleton exists to prevent. A neutral mid-grey at 32% is legible on
    // white (about #d5d5d5) and on the dark theme's near-black surface (about
    // #555555) without needing a light/dark pair, and the pulse keeps it inside
    // a visible band in both.
    const SKELETON_INK = 'rgba(128, 128, 128, 0.5)'

    const TOKEN = {
      text: 'var(--vw-text, var(--dsw-alias-label-primary, #1f2328))',
      text2: 'var(--vw-text-2, var(--dsw-alias-label-secondary, #57606a))',
      // Host tabs use the tertiary label for their resting state; the
      // secondary token is darker and made the tab strip look out of place.
      text3: 'var(--vw-text-3, var(--dsw-alias-label-tertiary, #81858c))',
      border: 'var(--vw-border, var(--dsw-alias-border-l1, #d9d9d9))',
      borderStrong: 'var(--vw-border-strong, var(--dsw-alias-border-l2, #afb1b3))',
      bg: 'var(--vw-bg, var(--dsw-alias-bg-layer-1, #ffffff))',
      bg2: 'var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))',
      // Settings rows sit on the dialog's own surface; controls sit one layer
      // above it, exactly as the host's settings inputs do.
      bg3: 'var(--vw-bg-3, var(--dsw-alias-bg-layer-3, #ffffff))',
      // Row rules in the host's settings pages are a 0.5px border-l2; field
      // outlines are the slightly stronger border-l4. Both are named here so
      // the form never falls back to the panel's list border by accident.
      borderSubtle: 'var(--vw-border-subtle, var(--dsw-alias-border-l2, rgba(0, 0, 0, .1)))',
      borderInput: 'var(--vw-border-input, var(--dsw-alias-border-l4, rgba(0, 0, 0, .16)))',
      // `brand-primary` is the host's ink colour (near-black on light, near-white
      // on dark) and is NOT a blue accent; a primary button must pair the
      // host's button fill with its matching foreground token or the label
      // disappears (white-on-white in dark theme).
      accent: 'var(--vw-accent, var(--dsw-alias-button-primary-fill, #1f2328))',
      onAccent: 'var(--vw-on-accent, var(--dsw-alias-label-primary-foreground, #ffffff))',
      switchKnob: 'var(--vw-switch-knob, var(--dsw-alias-switch-thumb, #ffffff))',
      ok: 'var(--vw-ok, var(--dsw-alias-state-success-primary, #2f9e44))',
      warn: 'var(--vw-warn, var(--dsw-alias-state-warn-primary, #b8830f))',
      // The countdown ramp lands here: the host's error token is the red the
      // arc reaches in the last seconds.
      err: 'var(--vw-err, var(--dsw-alias-state-error-primary, #c0392b))',
      // Marks, not words. The host's idle token is neutral-300 on the light
      // theme (#d4d4d4) — a colour chosen to disappear into a surface, which is
      // right for a state dot or a disabled border and unreadable as text. Every
      // line of prose in this panel uses text or text2; the only idle left here
      // is the sync dot and the chip it sits in.
      idle: 'var(--vw-idle, var(--dsw-alias-state-idle-primary, #8b949e))',
      // The accent used by informational marks (TOTP, "live code"). It is the
      // host's own business blue — the colour the link and the model label use —
      // not the button fill above, which is ink rather than an accent.
      info: 'var(--vw-info, var(--dsw-alias-state-business-primary, #4176e6))',
      // The warn *label* token rather than the warn *primary* one: primary is a
      // fill (amber 500), which as 11px text on a light surface only reaches
      // ~2:1. The label token is the pair the host itself sets warn text in.
      warnText: 'var(--vw-warn-text, var(--dsw-alias-state-warn-label, #b8830f))',
      // The tertiary tints, one per state. The host defines them for both
      // themes (a pale wash on light, a deep shaded wash on dark), which is
      // exactly the "flat but themed" badge fill a single colour cannot give.
      okBg: 'var(--vw-ok-bg, var(--dsw-alias-state-success-tertiary, #e6faed))',
      warnBg: 'var(--vw-warn-bg, var(--dsw-alias-state-warn-tertiary, #fef5e7))',
      infoBg: 'var(--vw-info-bg, var(--dsw-alias-state-business-tertiary, #e4edfd))',
      // The host has no error *tertiary*, so danger borrows the same-shaped
      // hover wash it defines for destructive affordances (a 5% red on light,
      // a 15% red on dark) — the one danger fill that is themed on both sides.
      errBg: 'var(--vw-err-bg, var(--dsw-alias-interactive-bg-hover-danger, #fee2e2))',
    }

    /**
     * Blend a colour token with another token, tolerantly.
     *
     * Both sides are `var()` chains whose real value only exists once the host
     * theme resolves, so no JS colour maths can touch them. `color-mix()` takes
     * the chains verbatim and lets the browser resolve them. A browser without
     * it gets `fallback` (the nearer endpoint) rather than a declaration the
     * engine drops, which would leave the element with no colour at all.
     */
    const supportsColorMix = () =>
      typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports('color', 'color-mix(in srgb, red 50%, blue)')
    const blend = (from, to, percent, fallback) => {
      if (!supportsColorMix()) return fallback ?? from
      return 'color-mix(in srgb, ' + from + ' ' + percent + '%, ' + to + ')'
    }

    /**
     * ── badge system ────────────────────────────────────────────────────────
     *
     * One anatomy for every mark in the panel, so a type, a state and a
     * capability all weigh the same and line up in a column: a 18px pill, 11px
     * medium label, tabular digits, no border, a flat tinted fill.
     *
     * Flat means flat: the fill is a single translucent tint of the tone's own
     * colour and the label is that same colour pushed toward the ink token —
     * no gradient, no shadow, no second stroke. Pushing toward ink is what
     * keeps one tone legible in both themes: mixed with near-black it darkens
     * on a light surface, mixed with near-white it lightens on a dark one, and
     * neither side needs a second hand-picked hex value. The tint stays
     * translucent rather than opaque so the badge reads as part of the card it
     * sits on instead of a sticker pasted over it.
     *
     * The palette is deliberately three accents plus neutrals — blue for a live
     * code, green for a capability that protects the entry, amber for a soft
     * deletion, grey for a retired entry. Anything that is merely a classifier
     * (the entry type) stays neutral: colour is spent on state, which is the
     * only thing worth spotting at a glance.
     */
    // Metrics copied from the host's own tag (11px / line-height 17 / weight 500
    // / 1px vertical padding ⇒ a 19px pill), so a mark here is the same size as
    // a mark anywhere else in the settings dialog.
    const BADGE = { height: 19, radius: 999, padding: '1px 8px', fontSize: 11, lineHeight: 17 }
    const badgeTone = (tone) => {
      switch (tone) {
        // The host ships a matched pair per state: a tertiary tint for the fill
        // and a primary/label colour for the text, both of which flip with
        // `body[data-ds-dark-theme]`. Using the pair instead of mixing one
        // colour with transparency is what makes a badge look intentional on
        // both themes — a translucent green over a near-black card greys out,
        // while the dark theme's own green-900 fill stays green.
        case 'info':
          return { color: blend(TOKEN.info, TOKEN.text, 58, TOKEN.info), background: TOKEN.infoBg }
        case 'ok':
          return { color: blend(TOKEN.ok, TOKEN.text, 62, TOKEN.ok), background: TOKEN.okBg }
        case 'warn':
          return { color: blend(TOKEN.warn, TOKEN.text, 55, TOKEN.warnText), background: TOKEN.warnBg }
        case 'danger':
          return { color: blend(TOKEN.err, TOKEN.text, 70, TOKEN.err), background: TOKEN.errBg }
        // Neutral and muted carry the classifier marks (entry type, retired
        // entry): no accent is spent on them, so the fill is the ink itself at
        // a low alpha. Mixing toward the surface instead — the obvious way to
        // get a "plain" chip — inverts in the dark theme, where secondary ink
        // is near-white and the chip came out a pale slab on a black card. A
        // translucent ink rides whatever surface it lands on, which is the one
        // expression that holds in both themes.
        case 'muted':
          return { color: TOKEN.text2, background: blend(TOKEN.text2, 'transparent', 12, TOKEN.bg2) }
        default:
          return { color: blend(TOKEN.text, TOKEN.text2, 68, TOKEN.text), background: blend(TOKEN.text, 'transparent', 7, TOKEN.bg2) }
      }
    }
    // Every badge in the panel differs by tone alone, and there are six tones,
    // so the shape is built once per tone instead of once per badge. A list of
    // fifty rows carries up to three marks each: that was 150 fresh fifteen-key
    // objects per render, all of them identical to one of six. The cached
    // object is handed out directly when a caller adds no override; React never
    // mutates a style object, and the six are frozen below so a stray write
    // fails loudly here instead of leaking into every other badge.
    const badgeBaseCache = new Map()
    const badgeBase = (tone) => {
      let cached = badgeBaseCache.get(tone)
      if (!cached) {
        const palette = badgeTone(tone)
        cached = Object.freeze({
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          boxSizing: 'border-box',
          flex: 'none',
          height: BADGE.height,
          padding: BADGE.padding,
          borderRadius: BADGE.radius,
          border: 0,
          background: palette.background,
          color: palette.color,
          fontSize: BADGE.fontSize,
          fontWeight: 500,
          lineHeight: BADGE.lineHeight + 'px',
          letterSpacing: 0.2,
          fontVariantNumeric: 'tabular-nums',
          whiteSpace: 'nowrap',
        })
        badgeBaseCache.set(tone, cached)
      }
      return cached
    }
    const badgeStyle = (tone, extra) => {
      const base = badgeBase(tone)
      return extra ? { ...base, ...extra } : base
    }
    /** One mark. `tone` picks the palette, `size` is fixed by the system. */
    const Badge = ({ tone = 'neutral', title, children, style }) =>
      h('span', { 'data-vw-badge': tone, title, style: badgeStyle(tone, style) }, children)
    /**
     * A row of marks: 6px apart, so a two-badge row reads as one group.
     *
     * `flex: none` is what keeps a two-badge row from being squeezed into a
     * sliver by a long name beside it — the group is all-or-nothing, and the
     * name is the thing that truncates. Extra props (a data hook, a title)
     * pass straight through, which is how the narrow-panel rules below find
     * the group to hide when even its own 40px no longer fits.
     */
    const BadgeRow = ({ children, style, ...rest }) =>
      h('span', { ...rest, style: { display: 'inline-flex', alignItems: 'center', gap: 6, flex: 'none', ...style } }, ...children)

    // ── shared style fragments ────────────────────────────────────────────────
    // The scale follows the host's own design tokens: radii come from the
    // `--dsw-radius-*` family (xs 4 / sm 8 / md 12 / lg 16 / panel 28) rather
    // than ad-hoc pixel values, so cards match the surrounding settings UI.
    const RADIUS = {
      xs: 'var(--dsw-radius-xs, 4px)',
      sm: 'var(--dsw-radius-sm, 8px)',
      md: 'var(--dsw-radius-md, 12px)',
      lg: 'var(--dsw-radius-lg, 16px)',
      pill: '999px',
    }
    /** Row height shared by inputs and buttons, matching the host's medium control. */
    const CONTROL_HEIGHT = 32

    /**
     * The trail page's type scale, in one place.
     *
     * The page was written block by block and every block picked its own sizes,
     * so the same kind of text came out 10.5px in one card, 11.5px in the next
     * and 12.5px in a third: nothing lined up between blocks, and the reader had
     * to re-find the same information every time it changed shape. Four rungs,
     * and every size on the page is one of them:
     *
     *   hero    32  — the headline number; the largest type in the panel
     *   metric 12.5 — a number that leads a row: a metric value, a count
     *   body   11.5 — what the page is about, at reading weight
     *   caption 10.5— supporting detail beside body text
     *
     * `dot` is the only size below the caption and it is not a choice: it is
     * what fits inside the 18px step dot. The monospaced log text on the detail
     * page is a quotation rather than reading, so it stays at the caption.
     */
    const TYPE = { hero: 32, metric: 12.5, body: 11.5, caption: 10.5, dot: 10 }
    /** The line box each rung sets, so a row in one block matches a row in another. */
    const TYPE_LINE = { metric: 16, body: 16, caption: 14, dot: 13 }

    /**
     * The ledger's row grid, hoisted out of S because three entries share it:
     * the row itself, the row-as-button that opens the detail page, and the
     * head above them. Referencing S from inside its own object literal would
     * be a temporal-dead-zone error, and duplicating four magic numbers would
     * let the head and the rows drift apart two lines into the list.
     *
     * The four columns are the ledger's own claim: when, to which conversation,
     * on which model, and how many. The first is a fixed stamp ("MM-DD HH:mm")
     * and the last a figure that never wraps; the two in between share the rest
     * evenly, which is what keeps a long model id from pushing the count off
     * the edge.
     */
    const LEDGER_GRID = '78px minmax(0, 1fr) minmax(0, 1fr) 36px'
    /**
     * The passkey audit's page size. The log is append-only and small, but a
     * reader on this page is looking for one export, not for a wall: ten rows
     * keeps the audit from burying the masking ledger above it.
     */
    const AUDIT_PAGE_SIZE = 10
    const LEDGER_ROW = {
      display: 'grid',
      gridTemplateColumns: LEDGER_GRID,
      gap: 10,
      padding: '9px 14px',
      borderTop: `1px solid ${TOKEN.border}`,
      fontSize: TYPE.body,
      lineHeight: TYPE_LINE.body + 'px',
      minWidth: 0,
    }

    /** The beam particle is the neutral ink: one grey point travels the
     *  whole connection, so the route itself carries the before/after colour
     *  story without introducing a third accent. */
    const FLOW_PARTICLE = TOKEN.text2

    /**
     * The five step dots, one muted hue each — blue, teal, green, amber,
     * violet, in the order the steps run. Muted by construction: the digit is
     * the hue mixed toward the theme's own ink (a dark theme lightens it, a
     * light one darkens it — no hand-picked second pair) and the fill is the
     * same hue as a translucent wash, so the dot rides whatever surface it
     * lands on. A browser without color-mix() gets the light-theme literals.
     */
    const STEP_DOT_TONES = [
      { hue: 'hsl(213, 65%, 46%)', color: '#31639c', bg: '#e3ecf7' },
      { hue: 'hsl(174, 52%, 34%)', color: '#1f6f6b', bg: '#dcf0ed' },
      { hue: 'hsl(146, 46%, 37%)', color: '#2f7d51', bg: '#dff2e6' },
      { hue: 'hsl(35, 70%, 44%)', color: '#9a6b20', bg: '#f8efdb' },
      { hue: 'hsl(262, 46%, 56%)', color: '#6c59a7', bg: '#eae6f7' },
    ].map((tone) => ({
      display: 'inline-flex',
      alignItems: 'center',
      justifyContent: 'center',
      width: 18,
      height: 18,
      flex: 'none',
      borderRadius: RADIUS.pill,
      background: blend(tone.hue, 'transparent', 16, tone.bg),
      color: blend(tone.hue, TOKEN.text, 55, tone.color),
      fontSize: TYPE.dot,
      fontWeight: 600,
      lineHeight: TYPE_LINE.dot + 'px',
      fontVariantNumeric: 'tabular-nums',
    }))

    /** The board's rank badges: the same construction as the detail page's
     *  step dots — a low-saturation tint of one hue per RANK, blue, teal,
     *  green, first to third. Both rails share the hue, so session rank 1 and
     *  model rank 1 read as the same place in the ranking. The first attempt
     *  shrank the colour to the digit alone and the reader read the board as
     *  colourless; the pill carries the tint so the rank legend is visible at
     *  arm's length. */
    const FLOW_RANK_TONES = STEP_DOT_TONES.slice(0, 3)

    const S = {
      // `container-type` makes the panel the measuring stick for the layout
      // queries in ensureStyles: the host's settings dialog is a fixed 800px
      // wide whatever the window is, so a viewport media query never sees the
      // width the panel actually has to work with.
      // position: relative anchors the tier popover to this surface; the
      // popover itself is the LAST child so it paints after the list.
      panel: {
        display: 'flex',
        flexDirection: 'column',
        gap: 16,
        padding: '4px 0 12px',
        color: TOKEN.text,
        minHeight: 0,
        // Fill the host's settings page instead of standing at its own natural
        // height. The mobile settings sheet is the whole screen and the host
        // hands the section a definite height; a panel that stopped early left
        // the lower part of the phone as empty background, with the form cut
        // mid-row at the scroll area's edge — the "显示不全" seen only in the
        // official mobile UI. `border-box` is load-bearing: the panel carries
        // its own vertical padding and must not add it on top of 100%.
        height: '100%',
        boxSizing: 'border-box',
        // A ceiling no real host can feel: every host that hands the section a
        // definite height hands less than the viewport (the desktop dialog is
        // min(800px, 100vh - 48px); the mobile sheet fills a grid whose
        // options row stops under the host's own title and nav), so 100vh
        // never bites there. It bites only where the height above has already
        // degraded to auto — a host whose settings section grows with its
        // content — and there it is the safety net the removed 58vh scroll
        // budget used to be: the panel stops at one viewport and the scroll
        // area below scrolls the list, instead of the dialog stretching past
        // the screen and clipping the tail.
        maxHeight: '100vh',
        containerType: 'inline-size',
        containerName: 'vw-panel',
        position: 'relative',
      },
      // The host dialog grows to fit its content, so rendering hundreds of
      // entries unbounded stretched it past the viewport and clipped the tail.
      // The list/detail region gets its own height budget and scrolls, which
      // keeps the title and toolbar visible while the content moves.
      scrollArea: {
        display: 'flex',
        flexDirection: 'column',
        minHeight: 0,
        // Take the height the panel did not use, rather than a fixed slice of
        // the viewport. On the desktop dialog the two happened to coincide, so
        // the 58vh budget looked harmless; in the full-screen mobile sheet the
        // same budget left the page floating in the top two thirds of the
        // screen while the rest was empty background.
        flex: '1 1 auto',
        overflowY: 'auto',
        overflowX: 'hidden',
        overscrollBehavior: 'contain',
        // The gutter that keeps a card's right edge off the scrollbar. This
        // used to be `paddingRight: 4` plus `marginRight: -4`, an attempt to
        // cancel the padding visually — but a negative margin makes the box
        // itself 4px wider than its column, so the scroll area always reported
        // a scrollWidth 4px over its own width and every container measured
        // "overflowing" by that amount. `scrollbar-gutter` reserves the space
        // in the layout instead of painting past it, which is both what the
        // original wanted and something a container query can see.
        boxSizing: 'border-box',
        scrollbarGutter: 'stable',
      },
      // Every child of the scroll area keeps its natural height. It is a flex
      // column, so its children shrink by default, and a card shorter than its
      // own content — the API-key setup form carries two extra fields — had its
      // box squeezed down to the height budget while its fields kept painting
      // past the card's surface onto the dialog background.
      scrollItem: { flex: 'none' },
      // Grid, not flex-wrap: a wrapped flex row re-flows from the left edge, so
      // 设置/刷新 used to drift away from the right edge they belong on. Four
      // tracks keep the search box, the sync chip, the count and the actions on
      // one line, with the search box as the only flexible one; on a phone the
      // media query below gives the search box a row of its own.
      toolbar: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto auto auto', gap: 8, alignItems: 'center' },
      /**
       * The heading block: the page name, then the build metadata on its own
       * line. The host's settings pages carry a title and a description this
       * way; keeping four items on one line made the header read as a toolbar.
       */
      titleRow: { display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 2, minWidth: 0 },
      /** The page name at the host's settings-page title size (16px). */
      titleHead: { display: 'inline-flex', alignItems: 'baseline', gap: 4, minWidth: 0, whiteSpace: 'nowrap' },
      titleText: { fontSize: 16, fontWeight: 600, letterSpacing: 0.1, color: TOKEN.text },
      /**
       * The package name: secondary grey, regular weight.
       *
       * 12.5px so it sits clearly below the 16px name without dropping to
       * caption size, with 2px of its own left margin — the row's 6px gap plus
       * that extra reads as "same line, weaker voice" instead of as another
       * evenly-spaced sibling.
       */
      titlePackage: { fontSize: 12.5, color: TOKEN.text2, letterSpacing: 0.05 },
      /**
       * The title row's secondary cluster: version, then the repo link.
       *
       * `inline-flex` with a 6px gap keeps the two in one unit that wraps as a
       * whole; without it the version could end a line and the link start the
       * next, which reads as two unrelated notes rather than one.
       */
      // `baseline`, not `center`: the group mixes 12.5px (the package) with
      // 11.5px (version, link) and 2px dots. Centring each item in the line box
      // puts their optical centres together but leaves their baselines apart, so
      // the row reads as slightly staggered letters. A shared baseline is what
      // makes mixed sizes look set rather than assembled.
      titleMeta: { display: 'inline-flex', alignItems: 'baseline', gap: 5, minWidth: 0, whiteSpace: 'nowrap' },
      /** The build number: monospace digits so a version never shifts the row. */
      titleVersion: { fontSize: 11.5, color: TOKEN.text2, fontVariantNumeric: 'tabular-nums', letterSpacing: 0.05 },
      /** The separator between version and link — the host's own 2px caption dot. */
      // A dot has no baseline of its own, so it is nudged up to the optical
      // middle of the text beside it when the row is baseline-aligned.
      titleDot: { width: 2, height: 2, borderRadius: 1, background: TOKEN.text2, opacity: 0.55, flex: 'none', alignSelf: 'center' },
      /**
       * The repo link. Underlined only on hover: an always-underlined link next
       * to the heading reads as a mis-styled title.
       *
       * Colour is the DEFAULT ink, not the link blue: this line sits beside a
       * version number that is already secondary grey, and a blue link there
       * turned the smallest text in the panel into its loudest element. Ink at
       * the same weight as the version keeps the row calm; the GitHub mark and
       * the hover underline are what say "this is a link".
       */
      titleLink: {
        display: 'inline-flex',
        // `baseline`, not `center`: the label is text and has to sit on the
        // row's baseline like the package name and the version beside it. The
        // mark inside is nudged back to the text's optical centre below.
        alignItems: 'baseline',
        gap: 4,
        fontSize: 12.5,
        color: TOKEN.text2,
        textDecoration: 'none',
        cursor: 'pointer',
        borderRadius: RADIUS.xs,
        transition: 'color .12s ease',
      },
      /** Keeps 设置/刷新 together and right-aligned when the row wraps.
       *  `flexWrap` is here so a phone-width row can fold the three buttons
       *  onto a second line instead of squeezing the count beside them until
       *  it reads "共 4". */
      toolbarActions: { display: 'flex', gap: 8, justifyContent: 'flex-end', flexShrink: 1, flexWrap: 'wrap', minWidth: 0 },

      /**
       * The view strip: 密码列表 / 脱敏轨迹.
       *
       * Copied from the host's own tab strip rather than invented — 22px
       * between labels, 13px type on a 20px line, a 7/1/9 padding box and a
       * 2px underline sitting on the container's hairline (the underline is
       * drawn by the stylesheet at bottom:-1px so it covers the rule instead
       * of floating above it). Those numbers are what make the two strips read
       * as the same component when the settings dialog shows both.
       *
       * The strip sits between the heading and the toolbar, which is the one
       * place in the panel that is chrome for both pages: the toolbar's search
       * box filters the list that the trail page still shows on the left.
       *
       * The strip is chrome, not a scroller, so it carries no overflow rule at
       * all. The `overflow-x: auto` it once carried made it a scroll container
       * on both axes (one non-visible axis computes the other to auto), and it
       * even had real overflow to fling — the active underline pokes 1px past
       * the row and fractional flex widths add subpixel slack — so on iOS a
       * swipe nudged the strip itself and rubber-banded it back while the page
       * under it stood still. With no scroller of its own, a pan over the
       * strip chains to the page like over any other fixed furniture.
       */
      tabs: { display: 'flex', alignItems: 'flex-end', gap: 22, marginTop: 2, borderBottom: `0.5px solid ${TOKEN.border}`, minWidth: 0 },
      // position+z-index here is load-bearing on iOS WebKit: the panel root
      // is a size container (`containerType: inline-size`), and iOS Safari
      // (PWA standalone in particular) paints absolutely-positioned
      // descendants of a size container UNDER later static siblings — the
      // permission dropdown opened but rendered behind the toolbar. Making
      // the strip an explicit stacking context lifts the dropdown above the
      // page body on every engine; nothing else overlaps the strip.
      tabsRow: { display: 'flex', alignItems: 'flex-end', gap: 10, marginTop: 2, borderBottom: `0.5px solid ${TOKEN.border}`, minWidth: 0, position: 'relative', zIndex: 1 },
      /**
       * One tab. No border, no background: the stylesheet owns both (hover
       * wash, the active underline) and an inline transparent would outrank
       * them — the same trap the rail rows already document.
       */
      tab: {
        position: 'relative',
        padding: '7px 1px 9px',
        border: 0,
        color: TOKEN.text3,
        font: 'inherit',
        fontSize: 13,
        lineHeight: '20px',
        cursor: 'pointer',
        whiteSpace: 'nowrap',
      },
      /**
       * The trail page: an overview of everywhere the vault was masked. One
       * column — a board that reads left to right as data → gate → models,
       * then the ledger of rows behind it.
       *
       * One column, not the list page's two: this page is not about one entry.
       * It answers "how much left this machine, and by which conversation and
       * model" — which is a page you read top to bottom, not a list beside a
       * detail pane.
       */
      trailPage: { display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 },
      /**
       * The one number the page is about. 32px is the largest type in the
       * panel on purpose: everything else here is context for it, and a
       * count set at body size in a card full of body text reads as a label
       * rather than as the answer.
       */
      heroNum: { fontSize: TYPE.hero, fontWeight: 620, lineHeight: '34px', letterSpacing: '-.6px', fontVariantNumeric: 'tabular-nums', color: TOKEN.text },
      heroNumSuffix: { fontSize: TYPE.body, color: TOKEN.text2, marginLeft: 2 },
      metricValue: { fontSize: TYPE.metric, fontWeight: 600, fontVariantNumeric: 'tabular-nums', lineHeight: TYPE_LINE.metric + 'px', color: TOKEN.text },
      metricLabel: { fontSize: TYPE.caption, color: TOKEN.text2, lineHeight: TYPE_LINE.caption + 'px' },
      /**
       * 7天 / 30天. A pill of two segments, both always visible: a dropdown
       * would hide the alternative behind a click for a choice of two.
       */
      rangeGroup: { display: 'inline-flex', alignItems: 'center', gap: 2, padding: 2, border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.pill },
      rangeButton: {
        height: 24,
        padding: '0 10px',
        border: 0,
        borderRadius: RADIUS.pill,
        // No background here on purpose: the open segment's plate comes from
        // the stylesheet, and an inline `background: transparent` outranks it
        // (inline styles beat selectors), which painted the plate away. The
        // base `.vw-root button` rule already supplies "transparent" for the
        // resting state.
        color: TOKEN.text2,
        font: 'inherit',
        fontSize: TYPE.caption,
        lineHeight: '24px',
        cursor: 'pointer',
        whiteSpace: 'nowrap',
      },
      /** The ledger: a header strip and one row per mask. */
      ledger: { border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.lg, background: TOKEN.bg, overflow: 'hidden', minWidth: 0 },
      /** The ledger's head strip: the title on the left and — while a board row
       *  is acting as a filter — the chip that undoes it on the right. */
      ledgerTitleRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, padding: '12px 14px 0', minWidth: 0 },
      ledgerTitle: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, minWidth: 0 },
      /** The filter chip is the discoverable way back out: a short blue-tinted
       *  token — the info wash the page already reserves for "this was the
       *  masked part" — naming the KIND of filter, with the full name riding
       *  the tooltip. (The board row toggles too, but a reader who has
       *  forgotten where the filter came from still finds the chip where the
       *  list is.) It is deliberately not the long gray capsule a full name
       *  made of it: the name already fills every narrowed ledger row. */
      // `fontFamily` spelled out, never the `font` shorthand: written after
      // font-size it resets the size to the inherited 13px — the ledger row
      // button's comment warns about exactly this, and the chip grew large
      // enough for the reader to notice before the warning was heeded.
      filterChip: { display: 'inline-flex', alignItems: 'center', gap: 5, flex: 'none', height: 20, padding: '0 5px 0 9px', border: 0, borderRadius: RADIUS.pill, background: TOKEN.infoBg, color: TOKEN.text, fontSize: TYPE.caption, lineHeight: '16px', fontFamily: 'inherit', cursor: 'pointer', minWidth: 0 },
      filterChipText: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      filterChipX: { flex: 'none', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', width: 14, height: 14, borderRadius: RADIUS.pill, color: TOKEN.text2, fontSize: 10 },
      // Title-row permission dropdown: the tier is the menu's label, so the
      // reader sees both "what is set" and "where to change it" in one place.
      // touchAction: manipulation — iOS PWA treats quick re-taps on small
      // controls as double-tap-zoom candidates; the pill is 24px tall.
      permissionMenuButton: { display: 'inline-flex', alignItems: 'center', gap: 6, height: 24, padding: '0 9px', border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.pill, background: 'transparent', color: TOKEN.text2, fontSize: TYPE.caption, lineHeight: '16px', fontFamily: 'inherit', cursor: 'pointer', whiteSpace: 'nowrap', touchAction: 'manipulation' },
      // The tier popover: the original small card, hung from the pill's
      // bottom-right. `transform` gives it a compositing layer of its own —
      // together with being the panel's last child, that is what keeps it
      // above the (composited) scroll area on iOS WebKit.
      // No z-index and no transform on purpose: iOS WebKit stops painting a
      // promoted layer inside this size-container (the same trap that ate the
      // sync dot), so the card relies on paint ORDER alone — it is the panel's
      // last child, so it is drawn after everything else in the tree.
      permissionPopover: { position: 'fixed', zIndex: 4000, minWidth: 168, boxSizing: 'border-box', display: 'flex', flexDirection: 'column', gap: 2, padding: 4, border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.sm ?? 8, background: TOKEN.bg, boxShadow: '0 8px 24px rgba(0,0,0,.18)' },
      permissionOption: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, width: '100%', minHeight: 30, padding: '6px 9px', border: 0, borderRadius: RADIUS.sm ?? 8, background: 'transparent', color: TOKEN.text, fontSize: 12.5, fontFamily: 'inherit', textAlign: 'left', cursor: 'pointer' },
      permissionConfirmBox: { margin: '4px 4px 2px', padding: '8px 8px 6px', borderTop: `1px solid ${TOKEN.border}`, display: 'flex', flexDirection: 'column', gap: 6 },
      // The head's grid is the row's grid: LEDGER_GRID, spelled once above, so a
      // column added to one is added to the other in the same edit.
      ledgerHead: { display: 'grid', gridTemplateColumns: LEDGER_GRID, gap: 10, padding: '8px 14px', fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, borderBottom: `1px solid ${TOKEN.border}`, marginTop: 10 },
      /** What the ledger says instead of rows, when the window holds nothing. */
      ledgerEmpty: { padding: '16px 14px 18px', fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2 },
      ledgerRow: { ...LEDGER_ROW },
      /**
       * The burst's size: a right-aligned figure, so the column reads as a
       * column. At the metric weight rather than the quiet grey it used to
       * carry — it is the number the row exists for, and it was the smallest
       * thing in the row.
       */
      ledgerCount: { fontSize: TYPE.body, fontWeight: 600, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text, fontVariantNumeric: 'tabular-nums', textAlign: 'right', whiteSpace: 'nowrap' },
      ledgerCell: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: TOKEN.text },
      // The same rung as the three cells beside it. A row is one line of one
      // table, so a row where the first cell is set smaller than the rest is
      // the exact thing that made this page's type look assembled from parts.
      // The time still steps back — through colour, which is free.
      ledgerTime: { fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' },
      /**
       * The ledger's foot: how long the list is on the left, the pages on the
       * right.
       *
       * The count is not decoration. A table that stops at forty rows looks
       * finished, and the reader has no way to tell a quiet week from a page
       * they have not turned. The foot sits inside the card so it shares its
       * border, and wraps rather than clipping at panel width — at 420px the
       * pages and the count cannot share a line.
       */
      ledgerFoot: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap', padding: '9px 14px', borderTop: `1px solid ${TOKEN.border}` },
      ledgerFootText: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums' },
      /** The page numbers: a row of small squares, the open one on a plate. */
      pager: { display: 'inline-flex', alignItems: 'center', gap: 2, flexWrap: 'wrap', justifyContent: 'flex-end' },
      pagerButton: {
        minWidth: 24,
        height: 24,
        padding: '0 6px',
        border: 0,
        borderRadius: RADIUS.sm,
        // No background here: hover and the open page both paint a plate from
        // the stylesheet, and an inline value would win over it. See rangeButton.
        color: TOKEN.text2,
        font: 'inherit',
        fontSize: TYPE.caption,
        lineHeight: '24px',
        fontVariantNumeric: 'tabular-nums',
        cursor: 'pointer',
        whiteSpace: 'nowrap',
      },
      /** The pair that steps one page. Square, like the toolbar's icons. */
      pagerStep: {
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: 24,
        height: 24,
        padding: 0,
        border: 0,
        borderRadius: RADIUS.sm,
        // No background here either, so the shared button hover can paint one.
        color: TOKEN.text2,
        cursor: 'pointer',
        flex: 'none',
      },
      /** An elided run of pages, "…" — a gap, not a control. */
      pagerGap: { minWidth: 24, height: 24, lineHeight: '24px', textAlign: 'center', fontSize: TYPE.caption, color: TOKEN.text2 },
      /**
       * The ledger's row, as the way in.
       *
       * A button rather than a div with a click handler, so the keyboard and the
       * screen reader get it for free — the row is the page's only navigation
       * into a burst, and a pointer-only target would hide the whole detail page
       * from anyone not using a mouse. The grid repeats the head's columns
       * exactly, so a row that became a control still lines up with the ones
       * above it.
       */
      ledgerRowButton: {
        ...LEDGER_ROW,
        width: '100%',
        textAlign: 'left',
        // No `font: inherit` here, on purpose. It is a shorthand: written after
        // the spread it rewrote font-size and line-height back to "inherit",
        // which lifted the two text columns to the panel's 13px while the time
        // and count cells kept LEDGER_ROW's 11.5 — four sizes in one row, and
        // the exact unevenness this page was read for. The stylesheet rule for
        // [data-vw-trail-row] still inherits family and weight; the inline size
        // outranks it, which is what a row should keep.
        // The base button rule draws a full border; the row's own hairline is
        // the one the stylesheet gives every row but the first, so it is set
        // back here rather than fought in the stylesheet.
        // Inset by the same 6px the board rows sit in, with the same 12px
        // rounding, so a hover reads as one gesture across the page; the
        // padding gives the 6px back, keeping the columns on the head's grid.
        // No inline `background` either — an inline transparent outranks the
        // base rule's hover wash and the row hovered with no feedback.
        width: 'calc(100% - 12px)',
        margin: '0 6px',
        padding: '9px 8px',
        border: 0,
        borderTop: `1px solid ${TOKEN.border}`,
        cursor: 'pointer',
        borderRadius: RADIUS.md,
      },
      /** The detail page: head, steps, then the two columns. */
      detailPage: { display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 },
      detailHead: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap', minWidth: 0 },
      /** Back out of the row: a pill, because it is a way and not a switch. */
      detailBack: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: 4,
        height: 26,
        padding: '0 10px 0 6px',
        border: `1px solid ${TOKEN.border}`,
        borderRadius: RADIUS.pill,
        background: TOKEN.bg,
        color: TOKEN.text,
        font: 'inherit',
        fontSize: TYPE.caption,
        fontWeight: 600,
        lineHeight: '18px',
        cursor: 'pointer',
        whiteSpace: 'nowrap',
        flex: 'none',
      },
      detailCrumb: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums', minWidth: 0 },
      detailStepNav: { display: 'inline-flex', alignItems: 'center', gap: 4, flex: 'none' },
      detailStepBtn: {
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: 26,
        height: 26,
        padding: 0,
        border: `1px solid ${TOKEN.border}`,
        borderRadius: RADIUS.sm,
        background: TOKEN.bg,
        color: TOKEN.text2,
        cursor: 'pointer',
        flex: 'none',
      },
      /**
       * The five steps on one line, five equal columns.
       *
       * Equal, not weighted: the shared grid lines and the equal gaps are what
       * make the row read as one ruler. A weighted grid (max-content for the
       * short steps, the spare width to the model step) gave every step its
       * own width and the row a ragged, unevenly spaced rhythm.
       *
       * The price of equality is a narrow fifth: a long model id truncates in
       * the sub-line (the title keeps the whole value) instead of wrapping the
       * row to two heights. Below 560px the container query in ensureStyles
       * takes the steps over and lays them out as an auto-fitting grid — see
       * [data-vw-detail-steps] there, and keep the two in step if either
       * changes.
       *
       * No connectors between them: a hairline in a grid has to be inside a
       * cell and ends up hanging off the last one. The numbered dots already
       * say "in order" — their five hues (STEP_DOT_TONES) are sequence
       * colours, one per rank, not states.
       */
      detailSteps: { display: 'grid', gridTemplateColumns: 'repeat(5, minmax(0, 1fr))', columnGap: 12, rowGap: 10, minWidth: 0 },
      detailStep: { display: 'flex', alignItems: 'flex-start', gap: 6, minWidth: 0 },
      detailStepBody: { display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0, flex: '1 1 auto' },
      /** The label shrinks before the number does, and never takes a line of its
       *  own: the number, the label and the sub-line are one step, not three. */
      detailStepLabel: { fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' },
      /** The sub-line holds to one line and truncates with a tooltip (the full
       *  value rides the element's title): five steps each wrapping to their
       *  own height is the raggedness this row exists to remove. */
      detailStepSub: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' },
      /**
       * The two columns: the changed text, and how each value was hidden.
       *
       * Equal halves rather than 1.4/1. Inside a 609px panel the old ratio left
       * the right column 249px, which is narrower than a fingerprint chip plus
       * the sentence explaining it — the description wrapped to three lines per
       * field and the column read as a squeezed afterthought. 298/298 fits both
       * jobs, and the log window on the left is still ~42 monospaced characters.
       */
      // The request side carries the code excerpt and needs the spare width;
      // the value cards are short labels and a placeholder. 1.4:1 keeps the
      // left column from wrapping a compact JSON line into five rows.
      detailCols: { display: 'grid', gridTemplateColumns: 'minmax(0, 1.4fr) minmax(0, 1fr)', gap: 12, minWidth: 0, alignItems: 'start' },
      detailCard: { display: 'flex', flexDirection: 'column', gap: 10, border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.lg, background: TOKEN.bg, padding: '12px 14px', minWidth: 0 },
      /** A column title is what the column is, not a footnote about it: body
       *  weight in the text colour, so it reads above the hint under it instead
       *  of at the same size as the fingerprint chips below. */
      detailCardTitle: { fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text, fontWeight: 500 },
      detailCardHint: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2 },
      detailEmpty: { fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2 },
      /** "show the rest of it": a text control, not a bordered button — it sits
       *  at the end of a list of log windows, and a box there reads as one more
       *  window. Left-aligned in a column flex parent, so alignSelf keeps it from
       *  stretching across the card. */
      detailFold: {
        alignSelf: 'flex-start',
        display: 'inline-flex',
        alignItems: 'center',
        gap: 4,
        flex: 'none',
        padding: '2px 0',
        border: 'none',
        background: 'transparent',
        color: TOKEN.accent,
        fontSize: TYPE.caption,
        lineHeight: TYPE_LINE.caption + 'px',
        cursor: 'pointer',
      },
      /** "the same text, again": the repeat count on a folded window. */
      detailInkRepeat: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, whiteSpace: 'nowrap' },
      /** One occurrence: a caption over the log text around the mask. */
      detailInk: { display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 },
      detailInkHead: { display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8, minWidth: 0 },
      detailInkPlace: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, whiteSpace: 'nowrap' },
      detailInkTime: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' },
      detailInkText: {
        // Body, not caption. This window is what the page is FOR, and the
        // overview it was opened from reads at body size — so starting it at
        // caption made the page shrink on the way in, which is the unevenness a
        // reader feels first. A monospaced face is also visually smaller than
        // the same size in a proportional one, so caption here read as smaller
        // still.
        fontSize: TYPE.body,
        lineHeight: TYPE_LINE.body + 'px',
        color: TOKEN.text2,
        // The window is the log line made readable: JSON braces and quotes,
        // real newlines, two-space indent. It stays pre-wrapped and monospaced
        // so code keeps its shape at panel width without a horizontal scrollbar.
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
        overflowWrap: 'anywhere',
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      },
      /** The mask itself, marked in the middle of the text it replaced. */
      detailNeedle: { color: TOKEN.text, background: TOKEN.infoBg, borderRadius: RADIUS.xs, padding: '0 3px', fontWeight: 600 },
      /** One value: what it was, the placeholder that stood in for it, and
       *  whether it came back. Three lines, not five — see valueBlock. */
      detailValue: { display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 10, borderTop: `1px solid ${TOKEN.border}`, minWidth: 0 },
      detailValueHead: { display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8, minWidth: 0 },
      detailValueKind: { fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text, fontWeight: 500 },
      detailValueCount: { flex: 'none', fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' },
      detailValueCode: {
        // The placeholder itself, monospaced so the {{BW_…}} shape reads as a
        // machine token rather than as prose. Broken anywhere: a long tag must
        // lengthen the line, never push the column wide.
        fontSize: TYPE.body,
        lineHeight: TYPE_LINE.body + 'px',
        color: TOKEN.text2,
        wordBreak: 'break-all',
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      },
      detailValueRow: { display: 'flex', alignItems: 'baseline', gap: 8, fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', minWidth: 0 },
      detailValueKey: { flex: 'none', width: 44, color: TOKEN.text2, whiteSpace: 'nowrap' },
      detailValueVal: { minWidth: 0, color: TOKEN.text2, wordBreak: 'break-word' },
      /** The right half of the card's head line: the entry the value belongs to
       *  (elided, it is context not content) and how many spots it filled. */
      detailValueFrom: { flex: '1 1 auto', display: 'flex', alignItems: 'baseline', justifyContent: 'flex-end', gap: 8, minWidth: 0 },
      detailValueOriginName: {
        minWidth: 0,
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        whiteSpace: 'nowrap',
        fontSize: TYPE.caption,
        lineHeight: TYPE_LINE.caption + 'px',
        color: TOKEN.text2,
      },
      /** What stood where: the leading characters of the value the vault still
       *  holds, an arrow, then the placeholder the log kept. Wraps rather than
       *  pushing the column wide — a long tag and a preview do not fit on one
       *  line in a narrow panel, and the arrow reads fine at the break. */
      detailValueCodeRow: { display: 'flex', alignItems: 'baseline', flexWrap: 'wrap', gap: 6, minWidth: 0 },
      detailValueOrigin: {
        minWidth: 0,
        fontSize: TYPE.body,
        lineHeight: TYPE_LINE.body + 'px',
        color: TOKEN.text,
        fontWeight: 500,
        wordBreak: 'break-all',
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      },
      detailValueArrow: { flex: 'none', fontSize: TYPE.body, lineHeight: TYPE_LINE.body + 'px', color: TOKEN.text2 },
      /** One line under a marker: WHY the card shows a marker instead of a
       *  value. Without it a reader sees a password-shaped key with
       *  [REDACTED:BW] and has to guess whether something was lost. */
      detailValueHint: { fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2 },
      /**
       * The masking board: one card that reads left to right as
       * data → gate → the models that received the request.
       *
       * It replaced the decorative river that used to sit here. The river said
       * "there was a lot of movement" but could not name a single conversation
       * or model; the board draws the actual top three of each and lets them
       * cross the gate they really crossed. The bar chart under the headline
       * keeps the time dimension the river used to carry, at a size that still
       * fits above the ledger.
       */
      board: {
        display: 'flex',
        flexDirection: 'column',
        gap: 16,
        minWidth: 0,
        padding: '16px 18px',
        border: `1px solid ${TOKEN.border}`,
        borderRadius: RADIUS.lg,
        background: TOKEN.bg,
        boxSizing: 'border-box',
      },
      boardHead: { display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 12, minWidth: 0 },
      boardTitle: { fontSize: 15, lineHeight: '20px', fontWeight: 650, letterSpacing: '.01em', color: TOKEN.text },
      boardTagline: { marginTop: 4, fontSize: TYPE.body, lineHeight: '17px', color: TOKEN.text2 },
      /**
       * The headline and the daily bars: two readings of the same window.
       * The bars take the right side on a wide panel and drop below the number
       * when the panel is narrow (see the container query at the end).
       */
      boardStats: { display: 'grid', gridTemplateColumns: 'minmax(0, 1.05fr) minmax(150px, 0.95fr)', gap: 18, alignItems: 'end', minWidth: 0 },
      boardTotal: { display: 'flex', alignItems: 'baseline', gap: 6, minWidth: 0, flexWrap: 'wrap' },
      boardMetrics: { display: 'flex', gap: 18, flexWrap: 'wrap', marginTop: 7 },
      chart: { display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 },
      chartBars: {
        display: 'flex',
        alignItems: 'flex-end',
        gap: 3,
        height: 46,
        paddingBottom: 1,
        borderBottom: `1px solid ${TOKEN.border}`,
        minWidth: 0,
      },
      chartBarSlot: { flex: '1 1 0', minWidth: 0, height: '100%', display: 'flex', alignItems: 'flex-end', justifyContent: 'center' },
      // Each bar rises once when the reply lands. The delay is set per bar in
      // the component so seven bars read as a small wave rather than a flash.
      // The bar spans part of its slot, not all of it: a full-slot bar reads as
      // a solid block, a slim one vanishes at thirty bars — about five eighths
      // keeps the column look with air between the bars at every panel width.
      chartBar: {
        display: 'block',
        width: '62%',
        borderRadius: '2px 2px 0 0',
        background: TOKEN.info,
        opacity: 0.42,
        transformOrigin: 'bottom',
        animation: 'vw-bar-rise .45s cubic-bezier(.2,.7,.3,1) both',
      },
      // The axis mirrors the bars' geometry — same flex slots, same gap — so a
      // label sits under the bar it names instead of drifting to the chart
      // edge. A label wider than its slot (thirty bars on a phone) spills
      // symmetrically; the board padding absorbs the spill at the edges.
      chartAxis: { display: 'flex', gap: 3, fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, fontVariantNumeric: 'tabular-nums' },
      chartAxisSlot: { flex: '1 1 0', minWidth: 0, display: 'flex', justifyContent: 'center', whiteSpace: 'nowrap' },
      /**
       * The flow: conversations on the left, models on the right, one gate in
       * the middle. The gate column is a fixed-width track so the SVG's
       * percentage coordinates line up with the DOM label rows at every panel
       * width — no measured positions, no ResizeObserver.
       */
      flow: {
        display: 'grid',
        gridTemplateColumns: 'minmax(0, 1fr) clamp(88px, 26%, 180px) minmax(0, 1fr)',
        minWidth: 0,
        paddingTop: 12,
        borderTop: `1px solid ${TOKEN.border}`,
      },
      flowCol: { display: 'flex', flexDirection: 'column', minWidth: 0 },
      flowColTitle: { height: 20, display: 'flex', alignItems: 'center', paddingLeft: 6, fontSize: TYPE.caption, lineHeight: TYPE_LINE.caption + 'px', color: TOKEN.text2, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' },
      flowEmpty: { padding: '10px 0', fontSize: TYPE.body, lineHeight: '17px', color: TOKEN.text2 },
      // Every row carries the same 6px inset, so the hover wash on a button row
      // does not put its text on the wash's very edge and the plain rows (an
      // empty slot, "another N") line up with the buttons beside them.
      flowRow: { position: 'relative', height: 38, display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, padding: '0 6px' },
      /** The board row as a control: the row narrows the ledger below, so it is
       *  a real button and the keyboard comes free. Its wash — hover and the
       *  active filter alike — is the stylesheet's, keyed on data-active; the
       *  transition rides inline so the wash fades rather than pops. No
       *  inline `background` on purpose: an inline transparent outranks the
       *  stylesheet's hover rule, and the first version of this row hovered
       *  with no visible feedback at all. */
      flowRowButton: {
        position: 'relative',
        height: 38,
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        minWidth: 0,
        padding: '0 6px',
        width: '100%',
        border: 0,
        textAlign: 'left',
        font: 'inherit',
        color: 'inherit',
        cursor: 'pointer',
        // The wash's rounding matches the host's own sidebar rows (12px): the
        // reader pointed at one of those as the hover they wanted, and a 4px
        // corner on a 38px row read as a stripe, not a card.
        borderRadius: RADIUS.md,
        transition: 'background-color var(--vw-fast) var(--vw-ease)',
      },
      flowName: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: TYPE.body, lineHeight: '17px', color: TOKEN.text },
      flowCount: { flex: 'none', marginLeft: 'auto', fontSize: TYPE.body, lineHeight: '17px', fontWeight: 600, color: TOKEN.text, fontVariantNumeric: 'tabular-nums' },
      flowOtherName: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: TYPE.body, lineHeight: '17px', color: TOKEN.text2 },
      flowOtherCount: { flex: 'none', marginLeft: 'auto', fontSize: TYPE.body, lineHeight: '17px', fontWeight: 400, color: TOKEN.text2, fontVariantNumeric: 'tabular-nums' },
      flowGate: { position: 'relative', display: 'flex', alignItems: 'center', justifyContent: 'center', alignSelf: 'stretch', minWidth: 0, overflow: 'hidden' },
      flowRibbons: { position: 'absolute', inset: 0, width: '100%', height: '100%', display: 'block', overflow: 'visible', pointerEvents: 'none' },
      // The line fades at both ends so it does not look like a table border
      // that happened to fall in the middle of the card.
      flowGateLine: {
        position: 'absolute',
        top: 0,
        bottom: 0,
        left: '50%',
        width: 1,
        background: TOKEN.info,
        opacity: 0.18,
      },
      // The halo gets its own box, separate from the ribbons SVG: that one
      // stretches its viewBox across the gate's full width
      // (`preserveAspectRatio="none"`), so a ring drawn in it turns into a
      // wide ellipse on a desktop-width gate — measured 1.8:1, which read as
      // a squashed oval. This box keeps its own aspect and scales uniformly;
      // the ring is a deliberate mild ellipse (a little wider than tall), not
      // a perfect circle.
      flowHaloSvg: {
        position: 'absolute',
        left: '50%',
        top: '50%',
        width: 132,
        height: 116,
        marginLeft: -66,
        marginTop: -58,
        overflow: 'visible',
        pointerEvents: 'none',
      },
      flowGateMark: {
        // No z-index on purpose: the badge is the gate's LAST child, so
        // `position: relative` alone paints it above the ribbons SVG and the
        // seam — on every engine, by plain document order. A z-index here
        // promoted it to its own layer inside this size container, and iOS
        // PWA stops painting promoted layers outright (the same measured trap
        // that ate the sync dot — see the sync-dot block and permissionPopover
        // in this file), which is why the whale could vanish from the board on
        // the phone while the desktop kept it.
        position: 'relative',
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: 40,
        height: 40,
        borderRadius: RADIUS.pill,
        border: `1px solid ${TOKEN.border}`,
        background: TOKEN.bg,
        color: TOKEN.text,
        boxShadow: '0 4px 16px rgba(20, 30, 60, .08), 0 0 0 5px rgba(65, 118, 230, .05)',
      },
      // Two-colour route: the left half is grey (before masking), the right
      // half is blue (after masking). One particle runs over the whole route,
      // so the eye reads "entered as plaintext → came out masked" in one move.
      flowTrackBefore: {
        fill: 'none',
        stroke: TOKEN.text2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        opacity: 0.42,
      },
      flowTrackAfter: {
        fill: 'none',
        stroke: TOKEN.info,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        opacity: 0.42,
      },
      // One SVG circle per connection, carried by <animateMotion>: a real
      // point on the path, not a dashed stroke, so it is visible on both
      // halves of the two-colour rail and genuinely crosses the hub.
      flowParticle: {
        fill: FLOW_PARTICLE,
        opacity: 0.9,
        filter: 'drop-shadow(0 0 1.5px ' + FLOW_PARTICLE + ')',
      },

      /**
       * The panel body: the sidebar and the list, side by side once the panel
       * itself is wide enough for both (see the container queries in
       * ensureStyles — the host dialog is a fixed 800px, so the window width
       * says nothing about the room the panel has).
       *
       * Every track is `minmax(0, …)`: a bare `1fr` floors at min-content, so
       * one long URL in a row would widen the column past the host dialog —
       * the same reason the old body was a single column.
       */
      body: { display: 'grid', gridTemplateColumns: 'minmax(150px, 184px) minmax(0, 1fr)', gap: 16, alignItems: 'start', minWidth: 0 },
      /** The sidebar: one row per place, carrying the host's own count. */
      // The rail is sticky, not just laid out in sync with the list: the
      // list lives in the same scroll container, so without it the places
      // scrolled away with the entries and the user lost the filter he was in.
      // Sticky only works once the rail's parent (the body grid) is the natural
      // height of the whole column, which is what scrollItem is for. The phone
      // query below drops back to static, because on a narrow panel the rail
      // belongs above the list and must move with it.
      // `border-box` is load-bearing: the rail is a flex column with its own
      // padding and hairline border, and a content-box rail inside the body
      // grid's single `minmax(0, 1fr)` track came out 4px wider than the
      // column at every width below the rail's breakpoint — enough to push the
      // right hairline and its rounded corner past the panel's edge.
      nav: { position: 'sticky', top: 0, display: 'flex', flexDirection: 'column', gap: 2, boxSizing: 'border-box', width: '100%', border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.lg, background: TOKEN.bg, padding: 6, minWidth: 0 },
      navRow: {
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        width: '100%',
        // Same reason as S.listRow: the row is `width:100%` with its own
        // padding, so it has to be border-box. The real row is a <button> and
        // gets that from the UA stylesheet, but the rail's *ghost* rows (the
        // ones drawn while the counts are in flight) are <div>s — without this
        // they came out 20px wider than the rail and their count bars hung
        // past its right hairline, which is exactly the misalignment the
        // loading rail was reported for.
        boxSizing: 'border-box',
        // The host's settings nav cell is 9px/22px/9px tall on top of a 14px
        // label, i.e. a 40px row with the text optically centred in it. The
        // rail had 13px type on UA `line-height: normal` — a whole size under
        // the host and half a line off centre, which is what read as "the
        // glyphs sit too low unless they are bold". Same numbers here.
        padding: '9px 12px',
        lineHeight: '22px',
        border: 0,
        borderRadius: RADIUS.md,
        // No inline background: the stylesheet owns it (hover and the row in
        // view both paint there), and an inline transparent would outrank it.
        color: TOKEN.text,
        cursor: 'pointer',
        textAlign: 'left',
        // Matches the host's nav cell exactly: 14px on a 22px line.
        fontSize: 14,
        fontWeight: 400,
        minWidth: 0,
      },
      // The row in view is painted by the stylesheet (see the [data-vw-section]
      // rules): the wash and its fallback live there, in one place, not both.
      navRowActive: {},
      /** A group heading inside the sidebar ("类型 (5)", "文件夹 (1)"). */
      // One step under the row, not two: at 14px on a 22px line the row set the
      // scale, and an 11.5px head read as a different document's caption.
      navGroup: { padding: '10px 12px 4px', fontSize: 12, lineHeight: '16px', color: TOKEN.text2, letterSpacing: 0.2 },
      // The rail's marks are quieter than their labels: the label is what is
      // being read, the drawing only helps find the row.
      navIcon: { flex: 'none', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', width: 16, height: 16, color: TOKEN.text2 },
      navIconActive: { color: TOKEN.text },
      navLabel: { flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      /**
       * The count: one flat chip for every place, so a one-digit 回收站 and a
       * three-digit 全部条目 weigh the same and their numbers sit on one line.
       * The box is fixed (min-width + height) and the digits are tabular, so
       * the column of numbers reads down the rail as a column — the sizes used
       * to follow the text, which left each row's number at a different optical
       * size. On the row in view the chip inverts to the panel's own surface,
       * because a bg-2 chip on a bg-2 row would vanish.
       */
      navCount: {
        flex: 'none',
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        boxSizing: 'border-box',
        minWidth: 22,
        height: 20,
        padding: '0 6px',
        borderRadius: RADIUS.pill,
        background: TOKEN.bg2,
        color: TOKEN.text2,
        fontSize: 12,
        fontVariantNumeric: 'tabular-nums',
        lineHeight: 1,
      },
      // On the wash the chip keeps the panel's own surface: a solid bg-2 chip
      // would sit on a wash of similar weight and read as noise, while the
      // surface chip pops on both the wash and the fallback grey.
      navCountActive: { background: TOKEN.bg, color: TOKEN.text },
      /** The list's column, and the row the list and the detail share. */
      main: { display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 },
      /**
       * The content column: one track, because the list and the entry take
       * turns in it. The host dialog is a fixed 800px, and the panel keeps
       * about 560px of that — splitting those 377px of content in two would
       * leave each side too narrow to read a value in.
       */
      split: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 16, alignItems: 'start', minWidth: 0 },
      // A parked page: mounted, so its state, data, scroll memory and running
      // animations all survive a hop to the other tab — but out of the flow,
      // invisible, untouchable and zero-height, so it neither paints nor adds
      // scroll height. display:none would hide it just as well, only coming
      // back replays every entrance animation — exactly the flash a short hop
      // must not have.
      pageHidden: { position: 'absolute', visibility: 'hidden', pointerEvents: 'none', height: 0, overflow: 'hidden', width: '100%', left: 0, top: 0 },
      /** The favicon that replaces the monogram tile once the server has one. */
      avatarImg: { width: 18, height: 18, borderRadius: 3, objectFit: 'contain' },
      /** The same favicon in the detail header's larger 36px tile. */
      avatarImgLg: { width: 22, height: 22, borderRadius: 4, objectFit: 'contain' },
      /**
       * The small control that sits inside a field row: 复制, 显示 / 隐藏, the
       * 验证码 row's copy, 读取这一项.
       *
       * One definition, because they are always seen together. They used to be
       * three nearly-identical literals at 28 / 30 / 32px with 12 / 12.5 / 13px
       * labels, so 显示 beside 复制 in the same row came out at different
       * heights and the pair read as two unrelated controls. Everything in a
       * row now shares this box: same height, same padding, same label size —
       * and `flex: none` so a long value beside them cannot squash either one.
       */
      inlineButton: {
        height: 28,
        padding: '0 11px',
        borderRadius: RADIUS.sm,
        border: `1px solid ${TOKEN.borderStrong}`,
        // Background lives in the stylesheet (the hover wash), as everywhere.
        color: TOKEN.text,
        cursor: 'pointer',
        fontSize: 12,
        lineHeight: 1,
        whiteSpace: 'nowrap',
        flex: 'none',
      },
      /** The copy control beside a code in the 验证码 list — the same box. */
      /**
       * The in-row control as a square icon slot: 28px, same height and radius
       * as inlineButton, with the glyph centred.
       *
       * A square is what lets 显示 and 复制 sit in one row without the pair
       * reading as two different widgets: both are the same box, and the reader
       * tells them apart by the drawing rather than by the width of a word. The
       * label is not lost — it moves into the native tooltip and the accessible
       * name, which is also what an icon-only control is required to carry.
       */
      inlineIconButton: {
        height: 28,
        width: 28,
        padding: 0,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        borderRadius: RADIUS.sm,
        // Same as the toolbar glyph: no chrome at rest, the wash on hover.
        border: '1px solid transparent',
        // Background lives in the stylesheet (the hover wash).
        color: TOKEN.text,
        cursor: 'pointer',
        flex: 'none',
      },
      /**
       * The write actions (编辑 / 归档 / 移入回收站 / 移动到文件夹) as icon
       * buttons: one square each, no label, no border.
       *
       * They used to be plain text buttons of four different widths, and the
       * two longest ("移入回收站", "移动到文件夹") were what pushed the row past
       * the card at phone widths. Four glyphs on one line fix that.
       *
       * 28px is the row-control size the field rows already use, and the
       * border is dropped on purpose: a footer strip of four outlined boxes
       * read as heavy chrome at the bottom of every entry (reported as "肥大"),
       * while a glyph with a hover wash is how a footer toolbar normally looks.
       * The glyph supplies the hit target's meaning, the title supplies the
       * words, and the square keeps the row's rhythm.
       */
      actionBadge: {
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: 28,
        height: 28,
        padding: 0,
        borderRadius: RADIUS.sm,
        border: `0.5px solid ${TOKEN.borderInput}`,
        background: TOKEN.bg,
        color: TOKEN.text2,
        cursor: 'pointer',
        flex: 'none',
        transition: 'background-color .12s ease, border-color .12s ease, color .12s ease, opacity .12s ease',
      },
      /** A destructive action reads as one before it is hovered, not after. */

      // The list and the detail pane are cards in the host's sense: one hairline
      // border, a soft surface, and a generous radius.
      card: { border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.lg, background: TOKEN.bg, overflow: 'hidden' },
      list: { border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.lg, background: TOKEN.bg, overflow: 'hidden' },
      listRow: {
        display: 'flex',
        alignItems: 'center',
        gap: 12,
        width: '100%',
        // The row is `width:100%` with its own padding, so the box model has
        // to be border-box. A <button> row gets that from the UA stylesheet
        // and a <div> row (the 验证码 place, whose rows cannot nest a button)
        // does not: without this the code row was 28px wider than the list
        // and its copy control was clipped at the panel's right edge.
        boxSizing: 'border-box',
        padding: '12px 14px',
        border: 0,
        // No inline background, same reason as S.navRow: hover and the
        // selected row are painted by the stylesheet, which an inline
        // transparent would always outrank.
        color: TOKEN.text,
        cursor: 'pointer',
        textAlign: 'left',
        fontSize: 13.5,
        minWidth: 0,
        // The hover island is positioned against the row, not against a
        // wrapper: the row itself has to be the containing block, otherwise
        // the island would sit outside the list's rounded corners.
        position: 'relative',
      },
      /**
       * The row's hover island: copy the account, copy the password, without
       * opening the card first.
       *
       * It is laid OVER the row's right edge rather than in the flow, because
       * a control that appears on hover must not re-flow the row: an entry
       * whose name is long enough to be clipped would lose its last letters the
       * moment the pointer arrived. The background is the row's own surface, so
       * the island covers the badges underneath instead of stacking on them.
       */
      rowActions: {
        position: 'absolute',
        top: '50%',
        right: 10,
        transform: 'translateY(-50%)',
        // Display is deliberately NOT set here. The island only exists on a
        // device that can hover, and that is a stylesheet decision: the base
        // rule hides it (display: none), the hover media query puts it back.
        // An inline display would beat both and leave a transparent box lying
        // over the row's badges on every touch phone.
        alignItems: 'center',
        gap: 2,
        padding: 2,
        borderRadius: RADIUS.md,
        border: `1px solid ${TOKEN.border}`,
        // The island covers the badges underneath, so it must be opaque — but
        // an opaque surface plate read as a white patch on the hovered row.
        // Layering the same wash over the panel surface reproduces exactly
        // what the row beneath the island is painted with, so the island
        // disappears into the row and only its glyphs show.
        background: 'linear-gradient(var(--dsw-alias-interactive-bg-hover, rgba(38, 49, 72, .06)), var(--dsw-alias-interactive-bg-hover, rgba(38, 49, 72, .06))), ' + TOKEN.bg,
      },
      /**
       * One control inside the hover island: the same quiet square the card's
       * write actions wear, one step smaller (24 vs 28) because it sits on a
       * 36px row instead of a padded card footer.
       */
      rowActionBtn: {
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: 24,
        height: 24,
        padding: 0,
        border: 0,
        borderRadius: RADIUS.sm,
        // Background lives in the stylesheet (the hover wash).
        color: TOKEN.text2,
        cursor: 'pointer',
        flex: 'none',
      },
      listName: { fontSize: 13.5, color: TOKEN.text, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      listMeta: { fontSize: 12, color: TOKEN.text2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },

      avatar: {
        width: 30,
        height: 30,
        borderRadius: RADIUS.sm,
        background: TOKEN.bg2,
        border: `1px solid ${TOKEN.border}`,
        color: TOKEN.text2,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontSize: 12.5,
        fontWeight: 600,
        flexShrink: 0,
      },

      detail: {
        border: `1px solid ${TOKEN.border}`,
        borderRadius: RADIUS.lg,
        background: TOKEN.bg,
        padding: '20px 20px 16px',
        display: 'flex',
        flexDirection: 'column',
        gap: 16,
        minHeight: 200,
        minWidth: 0,
      },
      /**
       * The settings pages — setup, sign-in and two-factor — follow the host's
       * own settings geometry rather than this panel's card language: a page
       * heading, then label/description on the left with the control on the
       * right, one hairline between rows. It is the shape the host's General
       * Settings and permission pages use, and the shape a reader already knows
       * before this plugin's page ever opens.
       */
      // The right inset keeps the page's controls off the panel's scrollbar.
      // An overlay scrollbar paints on top of the content, so the cards used
      // to end flush against it and read as a second vertical border.
      settingsPage: { display: 'flex', flexDirection: 'column', width: '100%', maxWidth: 640, minWidth: 0, paddingRight: 10, boxSizing: 'border-box' },
      settingsHead: { display: 'flex', flexDirection: 'column', gap: 6, padding: '2px 0 12px' },
      settingsHeadRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, minWidth: 0 },
      settingsHeadLeft: { display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 },
      settingsTitle: { fontSize: 16, fontWeight: 600, lineHeight: '22px', letterSpacing: 0.1, color: TOKEN.text },
      settingsHint: { fontSize: 12, lineHeight: '18px', color: TOKEN.text2 },
      headerChip: {
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 5,
        height: 28,
        borderRadius: RADIUS.pill,
        fontSize: 12,
        fontWeight: 500,
        lineHeight: '16px',
        whiteSpace: 'nowrap',
        cursor: 'pointer',
        userSelect: 'none',
        flex: 'none',
        boxSizing: 'border-box',
        transition: 'background-color .12s ease, border-color .12s ease, opacity .12s ease, box-shadow .12s ease',
      },
      headerChipSecondary: {
        padding: '0 12px',
        border: `0.5px solid ${TOKEN.borderInput}`,
        background: TOKEN.bg2,
        color: TOKEN.text2,
      },
      headerChipPrimary: {
        padding: '0 12px',
        border: '1px solid transparent',
        background: TOKEN.accent,
        color: TOKEN.onAccent,
        boxShadow: '0 1px 2px rgba(0, 0, 0, 0.08)',
      },
      settingsSection: { display: 'flex', flexDirection: 'column', width: '100%' },
      settingRow: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 24, padding: '14px 0', borderTop: `0.5px solid ${TOKEN.borderSubtle}`, minWidth: 0 },
      settingText: { display: 'flex', flexDirection: 'column', gap: 4, flex: '1 1 auto', minWidth: 0 },
      settingLabel: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', fontSize: 13, fontWeight: 500, lineHeight: '20px', color: TOKEN.text },
      settingDesc: { fontSize: 12, lineHeight: '18px', color: TOKEN.text2 },
      settingControl: { flex: '0 0 248px', width: 248, maxWidth: '100%', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 6 },
      settingInput: {
        boxSizing: 'border-box',
        height: 34,
        width: '100%',
        padding: '0 12px',
        borderRadius: RADIUS.md,
        border: `0.5px solid ${TOKEN.borderInput}`,
        background: TOKEN.bg3,
        color: TOKEN.text,
        fontSize: 13,
        lineHeight: '20px',
        outline: 'none',
      },
      settingSelect: {
        boxSizing: 'border-box',
        height: 34,
        width: '100%',
        padding: '0 10px',
        borderRadius: RADIUS.md,
        border: `0.5px solid ${TOKEN.borderInput}`,
        background: TOKEN.bg3,
        color: TOKEN.text,
        fontSize: 13,
        lineHeight: '20px',
        outline: 'none',
      },
      settingsFooter: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', paddingTop: 16 },
      permissionCard: { display: 'flex', flexWrap: 'wrap', alignItems: 'flex-start', gap: 16, padding: '14px 16px', borderRadius: RADIUS.md, background: TOKEN.bg2, border: `0.5px solid ${TOKEN.borderSubtle}`, margin: '2px 0 6px' },
      permissionCardText: { display: 'flex', flexDirection: 'column', gap: 4, flex: '1 1 260px', minWidth: 0 },
      // The host-permission note is a footnote to the card, not a second
      // paragraph: a hairline separates it from the tier copy and the small
      // info mark carries the accent so the line does not need a loud colour.
      permissionHostHint: { flexBasis: '100%', display: 'flex', alignItems: 'flex-start', gap: 5, marginTop: 2, paddingTop: 10, borderTop: `0.5px solid ${TOKEN.borderSubtle}`, fontSize: 11.5, lineHeight: '17px', color: TOKEN.text2 },
      permissionHostHintMark: { flex: 'none', display: 'inline-flex', marginTop: 2 },
      permissionCardControl: { flex: '0 0 auto', display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'stretch', marginLeft: 'auto' },
      permissionConfirm: { flexBasis: '100%', display: 'flex', flexDirection: 'column', gap: 8, paddingTop: 10, borderTop: `0.5px solid ${TOKEN.borderSubtle}` },
      /** Section heading inside a card: quiet, not shouty. */
      cardTitle: { fontSize: 15, fontWeight: 600, letterSpacing: 0.1 },
      cardSubtitle: { fontSize: 12.5, color: TOKEN.text2, lineHeight: 1.6 },
      /** A label + control pair, the shape every form field takes. */
      formRow: { display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 },

      // `minmax(0, 1fr)` is essential: a bare `1fr` floors at min-content, so a
      // long URL would widen the whole card and overflow the host dialog.
      // `start` rather than `center`: a row's value can be one line or five
      // (a URL wraps, a note wraps), and centring the label and the controls
      // against a five-line value drops them into the middle of it while a
      // one-line value puts them level with it — the column then has no
      // consistent baseline to read down. Top-aligned, the label and the first
      // line of the value always share a line, and the controls sit level with
      // them, whatever the value's length.
      fieldRow: { display: 'grid', gridTemplateColumns: '92px minmax(0, 1fr) auto', gap: 12, alignItems: 'start', fontSize: 13 },
      fieldLabel: { fontSize: 12, color: TOKEN.text2 },
      fieldValue: { fontSize: 13.5, color: TOKEN.text, overflowWrap: 'anywhere', wordBreak: 'break-word', minWidth: 0 },
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: 12.5 },
      /**
       * The masked value: eight bullets standing in for a secret.
       *
       * The bullets are full-width glyphs at the body size — eight of them
       * measure ~108px, which is wider than the value column a field row has
       * once its label and its two controls have taken their share. The mask
       * then wrapped onto a second line, which does not read as "hidden" but
       * as "this value is broken", and it pushed the buttons down with it. A
       * slightly smaller size with negative tracking brings the run to ~78px:
       * one line at every panel width the row is laid out in.
       */
      mask: { fontSize: 12, letterSpacing: '-0.6px', color: TOKEN.text, overflowWrap: 'normal', wordBreak: 'keep-all', whiteSpace: 'nowrap', minWidth: 0 },
      /** TOTP countdown: a groove-sized box with the remaining seconds in the middle. */
      totpRing: { position: 'relative', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', width: 30, height: 30, flex: 'none' },
      totpRingText: { fontSize: 11.5, fontWeight: 600, lineHeight: 1, fontVariantNumeric: 'tabular-nums' },
      empty: { padding: '32px 16px', textAlign: 'center', color: TOKEN.text2, fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'center' },
      note: { fontSize: 12.5, color: TOKEN.text2, lineHeight: 1.6 },
      hint: { fontSize: 11.5, color: TOKEN.text2, lineHeight: 1.5 },

      button: {
        height: CONTROL_HEIGHT,
        padding: '0 14px',
        borderRadius: RADIUS.md,
        border: `1px solid ${TOKEN.borderStrong}`,
        // Background lives in the stylesheet (the hover wash).
        color: TOKEN.text,
        cursor: 'pointer',
        fontSize: 13,
        whiteSpace: 'nowrap',
      },
      buttonPrimary: {
        height: CONTROL_HEIGHT,
        padding: '0 18px',
        borderRadius: RADIUS.md,
        border: '1px solid transparent',
        background: TOKEN.accent,
        color: TOKEN.onAccent,
        cursor: 'pointer',
        fontSize: 13,
        fontWeight: 500,
        whiteSpace: 'nowrap',
      },
      /**
       * A square icon-only button: the toolbar's three actions.
       *
       * Square so a row of them reads as one control family, and `flex: none`
       * so a narrow panel cannot compress the glyph into a smudge. The label
       * lives in `title`/`aria-label` instead of text, which is what makes the
       * row fit at phone width.
       */
      iconButton: {
        height: CONTROL_HEIGHT,
        width: CONTROL_HEIGHT,
        padding: 0,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        flex: 'none',
        borderRadius: RADIUS.md,
        // A transparent border, not a visible one: a toolbar glyph wears no
        // chrome at rest — the ring was reading as a shadow on every one of
        // them. The border stays in the box so the hover wash has the same
        // geometry and so the ring can come back in focus-visible.
        border: '1px solid transparent',
        // Background lives in the stylesheet (the hover wash).
        color: TOKEN.text,
        cursor: 'pointer',
      },

      ok: { fontSize: 12.5, color: TOKEN.ok },
      error: { fontSize: 12.5, color: TOKEN.err, lineHeight: 1.5 },
      // The dot is an EMPTY span, and iOS WebKit (PWA standalone in particular)
      // sometimes refuses to paint exactly that: an empty element whose
      // background comes from a CSS variable chain. Three independent paint
      // paths — display:block so the 7px applies without relying on
      // flex-blockification, a px radius (50% on a 7px box has bitten old
      // WebKit), and an inset box-shadow in currentColor that fills the circle
      // even when the background path drops it.
      // A plain circle. The inset box-shadow this used to carry (a paint
      // fallback added for the sync dot) filled the 7px box and turned every
      // dot into a rounded SQUARE — the option bullets read as squares. The
      // sync dot has its own SVG disc now, so the fallback is not needed.
      dot: { display: 'block', width: 7, height: 7, borderRadius: '50%', flexShrink: 0 },
      chip: { display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: TOKEN.text, border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.pill, padding: '4px 11px' },
      input: {
        boxSizing: 'border-box',
        height: CONTROL_HEIGHT,
        padding: '0 11px',
        borderRadius: RADIUS.md,
        border: `1px solid ${TOKEN.borderStrong}`,
        background: TOKEN.bg,
        color: TOKEN.text,
        fontSize: 13,
        outline: 'none',
        width: '100%',
      },
      select: {
        boxSizing: 'border-box',
        height: CONTROL_HEIGHT,
        padding: '0 8px',
        borderRadius: RADIUS.md,
        border: `1px solid ${TOKEN.borderStrong}`,
        background: TOKEN.bg,
        color: TOKEN.text,
        fontSize: 13,
        outline: 'none',
        width: '100%',
      },
      /** A select sized to its own content, so the row stays one line on a desktop. */
      filterSelect: {
        boxSizing: 'border-box',
        height: CONTROL_HEIGHT,
        padding: '0 8px',
        borderRadius: RADIUS.md,
        border: `1px solid ${TOKEN.borderStrong}`,
        background: TOKEN.bg,
        color: TOKEN.text,
        fontSize: 13,
        outline: 'none',
        maxWidth: 180,
      },
      /** Inline notice: a quiet card used for banners and the confirm step. */
      banner: { border: `1px solid ${TOKEN.border}`, borderRadius: RADIUS.md, background: TOKEN.bg2, padding: '8px 12px', fontSize: 12.5, color: TOKEN.text2, lineHeight: 1.6 },
      /**
       * The action strip at the foot of the detail pane — a footer, not a
       * section.
       *
       * It used to be a headed block ("操作" + four labelled buttons) that took
       * two lines and sat wherever the fields happened to end. It is now one
       * hairline rule with a single row of icon buttons pinned to its end: the
       * same place in every entry, so the controls are learned once, and one
       * line tall, so the card ends where its content does.
       *
       * The negative margins let the rule reach the card's own edges while the
       * buttons keep the detail pane's inner padding — the same trick the
       * card's top rule uses, and what stops the footer looking inset.
       */
      actions: { display: 'flex', flexDirection: 'column', gap: 10, marginTop: 4, marginInline: -20, paddingInline: 20, borderTop: `1px solid ${TOKEN.border}`, paddingTop: 12 },
      // `minWidth: 0` lets the row actually wrap inside the detail card: a
      // wrapping flex row still measures its longest item, so one wide item
      // pushed the row — and the card with it — past the panel's right edge at
      // phone widths. `justifyContent: flex-end` is what makes it read as a
      // toolbar: the controls sit together at the end of the rule rather than
      // drifting from the left edge.
      actionRow: { display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end', alignItems: 'center', minWidth: 0, maxWidth: '100%' },
      /** The confirmation step: same card, but in the warning colour. */
      confirmBox: { border: `1px solid ${TOKEN.warn}`, borderRadius: RADIUS.md, background: TOKEN.bg, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 8 },
      /** A collapsed section header (attachments, password history). */
      foldHead: { display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, fontWeight: 600, color: TOKEN.text2, background: 'transparent', border: 0, padding: 0, cursor: 'pointer' },
      /** One history row: the password, then when it was retired. */
      historyRow: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8, alignItems: 'center' },
      attachmentRow: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8, alignItems: 'center', fontSize: 12.5 },

      /**
       * The loading placeholder: a grey bar standing in for a line of text.
       *
       * Every surface that used to print the word "同步中" now draws the shape
       * of what is coming instead. A word in the middle of a blank card is the
       * one thing that makes a panel feel like a web page waiting on a server;
       * a placeholder with the right silhouette reads as the content arriving.
       * The pulse is in the stylesheet, so a reader who asked for reduced motion
       * gets a static bar rather than a blinking one.
       */
      // The host's border colour, not `bg2`. `bg2` is a layer tint (#f5f5f5 on
      // a white surface), and a bar painted in it is invisible on the panel's
      // own background: the rail then reads as an empty box rather than as
      // "still loading". The border token is by definition visible against the
      // surface it borders, in both themes, and no browser-support question
      // attaches to it the way it would to a colour mix.
      // The skeleton's ink. It was TOKEN.bg2 (a near-white layer colour) and
      // then TOKEN.border, and both were too pale once the shared pulse halved
      // them: #d9d9d9 at 50% opacity lands on #ececec, which on a white panel is
      // a placeholder nobody can see — the shape of a loading panel that reads
      // as an empty one. The strong border keeps a visible bar through the
      // whole pulse (175 by 225) without competing with real text, and it is a
      // themed token, so the dark theme gets a bar that reads there too.
      skeletonBar: { height: 10, borderRadius: 999, background: SKELETON_INK, flex: 'none' },
      /**
       * A skeleton line: label column + value bar, one per field row.
       *
       * The columns are S.fieldRow's, not a copy with a guess in it. The ghost
       * row used to reserve a fixed 28px third column for a control it does not
       * have, which squeezed the value column 40px narrower than the answered
       * row's — so the placeholder's bars and the real values did not start or
       * end in the same place, and the card visibly re-laid itself out at the
       * moment the answer arrived. 'start' matches too: a real row puts the
       * label and the value flush with the row's top edge, and a ghost row
       * centred in a taller box does not.
       */
      skeletonField: { display: 'grid', gridTemplateColumns: '92px minmax(0, 1fr) auto', gap: 12, alignItems: 'start' },
      /** The list's own placeholder row: avatar tile + two bars + the chevron slot. */
      skeletonRow: { display: 'flex', alignItems: 'center', gap: 12, padding: '12px 14px', boxSizing: 'border-box', width: '100%' },
    }
    // The 验证码 row's copy control is the same box as every other in-row
    // control; keeping it as a named alias means a future tweak to the size
    // cannot leave that one row behind (which is how 显示 and 复制 ended up at
    // different heights in the first place).

    /**
     * Pseudo-class styling (hover, focus, active row) cannot be expressed with
     * inline styles, so the panel installs one scoped stylesheet. Every rule is
     * namespaced under `.vw-root` to stay clear of host styles, and colors come
     * from the same tokens the inline styles use.
     */
    const STYLE_ID = 'dsh-vaultwarden-panel-style'
    const ensureStyles = () => {
      if (typeof document === 'undefined') return
      // Assign the text first, then mirror it into the one style element.
      // Reusing an existing element used to mean "return early", which kept a
      // hot-reloaded client on the old rules until a full page refresh; a
      // stylesheet that describes the component must follow the component.
      const sheet = `
/* Every vw button rests transparent — bare <button>s otherwise show the UA's
   buttonface grey now that the button styles no longer carry an inline
   background — and all of them share the themed hover wash below. Filled
   primaries keep their inline fill, which outranks this base rule. */
.vw-root button { transition: background-color .12s ease, border-color .12s ease, opacity .12s ease; background: transparent }
/* A <button> does not inherit type. The UA sheet hands it 400 13.33px Arial,
   so every rail row was drawing its label in a fallback face: wider, and at
   the same nominal size visibly heavier than the host's own nav cells. The
   host's settings nav sets font-family: inherit on its cells for exactly
   this reason; the panel had never done it, which is the "bold, wrong weight
   centre" report. One rule for every control in the panel. */
.vw-root button, .vw-root input, .vw-root select, .vw-root textarea { font-family: inherit; letter-spacing: inherit }
.vw-root button:disabled { opacity: .45; cursor: not-allowed }
/* Every button picks up the host's interactive-hover wash — the same layer the
   rails and the rows wear — so hovering is one idea everywhere. Filled
   primaries are immune by construction: their inline fill outranks this.
   The border darkening is kept for buttons that already have a visible ring
   (返回列表, 取消/确认) and dropped for the glyph squares, whose border is
   transparent by design: darkening it would draw a ring the glyph does not
   have at rest, which is the chrome this wash replaced. */
.vw-root button:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) }
.vw-root button:not(:disabled):not([data-vw-icon-btn]):not([data-vw-action]):hover { border-color: ${TOKEN.text2} }
/* The title row's repo link: a 11.5px link beside a 16px title must not carry
   a permanent underline (it reads as a heading with a stray rule under it), so
   the underline arrives on hover — which still satisfies "visibly a link" for
   a pointer user, and the link colour plus the GitHub mark carry it otherwise. */
.vw-root [data-vw-repo] { transition: color .12s ease, background-color .12s ease }
/* Hover deepens the ink rather than switching hue: the link lives inside a
   grey metadata line, and a colour change there would read as a different
   kind of element rather than the same one focused. */
.vw-root [data-vw-repo]:hover { color: ${TOKEN.text}; text-decoration: underline; text-underline-offset: 2px }
.vw-root [data-vw-repo]:focus-visible { color: ${TOKEN.text}; outline: 2px solid ${TOKEN.borderStrong}; outline-offset: 2px; text-decoration: underline; text-underline-offset: 2px }
.vw-root button[data-variant="primary"]:not(:disabled):hover { opacity: .88; border-color: transparent }
.vw-root input:focus, .vw-root select:focus { border-color: ${TOKEN.accent}; box-shadow: 0 0 0 3px color-mix(in srgb, ${TOKEN.accent} 18%, transparent) }
/* Entry rows wear the host's interactive-hover wash — the same layer its own
   lists paint hover and selection with — so both states follow the theme
   instead of a fixed grey that only matches the light one. bg-2 stays as the
   fallback for a host that does not define the alias.

   The row is also a rounded chip now (the host rounds its selected rows),
   and the hairline moves to a pseudo-element inset by the same margin, so
   the wash and the hairline agree on where the row ends. Like the nav rail,
   the UA buttonface grey a bare <button> would show is reset here. */
.vw-root [data-row] { background: transparent; border-radius: var(--dsw-radius-md, 10px); transition: background-color var(--vw-fast) var(--vw-ease) }
.vw-root [data-row]:not([aria-selected="true"]):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) }
.vw-root [data-row][aria-selected="true"] { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))); color: var(--dsw-alias-label-primary, var(--vw-text, var(--dsw-alias-label-primary, #1f2328))) }
.vw-root [data-row] + [data-row] { border-top: none }
.vw-root [data-row] + [data-row]::before { content: ''; position: absolute; inset: 0 12px auto 12px; height: 1px; background: var(--vw-border, var(--dsw-alias-border-l1, #d9d9d9)) }
.vw-root [data-row][aria-selected="true"]::before, .vw-root [data-row]:hover::before { opacity: 0 }
.vw-root ::placeholder { color: ${TOKEN.text2}; opacity: .75 }
/* The countdown ring: between two once-a-second answers the arc sweeps to its
   new length and the tone eases across, so the ring reads as a clock rather
   than a set of steps. Readers who ask for reduced motion keep the steps. */
/* ── the row's glyph controls ─────────────────────────────────────────
   A square icon slot has no text to widen on hover, so the affordance is a
   wash plus a darker ink: the shared button rule above only moves the border
   colour, which on a 28px square is a 1px change nobody notices. The wash is
   the host's own hover layer, so it follows both themes. */
.vw-root [data-vw-icon-btn]:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))); color: ${TOKEN.text} }
.vw-root [data-vw-icon-btn]:focus-visible { outline: 2px solid ${TOKEN.accent}; outline-offset: 2px }
/* ── the island's own controls ────────────────────────────────────────
   The island already wears the row's hover wash so it disappears into the
   row it belongs to. Painting the same wash on a control inside it would
   be washing a wash: about 12 grey levels nobody can see, which read as
   "the button sometimes does nothing". The host stacks its own layers
   the same way (a selected row on a hovered one), so the control inside
   the island takes the next step of the same scale. */
.vw-root [data-vw-row-actions] button:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-active, var(--dsw-alias-interactive-bg-hover-accent, rgba(38, 49, 72, .14))); color: ${TOKEN.text} }
/* ── the write actions as badges ──────────────────────────────────────
   Same idea one size up: the glyph and the label are one control, so the
   whole chip lights up together. A destructive badge keeps its red ink
   through the hover — a wash is the change, not the colour. */
/* The footer strip: a wash and the panel's own ink on hover. The glyphs sit at
   the secondary ink at rest so four of them do not out-shout the entry they
   belong to; hovering the one you mean brings it forward. */
.vw-root [data-vw-action]:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))); color: ${TOKEN.text} }
.vw-root [data-vw-action]:focus-visible { outline: 2px solid ${TOKEN.accent}; outline-offset: 2px }
/* The permission dropdown: a quiet pill that washes in on hover, with the
   same 120ms control rhythm as the rest of the panel. */
.vw-root [data-vw-permission-menu] { position: relative; border-radius: 999px; transition: background-color .12s ease, border-color .12s ease, color .12s ease }
/* The pill stays 24px tall, but a touch pointer gets a 42px-high invisible
   hit area: a near-miss on a small control reads as "the menu does not open". */
@media (pointer: coarse) {
  .vw-root [data-vw-permission-menu]::before { content: ''; position: absolute; inset: -9px -8px; border-radius: 999px }
}
.vw-root [data-vw-permission-menu]:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) !important; border-color: ${TOKEN.text2} !important; color: ${TOKEN.text} !important }
.vw-root [data-vw-permission-option] { border-radius: 8px; transition: background-color .12s ease, color .12s ease }
/* The tier card is portal-rendered into <body>, outside .vw-root, so its
   hover wash needs an unscoped twin of the rule above. */
body > [data-vw-permission-menu-list] [data-vw-permission-option]:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, #f5f5f5) }
.vw-root [data-vw-permission-option]:not(:disabled):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) !important; color: ${TOKEN.text} !important }
.vw-root [data-vw-totp-ring] { transition: stroke-dashoffset 1s linear, stroke .35s ease }
@media (prefers-reduced-motion: reduce) {
  .vw-root [data-vw-totp-ring] { transition: none }
}
/* The panel is mounted inside the host's own tree, so the face the app set on
   its root is one inherit away for every element that does not opt out.
   Only form controls break that chain (the UA sheet gives them their own),
   and the button/input rule above re-joins them. Nothing here hardcodes a
   text face except the deliberate code faces (S.mono, the IO block). */
.vw-root { font-family: inherit; scrollbar-width: thin }
/* ══ motion ═══════════════════════════════════════════════════════════
   The panel used to switch states by swapping one tree for another: rows
   vanished, a word appeared, rows came back. Every one of those swaps was a
   flash, and a flash on a surface that holds passwords reads as "unfinished".
   The rules below give each swap a shape — a fade, a short slide, a stagger —
   so the same state change now reads as the panel turning a page.

   Two rules govern everything here:

     1. Nothing moves further than 6px. This is a settings panel inside a
        dialog, not a splash screen; distance is what makes motion feel slow.
     2. Everything is opt-out under prefers-reduced-motion. A reader who asked
        their OS for less motion gets the end state immediately, never a
        half-finished animation.

   Durations are on a 3-step scale so the whole panel has one tempo:
     --vw-fast   120ms   a control acknowledging a press (hover, focus, copy tick)
     --vw-base   180ms   content appearing (a list, a detail card)
     --vw-slow   260ms   a whole surface swapping (sign-in form → vault)
   ────────────────────────────────────────────────────────────────────── */
:root {
  --vw-fast: 120ms;
  --vw-base: 180ms;
  --vw-slow: 260ms;
  --vw-ease: cubic-bezier(.2, .7, .3, 1);
  --vw-ease-out: cubic-bezier(.16, 1, .3, 1);
}

/* ── content appearing ────────────────────────────────────────────────
   A list, a detail card, a form: each arrives with a 4px lift and a fade.
   The lift is what stops a same-size swap (one list replaced by another)
   from reading as a jump-cut: the eye catches that something moved. */
.vw-root [data-vw-anim="in"] { animation: vw-fade-up var(--vw-base) var(--vw-ease-out) both }

/* A whole surface swapping (sign-in form ↔ vault ↔ setup): longer, and it
   comes down from slightly higher because the panel itself is changing. */
.vw-root [data-vw-anim="surface"] { animation: vw-fade-up var(--vw-slow) var(--vw-ease-out) both }

/* ── the list arriving ────────────────────────────────────────────────
   The rows stagger instead of all appearing at once: 18ms apart, capped at
   the first ten (a 400-row vault must not take 7 seconds to become visible,
   and past ten the eye has stopped counting). This is the single change that
   most made the panel stop looking like it was "loading": a page of rows
   arriving in order reads as data streaming in, where a block of rows
   appearing at once reads as a repaint. */
.vw-root [data-vw-list] > [data-row] { animation: vw-row-in var(--vw-base) var(--vw-ease-out) both }
.vw-root [data-vw-list] > [data-row]:nth-child(1) { animation-delay: 0ms }
.vw-root [data-vw-list] > [data-row]:nth-child(2) { animation-delay: 18ms }
.vw-root [data-vw-list] > [data-row]:nth-child(3) { animation-delay: 36ms }
.vw-root [data-vw-list] > [data-row]:nth-child(4) { animation-delay: 54ms }
.vw-root [data-vw-list] > [data-row]:nth-child(5) { animation-delay: 72ms }
.vw-root [data-vw-list] > [data-row]:nth-child(6) { animation-delay: 90ms }
.vw-root [data-vw-list] > [data-row]:nth-child(7) { animation-delay: 108ms }
.vw-root [data-vw-list] > [data-row]:nth-child(8) { animation-delay: 126ms }
.vw-root [data-vw-list] > [data-row]:nth-child(9) { animation-delay: 144ms }
.vw-root [data-vw-list] > [data-row]:nth-child(n + 10) { animation-delay: 162ms }

/* ── the detail pane opening ──────────────────────────────────────────
   Opening an entry slides its card in from the right on the wide layout
   (where it appears beside the list) and from below on the narrow one
   (where it replaces the list). The direction is the story: "this came from
   the row you clicked" on wide, "this is the next screen" on narrow. */
.vw-root [data-vw-detail] { animation: vw-detail-in-wide var(--vw-base) var(--vw-ease-out) both }
@container vw-panel (max-width: 480px) {
  .vw-root [data-vw-detail] { animation-name: vw-detail-in-narrow }
}

/* ── the skeleton ─────────────────────────────────────────────────────
   A placeholder pulse, not a spinner: the shape of the answer is already on
   screen, so the only thing left to animate is that it is not final yet.
   The pulse is an opacity ramp on the card, not on each bar, so the whole
   placeholder breathes as one object. */
.vw-root [data-vw-skeleton] { animation: vw-pulse 1.4s ease-in-out infinite }

/* ── a state swap that must not flash ─────────────────────────────────
   The rows stay mounted while a read is in flight (see refreshing), and
   this dims them a touch so "these are the old rows" is visible without
   taking them away. 0.55 is deliberate: readable enough to keep reading,
   washed out enough to read as provisional. */
.vw-root [data-vw-stale="1"] { transition: opacity var(--vw-base) var(--vw-ease) }
.vw-root [data-vw-stale="1"] [data-row] { opacity: .55 }

@keyframes vw-fade-up {
  from { opacity: 0; transform: translateY(4px) }
  to   { opacity: 1; transform: none }
}
@keyframes vw-row-in {
  from { opacity: 0; transform: translateY(3px) }
  to   { opacity: 1; transform: none }
}
@keyframes vw-detail-in-wide {
  from { opacity: 0; transform: translateX(6px) }
  to   { opacity: 1; transform: none }
}
@keyframes vw-detail-in-narrow {
  from { opacity: 0; transform: translateY(6px) }
  to   { opacity: 1; transform: none }
}
@keyframes vw-pulse {
  0%, 100% { opacity: .5 }
  50%      { opacity: .85 }
}

/* ── the chip's tail handover ─────────────────────────────────────────
   After a manual sync the tail shows the item count for a moment, then
   hands back to the age. A cross-fade would blur one into the other; a
   handover keeps the slot's rhythm: the old text drops out downward
   while the new rises in from below, the way a flip clock does — each
   half one fast beat, so it reads as one swap, not two animations. */
@keyframes vw-tail-out {
  from { opacity: 1; transform: none }
  to   { opacity: 0; transform: translateY(-5px) }
}
@keyframes vw-tail-in {
  from { opacity: 0; transform: translateY(5px) }
  to   { opacity: 1; transform: none }
}
.vw-root [data-vw-tail="out"] { animation: vw-tail-out var(--vw-fast) var(--vw-ease) both }
.vw-root [data-vw-tail="in"] { animation: vw-tail-in var(--vw-fast) var(--vw-ease-out) both }
.vw-root [data-vw-tail] { display: inline-block }

/* ── the tick that replaces the glyph ─────────────────────────────────
   Copying a secret is the one action here whose result the reader cannot
   see — the clipboard is not on screen — so the confirmation has to be
   physical: the drawing itself turns into a tick and pops once on the way.
   Scale 1 → .86 → 1.06 → 1 over one base beat. The dip is what makes it
   read as a replacement rather than a second icon fading in over the
   first. Only the icon form morphs: the text form already has the word
   "已复制" to say it, and scaling words is noise. */
.vw-root [data-vw-copied="true"] svg { animation: vw-tick var(--vw-base) var(--vw-ease-out) both; transform-origin: 50% 50% }
@keyframes vw-tick {
  0%   { transform: scale(1) }
  35%  { transform: scale(.86) }
  70%  { transform: scale(1.06) }
  100% { transform: scale(1) }
}

/* ── the sync dot, breathing ──────────────────────────────────────────
   A still dot is a light that may or may not be on. Two layers say it is
   alive without saying it is busy: the dot itself swells a quarter and
   dims, and a copy of it spreads outward and fades. The outer layer is
   the same circle, so the whole thing collapses to a plain dot in a
   browser that ignores animations — which is the correct fallback, since
   the label beside it already spells the state out in words. 2.4s is
   deliberately slower than the 1.4s skeleton pulse: one is "not final
   yet" (urgent), this is "still here" (reassuring). */
.vw-root [data-vw-sync-dot] { position: relative; background: currentColor }
/* Desktop only. On iOS WebKit (PWA standalone) the dot keeps its box and its
   layout space but stops being PAINTED the moment the breathing animation is
   attached — measured on a real device: the idle dot (same element, same
   styles, no animation) paints, the ok dot (animated) leaves an empty gap.
   The colour already carries the state and the label spells it out, so a
   still dot on touch devices is the honest trade; desktop keeps the pulse. */
@media (hover: hover) and (pointer: fine) {
  .vw-root [data-vw-sync-dot="ok"],
  .vw-root [data-vw-sync-dot="warn"] { animation: vw-breathe 2.4s var(--vw-ease) infinite }
  .vw-root [data-vw-sync-dot="ok"]::after,
  .vw-root [data-vw-sync-dot="warn"]::after {
    content: '';
    position: absolute;
    inset: 0;
    border-radius: 50%;
    background: currentColor;
    animation: vw-ping 2.4s var(--vw-ease) infinite;
  }
}
@keyframes vw-breathe {
  0%, 100% { transform: scale(1); opacity: 1 }
  50%      { transform: scale(1.22); opacity: .62 }
}
@keyframes vw-ping {
  0%   { transform: scale(1); opacity: .34 }
  70%  { transform: scale(2.7); opacity: 0 }
  100% { transform: scale(2.7); opacity: 0 }
}

/* ── the row's quick actions, on hover ────────────────────────────────
   The detail card is where a secret is edited; it should not be where a
   secret is only ever *read*, because copying an account name is the
   common case and opening a card to do it is two clicks of ceremony.
   Hovering (or focusing into) a row slides a small island of copy
   controls in at its right edge and hides the chevron, which is
   decoration: the row is still clickable at the same hit area. Touch
   devices never fire a real hover, so the island is only built behind
   hover:hover — on a phone the same controls stay where they were, in
   the card. */
/* The island does not exist off a hover device: display:none, not
   opacity:0. A transparent box still swallows taps, and on a phone the
   tap lands on the row and opens the card, which is what it should do. */
.vw-root [data-row] [data-vw-row-actions] { display: none }
@media (hover: hover) {
  .vw-root [data-row] [data-vw-row-actions] {
    display: inline-flex;
    opacity: 0;
    transition: opacity var(--vw-fast) var(--vw-ease);
  }
  .vw-root [data-row] [data-vw-row-chevron] { transition: opacity var(--vw-fast) var(--vw-ease) }
  .vw-root [data-row]:hover [data-vw-row-actions],
  .vw-root [data-row]:focus-within [data-vw-row-actions] { opacity: 1 }
  .vw-root [data-row]:hover [data-vw-row-chevron],
  .vw-root [data-row]:focus-within [data-vw-row-chevron] { opacity: 0 }
}

/* ── the sidebar counting, then filling in ────────────────────────────
   The rail has two states and one shape. Before the counts arrive it draws
   eleven ghost slots in the real rows' own metrics; when the answer lands it
   draws eleven real rows in the same slots. Because the two trees measure the
   same, the rail's box never changes height — measured 418px either way on a
   real vault — so the list beside it never moves and nothing below it reflows.

   Two rules follow, and the second one is a correction:

     1. The rail does not animate its height at all. It used to declare
        a "transition: height" "so the box grows rather than jumps" — which never
        did anything, because the rail's height is auto and a browser cannot
        interpolate auto to auto. It was motion theatre: a rule that reads
        like a fix, sitting exactly where the real fix belongs. The real fix is
        that the skeleton measures what the answer measures, so there is no
        height change to smooth. The two cases where the shape genuinely does
        differ — a vault with more folders than slots, and the failure fallback
        that drops back to three rows — land in one frame, and one frame is
        honest for a change that is itself a correction, not an arrival.

     2. The rail does not animate its arrival either. It is chrome, not
        content: the same places are on screen for as long as the panel is
        open, they are the control the reader keeps pressing, and the answers
        behind them change while the rail does not. A staggered fade said
        "here is new content" about something that had been there the whole
        time — and worse, every frame that re-inserted the rail replayed the
        whole arrival. The phone's drill state did exactly that: it took the
        rail out of the layout and put eleven rows back when the reader
        returned to the list, so 返回列表 looked like the sidebar flashing.
        The rail now appears in one frame, the way its ghost slots do, and the
        panel keeps its one staggered arrival for the thing that arrival was
        written for: a page of entries filling in ([data-vw-list] >
        [data-row] below). Headings, which used to arrive a beat ahead of
        their rows, arrive with them: there is no arrival left to order.
   ────────────────────────────────────────────────────────────────────── */

/* The ghost slots do not stagger: they are one object saying "counting", and
   they were already on screen when the panel opened. Their only motion is the
   shared pulse below. */
.vw-root [data-vw-ghost-row],
.vw-root [data-vw-ghost-group] { transition: none }

/* ── the sidebar's selection ──────────────────────────────────────────
   The active place is a wash that eases in rather than a colour that snaps.
   Two reasons: a snapped background on a 12px-padding row reads as a
   repaint, and the sidebar is the control the reader presses most — every
   press being a hard cut is most of what made the panel feel abrupt.
   Backgrounds and inks only; no size or position changes, so nothing
   reflows while the list beside it is loading. */
/* Rows are <button>s whose inline background was removed so the stylesheet
   could own hover/selected — but that also unmasked the UA's buttonface grey.
   The rail's rows rest transparent, exactly as they did before. */
.vw-root [data-vw-section] { background: transparent; transition: background-color var(--vw-fast) var(--vw-ease), color var(--vw-fast) var(--vw-ease) }
.vw-root [data-vw-section][aria-current="true"] { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) }
.vw-root [data-vw-section] [data-vw-section-icon] { transition: color var(--vw-fast) var(--vw-ease) }
/* The entry rows: the selection wash and the hover wash arrive the same way. */
.vw-root [data-row] { transition: background-color var(--vw-fast) var(--vw-ease) }
/* ── focus ────────────────────────────────────────────────────────────
   One ring for the whole panel, on :focus-visible only. The rows and the
   sidebar are a list of buttons; without a shared rule a keyboard reader
   gets the browser's default ring on some controls and nothing at all on
   the ones whose inline style set outline:none (every input and select in
   the editor did). 2px at offset 2, in the accent, is the host's own
   convention — and it is the one affordance that makes a keyboard reader
   feel the panel was built rather than assembled. */
.vw-root :focus-visible { outline: 2px solid ${TOKEN.accent}; outline-offset: 2px }
.vw-root [data-row]:focus-visible { outline-offset: -2px }
/* ── reduced motion ───────────────────────────────────────────────────
   The end state, immediately. Not a shorter animation: a reader who turned
   this on did not ask for a quicker flash, they asked for none. */
@media (prefers-reduced-motion: reduce) {
  .vw-root [data-vw-anim],
  .vw-root [data-vw-detail],
  .vw-root [data-vw-list] > [data-row],
  .vw-root [data-vw-skeleton],
  /* The two arrivals that are new with the island and the sync dot. The tick
     still has to say "copied", so it is not removed — it is cut to a plain
     colour change by dropping the shape animation. The breathing dot and its
     ping ring are pure decoration on top of a colour that already carries the
     state, so they go entirely. */
  .vw-root [data-vw-copied="true"] svg,
  .vw-root [data-vw-sync-dot],
  .vw-root [data-vw-sync-dot]::after,
  /* The board's motion is decoration: a reader who asked for less gets the
     same picture, standing still. The bars keep their final heights (the
     animation is removed, not shortened) and the ribbons keep their paths. */
  .vw-root [data-vw-bar],
  .vw-root [data-vw-trail-particle],
  .vw-root [data-vw-tail] {
    animation: none !important
  }
  .vw-root [data-vw-skeleton] { opacity: .6 }
  .vw-root [data-vw-row-actions],
  .vw-root [data-vw-row-chevron] { transition: none !important }
  .vw-root button { transition: none }
}
/* ── the view strip ────────────────────────────────────────────────────
   The host's settings page already has a tab strip (内置插件 draws 插件列表 /
   插件市场 with it), and this panel now has two pages of its own, so the
   strip is copied rather than restyled: same type, same box, same 2px
   underline. What the host paints with its own tokens, these rules paint with
   the panel's — but the geometry is the host's, because two strips one screen
   apart that disagree about a bar's thickness read as two components.

   The underline sits at bottom:-1px so it covers the container's hairline
   instead of hovering a pixel above it, which is the detail that makes the
   active tab look attached to the content below rather than floating. */
.vw-root [data-vw-tab] { transition: color var(--vw-fast) ease }
.vw-root [data-vw-tab]:hover,
.vw-root [data-vw-tab][data-active="true"] { color: ${TOKEN.text} !important }
.vw-root [data-vw-tab][data-active="true"]::after,
.vw-root [data-vw-tab]:focus-visible::after {
  content: "";
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  border-radius: 2px 2px 0 0;
  background: ${TOKEN.text};
}
/* The strip is chrome, so it must not take the hover wash the shared button
   rule gives every control: a tab is a place, not a button, and a wash behind
   its label would fight the underline that already says which place is open. */
.vw-root [data-vw-tab]:not(:disabled):hover { background: transparent }
.vw-root [data-vw-tab]:focus-visible { outline: 2px solid ${TOKEN.accent}; outline-offset: 2px; border-radius: 2px; color: ${TOKEN.text} }

/* ── the trail page ────────────────────────────────────────────────────
   A page of its own, not a column beside the list. It answers "how much
   left this machine, and by which conversation and model" — which is read
   top to bottom, not scanned as a list beside a detail pane. So on this
   page the rail and the entry list both stand down, and the content column
   takes the whole body: the same two columns the list page uses, collapsed
   into one. The flag sits on the body, one step out from the pair the list
   page's split uses, so nothing here reaches the list page. */
.vw-root [data-vw-body][data-vw-page="trail"] { grid-template-columns: minmax(0, 1fr) !important }
.vw-root [data-vw-trail] { animation: vw-fade-up var(--vw-base) var(--vw-ease-out) both }

/* ── the masking board ────────────────────────────────────────────────
   Two small motions, both decoration over data that is already there:

   · the daily bars rise once when the reply lands, staggered 22ms apart so
     seven bars read as a wave rather than a flash;
   · the spark dashes travel along each ribbon, which is what makes the gate
     read as a place data passes through instead of a line drawn over it.

   Both are transform/stroke-offset only. The ribbon geometry itself never
   animates, so a laptop fan does not spin up for a dashboard. */
@keyframes vw-bar-rise { from { transform: scaleY(0) } to { transform: scaleY(1) } }

/* The range switch's open segment. The plate is the host's own interactive
   layer — the same wash the sidebar's current place wears. */
.vw-root [data-vw-range-btn][data-active="true"] {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
  color: ${TOKEN.text};
}

/* ── the ledger's pager ────────────────────────────────────────────────
   The open page wears the same plate as the range switch's open segment, so
   the two switches on this page are read the same way. The base button rule
   wants a border on hover (it is written for the outlined controls), so the
   border is opted out here rather than by adding a variant: a page number is
   a chip, not a button with a box. */
.vw-root [data-vw-pager-btn],
.vw-root [data-vw-audit-pager-btn] {
  transition: background var(--vw-fast) var(--vw-ease), color var(--vw-fast) var(--vw-ease);
}
.vw-root [data-vw-pager-btn]:not(:disabled):not([data-active="true"]):hover,
.vw-root [data-vw-audit-pager-btn]:not(:disabled):not([data-active="true"]):hover {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
  border-color: transparent;
  color: ${TOKEN.text};
}
.vw-root [data-vw-pager-btn][data-active="true"],
.vw-root [data-vw-audit-pager-btn][data-active="true"] {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
  color: ${TOKEN.text};
}
/* Disabled is the state a reader mostly sees on a bounded control — page one
   has no previous — so it stays visible instead of fading to nothing. */
.vw-root [data-vw-pager-btn]:disabled,
.vw-root [data-vw-audit-pager-btn]:disabled { opacity: 1; color: ${TOKEN.text2}; cursor: default }

/* The header's own hairline is the one the first row sits under, so neither
   the empty body nor the rows below draw a second one. */
/* The axis's ends are tabular, so the dates do not shuffle a pixel when a
   label's month turns over from 09 to 10. */
.vw-root [data-vw-trail-axis] { font-variant-numeric: tabular-nums }


/* ── the ledger's row, as a control ──────────────────────────────────────
   The row is the only way into the detail page, so it is a real button. The
   base rule's hover paints a wash and moves the border colour — the border is
   opted out here because a row already has one hairline and a second would
   double it. The wash is what makes the row read as clickable at all; the
   cursor is the other half, and the base rule does not set one. */
.vw-root [data-vw-trail-row] { cursor: pointer; text-align: left; font: inherit }
.vw-root [data-vw-trail-row]:not(:disabled):hover { border-color: transparent }
/* The open row keeps the wash while its detail is on screen, so the ledger
   behind it (on a wide panel) says which row was opened. */
.vw-root [data-vw-trail-row][data-active="true"] {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
  border-color: transparent;
}
/* A focus ring drawn inside the row rather than outside it: the row is a grid
   whose first cell is a timestamp, and an outside outline would sit on the
   card's border and read as the card's own edge. */
.vw-root [data-vw-trail-row]:focus-visible { outline-offset: -2px }

/* ── the board's rows, as switches ───────────────────────────────────────
   A click narrows the ledger to that conversation or model, so the row is a
   button and says so: the ledger row's hover wash, kept while the row is the
   active filter. The wash fades in over the control-confirm timing rather
   than popping — a hover that snaps reads as a repaint, not a response. The
   focus ring tucks inside for the same reason its ledger sibling's does — an
   outside outline would read as the card's edge. */
.vw-root [data-vw-trail-flow-node] { font: inherit; text-align: left; background: transparent }
.vw-root [data-vw-trail-flow-node]:not(:disabled):hover {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
}
.vw-root [data-vw-trail-flow-node][data-active="true"] {
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5)));
}
.vw-root [data-vw-trail-flow-node]:focus-visible { outline-offset: -2px }
/* The filter chip breathes on hover the same way — a hair darker, back out. */
.vw-root [data-vw-trail-filter] { transition: filter var(--vw-fast) var(--vw-ease) }
.vw-root [data-vw-trail-filter]:not(:disabled):hover { filter: brightness(0.96) }

/* ── the detail page ─────────────────────────────────────────────────────
   One burst, taken apart. The five steps share one line while one line holds
   them; below 560px they become an auto-fitting grid, two to a row and then
   one (see the container query further down). A scrollbar was never the
   fallback: a five-item stepper that needs to be scrolled says less than five
   steps stacked, and the reader has to hunt for the end. */
.vw-root [data-vw-detail-steps] { animation: vw-fade-up var(--vw-base) var(--vw-ease-out) both }
.vw-root [data-vw-detail-cols] { animation: vw-fade-up var(--vw-base) var(--vw-ease-out) both }
/* The marked mask. A wash rather than a colour: the panel has both themes, and
   a fixed yellow reads as a highlighter on one and as a warning on the other. */
.vw-root [data-vw-detail-needle] { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace }
/* A read window is a code block, not a paragraph: a quiet surface, a hairline,
   real padding and a two-space tab stop. Without the surface each window bled
   into the next and a page of log excerpts read as one long wall. */
.vw-root [data-vw-detail-ink-text] { margin: 0; padding: 8px 10px; border: 1px solid ${TOKEN.border}; border-radius: ${RADIUS.sm}; background: ${TOKEN.bg2}; tab-size: 2 }
.vw-root [data-vw-detail-places] { font-weight: 600 }
/* The ink windows are separated by their caption, not by a rule per window —
   six windows in a row would be six hairlines saying the same thing. */
.vw-root [data-vw-detail-ink] + [data-vw-detail-ink] { padding-top: 10px; border-top: 1px solid ${TOKEN.border} }
.vw-root [data-vw-detail-value] + [data-vw-detail-value] { border-top: 1px solid ${TOKEN.border} }
.vw-root [data-vw-detail-back]:not(:disabled):hover {
  border-color: transparent;
  color: ${TOKEN.text} !important;
  background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) !important;
}
.vw-root [data-vw-detail-back]:focus-visible {
  outline: 2px solid ${TOKEN.accent};
  outline-offset: 2px;
  color: ${TOKEN.text} !important;
}
.vw-root [data-vw-detail-step-btn]:not(:disabled):hover { border-color: transparent }
.vw-root [data-vw-detail-step-btn]:disabled { opacity: .45; cursor: not-allowed }

/* ── the trail page, narrow ────────────────────────────────────────────
   Two rails side by side are the first thing to go: at 420px each would be
   ~190px, which is shorter than the model names it has to hold. Stacked, the
   page still reads in the order it is meant to — count, band, who, what. */
@container vw-panel (max-width: 560px) {
  /* The changed text and the value description side by side are the first thing
     to go: at 420px each is ~190px, and a log window at that width is four
     characters per line. Stacked, the page still reads in its own order — what
     changed, then how it was hidden. */
  .vw-root [data-vw-detail-cols] { grid-template-columns: minmax(0, 1fr) !important }
  /* The board's headline and its bars stop sharing a line before the bars
     shrink to a row of ticks: at 560px each bar is still 6px wide with the
     chart full-width, and the headline gets the whole line above it. */
  .vw-root [data-vw-trail-stats] { grid-template-columns: minmax(0, 1fr) !important; gap: 14px !important }
  /* The five steps lose their weighted single line here. That line is three
     max-content cells, a 1fr, and a max-content: once the first three use up
     the whole width the 1fr resolves to zero, and its content has nowhere to go
     but one character per line — a 340px panel turned the model step into a
     423px-tall column and pushed step five past the right edge. auto-fit gives
     every cell the same floor instead: two columns at 340px, one below ~300px,
     and a long model id wraps inside its own cell. */
  .vw-root [data-vw-detail-steps] { grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)) !important; row-gap: 12px !important }
}

@container vw-panel (max-width: 420px) {
  /* The gate narrows before the names do. At 320px a 90px gate left ~105px
     per column, which is two Chinese characters plus an ellipsis; 76px still
     fits the whale and keeps the two name columns readable. */
  .vw-root [data-vw-trail-flow] { grid-template-columns: minmax(0, 1fr) 76px minmax(0, 1fr) !important }
  .vw-root [data-vw-trail-board] { padding: 14px !important }
  .vw-root [data-vw-trail-board] [data-vw-trail-rail] { gap: 0 !important }
}


/* ── the settings nav row's own glyph ──────────────────────────────────
   The host's settings nav hands every plugin section the generic gear; a
   plugin cannot register an icon there, so the label (VaultNavLabel) draws
   the glyph itself and hides that gear. The glyph simply takes the gear's
   place in the row's own flex flow, so the text keeps landing exactly where
   every other row's text sits — no measured offsets, no negative margins
   that could push the label out of its cell on a tight layout. */
.vw-nav-label { display: inline-flex; align-items: center; gap: 8px; min-width: 0 }
/* 18px, matching the component's own default: the badge is a two-shape mark and
   its plate needs the extra 2px to stay separate from the shield at this size. */
.vw-nav-glyph { flex: none; width: 18px; height: 18px; color: inherit }
.vw-nav-text { white-space: nowrap }
/* The sidebar's own hover: its rows carry no border, so the shared button
   hover (which only moves a border colour) would say nothing there. The
   wash is the host's interactive-hover layer — the same one the row in
   view wears — so a pointer pass reads as a weaker version of selected. */
.vw-root [data-vw-section]:not([aria-current="true"]):hover { background: var(--dsw-alias-interactive-bg-hover, var(--vw-bg-2, var(--dsw-alias-bg-layer-2, #f5f5f5))) }
/* ── the panel's own breakpoint ───────────────────────────────────────
   The panel measures itself, not the window: the host's settings dialog
   is a fixed 800px wide — about 280px of it is the settings navigation —
   so a viewport query never sees the ~560px the panel actually gets. The
   sidebar rail stays as long as a content column beside it is worth
   having; below that it takes the top row, and the drill state hides it
   the way a phone does. */
@container vw-panel (max-width: 480px) {
  .vw-root [data-vw-body] { grid-template-columns: minmax(0, 1fr) !important }
  /* The rail carries an inline display:flex (see S.nav), and an inline
     declaration outranks every selector that is not !important — so without
     it here the rail was never hidden in the drill state: it kept the whole
     content column and pushed the entry (and its editor) below the fold. The
     list rule just below needs nothing because that element has no inline
     display; this one is the asymmetry. */
  .vw-root [data-vw-body][data-vw-drill="1"] [data-vw-nav] { display: none !important }
  /* The rail takes the top row here — it stays pinned (see the coarse-pointer
     block just below), and a sticky element taller than the scrollport simply
     scrolls with it until its own end is in view, so the places stay reachable
     however many folders the vault has. No height cap: capping it clipped the
     last row mid-height, which reads as a broken box rather than a scroller. */
  /* On a phone the label takes a line of its own and the value and its
     controls share the second row: value on the left, the one or two 28px
     glyph slots pinned to the right edge.
     They used to be dropped onto a third line, because 显示 and 复制 were
     28px-wide TEXT buttons that no column could share with a value. As square
     glyph slots the pair is 62px with its gap, so the value keeps the rest of
     the line and the row is two lines tall instead of three — which, on the
     screen that can least afford it, was costing every secret row ~34px. */
  .vw-root [data-vw-field] { grid-template-columns: minmax(0, 1fr) auto !important; gap: 4px 8px !important }
  .vw-root [data-vw-field] > *:first-child { grid-column: 1 / -1 }
  .vw-root [data-vw-field] > [data-vw-field-ctl] { justify-self: end; align-self: center }
  /* A row whose trailing cell is not a control group (a bare icon button, the
     TOTP value) still ends at the right edge rather than starting the line. */
  .vw-root [data-vw-field] > *:last-child:not(:first-child) { justify-self: end; align-self: center }
  /* …except the code, which is a reading, not a control. Pinned to the right
     edge it sat alone in the far corner, 400px from the label that names it —
     on the one screen where the two are already on separate lines. It starts
     where the value column starts, like every other value.

     The selector repeats the trailing-cell shape it overrides
     (:last-child:not(:first-child), specificity 0,4,0) instead of naming the
     cell once: written as .vw-root [data-vw-field] > [data-vw-totp-cell] it
     was 0,3,0, so the rule it was meant to beat still won and a phone kept
     drawing the code in the far corner. Matching the shape keeps the two in
     the same weight class and lets document order decide — this one is
     second. */
  .vw-root [data-vw-field] > [data-vw-totp-cell]:last-child:not(:first-child) { justify-self: start; align-self: center; min-width: 0 }
  .vw-root [data-vw-field] > [data-vw-totp-cell] [data-vw-field-ctl] { justify-self: end }
}
/* ── the rail steps down for a finger, never for a small window ────────
   The unpin used to follow the panel width alone, and a mouse user paid for
   it: any window under ~800px (or the drill state inside the phone-wide
   host dialog) dropped the panel below 480px and the places went off the
   top together with the entries — the filter the reader was standing in
   left the screen. A finger is the one case that wants the other
   behaviour: there the panel is the whole screen, the rail belongs above
   the list, and holding it pinned would keep the places over the entries.
   So the unpin is gated on a coarse pointer; a mouse keeps the rail pinned
   at any width. The window-based fallback below repeats the split for
   browsers without container queries. */
@media (pointer: coarse) {
  @container vw-panel (max-width: 480px) {
    .vw-root [data-vw-nav] { position: static !important }
  }
}
/* Browsers without container queries fall back to the window: the dialog
   shrinks with the window and the panel loses the same ~280px to the
   settings navigation, so the same step happens at ~760px of window. */
@supports not (container-type: inline-size) {
  @media (max-width: 760px) {
    .vw-root [data-vw-body] { grid-template-columns: minmax(0, 1fr) !important }
    .vw-root [data-vw-body][data-vw-drill="1"] [data-vw-nav] { display: none !important }
    .vw-root [data-vw-field] { grid-template-columns: minmax(0, 1fr) auto !important; gap: 4px 8px !important }
    .vw-root [data-vw-field] > *:first-child { grid-column: 1 / -1 }
    /* The same toolbar re-flow as the container query above, for a browser
       that cannot measure the panel itself. */
    .vw-root [data-vw-toolbar] { grid-template-columns: auto minmax(0, 1fr) auto !important }
    .vw-root [data-vw-toolbar] [data-vw-search] { grid-column: 1 / -1; max-width: none !important }
    .vw-root [data-vw-toolbar] [data-vw-actions] { grid-column: 3 }
  }
  /* Only a finger takes the rail down here too: a narrow mouse window keeps
     the pinned rail, exactly as in the container-query branch above. */
  @media (max-width: 760px) and (pointer: coarse) {
    .vw-root [data-vw-nav] { position: static !important }
  }
}
/* An open entry takes the content column whole (see S.split); the row that
   says so — and leads back to the list — is the reader's only way back. */
.vw-root [data-vw-body][data-vw-drill="1"] [data-vw-list] { display: none }
/* A middle step for a content column too narrow for the 92px gutter the wide
   panel uses but still wide enough for a label beside its value. It is
   declared BEFORE the 480px query above in document order, which is what lets
   that query's stacking rule win where both apply — the two used to be in the
   opposite order with equal specificity, so the gutter always survived and
   the stacking step never ran at any width. */
@container vw-panel (min-width: 481px) and (max-width: 620px) {
  .vw-root [data-vw-field] { grid-template-columns: 72px minmax(0, 1fr) auto !important; gap: 8px !important }
}
/* A custom-field row whose label needs the whole width keeps two tracks:
   the value's own flexible column and the controls. Without this the 72px
   middle step above (and the phone step below) put the value back into the
   label gutter, where a masked value wrapped under itself. */
.vw-root [data-vw-field][data-vw-field-stacked] { grid-template-columns: minmax(0, 1fr) auto !important }
/* ── the settings pages, narrow ───────────────────────────────────────
   The host's own settings rows put the label and the control side by side;
   that shape needs roughly 500px of content column. Below it the control
   takes the next line at full width, exactly as a phone-width host form
   does. Inline styles set the desktop tracks, so these overrides carry
   !important for the same reason the panel's other narrow rules do. */
@container vw-panel (max-width: 560px) {
  .vw-root [data-vw-setting-row] { flex-direction: column !important; align-items: stretch !important; gap: 8px !important }
  .vw-root [data-vw-setting-row] > [data-vw-setting-control] { flex: none !important; width: 100% !important; max-width: none !important }
  .vw-root [data-vw-permission] { flex-direction: column !important; align-items: stretch !important }
  /* In a column flex container flex-basis is a HEIGHT: the wide layout's
     260px text basis became a 260px-tall hole above the button. */
  .vw-root [data-vw-permission-text] { flex: none !important }
  .vw-root [data-vw-permission-control] { margin-left: 0 !important }
}
/* ── narrow screens ───────────────────────────────────────────────────
   Inline styles cannot be reached by a container query, so the
   declarations below override them with !important. They only re-flow what
   is already there: no colour, no size, nothing that would differ between
   themes. */
/* Once the panel is phone-wide the four toolbar tracks stop fitting one
   row: the search box collapses to a sliver beside the sync chip. So the
   search box takes a row of its own and the row below it keeps the chip on
   the left and the two actions against the right edge. The actions used to
   span a whole third row, which left 设置/刷新 floating under an empty
   half-line. The track list is set inline, hence !important; the flexible
   track is the one the count sits in, never the chip's. */
@container vw-panel (max-width: 520px) {
  .vw-root [data-vw-toolbar] { grid-template-columns: auto minmax(0, 1fr) auto !important }
  .vw-root [data-vw-toolbar] [data-vw-search] { grid-column: 1 / -1; max-width: none !important }
  .vw-root [data-vw-toolbar] [data-vw-actions] { grid-column: 3 }
}
/* ── the panel is a sliver ────────────────────────────────────────────
   The host's settings dialog can leave this panel ~110px on a phone (a
   fixed-width dialog minus its navigation column), and at that width three
   tracks cannot hold anything: the chip needs 70px and the three action
   buttons 112px together, so the count's flexible track collapsed to zero
   and its text painted straight through the buttons — "共 426 条" ran across
   the + and the gear. Below the point where a row can hold two controls, each
   one takes a row of its own: nothing overlaps, and every control keeps a
   tappable width. The actions go left with the rest, because right-aligning
   them against a 110px edge reads as an accident. */
@container vw-panel (max-width: 300px) {
  /* The title row's meta cluster (version + repo link) is secondary: at the
     narrowest step it drops to its own line instead of squeezing the title,
     and it never hides — a version and a way to the source are exactly the
     things a reader on an unfamiliar install wants. */
  .vw-root [data-vw-note] { flex-basis: 100% !important; margin-top: 2px }
  /* The detail header is a 36px tile + name + marks on one line; below this
     width the name is down to a few characters and the marks sit on top of it.
     Stacking costs one line and keeps the name readable — which is the one
     thing a header has to do. */
  .vw-root [data-vw-head] { flex-wrap: wrap !important; row-gap: 6px !important }
  .vw-root [data-vw-head] > div { flex-basis: 100% !important }
  .vw-root [data-vw-toolbar] { grid-template-columns: minmax(0, 1fr) !important; justify-items: start }
  .vw-root [data-vw-toolbar] > * { grid-column: 1 !important; max-width: 100% }
  /* The mask is eight dots at the body size; in a 62px column that is two
     lines of four, which reads as a broken value rather than a masked one.
     Tighter dots keep the mask on one line down to the narrowest panel. */
  .vw-root [data-vw-field] > span { letter-spacing: -0.5px }
  .vw-root [data-vw-field] { font-size: 12.5px !important }
  /* The text controls in this block (确认 / 取消, the reprompt's 解锁) carry
     labels, and a wrapping flex row still floors at its widest item — so at
     this width the row stuck out of the card no matter how it wrapped. Letting
     those labels wrap inside their own button keeps every control inside the
     card, and a two-line button is still one tappable target. The icon
     squares are excluded: they have no text to wrap, and stretching them into
     a taller box would break the one row they are sized to fit. */
  .vw-root [data-vw-actions] button:not([data-vw-icon-btn]) { max-width: 100% !important; height: auto !important; min-height: 28px; padding-top: 5px; padding-bottom: 5px; white-space: normal !important; text-align: center }
  /* The footer strip is already 28px squares with 6px gaps — 130px for four —
     which the narrowest panel can hold on one line, so it keeps its own size.
     The icon squares inside the field rows step down to 26px instead: two of
     them plus their gap have to share a line with the value, and 26 + 26 + 6
     leaves the longest mask or URL the most room a sliver can give it. */
  .vw-root [data-vw-field] [data-vw-icon-btn] { width: 26px !important; height: 26px !important }
  .vw-root [data-vw-toolbar] [data-vw-actions] { justify-content: flex-start; gap: 6px }
  /* The three actions are 32px squares by default and need 112px with their
     gaps: one pixel over a 110px content column, which wrapped the third
     control onto a row of its own. At 28px they total 96px and stay on one
     line, which is the difference between a toolbar and a stack of buttons. */
  .vw-root [data-vw-toolbar] [data-vw-actions] > button { width: 28px !important; height: 28px !important }
  /* The rows have the same problem, one level down: at this width the 30px
     tile, the name, a badge and the chevron cannot share a line, and every
     one of them is flex:none — so the row's own box overflowed the card
     and the chevron painted past the rounded edge. The row keeps what it can
     still read in priority order: the name, then the badge, then the way in.
     The tile goes first because it is pure decoration — the letter it draws
     is the first character of the name right beside it. */
  .vw-root [data-row] > span:first-child { display: none !important }
  .vw-root [data-row] { padding: 10px 8px !important; gap: 6px !important }
}
/* ── the row loses its marks last ──────────────────────────────────────
   Below ~170px there is no line left for a badge beside a truncated name:
   the name would be cut to two characters to make room for "TOTP". The
   entry's state is already in the pane the row opens, so the mark is what
   goes, not the name. */
@container vw-panel (max-width: 170px) {
  .vw-root [data-row] [data-vw-marks] { display: none !important }
  .vw-root [data-row] > span:last-child { display: none !important }
  /* The strip's scroller comes back only where the two labels genuinely no
     longer fit: the strip bottoms out at two nowrap labels (~130px) while the
     row beside it keeps 38px for the permission pill, so the labels overflow
     from a ~168px panel down. Above this width they fit, and a scroll
     container would be exactly the phantom-overflow rubber band that removing
     the inline overflow-x fixed; at sliver widths the second tab really
     overflows, scrolling is the only way to reach it, and a scroller with real
     content is ordinary — a stuck scroller only reads as a glitch when there
     is nothing inside it to scroll to. */
  .vw-root [data-vw-tabs] { overflow-x: auto; scrollbar-width: none }
  .vw-root [data-vw-tabs]::-webkit-scrollbar { display: none }
}
@media (max-width: 767px) {
  /* The mobile settings sheet pads its content 24px off the bottom; the panel
     adds 12px of its own. On this page those two paddings are the band of bare
     background under the clipped list card — the "留白" reported at the very
     bottom of the screen. Give the bottom back to the content: the sheet keeps
     its side gutters, but the list runs to the bottom edge. :has() keeps the
     override scoped to this plugin's section instead of touching every
     settings page the host draws. */
  .vw-root { padding-bottom: 0 !important }
  .VOzbGW_options:has(.vw-root) { padding-bottom: 0 !important }
}
@media (max-width: 560px) {
  /* Reclaim vertical space: the host dialog is short on a phone. (Field
     rows already stack from the container query above — that one follows
     the panel, this one follows the window.) */
  .vw-root { gap: 12px !important }
  .vw-root [data-vw-detail] { padding: 16px !important }
  .vw-root [data-row] { padding: 10px 12px !important; gap: 10px !important }
  /* The settings nav becomes a tight tab strip here (dsh-web-mobile packs
     its cells at padding 6px 8px, gap 6px, 14px icons). The glyph follows the
     strip's rhythm but stays at 17px rather than the 14px host icons: the
     check inside the shield closes up below that, and this row is the one
     place the mark is the only thing identifying the section. */
  .vw-nav-label { gap: 6px }
  .vw-nav-glyph { width: 17px; height: 17px }
}
`
      let style = document.getElementById(STYLE_ID)
      if (!style) {
        style = document.createElement('style')
        style.id = STYLE_ID
        document.head.appendChild(style)
      }
      if (style.textContent !== sheet) style.textContent = sheet
    }

    /**
     * The vault glyph: the plugin-list icon as line art.
     *
     * A hollow shield with a solid check inside it, in `currentColor` at the
     * sizes the host chrome uses, so it follows the label colour instead of
     * being painted blue everywhere.
     */
    const VaultGlyph = ({ className, size = 18 }) =>
      h(
        'svg',
        {
          className,
          width: size,
          height: size,
          // The plugin's badge: a shield outline with a check inside it.
          //
          // Two marks, one axis. Earlier passes added the dsh prompt to this —
          // first on a filled plate, then as a bare `>_` — and every version
          // failed the same way: three shapes in a 16-unit box have no room to
          // agree on a centre, so the mark read as scattered rather than
          // composed. What is left is the pair any password manager's own icon
          // carries — a shield and one mark inside it, both centred on x=8 and
          // both sized to leave the same air on every side.
          //
          // Monochrome through `currentColor`, so it follows the rail's ink and
          // flips with the theme.
          viewBox: '0 0 16 16',
          fill: 'none',
          'aria-hidden': 'true',
          focusable: 'false',
        },
        // The shield: outline only, 1.3 stroke. Symmetric about x=8, and its
        // outer box is inset 1 unit on every side so the stroke never clips.
        h('path', {
          d: 'M8 0.5 L13.2 2.85 V7.15 C13.2 10.6 11.1 13 8 14.3 C4.9 13 2.8 10.6 2.8 7.15 V2.85 Z',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 1.3,
          strokeLinejoin: 'round',
        }),
        // The check: two strokes of a tick, centred on the same axis as the
        // shield and drawn at a heavier weight than the shield's own 1.3 so it
        // reads as one solid mark at 17px. Its long arm rises to 5.95 — clear
        // of the shield's shoulder at y=2.85 but well inside the outline — and
        // the joint is rounded, which is what keeps the corner from looking
        // chipped at rail size.
        h('path', {
          d: 'M5.6 7.55 L7.25 9.2 L10.5 5.95',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 1.5,
          strokeLinecap: 'round',
          strokeLinejoin: 'round',
        }),
      )

    /**
     * The sidebar's icon set: drawn, not typed.
     *
     * The menu used to carry text glyphs (▦ ★ ⏱ ◍ ▸ · ⌸ ⌫). Those come from
     * whatever font the host happens to load, so their optical sizes and their
     * baselines differ: a 4.5px triangle sat next to a full-height box, and the
     * middle dot of 未归类 landed on the text baseline instead of the row's
     * centre. Every place now gets one 16×16 drawing at one stroke weight, so a
     * row reads the same whichever kind of place it is — and the rail stays
     * quiet beside the list, which is where the reading happens.
     */
    /**
     * A tinted shape: the stroke's own colour at `alpha`.
     *
     * This is the host's own device — its icons set `fill: 'currentColor'`
     * with `opacity: 0.16` on a shape that needs a body (see
     * IconFolderOpenOutlineRegular's tray). It is a tint of the ink, never a
     * second colour, so it follows the row's text colour in both themes; and
     * it is faint enough that the outline still does all the describing.
     *
     * Declared before NAV_ICON_SHAPES because the shape thunks capture it at
     * call time — until this was hoisted back above them, every icon threw
     * `tinted is not defined` and took the whole panel down.
     */
    const tinted = (alpha) => ({ fill: 'currentColor', fillOpacity: alpha })

    /**
     * The sidebar's icon set, drawn in the host's own icon language.
     *
     * The reference is not invented: these are the conventions the host's
     * icon library (dsh-web-frontend's Icon*OutlineRegular family) actually
     * uses, read out of the shipped bundle:
     *
     *   1. A 16×16 viewBox with the drawing carried on a ~13px optical box
     *      (roughly 1.5 → 14.5), so every mark has a hairline of air around
     *      it. A shape that fills its viewBox is what reads as "chunky".
     *   2. `strokeWidth: 1` and NO explicit stroke-linecap/linejoin in the
     *      icon's own definition — the host leans on the default miter join,
     *      which is what gives its marks their crisp corners.
     *   3. Coordinates written to full precision (2.3457, 13.6541), not
     *      snapped to a coarse grid. The host's shapes are optical, not
     *      pixel-gridded, and that is why they look drawn rather than typed.
     *   4. `fill: 'currentColor'` with `opacity: 0.16` on a shape when the
     *      mark needs a body (IconFolderOpenOutlineRegular's tray, the clock's
     *      hub). It is a real tint of the ink, never a second colour, and it
     *      is deliberately faint: the outline still does all the work.
     *
     * Everything below follows those four rules. The result is a set that
     * sits in the same column as a host icon without looking foreign.
     */
    const NAV_ICON_SHAPES = {
      // Everything: a 2×2 of rounded squares.
      //
      // Drawn on a 12.0 optical span (2.1 → 13.9), which is the width the rest
      // of the family occupies — folder and trash are 12.2, the card's face is
      // 13.0. This used to sit on a 9.2 span (3.4 → 12.6), and that is exactly
      // why 全部条目 read smaller than 收藏 and 验证码 beside it: a sidebar of
      // equal-height rows still shows an icon 3 units narrower as a smaller
      // icon. The 0.10 body is lighter than the 0.16 a solid slab uses, because
      // four tinted tiles at full weight turn the row into a dark blob at 16px.
      all: () => [
        h('rect', { key: 'a', x: 2.1, y: 2.1, width: 5.1, height: 5.1, rx: 1.5, ...tinted(0.06) }),
        h('rect', { key: 'b', x: 8.8, y: 2.1, width: 5.1, height: 5.1, rx: 1.5, ...tinted(0.06) }),
        h('rect', { key: 'c', x: 2.1, y: 8.8, width: 5.1, height: 5.1, rx: 1.5, ...tinted(0.06) }),
        h('rect', { key: 'd', x: 8.8, y: 8.8, width: 5.1, height: 5.1, rx: 1.5, ...tinted(0.06) }),
      ],
      // A five-point star on the family's 12.0 optical span.
      //
      // The vertices are generated rather than hand-written: the outer radius
      // is solved so the widest pair of tips lands exactly on 2.0 → 14.0, and
      // the inner radius is the golden ratio of it (0.382), which is what gives
      // a star its proportion instead of its "cardboard" look. The previous
      // drawing spanned 11.37 × 10.8, so it read a size smaller than the folder
      // two rows below it; and its points were too fat for the tint to show.
      //
      // The path below is that construction written out at full precision —
      // regenerate with: outer = 6.31, inner = 2.41, centre (8, 8.15), first
      // tip straight up.
      favorites: () => [
        h('path', {
          key: 's',
          d: 'M8 1.84L9.80 5.50L13.84 6.09L10.92 8.93L11.61 12.95L8 11.05L4.39 12.95L5.08 8.93L2.16 6.09L6.20 5.50Z',
          ...tinted(0.13),
        }),
      ],
      // A clock: ring, hands, and a solid hub where they meet.
      //
      // The ring used to be a full 1.5 → 14.5 circle — a 13.0 span, the largest
      // mark in the set — so 验证码 sat visibly bigger than 收藏 next to it.
      // It is now 2.0 → 14.0 like everything else, which also gives the drawing
      // the 1.5 of air the host's own icons keep. The hub stays: it is the
      // detail the host's IconClockOutlineRegular carries, and it is what makes
      // the drawing read as a mechanism rather than a circle with two sticks.
      totp: () => [
        h('circle', { key: 'ring', cx: 8, cy: 8, r: 6, ...tinted(0.07) }),
        h('path', { key: 'hand', d: 'M8 4.35V8.15H11.4' }),
        h('circle', { key: 'hub', cx: 8, cy: 8, r: 0.72, ...tinted(1), stroke: 'none' }),
      ],
      login: () => [
        h('path', { key: 'bow', d: 'M8 1.84961C9.7395 1.84961 11.1504 3.26051 11.1504 5C11.1504 6.73949 9.7395 8.15039 8 8.15039C6.26051 8.15039 4.84961 6.73949 4.84961 5C4.84961 3.26051 6.26051 1.84961 8 1.84961Z', ...tinted(0.16) }),
        h('path', { key: 'shaft', d: 'M8 8.15039V14.1504' }),
        h('path', { key: 't1', d: 'M8 10.9004H10.9004' }),
        h('path', { key: 't2', d: 'M8 12.9004H10.1004' }),
      ],
      secureNote: () => [
        h('path', { key: 'sheet', d: 'M3.45 1.9H9.05L12.55 5.4V14.1H3.45V1.9Z', ...tinted(0.16) }),
        h('path', { key: 'fold', d: 'M9.05 1.9V5.4H12.55' }),
        h('path', { key: 'l1', d: 'M5.6 8.3H10.4' }),
        h('path', { key: 'l2', d: 'M5.6 10.8H8.9' }),
      ],
      // A card with a solid stripe: the stripe is the one detail that says
      // "card" and not "rectangle", and it has to be a fill — a 1px line
      // vanishes at 16px.
      card: () => [
        h('path', { key: 'face', d: 'M2.15 3.65H13.85C14.2 3.65 14.5 3.94 14.5 4.3V11.7C14.5 12.06 14.2 12.35 13.85 12.35H2.15C1.79 12.35 1.5 12.06 1.5 11.7V4.3C1.5 3.94 1.79 3.65 2.15 3.65Z', ...tinted(0.12) }),
        h('path', { key: 'stripe', d: 'M1.5 6.1H14.5V7.75H1.5V6.1Z', ...tinted(0.9) }),
        h('path', { key: 'digits', d: 'M3.6 9.6H6.4' }),
      ],
      identity: () => [
        h('path', { key: 'face', d: 'M2.15 3.65H13.85C14.2 3.65 14.5 3.94 14.5 4.3V11.7C14.5 12.06 14.2 12.35 13.85 12.35H2.15C1.79 12.35 1.5 12.06 1.5 11.7V4.3C1.5 3.94 1.79 3.65 2.15 3.65Z', ...tinted(0.12) }),
        h('path', { key: 'head', d: 'M5.75 7.75C6.44 7.75 7 7.19 7 6.5C7 5.81 6.44 5.25 5.75 5.25C5.06 5.25 4.5 5.81 4.5 6.5C4.5 7.19 5.06 7.75 5.75 7.75Z', ...tinted(0.9) }),
        h('path', { key: 'shoulder', d: 'M3.15 10.65C3.15 9.21 4.31 8.35 5.75 8.35C7.19 8.35 8.35 9.21 8.35 10.65' }),
        h('path', { key: 'l1', d: 'M9.85 5.6H12.6' }),
        h('path', { key: 'l2', d: 'M9.85 8.6H12.6' }),
      ],
      sshKey: () => [
        h('path', { key: 'term', d: 'M2.1504 2.65039H13.8496C14.2638 2.65039 14.5996 2.98618 14.5996 3.40039V12.5996C14.5996 13.0138 14.2638 13.3496 13.8496 13.3496H2.1504C1.73619 13.3496 1.4004 13.0138 1.4004 12.5996V3.40039C1.4004 2.98618 1.73619 2.65039 2.1504 2.65039Z', ...tinted(0.12) }),
        h('path', { key: 'prompt', d: 'M4.4004 6.40039L6.4004 8.20039L4.4004 10.0004' }),
        h('path', { key: 'cursor', d: 'M8.2002 10.1504H11.4004' }),
      ],
      // A folder with a tinted tray — the closest analogue to the host's own
      // IconFolderOpenOutlineRegular, whose body is a 0.16 fill under a
      // stroked outline. 未归类 is the same silhouette with the tint dropped
      // and a dash added: the contrast in weight is what tells them apart at
      // a glance, which two identical outlines never did.
      folder: () => [
        h('path', { key: 'body', d: 'M1.9004 12.5996V3.90039C1.9004 3.1263 2.5263 2.5 3.3004 2.5H6.2002C6.4906 2.5 6.7707 2.6011 6.9902 2.7852L8.4004 3.96094H12.6992C13.4733 3.96094 14.0992 4.58624 14.0992 5.36033V12.5996C14.0992 13.3737 13.4733 14 12.6992 14H3.3004C2.5263 14 1.9004 13.3737 1.9004 12.5996Z', ...tinted(0.16) }),
      ],
      unfiled: () => [
        h('path', { key: 'body', d: 'M1.9004 12.5996V3.90039C1.9004 3.1263 2.5263 2.5 3.3004 2.5H6.2002C6.4906 2.5 6.7707 2.6011 6.9902 2.7852L8.4004 3.96094H12.6992C13.4733 3.96094 14.0992 4.58624 14.0992 5.36033V12.5996C14.0992 13.3737 13.4733 14 12.6992 14H3.3004C2.5263 14 1.9004 13.3737 1.9004 12.5996Z', ...tinted(0.06) }),
        h('path', { key: 'dash', d: 'M5.8504 8.75H10.1496' }),
      ],
      // An archive box: lid, body, pull. The lid is a filled slab at 0.16 —
      // the same weight the host gives a filled shape — because that band is
      // what distinguishes this from the card icon two rows above it.
      archive: () => [
        h('path', { key: 'lid', d: 'M2.1504 2.15039H13.8496C14.2638 2.15039 14.5996 2.48618 14.5996 2.90039V5.09961C14.5996 5.51382 14.2638 5.84961 13.8496 5.84961H2.1504C1.73619 5.84961 1.4004 5.51382 1.4004 5.09961V2.90039C1.4004 2.48618 1.73619 2.15039 2.1504 2.15039Z', ...tinted(0.16) }),
        h('path', { key: 'body', d: 'M3.4004 5.84961V11.9004C3.4004 13.1427 4.4076 14.1504 5.6498 14.1504H10.3498C11.592 14.1504 12.5996 13.1427 12.5996 11.9004V5.84961' }),
        h('path', { key: 'pull', d: 'M6.4004 9.5H9.5996' }),
      ],
      trash: () => [
        h('path', { key: 'lid', d: 'M1.9004 4.2002H14.0996' }),
        h('path', { key: 'handle', d: 'M6.0996 4.2002V2.9002C6.0996 2.4578 6.4578 2.0996 6.9002 2.0996H9.0996C9.542 2.0996 9.9002 2.4578 9.9002 2.9002V4.2002' }),
        h('path', { key: 'body', d: 'M3.5996 4.2002L4.1504 12.7998C4.1713 13.6002 4.8281 14.2002 5.6282 14.2002H10.3718C11.1719 14.2002 11.8287 13.6002 11.8496 12.7998L12.4004 4.2002', ...tinted(0.12) }),
      ],
      // ── row controls ──────────────────────────────────────────────────────
      // The eye behind 显示 / 隐藏: a lidded almond with a solid pupil, the mark
      // every password manager uses for "look at this value". The lid carries a
      // 0.075 wash so the opening reads as a hole rather than an empty outline,
      // and the pupil is solid ink at 2.15 radius — big enough to be what the
      // eye looks at, small enough to leave the almond its own edge. The
      // 1.6 → 14.4 optical box keeps the 1.5 of air the rest of the family has.
      eye: () => [
        h('path', { key: 'lid', d: 'M1.6 8C3.35 4.85 5.5 3.25 8 3.25C10.5 3.25 12.65 4.85 14.4 8C12.65 11.15 10.5 12.75 8 12.75C5.5 12.75 3.35 11.15 1.6 8Z', ...tinted(0.075) }),
        h('path', { key: 'pupil', d: 'M8 5.85a2.15 2.15 0 1 0 0 4.3a2.15 2.15 0 0 0 0-4.3Z', ...tinted(1), stroke: 'none' }),
      ],
      // The same eye, struck through. A struck-through eye is the universal
      // "not visible" mark and it reads at 14px, where a shut lid with lashes
      // collapsed into a scribble; the slash runs corner to corner on the same
      // 1.5-inset box the eye uses, so it never clips the frame.
      eyeOff: () => [
        h('path', { key: 'lid', d: 'M1.6 8C3.35 4.85 5.5 3.25 8 3.25C10.5 3.25 12.65 4.85 14.4 8C12.65 11.15 10.5 12.75 8 12.75C5.5 12.75 3.35 11.15 1.6 8Z', ...tinted(0.075) }),
        h('path', { key: 'pupil', d: 'M8 5.85a2.15 2.15 0 1 0 0 4.3a2.15 2.15 0 0 0 0-4.3Z', ...tinted(1), stroke: 'none' }),
        h('path', { key: 'slash', d: 'M2.75 2.75L13.25 13.25' }),
      ],
      // The eye with a plus at its lower right: "bring this one field in", which
      // is a different promise from 显示 ("it is already here, uncover it"). The
      // eye gives up the lower-right corner to the plus rather than being scaled
      // down, so the two marks stay the same weight.
      eyePlus: () => [
        h('path', { key: 'lid', d: 'M1.6 7C3.25 4.2 5.2 2.75 7.35 2.75C9.5 2.75 11.45 4.2 13.1 7C11.45 9.8 9.5 11.25 7.35 11.25C5.2 11.25 3.25 9.8 1.6 7Z', ...tinted(0.075) }),
        h('path', { key: 'pupil', d: 'M7.35 4.85a1.95 1.95 0 1 0 0 3.9a1.95 1.95 0 0 0 0-3.9Z', ...tinted(1), stroke: 'none' }),
        h('path', { key: 'pstem', d: 'M12.3 10.2V14.3' }),
        h('path', { key: 'pbar', d: 'M10.25 12.25H14.35' }),
      ],
      // An arrow rising out of a tray: 恢复 — out of the trash, back into the
      // vault. The direction is the whole meaning; a bare arrow would say
      // "forward", the opposite of what this control does. The tray is open at
      // the top so the arrow reads as leaving it, not passing behind it.
      restore: () => [
        h('path', { key: 'tray', d: 'M2.55 9.15V11.85C2.55 12.62 3.18 13.25 3.95 13.25H12.05C12.82 13.25 13.45 12.62 13.45 11.85V9.15', ...tinted(0.1) }),
        h('path', { key: 'stem', d: 'M8 9.55V2.75' }),
        h('path', { key: 'head', d: 'M5.3 5.45L8 2.75L10.7 5.45' }),
      ],
      // A tick: the copy control's own "done". Drawn on the same optical box as
      // the rest — 3.3 → 12.7 wide, 4.7 → 11.4 tall — so it sits level with the
      // copy sheet it replaces instead of jumping to the frame's corner.
      check: () => [
        h('path', { key: 't', d: 'M3.3 8.3L6.4 11.4L12.7 4.7' }),
      ],
      // Two offset sheets: the clipboard's universal mark, and the one shape
      // that still reads as "copy" once the label is gone. The back sheet is a
      // tinted body open on the side the front one covers — a closed second
      // outline would double every edge and turn to mush at 14px — and it is
      // inset so the pair sits inside the same 1.5 box as every other mark.
      copy: () => [
        h('path', { key: 'back', d: 'M5.6 5.6V3.7C5.6 3.15 6.05 2.7 6.6 2.7H12.4C12.95 2.7 13.4 3.15 13.4 3.7V9.5C13.4 10.05 12.95 10.5 12.4 10.5H10.5', ...tinted(0.1) }),
        h('path', { key: 'front', d: 'M3.6 5.6H9.4C9.94 5.6 10.4 6.06 10.4 6.6V12.4C10.4 12.94 9.94 13.4 9.4 13.4H3.6C3.06 13.4 2.6 12.94 2.6 12.4V6.6C2.6 6.06 3.06 5.6 3.6 5.6Z' }),
      ],
      // A pencil lying on the diagonal: body, tip, and one nib line. The body is
      // a closed quad with a light wash so the joined edges read as a barrel;
      // the nib line is the ferrule. Drawn 2.6 → 13.4 on both axes, which is
      // what keeps it from looking heavier than the sheet beside it.
      pencil: () => [
        h('path', { key: 'body', d: 'M11.7 2.85C12.1 2.45 12.74 2.45 13.14 2.85C13.54 3.25 13.54 3.89 13.14 4.29L4.9 12.53L2.6 13.3L3.37 11Z', ...tinted(0.08) }),
        h('path', { key: 'nib', d: 'M10.05 4.55L11.45 5.95' }),
      ],
      // The archive box: a wide tinted lid over a body, with the pull slot in
      // the middle. The lid is a full closed rectangle at 0.16 — the weight the
      // host gives a filled shape — because that band is the one detail that
      // separates this from the card icon carrying the same outline.
      archiveBox: () => [
        h('path', { key: 'lid', d: 'M2.25 2.75H13.75C13.97 2.75 14.15 2.93 14.15 3.15V5.15C14.15 5.37 13.97 5.55 13.75 5.55H2.25C2.03 5.55 1.85 5.37 1.85 5.15V3.15C1.85 2.93 2.03 2.75 2.25 2.75Z', ...tinted(0.16) }),
        h('path', { key: 'body', d: 'M3.25 5.55V11.85C3.25 12.92 4.13 13.8 5.2 13.8H10.8C11.87 13.8 12.75 12.92 12.75 11.85V5.55' }),
        h('path', { key: 'pull', d: 'M6.35 8.9H9.65' }),
      ],
      // A folder with an arrow leaving it: "move this out, into that". The plain
      // folder alone is already the 文件夹 place's mark, so reusing it here put
      // two identical drawings one above the other meaning different things.
      //
      // The folder occupies the LEFT half (1.4 → 9.06) and the arrow the right
      // (9.7 → 14.35), which is the only split where both shapes survive at
      // 14px. The previous drawing closed the folder at 12.23 and then ran the
      // arrow head out to 14.8 — past the 14.5 optical box every other mark in
      // the set respects — so the arrow was clipped by the button and the pair
      // read as a folder with a stray line beside it.
      moveFolder: () => [
        h('path', { key: 'body', d: 'M1.35 12.55V4.05C1.35 3.6 1.72 3.23 2.17 3.23H4.62C4.94 3.23 5.24 3.36 5.45 3.6L6.62 4.95H8.55C9.0 4.95 9.37 5.32 9.37 5.77V12.55C9.37 13.0 9.0 13.37 8.55 13.37H2.17C1.72 13.37 1.35 13.0 1.35 12.55Z', ...tinted(0.11) }),
        h('path', { key: 'arrow', d: 'M9.95 8.3H14.4' }),
        h('path', { key: 'head', d: 'M12.15 6.05L14.4 8.3L12.15 10.55' }),
      ],
      // ── small marks ───────────────────────────────────────────────────────
      // Navigational, not informational: no tint, and a shorter reach, so they
      // read as punctuation beside a row rather than as a rival icon.
      chevron: () => [h('path', { key: 'c', d: 'M5.9502 3.40039L10.5498 8L5.9502 12.5996' })],
      chevronLeft: () => [h('path', { key: 'c', d: 'M10.0498 3.40039L5.4502 8L10.0498 12.5996' })],
      twistyClosed: () => [h('path', { key: 't', d: 'M6.1504 4.10059L10.0498 8L6.1504 11.8994' })],
      twistyOpen: () => [h('path', { key: 't', d: 'M4.10059 6.15039L8 10.0498L11.8994 6.15039' })],
      close: () => [h('path', { key: 'x', d: 'M3.7002 3.7002L12.2998 12.2998M12.2998 3.7002L3.7002 12.2998' })],
      /** An entry type this bundle has never heard of. */
      entry: () => [
        h('path', { key: 'frame', d: 'M4.3496 1.90039H11.6504C13.0034 1.90039 14.0996 2.99661 14.0996 4.34961V11.6504C14.0996 13.0034 13.0034 14.0996 11.6504 14.0996H4.3496C2.99661 14.0996 1.9004 13.0034 1.9004 11.6504V4.34961C1.9004 2.99661 2.99661 1.90039 4.3496 1.90039Z', ...tinted(0.12) }),
        h('path', { key: 'core', d: 'M8 5.4004L10.5996 8L8 10.5996L5.4004 8L8 5.4004Z', ...tinted(0.9) }),
      ],
      // ── toolbar glyphs ─────────────────────────────────────────────────────
      newEntry: () => [h('path', { key: 'p', d: 'M8 2.40039V13.5996M2.40039 8H13.5996' })],
      // GitHub's own mark, at the family's optical box. It is a FILLED glyph
      // rather than a stroked one — the logo has no stroke in it, and drawing
      // an outline of it would produce a shape nobody recognises.
      github: () => [
        h('path', {
          key: 'g',
          d: 'M8 1.2C4.13 1.2 1 4.33 1 8.19c0 3.09 2.01 5.71 4.79 6.63.35.07.48-.15.48-.34v-1.19c-1.95.43-2.36-.94-2.36-.94-.32-.81-.78-1.02-.78-1.02-.64-.44.05-.43.05-.43.7.05 1.07.72 1.07.72.63 1.08 1.65.77 2.05.59.06-.46.24-.77.44-.95-1.56-.18-3.19-.78-3.19-3.47 0-.77.27-1.39.72-1.88-.07-.18-.31-.89.07-1.85 0 0 .59-.19 1.93.72a6.7 6.7 0 0 1 3.51 0c1.34-.91 1.93-.72 1.93-.72.38.96.14 1.67.07 1.85.45.49.72 1.11.72 1.88 0 2.7-1.64 3.29-3.2 3.46.25.22.47.64.47 1.29v1.91c0 .19.13.41.48.34A7.09 7.09 0 0 0 15 8.19C15 4.33 11.87 1.2 8 1.2Z',
          fill: 'currentColor',
          stroke: 'none',
        }),
      ],
      // A gear drawn as a gear: a hub plus ONE closed outline whose edge folds
      // outward into eight teeth. Spokes and rim at the same weight read as a
      // sun at 14px, so the teeth have to be part of the outline itself. The
      // path below walks each tooth's two outer corners and drops back to the
      // root radius, which is what gives the silhouette its notches.
      settings: () => [
        h('circle', { key: 'hub', cx: 8, cy: 8, r: 2.1 }),
        h('path', {
          key: 'teeth',
          d: 'M7.048 1.671 L8.952 1.671 8.699 3.352 10.792 4.219 11.802 2.852 13.148 4.198 11.781 5.208 12.648 7.301 14.329 7.048 14.329 8.952 12.648 8.699 11.781 10.792 13.148 11.802 11.802 13.148 10.792 11.781 8.699 12.648 8.952 14.329 7.048 14.329 7.301 12.648 5.208 11.781 4.198 13.148 2.852 11.802 4.219 10.792 3.352 8.699 1.671 8.952 1.671 7.048 3.352 7.301 4.219 5.208 2.852 4.198 4.198 2.852 5.208 4.219 7.301 3.352 Z',
        }),
      ],
      refresh: () => [
        h('path', { key: 'a', d: 'M13.5996 8.0002C13.5996 11.0931 11.0929 13.6002 8 13.6002C4.9071 13.6002 2.40039 11.0931 2.40039 8.0002C2.40039 4.9073 4.9071 2.40059 8 2.40059' }),
        h('path', { key: 'b', d: 'M8 0.900391L11.0996 2.40039L8 4.90039' }),
      ],
    }

    /**
     * One icon from the shared 24-unit table.
     *
     * The viewBox is 24 while the element is 16px, so every unit above is
     * scaled by 2/3 on the way to the screen: a 1.7-unit stroke renders at
     * ~1.13px, which is the hairline the host's own icons use. Drawing on the
     * larger grid is what buys the precision — on a 16-unit grid a folder tab,
     * a key's teeth and a card's stripe all land on the same handful of
     * half-pixels and blur into each other.
     *
     * `size` defaults to the rail's own: the sidebar draws at 16 and the
     * toolbar's icon-only buttons at 14, which is what lets three actions
     * share one row with the count at phone width.
     */
    const navGlyph = (name, size = 16) =>
      h(
        'svg',
        {
          width: size,
          height: size,
          viewBox: '0 0 16 16',
          // 'none' at the root, with each shape setting its own tint: the
          // tinted bodies and the pure-stroke marks (chevrons, the close X)
          // then share one renderer without either style leaking into the
          // other.
          fill: 'none',
          stroke: 'currentColor',
          // 1, with no linecap/linejoin override — exactly what the host's own
          // icon component sets. Its crisp corners come from SVG's default
          // miter join, not from rounding them off.
          strokeWidth: 1,
          'aria-hidden': 'true',
          focusable: 'false',
        },
        (NAV_ICON_SHAPES[name] ?? NAV_ICON_SHAPES.entry)(),
      )
    /**
     * The rail's own icon set, drawn in the reference UI's language.
     *
     * The sidebar is the one part of this panel that sits directly beside the
     * host's own navigation, so its marks are the ones a reader compares. The
     * previous set was hand-optimised for a 16-unit grid with tinted bodies;
     * measured against the reference the reader actually pointed at, that
     * family is a different dialect — heavier, filled, and short of air.
     *
     * So the rail alone switches dialects, and only the rail: everything else
     * (toolbar, action badges, twisties, the reveal/copy pair) keeps navGlyph
     * below, because those are read in isolation and the 16-grid serves them
     * better at 13-14px.
     *
     * The rules copied over, rather than eyeballed:
     *   1. A 24-unit box with 2-unit strokes and round caps and joins. Stroke
     *      weight is therefore proportional to the box, which is what keeps a
     *      15px mark legible without thickening it by hand.
     *   2. Every mark inside a 20-unit optical box (2 → 22), so rows of equal
     *      height present marks of equal weight. Nothing touches the edge.
     *   3. Outline only. No tinted bodies: at rail size the reference reads as
     *      line art, and a filled tile beside it looks like a different family.
     */
    const RAIL_ICON_SHAPES = {
      // Everything: a 2×2 of rounded squares.
      all: () => [
        h('rect', { key: 'a', x: 3, y: 3, width: 7, height: 7, rx: 1 }),
        h('rect', { key: 'b', x: 14, y: 3, width: 7, height: 7, rx: 1 }),
        h('rect', { key: 'c', x: 14, y: 14, width: 7, height: 7, rx: 1 }),
        h('rect', { key: 'd', x: 3, y: 14, width: 7, height: 7, rx: 1 }),
      ],
      // Favourites: a five-point star, drawn as one continuous outline so the
      // joins round off instead of spiking at the tips.
      favorites: () => [
        h('path', {
          key: 's',
          d: 'M11.525 2.295a.53.53 0 0 1 .95 0l2.31 4.679a2.123 2.123 0 0 0 1.595 1.16l5.166.756a.53.53 0 0 1 .294.904l-3.736 3.638a2.123 2.123 0 0 0-.611 1.878l.882 5.14a.53.53 0 0 1-.771.56l-4.618-2.428a2.122 2.122 0 0 0-1.973 0L6.396 21.01a.53.53 0 0 1-.77-.56l.881-5.139a2.122 2.122 0 0 0-.611-1.879L2.16 9.795a.53.53 0 0 1 .294-.906l5.165-.755a2.122 2.122 0 0 0 1.597-1.16z',
        }),
      ],
      // One-time codes: a clock, hands at 12 and just past 3.
      totp: () => [
        h('path', { key: 'h', d: 'M12 6v6l4 2' }),
        h('circle', { key: 'c', cx: 12, cy: 12, r: 10 }),
      ],
      // Logins: a round key, barrel pointing down-right at the ward.
      login: () => [
        h('path', {
          key: 'k',
          d: 'M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z',
        }),
        h('circle', { key: 'p', cx: 16.5, cy: 7.5, r: 0.5, fill: 'currentColor' }),
      ],
      // Cards: a face with its stripe.
      card: () => [
        h('rect', { key: 'r', x: 2, y: 5, width: 20, height: 14, rx: 2 }),
        h('line', { key: 'l', x1: 2, x2: 22, y1: 10, y2: 10 }),
      ],
      // Secure notes: a page with ruled lines.
      secureNote: () => [
        h('path', { key: 'p', d: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z' }),
        h('path', { key: 'f', d: 'M14 2v4a2 2 0 0 0 2 2h4' }),
        h('path', { key: 'l1', d: 'M10 9H8' }),
        h('path', { key: 'l2', d: 'M16 13H8' }),
        h('path', { key: 'l3', d: 'M16 17H8' }),
      ],
      // Identities: a card with a portrait and two data lines.
      identity: () => [
        h('path', { key: 'p', d: 'M13 19a4 4 0 0 0-8 0' }),
        h('path', { key: 'l1', d: 'M16 10h2' }),
        h('path', { key: 'l2', d: 'M16 14h2' }),
        h('circle', { key: 'c', cx: 9, cy: 12, r: 3 }),
        h('rect', { key: 'r', x: 2, y: 5, width: 20, height: 14, rx: 2 }),
      ],
      // SSH keys: a terminal window, because the key lives on a machine.
      sshKey: () => [
        h('path', { key: 'p1', d: 'm7 11 2-2-2-2' }),
        h('path', { key: 'p2', d: 'M11 13h4' }),
        h('rect', { key: 'r', x: 3, y: 3, width: 18, height: 18, rx: 2 }),
      ],
      // Folders: closed.
      folder: () => [
        h('path', {
          key: 'f',
          d: 'M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z',
        }),
      ],
      // Unfiled: the open folder — the same drawer, with nothing put away.
      unfiled: () => [
        h('path', {
          key: 'f',
          d: 'm6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2',
        }),
      ],
      // Archive: the lidded box, distinct from the folder at a glance because
      // its lid is a separate rectangle sitting on top of the body.
      archive: () => [
        h('rect', { key: 'l', x: 2, y: 3, width: 20, height: 5, rx: 1 }),
        h('path', { key: 'b', d: 'M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8' }),
        h('path', { key: 'h', d: 'M10 12h4' }),
      ],
      // Trash: a bin with two ribs.
      trash: () => [
        h('path', { key: 'r1', d: 'M10 11v6' }),
        h('path', { key: 'r2', d: 'M14 11v6' }),
        h('path', { key: 'b', d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6' }),
        h('path', { key: 'l', d: 'M3 6h18' }),
        h('path', { key: 'h', d: 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' }),
      ],
      // Any type with no mark of its own: a triangle, a square and a circle —
      // reads as "a shape, whichever one" rather than as a specific type.
      entry: () => [
        h('path', {
          key: 't',
          d: 'M8.3 10a.7.7 0 0 1-.626-1.079L11.4 3a.7.7 0 0 1 1.198-.043L16.3 8.9a.7.7 0 0 1-.572 1.1Z',
        }),
        h('rect', { key: 's', x: 3, y: 14, width: 7, height: 7, rx: 1 }),
        h('circle', { key: 'c', cx: 17.5, cy: 17.5, r: 3.5 }),
      ],
    }

    /**
     * Draw one rail icon. 15px is the reference's own size; the rail slot is
     * 16 so the mark keeps a hairline of air on each side, which is what stops
     * a round stroke from looking cropped.
     */
    const railGlyph = (name, size = 15) =>
      h(
        'svg',
        {
          width: size,
          height: size,
          viewBox: '0 0 24 24',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 2,
          strokeLinecap: 'round',
          strokeLinejoin: 'round',
          'aria-hidden': 'true',
          focusable: 'false',
        },
        (RAIL_ICON_SHAPES[name] ?? RAIL_ICON_SHAPES.entry)(),
      )

    /** Which drawing each entry type gets; an unknown id gets the generic mark. */
    const TYPE_ICON_NAMES = { login: 'login', secureNote: 'secureNote', card: 'card', identity: 'identity', sshKey: 'sshKey' }

    /**
     * The settings nav row's label, drawn with the plugin's own glyph.
     *
     * The host's settings nav gives five built-in section ids their own icon
     * and hands every other section the generic gear; a plugin has no way to
     * register an icon there. So this label carries the glyph itself and hides
     * the gear beside it: the glyph joins the label's own flex flow, so the
     * row keeps the host's exact rhythm — the gear's slot, the host's gap —
     * and the text lands exactly where every other row's text sits, in the
     * desktop column and in the mobile tab strip alike (the strip's tighter
     * metrics come from the stylesheet's narrow-screen block, not from
     * measured offsets that a hidden gear can no longer report). When the
     * host renders no gear sibling the glyph simply joins the label, so the
     * row degrades to an ordinary labelled row.
     */
    const VaultNavLabel = ({ text }) => {
      const labelRef = useRef(null)
      // New DSH versions expose `settings.section.icon`; when that slot is
      // present the host already draws our registered glyph in the navIcon
      // slot, so the label must not draw a second one.
      const [hostIconSlot, setHostIconSlot] = useState(false)
      useLayoutEffect(() => {
        // The settings nav is the host's surface: this label can mount before
        // anything of ours ever rendered, so the stylesheet has to exist by
        // now — the row's gap and glyph size live in it.
        ensureStyles()
        const cell = labelRef.current?.closest('button')
        const iconSlot = cell?.querySelector('[data-slot="settings.section.icon"]')
        const slotGlyph = iconSlot?.querySelector('.vw-nav-glyph')
        setHostIconSlot(Boolean(slotGlyph))
        if (!iconSlot) {
          const gear = cell?.querySelector(':scope > svg')
          // Old hosts put the generic gear directly on the nav cell; our own
          // glyph is a descendant of the label, never a direct child.
          if (gear) gear.style.display = 'none'
        } else if (!slotGlyph) {
          // The icon slot exists but our entry has not painted yet: suppress
          // the host's fallback gear rather than pairing it with the label
          // glyph below.
          const fallback = iconSlot.querySelector('svg')
          if (fallback) fallback.style.display = 'none'
        }
      }, [text])
      return h(
        'span',
        { className: 'vw-nav-label', ref: labelRef },
        hostIconSlot ? null : h(VaultGlyph, { className: 'vw-nav-glyph' }),
        h('span', { className: 'vw-nav-text' }, text),
      )
    }

    /**
     * First glyph of an entry name, for the list's monogram tile.
     *
     * A leading digit identifies nothing: entries named after an IP address or
     * a port ("10.0.0.10", "…:9443") tiled the whole list with the same
     * "1". So prefer the first letter or CJK character, fall back to the
     * username for the same reason, and only then use a bare digit.
     */
    const monogramCache = new Map()
    const monogram = (item) => {
      // Same entry, same tile: the inputs are the id plus the three fields the
      // letter is drawn from, so the memo key is those and nothing else. A row
      // asks for its monogram on every render (twice per render, in fact — the
      // avatar tile and the fallback), and each miss ran `new URL` per URI plus
      // two regex passes per candidate.
      const key = `${item?.id ?? ''}\u0000${item?.name ?? ''}\u0000${item?.username ?? ''}\u0000${item?.uris?.[0] ?? ''}`
      const cached = monogramCache.get(key)
      if (cached !== undefined) return cached
      if (monogramCache.size >= 2048) monogramCache.clear()
      const letter = monogramOf(item)
      monogramCache.set(key, letter)
      return letter
    }
    const monogramOf = (item) => {
      const letterIn = (text) => String(text ?? '').trim().match(/[A-Za-z\u4e00-\u9fff]/)?.[0] ?? ''
      // A digit carries no identity here, so every source is checked for a
      // letter before any digit is considered — including the URI host, which
      // is the only name-like field left when both name and username are
      // numeric (an entry named "10.0.0.10" with username "demo-user" should
      // read as D, not as a fifth identical "1").
      const candidates = [item?.name, item?.username, ...(item?.uris ?? []).map((uri) => hostOf(uri))]
      for (const candidate of candidates) {
        const letter = letterIn(candidate)
        if (letter) return letter.toUpperCase()
      }
      for (const candidate of candidates) {
        const digit = String(candidate ?? '').trim().match(/[0-9]/)?.[0]
        if (digit) return digit
      }
      return '?'
    }

    /**
     * Where the server keeps a site's icon.
     *
     * Bitwarden caches the icons it fetched for an entry's URIs, and serves
     * them under /icons/<host>/icon.png — same picture an official client
     * shows. The host answers with a 19px globe when it has nothing, which is
     * what ICON_MIN_PX screens out below.
     */
    const iconUrl = (config, host) => {
      const base = String(config?.serverUrl ?? '').trim().replace(/\/+$/, '')
      if (!base || !host) return null
      return `${base}/icons/${encodeURIComponent(host)}/icon.png`
    }

    /**
     * Ask the browser to load one icon, and remember whether it is real.
     *
     * Deliberately a probe rather than `onError` on the row's own `<img>`:
     * failing rows flicker as each one discovers the server has no icon, and a
     * row that is re-rendered would ask again. The answer lands in the module
     * map, which is what re-renders the row — the panel is not the one being
     * asked, so the map is read during render.
     *
     * No DOM (the test double, a server render) means no probing at all: rows
     * keep their letter tile, which is also what they show while an icon loads.
     */
    /**
     * Hosts whose icon has been asked for but not yet fetched, drained by the
     * mounted panel once its list is on screen.
     * @type {Set<string>}
     */
    const pendingIconHosts = new Set()
    /**
     * Hosts a probe has already been fired for.
     *
     * The gate that makes queueing idempotent: without it, a host whose icon
     * the server does not have would be queued again by every render that drew
     * its row, and the queue would never come to rest. Membership means "asked
     * once", not "answered" — the answer is `iconCache`'s business.
     * @type {Set<string>}
     */
    const probedIconHosts = new Set()
    /**
     * Wake the mounted panel because a host joined the queue.
     *
     * The drain runs from an effect, so it only runs when its dependencies
     * change. A row that queues its host while nothing else about the list
     * moves — the detail pane's header, for instance — would otherwise sit on
     * a letter tile until something unrelated re-rendered the panel.
     */
    const notifyIconQueue = () => {
      // Nothing to fetch without a DOM: queueing alone would re-render for
      // ever without ever draining.
      if (typeof Image === 'undefined') return
      iconVersion += 1
      // Batched, for the same reason `bumpIcons` is — and here it matters
      // more. This is called from `iconFor`, which runs DURING render, once
      // per row whose host has not been probed yet. A first page carries up
      // to fifty rows and nearly as many distinct hosts, so one render of the
      // list fired up to fifty notifications, each one a synchronous
      // `setState` from inside a render pass: fifty whole-panel re-renders
      // landing in the same second the reader opened the panel, plus React
      // warning about updating a component while rendering another. The queue
      // itself is complete before the microtask runs, so one wake-up drains
      // all of it.
      if (iconFlush !== null) return
      iconFlush = Promise.resolve().then(() => {
        iconFlush = null
        iconSubscribers.forEach((notify) => notify())
      })
    }

    const probeIcon = (url, onChange) => {
      if (!url || typeof Image === 'undefined') return
      const image = new Image()
      const host = iconHostOf(url)
      let settled = false
      const done = (answer) => {
        if (settled) return
        settled = true
        iconCache.set(host, answer)
        onChange()
      }
      image.onload = () => done(Number(image.naturalWidth) >= ICON_MIN_PX ? 'ok' : 'none')
      image.onerror = () => done('none')
      // A URL that never answers (the route hangs behind a live server) would
      // leave this host probed for ever and its icon never drawn again on
      // this page — time the probe out.
      setTimeout(() => done('none'), 8000)
      image.src = url
    }

    /** The host a probe URL was built for, so the answer lands on its own key. */
    const iconHostOf = (url) => {
      const match = /\/icons\/([^/]+)\//.exec(String(url ?? ''))
      if (!match) return ''
      try {
        return decodeURIComponent(match[1])
      } catch {
        return match[1]
      }
    }

    /**
     * The favicon for an entry's row, or null to keep the letter tile.
     *
     * One image per host, not per entry: the server keys its icons by host, so
     * two logins to the same site share one picture. A host is probed at most
     * once per page load (iconCache), which is why the `<img>` here can be
     * rendered straight away — a host already known to have no icon never
     * reaches this line.
     */
    const iconFor = (item, imgStyle) => {
      const host = hostOf(item?.uris?.[0])
      if (!host) return null
      const state = iconCache.get(host)
      const url = iconUrl(openCache.config?.config, host)
      if (!url) return null
      if (state === 'none') return null
      if (state !== 'ok') {
        // Not asked yet. The row keeps its letter tile and the host is QUEUED,
        // not fetched: a first page carries up to fifty rows and nearly as many
        // hosts, and a favicon probe is a cross-site request that measured
        // 0.9–1.6 s against a real server — fired from render, that was fifty
        // slow requests and fifty whole-panel re-renders landing in the same
        // second the reader had just clicked into the panel. The panel drains
        // the queue once the rows are actually up (see the effect in VaultPanel).
        if (!pendingIconHosts.has(host) && !probedIconHosts.has(host)) {
          pendingIconHosts.add(host)
          notifyIconQueue()
        }
        return null
      }
      // `imgStyle` is for the bigger tile the detail header draws: the picture
      // scales with its slot, so one fixed 18px size left the header's icon
      // looking lost in the middle of a 36px tile.
      return h('img', { key: 'icon', src: url, alt: '', style: imgStyle ?? S.avatarImg, draggable: 'false' })
    }

    /**
     * Show just the host of a URI: full URLs make list rows unreadable.
     *
     * Memoised by URI string: a row asks for the same host on every render, in
     * two places (the subtitle and the monogram's candidate list), and parsing
     * a URL is the expensive part of building a row. The map holds at most a
     * page's worth of distinct URIs before it is cleared.
     */
    const hostCache = new Map()
    const hostOf = (uri) => {
      const raw = String(uri ?? '').trim()
      if (!raw) return ''
      const cached = hostCache.get(raw)
      if (cached !== undefined) return cached
      let host
      try {
        host = new URL(/^\w+:\/\//.test(raw) ? raw : `https://${raw}`).hostname.replace(/^www\./, '')
      } catch {
        host = raw
      }
      if (hostCache.size >= 512) hostCache.clear()
      hostCache.set(raw, host)
      return host
    }

    /**
     * Did this failure happen before the host ever saw the request?
     *
     * `connection.rpc.call` throws the browser's own TypeError when fetch itself
     * fails — offline, a dropped TLS connection, a proxy that closed the socket
     * early. The host's own refusals never look like this: they come back inside
     * an envelope and `makeInvoke` re-throws them with a host code and a Chinese
     * message. So a native TypeError-like error carrying no host code is a
     * transport failure, whatever the engine decided to call it.
     */
    const isTransportFailure = (failure) => {
      if (!failure) return false
      const code = failure.code
      if (code && code !== 'rpc_error') return false
      const text = String(failure.message ?? failure)
      return /load failed|failed to fetch|networkerror|network error|fetch failed/i.test(text)
    }

    /**
     * Put a ceiling on one read.
     *
     * A promise that never settles is worse than one that rejects: `await`
     * simply waits, so a request the host never answers — a request dropped by a
     * captive portal, a socket the phone's radio parked until the tab wakes —
     * leaves the sidebar shimmering with no rows and no error, which is the
     * one failure mode the reader cannot act on. The timeout turns that into an
     * ordinary rejection so the caller's existing fallback runs.
     *
     * Silent by construction: the timeout rejects with the same shape a failed
     * call would (no host code), so callers cannot tell a slow host from a
     * dropped one, and neither can the reader — who is told the counts are
     * unknown, not which of a dozen network faults produced that.
     */
    const withTimeout = (promise, ms, label) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const error = new Error(`${label} 超时`)
          error.code = 'timeout'
          reject(error)
        }, ms)
        promise.then(
          (value) => { clearTimeout(timer); resolve(value) },
          (failure) => { clearTimeout(timer); reject(failure) },
        )
      })

    /** Build the RPC caller over the authenticated `/api` channel. */
    const makeInvoke = (connection) => async (method, args = {}) => {
      if (!connection || typeof connection.rpc?.call !== 'function') {
        const error = new Error('连接通道不可用（请刷新页面）')
        error.code = 'no_connection'
        throw error
      }
      const result = await connection.rpc.call('/api', `vw/${method}`, { args })
      if (!result || !result.ok) {
        const error = new Error(result?.error?.message ?? `vw.${method} 调用失败`)
        error.code = result?.error?.code ?? 'rpc_error'
        throw error
      }
      return result.value
    }

    const relativeTime = (iso, t) => {
      const then = Date.parse(iso ?? '')
      if (!Number.isFinite(then)) return ''
      const seconds = Math.max(0, Math.round((Date.now() - then) / 1000))
      if (seconds < 60) return t('timeJustNow')
      if (seconds < 3600) return t('timeMinutes').replace('{n}', String(Math.floor(seconds / 60)))
      if (seconds < 86400) return t('timeHours').replace('{n}', String(Math.floor(seconds / 3600)))
      return t('timeDays').replace('{n}', String(Math.floor(seconds / 86400)))
    }

    /**
     * Absolute local timestamp for tooltips, where "3 分钟前" is not enough.
     *
     * Memoised per timestamp string. Every list row formats its own revision
     * date for a tooltip, so a full page built fifty `Date` objects and fifty
     * six-part pad chains per render — and the answer for one ISO string is a
     * pure function of it (the panel's time zone does not change under a
     * running page). The map is cleared wholesale once it grows past a page's
     * worth of entries, which keeps a long session from accumulating one entry
     * per row it ever drew.
     */
    const absoluteTimeCache = new Map()
    const absoluteTime = (iso) => {
      const key = String(iso ?? '')
      const hit = absoluteTimeCache.get(key)
      if (hit !== undefined) return hit
      const then = Date.parse(key)
      let text = '—'
      if (Number.isFinite(then)) {
        const date = new Date(then)
        const pad = (value) => String(value).padStart(2, '0')
        text = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
      }
      if (absoluteTimeCache.size >= 512) absoluteTimeCache.clear()
      absoluteTimeCache.set(key, text)
      return text
    }

    // ── small controls ────────────────────────────────────────────────────────

    /**
     * How long a copied secret is allowed to sit in the clipboard.
     *
     * A copied password outlives the panel, the tab and the process that
     * copied it: every clipboard manager, every other local app, and the OS
     * history keep it. The panel cannot clear what it does not own, so it puts
     * the value on the clipboard, waits, and takes it back — but only after
     * reading the clipboard and confirming it still holds what was written.
     * Clearing unconditionally would destroy whatever the reader copied in the
     * meantime, which is a worse bug than the one this fixes.
     */
    const CLIPBOARD_TTL_MS = 20000
    /**
     * Ceiling on the sidebar's overview read, in milliseconds.
     *
     * A read that never settles is worse than one that rejects: `await` simply
     * waits, so a request the host never answers — dropped by a captive portal,
     * or a socket the phone's radio parked until the tab wakes — would leave the
     * sidebar shimmering with no rows and no error, which is the one failure
     * mode the reader cannot act on. The timeout turns that into an ordinary
     * rejection so the caller's existing fallback runs.
     *
     * Long enough that a merely slow network still gets its counts, short enough
     * that the rail settles into its structural places when the answer is simply
     * not coming: the sidebar is furniture, and a count that never arrives must
     * not hold the shape of the panel hostage.
     */
    const OVERVIEW_TIMEOUT_MS = 6000
    /**
     * The same ceiling for the other read that describes a place rather than a
     * row. Shorter than the overview's, because nothing waits on it: the folder
     * list only feeds the move-to-folder step, so a slow answer is better
     * dropped than kept open — but it still must not stay open forever, which
     * is exactly how the sidebar used to get stuck.
     */
    const READ_TIMEOUT_MS = 5000
    /**
     * The status probe gets the same ceiling: its answer only dresses the
     * sync chip (mode, connectivity, age) — the rows never wait for it — but
     * an unbounded probe was the one read left without one, and the host's
     * own reachability check can hold it for its full network timeout on a
     * cold open. One retry gives a dropped packet a second chance without
     * letting a dead server keep the chip in the dark past this ceiling.
     */
    const STATUS_TIMEOUT_MS = 3000
    /**
     * Write `text` to the clipboard and schedule its removal.
     *
     * Best-effort in both directions: an insecure context has no clipboard at
     * all, and `readText` is gated behind a permission prompt in several
     * browsers. Either refusal means the clear is skipped — never thrown, and
     * never surfaced to the reader, who did not ask for this and cannot act on
     * it. Each write owns its own timer; a clear that runs late finds the
     * clipboard changed and simply does nothing.
     */
    const copyWithExpiry = async (text, onCopied) => {
      await navigator.clipboard.writeText(String(text ?? ''))
      onCopied?.()
      const written = String(text ?? '')
      setTimeout(() => {
        void (async () => {
          try {
            if (typeof navigator.clipboard.readText !== 'function') return
            const current = await navigator.clipboard.readText()
            // Somebody copied something else in the meantime: that value is
            // theirs, not ours.
            if (current !== written) return
            await navigator.clipboard.writeText('')
          } catch {
            /* clipboard unreadable or unwritable (permission, insecure context) */
          }
        })()
      }, CLIPBOARD_TTL_MS)
    }
    /**
     * Copy-to-clipboard button with a short "copied" confirmation.
     *
     * `inline` picks the field-row box (S.inlineButton) instead of the
     * standalone button: inside a detail row the control is always paired with
     * a 显示 toggle, and the two have to be the same size for the pair to read
     * as one group. Standalone uses (a toolbar, a confirm step) keep the roomier
     * default. The confirmation swaps only the colours, never the box, so the
     * button does not resize under the reader's cursor the moment they click.
     */
    function CopyButton({ value, t, inline, icon, load, box, label: customLabel, glyph }) {
      const [copied, setCopied] = useState(false)
      const [fetching, setFetching] = useState(false)
      // The last read failure, shown in the tooltip: a copy control that
      // silently does nothing (a reprompt refusal, a host error) reads as
      // broken rather than denied.
      const [note, setNote] = useState(null)
      // A read in flight is not a reason to disable the control: `disabled`
      // would drop it out of every `:not(:disabled)` rule, so the hover wash
      // and the pointer both vanished for the second the password took to
      // arrive. The guard lives here instead, where it only prevents a
      // second read, not the hover.
      const busyRef = useRef(false)
      useEffect(() => {
        if (!copied) return undefined
        const timer = setTimeout(() => setCopied(false), 1500)
        return () => clearTimeout(timer)
      }, [copied])
      // Three boxes, one per use: the stand-alone button, the field-row text
      // button, and the square icon slot. `icon` wins over `inline` when both
      // are passed, which is how a row asks for the glyph form and still keeps
      // the size every control in that row shares. `box` replaces all three
      // for the quiet variant the list rows wear on hover.
      const base = box ?? (icon ? S.inlineIconButton : inline ? S.inlineButton : S.button)
      const label = customLabel ?? t('copy')
      // `glyph` names the resting drawing: the island's account control wears
      // an id card, its password control a key. The confirmation is always the
      // tick, whichever drawing it replaces.
      const body = icon ? navGlyph(copied ? 'check' : glyph ?? 'copy', 14) : copied ? t('copied') : label
      return h(
        'button',
        {
          type: 'button',
          ...(icon ? { 'data-vw-icon-btn': '' } : {}),
          // The confirmation is a shape change, and a shape change needs a
          // starting frame: the attribute is what the stylesheet hangs the
          // tick morph on, and it disappearing 1.5s later is what lets the
          // next copy animate again (an animation on an attribute that never
          // changes only ever plays once).
          ...(copied ? { 'data-vw-copied': 'true' } : {}),
          // Busy and copied both recolour, never resize: a control that changes
          // width under the cursor that is about to click it reads as a misfire.
          style: copied || fetching ? { ...base, color: TOKEN.ok, borderColor: TOKEN.ok } : base,
          'aria-busy': fetching ? 'true' : undefined,
          onClick: async (event) => {
            // Inside a row, copying is not also opening: the row's own click
            // handler would fire on the way up and swap the card underneath.
            event?.stopPropagation?.()
            try {
              // A value the panel does not already hold (a password, a hidden
              // custom field) is read first. `load` is that read, and it is the
              // whole reason a row can offer a copy without revealing on open.
              let text = value
              if (typeof load === 'function') {
                if (busyRef.current) return
                busyRef.current = true
                setFetching(true)
                try {
                  text = await load()
                  setNote(null)
                } catch (failure) {
                  // The read was refused (reprompt gate, host error): say so.
                  setNote(failure?.message ?? t('copyFailed'))
                  return
                } finally {
                  busyRef.current = false
                  setFetching(false)
                }
              }
              if (text === undefined || text === null || text === '') return
              // The confirmation is the reader's; the scheduled clear is
              // the secret's (see copyWithExpiry).
              await copyWithExpiry(text, () => setCopied(true))
            } catch {
              /* clipboard unavailable (insecure context): nothing to confirm */
            }
          },
          title: note ?? (copied ? t('copied') : label),
          // The confirmation is a colour change and, in the icon form, a
          // different drawing — neither reaches a screen reader, so the
          // state is announced through the accessible name as well. A read
          // failure is announced the same way, through the note.
          'aria-label': note ?? (copied ? t('copied') : label),
        },
        body,
      )
    }

    /**
     * A write action as an icon: one glyph, one tooltip.
     *
     * These four used to be text buttons of four different widths, and the two
     * longest ("移入回收站", "移动到文件夹") were what pushed the row — and then
     * the card — past the panel's right edge at phone widths. A glyph under no
     * label is the shape every toolbar uses, it wraps as a square, and it keeps
     * the row on one line at any width.
     *
     * The tooltip is the native `title`, and it carries more than a label
     * could: what the action will actually do to the entry (归档 removes it
     * from the model's search, 移入回收站 is recoverable). That sentence is the
     * thing a reader hovering a destructive control wants to know, which is why
     * the title is the tip and not the label repeated.
     */
    const ActionBadge = ({ action, icon, label, tip, onClick, disabled, danger }) => {
      const base = S.actionBadge
      const title = tip ?? label
      return h(
        'button',
        {
          type: 'button',
          'data-vw-action': action,
          'data-vw-icon-btn': '',
          title,
          'aria-label': title,
          disabled,
          // Red ink, not a red ring: a bordered red square among three quiet
          // glyphs read as a warning badge the size of a button. The colour is
          // what marks it destructive; the box stays the same box.
          style: danger ? { ...base, color: TOKEN.err } : base,
          onClick,
        },
        navGlyph(icon, 16),
      )
    }

    /**
     * One placeholder bar, drawn on the line box it is standing in for.
     *
     * A bar is not text. `height: 10` on a span makes a 10px box, so a column
     * of two bars measured 24px where the two lines of real text it replaces
     * measure 39 — and the list grew 15px per row at the moment the answer
     * landed, which is the jump this skeleton exists to prevent. A `minHeight`
     * on the column only moved the number around: it was still a guess at
     * somebody else's height.
     *
     * So each bar sits inside a block whose font-size is the real line's — the
     * same style object the answer uses (`S.listName`, `S.fieldValue`, …), not
     * a number copied out of it, so the two cannot drift apart. The bar itself
     * is an inline-block centred on that line, and the line box supplies the
     * height and the baseline: what the reader measures is what the text will
     * measure after the swap, at any font the host installs, because the line
     * height is `normal` in both states.
     */
    const skeletonLine = (font, bar) =>
      h(
        'span',
        { style: { display: 'block', fontSize: font.fontSize } },
        h('span', { style: { ...S.skeletonBar, display: 'inline-block', verticalAlign: 'middle', ...bar } }),
      )

    /**
     * The list's placeholder: rows with the right silhouette, not a word.
     *
     * It replaces the bare "同步中" card that used to fill the pane while the
     * first read was in flight. The silhouette matters more than the pulse:
     * six rows of an avatar tile, a name bar and a meta bar are the same
     * height as six real rows, so the answer replaces the placeholder without
     * the card resizing under the reader. A one-line "同步中" card, by
     * contrast, was shorter than the list it became — which is the jump that
     * read as a flash.
     *
     * Eleven rows, not six: the scroll area caps the list at min(58vh, 560px),
     * so a real answer fills it while six ghost rows (≈324px) would sit 200px
     * short — and the card growing 200px the instant the rows land is its own
     * jump. Eleven ghost rows always exceed the cap, so the placeholder and the
     * answer are the same height and the swap is invisible.
     *
     * The rows are aria-hidden: the panel announces "正在读取" once through the
     * status role, and eleven placeholder rows must not make a screen reader
     * read eleven fake entries.
     */
    const ListSkeleton = ({ t, rows = 11 }) =>
      h(
        'div',
        { 'data-vw-skeleton': '', 'data-vw-list-ghost': '', role: 'status', 'aria-label': t('syncLoading'), style: { ...S.list } },
        Array.from({ length: rows }, (_, index) =>
          h(
            'div',
            { key: `ghost-${index}`, 'data-vw-skeleton-row': '', style: S.skeletonRow, 'aria-hidden': 'true' },
            h('span', { style: { ...S.avatar, borderStyle: 'dashed', background: 'transparent' } }),
            // gap 3 and the two font sizes are the real row's: the column is as
            // tall as its lines, not as tall as an avatar somebody typed next to
            // it. The ghost used to be padded out to 30px to match the tile,
            // which left the answer 9px taller than its placeholder at every
            // row — the tile is not what makes a row 63px, the subtitle is.
            h(
              'span',
              { style: { flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 3 } },
              skeletonLine(S.listName, { width: `${58 - (index % 3) * 9}%` }),
              skeletonLine(S.listMeta, { width: `${40 - (index % 4) * 5}%`, height: 8, opacity: 0.7 }),
            ),
          ),
        ),
      )

    /**
     * The detail pane's placeholder: the field rows the answer will fill.
     *
     * Same reasoning as the list's — it holds the card's shape so the real
     * content does not resize it — but it also draws the label column, because
     * a detail card is a two-column form and a placeholder without the column
     * would land the values in the wrong place when they arrive.
     */
    const DetailSkeleton = ({ t }) =>
      h(
        'div',
        { 'data-vw-skeleton': '', 'data-vw-detail-ghost': '', role: 'status', 'aria-label': t('syncLoading'), style: { ...S.detail } },
        h(
          'div',
          { style: { display: 'flex', alignItems: 'center', gap: 12 } },
          h('span', { style: { ...S.avatar, width: 36, height: 36, borderStyle: 'dashed', background: 'transparent' } }),
          // The header's two lines, on the header's own type: S.cardTitle is
          // 15px and S.listMeta 12px, and a bar drawn at 12 and 8 measured a
          // 34px header against the real 42px one.
          h(
            'span',
            { style: { display: 'flex', flexDirection: 'column', gap: 3, flex: 1, minWidth: 0 } },
            skeletonLine(S.cardTitle, { width: 150, height: 12 }),
            skeletonLine(S.listMeta, { width: 96, height: 8, opacity: 0.7 }),
          ),
        ),
        h('div', { style: { height: 1, background: TOKEN.border } }),
        ...Array.from({ length: 5 }, (_, index) =>
          h(
            'div',
            { key: `dfield-${index}`, 'data-vw-skeleton-field': '', style: S.skeletonField, 'aria-hidden': 'true' },
            skeletonLine(S.fieldLabel, { width: index % 2 ? 44 : 34, height: 8, opacity: 0.7 }),
            skeletonLine(S.fieldValue, { width: `${72 - index * 7}%` }),
          ),
        ),
      )

    // ── the panel's two pages ─────────────────────────────────────────────────

    /** The strip's words, in the strip's order. */
    const TAB_LABELS = { [TAB_PASSWORDS]: 'tabPasswords', [TAB_TRAIL]: 'tabTrail' }
    /** Handed out one per mounted strip; see PanelTabs. */
    let panelTabsSeq = 0

    /**
     * The view strip: 密码列表 / 脱敏轨迹.
     *
     * The host's settings page already draws a tab strip (内置插件 puts 插件列表
     * beside 插件市场), and this panel now has two pages behind one heading, so
     * the strip is the host's own component copied down to its numbers — 13px
     * type on a 20px line, a 7/1/9 padding box, 22px between labels, and a 2px
     * underline that covers the container's hairline rather than floating a
     * pixel above it. Those are the numbers that make two strips one screen
     * apart read as the same control instead of as two dialects of one.
     *
     * The keyboard contract is the host's too: Arrow walks the strip, Home and
     * End jump to its ends, and only the open tab is in the tab sequence — the
     * roving tabindex every tablist in the platform's own UI uses. Focusing the
     * neighbour is done here, on the DOM node, because the tab that receives
     * the key is about to lose its `tabIndex: 0` and a focus left on it would
     * be stranded outside the sequence.
     */
    /**
     * One id per mounted panel, for its tab/tabpanel pairs. Allocated by the
     * panel rather than by the strip because the tabpanel is a sibling surface
     * (the body), not a child of the strip — and allocated on the first render
     * and then frozen: a new id every render would break aria-controls on
     * every keystroke.
     */
    const nextPanelId = () => {
      panelTabsSeq += 1
      return `vw-tabs-${panelTabsSeq}`
    }

    const PanelTabs = ({ t, id, active, onSelect, style, tabs = PANEL_TABS }) => {
      const buttonsRef = useRef({})
      const tabsId = id
      // The list is a prop rather than the module constant: with plugin
      // masking off there is no trail to show, and the strip shrinks to the
      // password page (the caller hides the whole strip when only one page is
      // left). Everything else — the roving tabindex and the keyboard loop —
      // uses this list, never PANEL_TABS directly.
      const list = Array.isArray(tabs) && tabs.length > 0 ? tabs : PANEL_TABS
      const select = (id) => {
        if (id === active) return
        onSelect(id)
        const node = buttonsRef.current[id]
        // jsdom-free hosts and react-test-renderer both hand out null: a
        // missing focus method must not break the click that got us here.
        if (node && typeof node.focus === 'function') node.focus()
      }
      const onKeyDown = (event) => {
        const index = list.indexOf(active)
        const go = (next) => {
          event.preventDefault()
          select(list[(next + list.length) % list.length])
        }
        if (event.key === 'ArrowRight') go(index + 1)
        else if (event.key === 'ArrowLeft') go(index - 1)
        else if (event.key === 'Home') go(0)
        else if (event.key === 'End') go(list.length - 1)
      }
      return h(
        'div',
        { 'data-vw-tabs': '', role: 'tablist', 'aria-label': t('tabsAria'), style: { ...S.tabs, ...(style ?? {}) } },
        list.map((id) => {
          const selected = id === active
          return h(
            'button',
            {
              key: id,
              ref: (node) => {
                buttonsRef.current[id] = node
              },
              type: 'button',
              role: 'tab',
              id: `${tabsId}${id === TAB_PASSWORDS ? '-tab-passwords' : '-tab-trail'}`,
              'data-vw-tab': id,
              'data-active': selected ? 'true' : undefined,
              'aria-selected': selected,
              // Both tabs control the same surface: the panel's body is one
              // scroll area whose content the strip swaps, so the pair is one
              // tabpanel that relabels itself with whichever tab is open.
              'aria-controls': `${tabsId}-panel`,
              tabIndex: selected ? 0 : -1,
              style: S.tab,
              onClick: () => select(id),
              onKeyDown,
            },
            t(TAB_LABELS[id]),
          )
        }),
      )
    }

    /**
     * The host's own whale, path for path.
     *
     * The band is the host's, so the mark on it must be the host's too: this is
     * the path the harness itself draws as its logo, copied geometry and all.
     * Drawing a fish of our own would put someone else's signature on a page
     * that is otherwise entirely the host's own furniture.
     */
    const FISH_LOGO_PATH = 'M22.9168 1.43018C22.6713 1.31018 22.5658 1.53918 22.4223 1.65519C22.3733 1.69269 22.3318 1.74169 22.2903 1.78669C21.9317 2.1697 21.5127 2.42121 20.9657 2.39121C20.1657 2.34621 19.4827 2.59771 18.8787 3.20973C18.7502 2.45521 18.3236 2.0047 17.6746 1.71569C17.3351 1.56568 16.9916 1.41518 16.7536 1.08867C16.5876 0.856163 16.5421 0.597155 16.4591 0.341647C16.4061 0.187643 16.3536 0.0301382 16.1761 0.00363739C15.9836 -0.0263635 15.9081 0.135141 15.8326 0.270145C15.5306 0.822162 15.4136 1.43018 15.4251 2.0462C15.4516 3.43174 16.0366 4.53527 17.1991 5.3203C17.3311 5.4103 17.3651 5.5003 17.3236 5.63181C17.2441 5.90231 17.1501 6.16482 17.0671 6.43533C17.0141 6.60784 16.9351 6.64584 16.7501 6.57033C16.1121 6.30383 15.5611 5.90931 15.074 5.4328C14.2475 4.63328 13.5 3.75075 12.568 3.05973C12.349 2.89822 12.13 2.74822 11.9034 2.60522C10.9524 1.68169 12.028 0.923165 12.277 0.833162C12.5375 0.739159 12.3675 0.41615 11.5259 0.42015C10.6844 0.42365 9.91439 0.705658 8.93286 1.08117C8.78935 1.13767 8.63835 1.17867 8.48384 1.21267C7.59332 1.04367 6.66829 1.00617 5.70226 1.11517C3.88321 1.31768 2.43016 2.1777 1.36213 3.64575C0.0790928 5.4103 -0.222916 7.41536 0.146595 9.50642C0.535106 11.7105 1.66014 13.535 3.38869 14.9616C5.18125 16.4406 7.24581 17.1657 9.60138 17.0266C11.0319 16.9441 12.6245 16.7526 14.421 15.2321C14.874 15.4576 15.3496 15.5476 16.1381 15.6151C16.7456 15.6716 17.3306 15.5851 17.7836 15.4911C18.4931 15.3411 18.4441 14.6841 18.1876 14.5636C16.1081 13.595 16.5646 13.9891 16.1496 13.67C17.2061 12.42 18.8202 10.1979 19.3182 7.17235C19.3672 6.83834 19.4297 6.36783 19.4222 6.09732C19.4182 5.93231 19.4562 5.86831 19.6447 5.84931C20.1657 5.78931 20.6712 5.64681 21.1357 5.3913C22.4833 4.65528 23.0268 3.44624 23.1548 1.9972C23.1738 1.77569 23.1508 1.54668 22.9168 1.43018ZM11.1749 14.4736C9.15936 12.889 8.18184 12.3675 7.77832 12.39C7.40081 12.4125 7.46881 12.8445 7.55182 13.126C7.63882 13.404 7.75182 13.5955 7.91033 13.8396C8.01983 14.0011 8.09533 14.2411 7.80083 14.4216C7.15181 14.8231 6.02327 14.2866 5.97027 14.2601C4.65673 13.4865 3.5587 12.4655 2.78467 11.069C2.03715 9.72493 1.60314 8.28289 1.53164 6.74384C1.51264 6.37233 1.62214 6.24082 1.99215 6.17332C2.47916 6.08332 2.98118 6.06432 3.46769 6.13582C5.52476 6.43633 7.27581 7.35586 8.74385 8.8129C9.58188 9.64243 10.2159 10.634 10.8689 11.6025C11.5634 12.631 12.3105 13.611 13.262 14.4146C13.598 14.6961 13.866 14.9101 14.1225 15.0681C13.349 15.1546 12.058 15.1731 11.1749 14.4746L11.1749 14.4736ZM12.141 8.25988C12.141 8.09488 12.273 7.96338 12.439 7.96338C12.4765 7.96338 12.5105 7.97088 12.541 7.98188C12.5825 7.99688 12.6205 8.01938 12.6505 8.05338C12.7035 8.10588 12.7335 8.18088 12.7335 8.25988C12.7335 8.42489 12.6015 8.55639 12.4355 8.55639C12.2695 8.55639 12.141 8.42489 12.141 8.25988ZM15.1415 9.79893C14.949 9.87793 14.7565 9.94544 14.5715 9.95294C14.2845 9.96794 13.9715 9.85143 13.8015 9.70893C13.5375 9.48742 13.3485 9.36342 13.2695 8.97691C13.2355 8.8119 13.2545 8.55639 13.2845 8.40989C13.3525 8.09438 13.277 7.89187 13.0545 7.70787C12.8735 7.55786 12.643 7.51636 12.39 7.51636C12.2955 7.51636 12.209 7.47486 12.1445 7.44136C12.039 7.38886 11.9519 7.25735 12.035 7.09585C12.0615 7.04335 12.19 6.91584 12.22 6.89334C12.5635 6.69784 12.9595 6.76184 13.326 6.90834C13.6655 7.04735 13.9225 7.30236 14.292 7.66287C14.6695 8.09838 14.7375 8.21838 14.9525 8.54539C15.1225 8.8009 15.277 9.06341 15.3831 9.36392C15.4471 9.55142 15.3641 9.70493 15.1415 9.79893Z'
    const FishMark = ({ size = 30 }) =>
      h(
        'svg',
        {
          width: size,
          height: (size * 17.04) / 23.16,
          viewBox: '0 0 23.16 17.04',
          fill: 'none',
          'aria-hidden': 'true',
          focusable: 'false',
        },
        h('path', { d: FISH_LOGO_PATH, fill: 'currentColor' }),
      )

    /** MM-DD, the axis's own notation, for the days before the first reply lands. */
    const dayLabel = (back) => {
      const date = new Date()
      date.setDate(date.getDate() - back)
      return String(date.getMonth() + 1).padStart(2, '0') + '-' + String(date.getDate()).padStart(2, '0')
    }

    /**
     * A 'YYYY-MM-DD' day key, written the axis's way.
     *
     * The aggregator's keys are already the reader's day, so the label is cut
     * from the string rather than reformatted through a Date: a Date would read
     * the key back in local time and could hand back the day before.
     */
    const dayShort = (day) => (typeof day === 'string' && day.length === 10 ? day.slice(5) : '')

    /**
     * One mask's timestamp, to the minute.
     *
     * The ledger spans days — the 30-day view is a month of rows — so the day
     * belongs in the cell. A bare clock time repeats itself every 24 hours, and
     * a newest-first list of times that wrap around reads as no order at all.
     */
    const maskTime = (at) => {
      if (!Number.isFinite(at)) return '—'
      const date = new Date(at)
      const pad = (value) => String(value).padStart(2, '0')
      return pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes())
    }

    /**
     * A count with thousands separators.
     *
     * Spelled out rather than delegated to toLocaleString: the headline is the
     * page's one number, and a host whose locale groups digits its own way would
     * reprint it without being asked.
     */
    const formatCount = (value) => {
      if (!Number.isFinite(value)) return '—'
      return String(Math.round(value)).replace(/\B(?=(\d{3})+(?!\d))/g, ',')
    }

    /**
     * The geometry of the flow, shared by the labels and the SVG.
     *
     * The dense board is built from the same four row slots it has always had
     * (three names plus an optional "another N") and the same 38px row. The
     * sparse board recomputes its row count so a one- or two-line window does
     * not keep three empty rows below the data. Both still share the 38px row
     * rhythm, which is what lets the ribbons stay unmeasured percentages: the
     * label rows and the path ends cannot drift apart.
     */
    const TRAIL_ROW_H = 38
    const TRAIL_TITLE_H = 20
    const TRAIL_FLOW_ROWS = 4
    const TRAIL_FLOW_H = TRAIL_TITLE_H + TRAIL_ROW_H * TRAIL_FLOW_ROWS
    const trailFlowY = (row, top = TRAIL_TITLE_H) => top + row * TRAIL_ROW_H + TRAIL_ROW_H / 2

    /**
     * The daily bars under the headline.
     *
     * The old river carried two things at once — how many masks and when — and
     * did neither precisely: its height came from a smoothed shape and its
     * motion from decoration. Bars keep the time axis exact and let the board
     * spend its animation budget on the one thing that was static before: the
     * flow through the gate.
     *
     * Thirty bars in a 300px panel are still readable at 4px each because the
     * bar is a distribution, not a control; the precise number is in the title
     * attribute and in the ledger below.
     */
    const TrailBars = ({ t, range, days, visit = 0 }) => {
      const points = Array.isArray(days) ? days : []
      // Bars key on the window the DATA describes (its first day), not on the
      // selected range: when a switch's reply lands every bar re-keys and the
      // rise replays — in place, with the board never collapsing. A refresh of
      // the same window (pager, pending-index tick) keeps the keys and stays
      // still.
      const windowId = points.length > 0 ? String(points[0]?.day ?? '') : ''
      const peak = points.reduce((max, point) => Math.max(max, point.count ?? 0), 0)
      const span = range === 30 ? 30 : 7
      const stops = points.length > 0
        ? [dayShort(points[0].day), dayShort(points[Math.floor((points.length - 1) / 2)].day), t('trailToday')]
        : [dayLabel(span - 1), dayLabel(Math.round((span - 1) / 2)), t('trailToday')]
      // The three labels land in the slots of the bars they name — first,
      // middle (the same bar the label's day came from), last — so a slim bar
      // and its date still line up.
      const slotCount = points.length > 0 ? points.length : span
      const labels = new Array(slotCount).fill(null)
      labels[0] = stops[0]
      labels[Math.floor((slotCount - 1) / 2)] = stops[1]
      labels[slotCount - 1] = stops[2]
      return h(
        'div',
        { style: S.chart },
        h(
          // Keyed by the visit count: coming back to this tab replays the
          // rise once, while the parked page's data and state stay as they
          // were.
          'div',
          { key: 'bars:' + visit, 'data-vw-trail-bars': '', role: 'img', 'aria-label': t('trailBarsAria'), style: S.chartBars },
          points.length > 0
            ? points.map((point, index) =>
                h(
                  'span',
                  { key: 'bar:' + windowId + ':' + index, style: S.chartBarSlot, title: dayShort(point.day) + ' · ' + formatCount(point.count ?? 0) },
                  h('i', {
                    'data-vw-bar': index,
                    style: {
                      ...S.chartBar,
                      height: (peak > 0 ? Math.max(3, Math.round(((point.count ?? 0) / peak) * 100)) : 2) + '%',
                      animationDelay: Math.min(index, 14) * 22 + 'ms',
                    },
                  }),
                ),
              )
            : null,
        ),
        h(
          'div',
          { 'data-vw-trail-axis': '', style: S.chartAxis },
          labels.map((label, index) =>
            h('span', { key: slotCount + ':' + index, style: S.chartAxisSlot }, label),
          ),
        ),
      )
    }

    /**
     * The board's middle: up to three conversations, a gate, up to three models.
     *
     * One complete line per ranked pair. Each line starts at a session row,
     * bends through the gate and ends at the model row of the same rank; it is
     * grey before the gate and blue after it. Exactly one small grey particle
     * travels each whole line at one shared speed. A sparse window shrinks the
     * frame to the rows it actually has: one line is a level corridor through
     * the gate, two are a symmetric fan, and three keep the original four-slot
     * frame (three names plus "another N").
     */
    const TrailFlow = ({ t, flows, sessions, models, loading, flowFilter, onFilter }) => {
      const flowSessions = (Array.isArray(flows?.sessions) ? flows.sessions : Array.isArray(sessions) ? sessions : []).slice(0, 3)
      const flowModels = (Array.isArray(flows?.models) ? flows.models : Array.isArray(models) ? models : []).slice(0, 3)
      const reduceMotion =
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches
      // The particles are SMIL, not CSS, so the stylesheet's reduced-motion
      // block cannot reach them: they are gated here instead, on the ONE
      // answer that is about motion — a reader who asked for less gets the
      // still board. Touch is NOT gated: the traveller along the ribbons is
      // the point of the board (it is what makes the gate read as a place
      // data passes through), and the v0.17.3 audit that switched it off on
      // coarse pointers took the animation away on the phone for a hazard
      // that the actual badge fix — paint order, no promoted layer — had
      // already removed. The ribbons, the seam and the badge are the still
      // board; the moving dot rides on top of them and promotes nothing new.
      const empty = flowSessions.length === 0 && flowModels.length === 0

      // The frame follows the data. The three-line layout keeps its original
      // four-row geometry; a sparse window gets just the rows it renders.
      // Otherwise a single pair was drawn from the first row down to a gate
      // centred 47px lower, leaving three empty rows below it — a lone V in a
      // hollow card.
      const otherSessions = flows?.otherSessions
      const otherModels = flows?.otherModels
      const sessionSlots = flowSessions.length + (Number(otherSessions?.items) > 0 ? 1 : 0)
      const modelSlots = flowModels.length + (Number(otherModels?.items) > 0 ? 1 : 0)
      const lineCount = Math.min(3, flowSessions.length, flowModels.length)
      const dense = lineCount >= 3
      const flowRows = dense ? TRAIL_FLOW_ROWS : Math.max(1, sessionSlots, modelSlots)
      // A sparse board keeps real breathing room above and below the badge:
      // 10px of outer padding added to the frame height, not the 1px a bare
      // 38px row leaves under the 40px whale. The rows stay on the original
      // 20px title + 38px rhythm, so the gate and the row centre share one
      // line; without the extra height the halo and the badge's own shadow
      // are cropped by the gate's overflow, which reads as a broken box.
      const sparsePad = dense ? 0 : 10
      const rowTop = TRAIL_TITLE_H
      const flowHeight = dense ? TRAIL_FLOW_H : Math.max(TRAIL_TITLE_H + flowRows * TRAIL_ROW_H + sparsePad * 2, TRAIL_TITLE_H + 40)
      // With an uneven board (two conversations through one model, or one
      // conversation to three models) centre the shorter side's rows against
      // the gate instead of pinning it to the top: the fan stays symmetric
      // and every label sits on the line it actually owns.
      const sessionOffset = dense ? 0 : ((flowRows - sessionSlots) * TRAIL_ROW_H) / 2
      const modelOffset = dense ? 0 : ((flowRows - modelSlots) * TRAIL_ROW_H) / 2
      // Sparse boards centre the gate on the rows they render, not on the old
      // empty four-row frame; the dense board keeps its historical centre.
      const gateY = dense ? TRAIL_FLOW_H / 2 : rowTop + (flowRows * TRAIL_ROW_H) / 2

      // A missing name leaves an empty row rather than letting the other column
      // grow shorter: both rails render the same number of slots, so the gate
      // stays between equal heights and a model list of two beside a session
      // list of three cannot push the mark off the ribbons.
      const slot = (index, entry, kind) => {
        if (!entry) return h('div', { key: kind + ':empty:' + index, style: S.flowRow })
        const isSession = kind === 'session'
        const label = isSession ? entry.name || t('trailUnnamedSession') : entry.model || t('trailUnattributed')
        const title = isSession ? label : entry.provider ? entry.provider + ' · ' + label : label
        // What a click sends back as the ledger's filter: the session's log id,
        // or the model's raw key. The unattributed bucket's key is null — its
        // masks never named a model — and the empty string stands in for it,
        // the one value that cannot be a real model id.
        const filterKey = isSession ? entry.id : entry.key != null ? entry.key : ''
        const active = flowFilter != null && flowFilter.kind === kind && flowFilter.key === filterKey
        return h(
          'button',
          {
            key: kind + ':' + index,
            type: 'button',
            style: S.flowRowButton,
            'data-vw-trail-flow-node': kind + ':' + index,
            'data-active': active ? 'true' : undefined,
            'aria-pressed': active,
            title: active ? t('trailFilterClear') : t('trailFlowFilterHint'),
            onClick: () => onFilter(kind, filterKey, label),
          },
          h('span', { style: FLOW_RANK_TONES[index], 'aria-hidden': 'true' }, String(index + 1)),
          h('span', { style: S.flowName, title }, label),
          h('span', { style: S.flowCount }, formatCount(entry.count)),
        )
      }
      const otherRow = (index, other, kind) => {
        const items = Math.max(0, Number(other?.items) || 0)
        if (!(items > 0)) return h('div', { key: kind + ':other-empty', style: S.flowRow })
        const label = (kind === 'session' ? t('trailOtherSessions') : t('trailOtherModels')).replace('{count}', formatCount(items))
        return h(
          'div',
          { key: kind + ':other', style: S.flowRow, 'data-vw-trail-flow-other': kind },
          h('span', { style: S.flowOtherName }, label),
          h('span', { style: S.flowOtherCount }, formatCount(other?.count ?? 0)),
        )
      }

      // One column at the frame's height. The optional "another N" row is
      // appended exactly where it belongs; missing names leave empty slots so
      // the two rails keep the same height.
      const rail = (kind, entries, other) => {
        const nodes = []
        for (let index = 0; index < flowRows; index += 1) {
          const entry = entries[index]
          if (entry) nodes.push(slot(index, entry, kind))
          else if (index === entries.length && Number(other?.items) > 0) nodes.push(otherRow(index, other, kind))
          else nodes.push(h('div', { key: kind + ':empty:' + index, style: S.flowRow }))
        }
        return nodes
      }

      const ribbons = []
      // Draw the pairs the host actually counted (flows.links), not the two
      // rankings zipped together. Ranking-to-ranking breaks on the common
      // uneven board: two conversations through one model must show two lines
      // meeting at the gate, not one line and a stranded second row. Older
      // hosts without flows.links keep the old rank-pair fallback.
      const modelKeyOf = (entry) => entry.key != null ? String(entry.key) : entry.provider != null && entry.model != null ? entry.provider + '/' + entry.model : entry.model ?? ''
      const sessionIndexOf = new Map(flowSessions.map((entry, index) => [entry.id, index]))
      const modelIndexOf = new Map(flowModels.map((entry, index) => [modelKeyOf(entry), index]))
      const linkPairs = []
      if (Array.isArray(flows?.links)) {
        const seen = new Set()
        for (const link of flows.links) {
          const sessionIndex = sessionIndexOf.get(link?.session)
          const modelKey = link?.provider != null && link?.model != null ? link.provider + '/' + link.model : link?.model ?? ''
          const modelIndex = modelIndexOf.get(modelKey)
          if (sessionIndex === undefined || modelIndex === undefined) continue
          const pairKey = sessionIndex + ':' + modelIndex
          if (seen.has(pairKey)) continue
          seen.add(pairKey)
          linkPairs.push({ session: sessionIndex, model: modelIndex })
        }
      }
      // Every visible row must own at least one ribbon. A flat cap of three is
      // right on a two-row board but wrong on a 3x2 one: three conversations
      // all reaching the busiest model fill the cap, and the second model row
      // is left hanging with no line at all. Start from one ribbon per
      // conversation (its heaviest visible model), then add one for any model
      // no conversation has reached yet. The count stays bounded by
      // sessions + models - 1, and no pair the host did not count is invented.
      let pairs
      if (Array.isArray(flows?.links)) {
        const bySession = new Map()
        for (const pair of linkPairs) {
          if (!bySession.has(pair.session)) bySession.set(pair.session, [])
          bySession.get(pair.session).push(pair)
        }
        const picked = []
        const pickedKeys = new Set()
        const coveredModels = new Set()
        for (let session = 0; session < flowSessions.length; session += 1) {
          const best = bySession.get(session)?.[0]
          if (!best) continue
          picked.push(best)
          pickedKeys.add(best.session + ':' + best.model)
          coveredModels.add(best.model)
        }
        for (let model = 0; model < flowModels.length; model += 1) {
          if (coveredModels.has(model)) continue
          const best = linkPairs.find((pair) => pair.model === model && !pickedKeys.has(pair.session + ':' + pair.model))
          if (!best) continue
          picked.push(best)
          pickedKeys.add(best.session + ':' + best.model)
          coveredModels.add(best.model)
        }
        pairs = picked
      } else {
        pairs = Array.from({ length: Math.min(3, lineCount) }, (_, index) => ({ session: index, model: index }))
      }
      for (let index = 0; index < pairs.length; index += 1) {
        const pair = pairs[index]
        const fromY = trailFlowY(pair.session, rowTop + sessionOffset)
        const toY = trailFlowY(pair.model, rowTop + modelOffset)
        const fromLeft = 'M0 ' + fromY + ' C34 ' + fromY + ', 36 ' + gateY + ', 50 ' + gateY
        const toRight = 'M50 ' + gateY + ' C64 ' + gateY + ', 66 ' + toY + ', 100 ' + toY
        const full = fromLeft + ' ' + toRight.slice(toRight.indexOf('C'))
        ribbons.push(
          h('path', {
            key: 'b:' + index,
            'data-vw-trail-flow-link': 'line:' + index,
            d: fromLeft,
            style: S.flowTrackBefore,
            strokeWidth: 1.6,
            vectorEffect: 'non-scaling-stroke',
          }),
          h('path', {
            key: 'a:' + index,
            d: toRight,
            style: S.flowTrackAfter,
            strokeWidth: 1.6,
            vectorEffect: 'non-scaling-stroke',
          }),
          reduceMotion
            ? null
            : h(
                'circle',
                {
                  key: 'p:' + index,
                  'data-vw-trail-particle': 'line:' + index,
                  r: 1.2,
                  style: S.flowParticle,
                },
                h('animateMotion', { dur: '3.2s', begin: '0s', repeatCount: 'indefinite', path: full }),
              ),
        )
      }

      // The gate's two motions live INSIDE the ribbons SVG, as SMIL, not as
      // CSS-animated spans beside it. Measured on the phone twice: a CSS
      // transform/opacity animation on an HTML sibling of the badge stops the
      // badge (and the halo) from painting at all on iOS PWA in this size
      // container — the same class of compositing failure as the sync dot.
      // The one animation that has never cost the badge is the SMIL running in
      // this SVG (the connector particles), so the scan bar and the halo are
      // drawn here too: one mechanism for the whole board, and the gate stands
      // still only under reduced motion (the animate children are not rendered
      // then).
      const scanH = 34
      // A mild ellipse: 34 by 29 is a touch wider than tall. A perfect circle
      // read as a bullseye, and the gate is a wide column, so a slightly wide
      // ring sits in it better than either extreme.
      const haloRx = 30
      const haloRy = 26
      const gateGradient = h(
        'defs',
        { key: 'gate-defs' },
        h(
          'linearGradient',
          { id: 'vw-gate-scan-fill', x1: '0', y1: '0', x2: '0', y2: '1' },
          h('stop', { offset: '0%', stopColor: TOKEN.info, stopOpacity: 0 }),
          h('stop', { offset: '50%', stopColor: TOKEN.info, stopOpacity: 1 }),
          h('stop', { offset: '100%', stopColor: TOKEN.info, stopOpacity: 0 }),
        ),
      )
      // The scan bar stays in the ribbons SVG (its gradient and width are
      // expressed in that viewBox and read correctly stretched).
      const gateScan = reduceMotion
        ? null
        : h(
            'rect',
            {
              key: 'scan',
              'data-vw-gate-scan': '',
              x: 48.8,
              width: 2.4,
              height: scanH,
              fill: 'url(#vw-gate-scan-fill)',
            },
            h('animate', { key: 'y', attributeName: 'y', values: '0;' + (flowHeight - scanH), dur: '2.8s', repeatCount: 'indefinite' }),
            h('animate', { key: 'op', attributeName: 'opacity', values: '0;0.85;0.85;0', keyTimes: '0;0.12;0.88;1', dur: '2.8s', repeatCount: 'indefinite' }),
          )
      // The halo lives in its own uniformly-scaled SVG (see S.flowHaloSvg), so
      // its radii are real pixels and the ring keeps the same mild ellipse at
      // every gate width. Its pulse grows to 1.65x the base ry; on a sparse
      // board the radii scale just enough for that largest ring to stay inside
      // the gate instead of being cropped by overflow.
      const haloScale = Math.min(1, Math.max(0.3, (Math.min(gateY, flowHeight - gateY) - 2) / (haloRy * 1.65)))
      const haloStyle = { ...S.flowHaloSvg, top: gateY }
      const haloRxScaled = haloRx * haloScale
      const haloRyScaled = haloRy * haloScale
      const gateHalo = reduceMotion
        ? h('ellipse', {
            key: 'halo',
            'data-vw-gate-halo': '',
            cx: 66,
            cy: 58,
            rx: haloRxScaled,
            ry: haloRyScaled,
            fill: 'none',
            stroke: TOKEN.info,
            strokeWidth: 1,
            opacity: 0.18,
          })
        : h(
            'ellipse',
            { key: 'halo', 'data-vw-gate-halo': '', cx: 66, cy: 58, rx: haloRxScaled, ry: haloRyScaled, fill: 'none', stroke: TOKEN.info, strokeWidth: 1 },
            h('animate', { key: 'rx', attributeName: 'rx', values: haloRxScaled * 0.72 + ';' + haloRxScaled * 1.65, dur: '3.2s', repeatCount: 'indefinite' }),
            h('animate', { key: 'ry', attributeName: 'ry', values: haloRyScaled * 0.72 + ';' + haloRyScaled * 1.65, dur: '3.2s', repeatCount: 'indefinite' }),
            h('animate', { key: 'o', attributeName: 'opacity', values: '0.3;0.05;0', keyTimes: '0;0.7;1', dur: '3.2s', repeatCount: 'indefinite' }),
          )

      return h(
        'div',
        { 'data-vw-trail-flow': '', role: 'group', 'aria-label': t('trailFlowAria'), style: S.flow },
        h(
          'div',
          { style: S.flowCol, 'data-vw-trail-rail': 'sessions' },
          h('div', { style: S.flowColTitle }, t('trailSessions')),
          empty
            ? h('div', { style: S.flowEmpty }, loading ? '—' : t('trailRailEmpty'))
            : h('div', { style: { display: 'flex', flexDirection: 'column', minWidth: 0, paddingTop: sessionOffset } }, rail('session', flowSessions, otherSessions)),
        ),
        h(
          'div',
          {
            'data-vw-trail-flow-gate': '',
            'data-vw-trail-flow-gate-y': gateY,
            style: { ...S.flowGate, minHeight: flowHeight, boxSizing: 'border-box' },
            'aria-hidden': 'true',
          },
          h(
            'svg',
            { style: S.flowRibbons, viewBox: '0 0 100 ' + flowHeight, preserveAspectRatio: 'none', focusable: 'false' },
            gateGradient,
            ribbons,
            gateScan,
          ),
          h('span', { style: S.flowGateLine }),
          h('svg', { style: haloStyle, viewBox: '0 0 132 116', focusable: 'false' }, gateHalo),
          h('span', { style: S.flowGateMark, title: t('trailGateHint') }, h(FishMark, { size: 22 })),
        ),
        h(
          'div',
          { style: S.flowCol, 'data-vw-trail-rail': 'models' },
          h('div', { style: S.flowColTitle }, t('trailModels')),
          empty
            ? h('div', { style: S.flowEmpty }, loading ? '—' : t('trailRailEmpty'))
            : h('div', { style: { display: 'flex', flexDirection: 'column', minWidth: 0, paddingTop: modelOffset } }, rail('model', flowModels, otherModels)),
        ),
      )
    }


    /**
     * The trail page: where the vault was masked, over time and by whom.
     *
     * It is a page of its own, not a column beside the list. The list answers
     * "what do I have"; this answers "how much of it left this machine, said to
     * which conversation and which model" — a question about the whole vault,
     * read top to bottom, so neither the rail nor the list belongs on it.
     *
     * Everything here comes from one RPC, which reads this machine's session
     * logs: a mask is one placeholder the vault wrote into a request, or one
     * redaction the sweeper left behind in a log it rewrote. The counts arrive
     * per day, per conversation and per model, so the four blocks on this page
     * are four readings of the same set rather than four separate queries.
     *
     * Until the first reply lands the numbers stay em dashes. An em dash is
     * "not read yet"; a zero would be "read, and there were none", which is a
     * claim this page has no business making while it is still reading.
     */
    /**
     * One ledger row, opened.
     *
     * The ledger's row is the whole handle the index keeps — a session and a
     * minute — and this page is everything that handle can honestly carry:
     * what the burst was (when, which conversation, which model, how many),
     * which values it counted, where each landed, and whether it came back out
     * in the reply.
     *
     * The value itself is never printed, but for a placeholder the host can say
     * WHICH ENTRY it stood in for: the tag is an HMAC over the entry id, the
     * field name and the value, so recomputing it against the unlocked vault
     * finds the match and the card can show the entry's name and the first four
     * characters of the value, followed by the placeholder it became. A marker's
     * context is a hash with no salt to recompute, a code expires with its
     * minute, and a deleted or edited entry leaves nothing to match, so those
     * cards keep the bare placeholder — the note under the column says why. The
     * two failure modes are also stated rather than hidden: a log that is gone
     * leaves only the fingerprints, and an unread window says so.
     */
    /** How many occurrences and how many values a burst opens with. Both lists
     *  are unbounded in principle — a retrying tool can put one line in a minute
     *  hundreds of times — so both open short and say how many are left. Six is
     *  the point where a column still reads as a column rather than a scroll. */
    const INK_FOLD = 6
    const VALUE_FOLD = 6

    const TrailDetail = ({ t, invoke, row, index, total, days, onStep, onBack }) => {
      const [report, setReport] = useState(null)
      const [status, setStatus] = useState('loading')
      const [attempt, setAttempt] = useState(0)
      // Stepping through the ledger fires several reads, and the slowest must
      // not overwrite the newest — the same generation guard the overview's
      // range switch needs, for the same reason.
      const genRef = useRef(0)
      useEffect(() => {
        const gen = genRef.current + 1
        genRef.current = gen
        let alive = true
        // Drop the previous row's report before the next read. Leaving it up
        // showed the old placeholders and counts under the new breadcrumb until
        // the answer landed — and for ever if the read failed.
        setReport(null)
        setStatus('loading')
        Promise.resolve()
          // `sessionKey`, not `session`: the host's typert layer owns the
          // parameter name `session` (it renames that field to `sessionId` and
          // resolves it against the live session store), so a finished
          // conversation's log could never be opened under that name.
          .then(() => invoke('trailRow', { sessionKey: row.session, time: row.time, days }))
          .then(
            (value) => {
              if (!alive || genRef.current !== gen) return
              if (!value || typeof value !== 'object') {
                setReport(null)
                setStatus('error')
                return
              }
              setReport(value)
              setStatus('ready')
            },
            () => {
              if (!alive || genRef.current !== gen) return
              setReport(null)
              setStatus('error')
            },
          )
        return () => {
          alive = false
        }
      }, [invoke, row.session, row.time, days, attempt])

      const values = Array.isArray(report?.values) ? report.values : []
      // Two traces of the same placeholder are one value, not two cards: the
      // index can carry a marker once per occurrence while every occurrence
      // names the same `[REDACTED:BW]`. Merge by placeholder before the
      // right-hand column renders, so a redacted line does not produce a
      // repeated card with the same title and the same location.
      const displayValues = (() => {
        const merged = []
        const at = new Map()
        for (const value of values) {
          const needle = Array.isArray(value.spots) && value.spots[0] ? value.spots[0].needle : null
          const key = (value.kind ?? 'marker') + '|' + (needle ?? value.fingerprint)
          const seen = at.get(key)
          if (!seen) {
            const copy = { ...value, places: [...(Array.isArray(value.places) ? value.places : [])] }
            at.set(key, copy)
            merged.push(copy)
            continue
          }
          seen.count = (seen.count ?? 1) + (value.count ?? 1)
          seen.places = [...new Set([...(seen.places ?? []), ...(Array.isArray(value.places) ? value.places : [])])]
          seen.reply = Boolean(seen.reply || value.reply)
        }
        return merged
      })()
      // Every occurrence of every value, flattened and oldest-first: the left
      // column is a reading order, not a per-value dump.
      const spots = values
        .flatMap((value) => (Array.isArray(value.spots) ? value.spots : []).map((spot) => ({ ...spot, value })))
        .sort((left, right) => (left.at ?? 0) - (right.at ?? 0))
      const replySpots = spots.filter((spot) => spot.type === 'assistant/message').length
      const logMissing = Boolean(report?.log?.missing)
      const logTruncated = Boolean(report?.log?.truncated)

      const placeLabel = (place) => (PLACE_LABEL_KEYS[place] ? t(PLACE_LABEL_KEYS[place]) : t('trailPlaceOther'))

      // ── how much of a big burst is worth unrolling at once ──────────────
      // A busy minute carries dozens of occurrences, and every one of them is a
      // 120-character window of raw log: measured on a real row, 78 spots made a
      // page 6000px tall, which is not a page a reader scrolls — it is a page a
      // reader leaves. So the two lists open short and grow on request.
      //
      // The fold state is keyed by the row rather than reset by an effect: the
      // component stays mounted while the neighbour buttons walk the page, and a
      // plain boolean would carry "expanded" from the burst you opened onto the
      // next one, where the same count of windows means something else.
      const rowKey = row.session + '@' + row.time
      const [openInkOn, setOpenInkOn] = useState(null)
      const [openValuesOn, setOpenValuesOn] = useState(null)
      const inkOpen = openInkOn === rowKey
      const valuesOpen = openValuesOn === rowKey

      // Occurrences whose surrounding text is byte-identical are the same window
      // seen again — the same line, sometimes several hundred times in a minute
      // of retries, and also several values sitting hidden in that one line.
      // Showing one of them and saying how many there were is the same
      // information at a readable size; the count is still exact, so nothing is
      // lost, only not repeated. Every value in the window keeps its own mark,
      // though: a line that hid three things has to show three marks, or the
      // block would claim the line hid one.
      // The host sends a readable form of the log line next to the raw slice:
      // a JSON result is expanded to its braces and indentation, and a long
      // message is clipped to the stretch around the mask. Older hosts do not
      // send it, so `formatSpot` formats the raw slice in the browser as a
      // fallback.
      const inkGroups = []
      const inkSeen = new Map()
      spots.forEach((spot) => {
        const shown = formatSpot(spot)
        const text = shown.text
        const seen = inkSeen.get(text)
        const needleAt = shown.needleAt
        if (seen) {
          seen.count += 1
          const place = placeOfType(spot.type)
          if (!seen.places.includes(place)) seen.places.push(place)
          if (typeof spot.needle === 'string' && seen.needles.every((entry) => entry.needleAt !== needleAt)) {
            seen.needles.push({ needle: spot.needle, needleAt })
          }
          return
        }
        const group = { spot, text, count: 1, places: [placeOfType(spot.type)], needles: [{ needle: spot.needle, needleAt }] }
        inkSeen.set(text, group)
        inkGroups.push(group)
      })
      const inkShown = inkOpen ? inkGroups : inkGroups.slice(0, INK_FOLD)
      const inkFolded = inkGroups.slice(inkShown.length).reduce((total, group) => total + group.count, 0)
      const valuesShown = valuesOpen ? displayValues : displayValues.slice(0, VALUE_FOLD)
      const valuesFolded = displayValues.length - valuesShown.length

      // The five things that happened to this burst, in order. Steps two and
      // three are one number seen from two sides — how many distinct values,
      // and how many places they were replaced in — which is the distinction a
      // reader needs: one value used four times is not four secrets.
      const steps = [
        { key: 'got', label: t('trailDetailStep1'), sub: maskTime(row.time) },
        { key: 'found', label: t('trailDetailStep2').replace('{count}', formatCount(displayValues.length)), sub: null },
        { key: 'replaced', label: t('trailDetailStep3').replace('{count}', formatCount(row.count ?? 1)), sub: null },
        { key: 'sent', label: t('trailDetailStep4'), sub: row.model || t('trailUnattributed') },
        {
          key: 'back',
          label: t('trailDetailStep5'),
          sub: replySpots > 0 ? t('trailDetailRestoredYes').replace('{count}', formatCount(replySpots)) : t('trailDetailRestoredNo'),
        },
      ]

      const stepNodes = []
      steps.forEach((step, position) => {
        stepNodes.push(
          h(
            'div',
            { key: step.key, 'data-vw-detail-step': String(position + 1), style: S.detailStep },
            h('span', { style: STEP_DOT_TONES[position] }, String(position + 1)),
            h(
              'span',
              { style: S.detailStepBody },
              h('span', { style: S.detailStepLabel }, step.label),
              step.sub ? h('span', { style: S.detailStepSub, title: step.sub }, step.sub) : null,
            ),
          ),
        )
      })

      // One occurrence: what carried it, when, and the log text around it with
      // every value hidden in that text marked. The marked runs are the whole
      // point — they are the only parts of the line that are not ordinary prose.
      //
      // A group is one window, not one value. A sentence that hid three things is
      // drawn once with three marks; drawn once per value it made the page repeat
      // the same paragraph three times. Marks are laid down by offset in text
      // order, so a value hidden twice in one sentence appears twice.
      // The head still names every place the window was seen in (a line quoted
      // into a tool call and echoed back in the reply is two places, one text),
      // and the tail says how many times it repeated, so folding never changes
      // what the burst is claiming.
      const inkBlock = (group, key) => {
        const spot = group.spot
        const headPlaces = group.places.map(placeLabel).join('、')
        const text = group.text
        const marks = (Array.isArray(group.needles) ? group.needles : [])
          .filter((entry) => typeof entry.needle === 'string' && Number.isFinite(entry.needleAt))
          .sort((left, right) => left.needleAt - right.needleAt)
        const runs = []
        let cursor = 0
        marks.forEach((entry, position) => {
          const at = Math.max(cursor, Math.min(entry.needleAt, text.length))
          if (at > cursor) runs.push(text.slice(cursor, at))
          runs.push(h('span', { key: 'n' + position, 'data-vw-detail-needle': '', style: S.detailNeedle }, entry.needle))
          cursor = at + entry.needle.length
        })
        if (cursor < text.length) runs.push(text.slice(cursor))
        // A window with no marks at all means the log's shape changed under us;
        // the text is still worth reading, unmarked, rather than blank.
        if (!runs.length) runs.push(text)
        return h(
          'div',
          { key, 'data-vw-detail-ink': '', style: S.detailInk },
          h(
            'span',
            { style: S.detailInkHead },
            h('span', { style: S.detailInkPlace }, headPlaces),
            group.count > 1
              ? h(
                  'span',
                  { style: { display: 'inline-flex', alignItems: 'baseline', gap: 6 } },
                  h('span', { 'data-vw-detail-ink-repeat': String(group.count), style: S.detailInkRepeat }, t('trailDetailInkRepeat').replace('{count}', formatCount(group.count))),
                  h('span', { style: S.detailInkTime }, maskTime(spot.at)),
                )
              : h('span', { style: S.detailInkTime }, maskTime(spot.at)),
          ),
          h('pre', { 'data-vw-detail-ink-text': '', style: S.detailInkText }, runs),
        )
      }

      // One value, described in three lines: what kind of thing it was, the
      // placeholder that stood in for it, and whether it came back out.
      //
      // Three, not five. The old card also named how it was found (always the
      // same rule) and where (already said over each window in the other
      // column) — two fields that were always either constant or repeated, at
      // one line each, which is most of why the column read as a wall. The
      // fingerprint stays, but as the tooltip: it is the page's handle for the
      // value, not something a reader can use for anything.
      const valueBlock = (value, key) => {
        const needle = Array.isArray(value.spots) && value.spots[0] && typeof value.spots[0].needle === 'string' ? value.spots[0].needle : null
        // A fingerprint-only value (the log is gone) still has a readable
        // placeholder: kind + tag can be turned back into the shape the log
        // held; markers have no tag to reconstruct.
        // The host recomputes the placeholder's tag against the vault, so a value
        // that is still in there arrives with the entry it belongs to and the
        // first characters of it. A miss (marker, an expired code, an entry that
        // was deleted or edited) sends origin null and the card keeps the bare
        // placeholder — which is a fact about the vault, not an error to report.
        const origin = value.origin && typeof value.origin.preview === 'string' ? value.origin : null
        // Where this trace shows up in the exchange. The line answers the
        // question a reader asks of every card — "why is this on the page" —
        // with the places the log actually carried it, instead of a negative
        // ("did not appear in the reply") that reads as if nothing happened.
        const places = (Array.isArray(value.places) ? value.places : []).map((place) => placeLabel(place)).join('、')
        const fingerprintTag = typeof value.fingerprint === 'string' ? value.fingerprint.slice(value.fingerprint.indexOf(':') + 1) : ''
        const placeholderText = needle ?? (value.kind && fingerprintTag ? '{{BW_' + value.kind + '_' + fingerprintTag + '}}' : '[REDACTED:BW]')
        const placeholder = h('code', { style: S.detailValueCode, title: value.fingerprint }, placeholderText)
        return h(
          'div',
          { key, 'data-vw-detail-value': '', style: S.detailValue },
          h(
            'span',
            { style: S.detailValueHead },
            // A marker carries no kind, so its one word would be the same on every
            // such card; the tooltip is where the explanation belongs.
            h(
              'span',
              {
                'data-vw-detail-kind': value.kind ? 'known' : 'marker',
                title: value.kind ? undefined : t('trailDetailKindUnknownHint'),
                style: S.detailValueKind,
              },
              t('trailDetailKindPrefix') + (value.kind ? t(KIND_LABEL_KEYS[value.kind] ?? 'trailKindValue') : t('trailDetailKindUnknown')),
            ),
            origin || value.count > 1
              ? h(
                  'span',
                  { style: S.detailValueFrom },
                  origin && origin.itemName
                    ? h('span', { 'data-vw-detail-origin-name': '', style: S.detailValueOriginName, title: origin.itemName }, origin.itemName)
                    : null,
                  value.count > 1 ? h('span', { 'data-vw-detail-value-count': String(value.count), style: S.detailValueCount }, t('trailDetailValueCount').replace('{count}', formatCount(value.count))) : null,
                )
              : null,
          ),
          origin
            ? h(
                'span',
                { 'data-vw-detail-code-row': '', style: S.detailValueCodeRow },
                h('span', { 'data-vw-detail-origin': '', style: S.detailValueOrigin, title: t('trailDetailOriginHint') }, origin.preview),
                h('span', { 'data-vw-detail-arrow': '', 'aria-hidden': 'true', style: S.detailValueArrow }, '→'),
                placeholder,
              )
            : placeholder,
          // A marker is not a placeholder: it is what is LEFT of a value the
          // log sweep erased. Say so once, under the card, so nobody reads the
          // tag as the secret itself.
          value.kind
            ? null
            : h('span', { 'data-vw-detail-marker-hint': '', style: S.detailValueHint }, t('trailDetailMarkerHint')),
          h(
            'span',
            { style: S.detailValueRow },
            h('span', { style: S.detailValueKey }, t('trailDetailPlaces')),
            h(
              'span',
              { 'data-vw-detail-places': places, style: { ...S.detailValueVal, color: value.reply ? TOKEN.warnText : TOKEN.text2 } },
              places,
            ),
          ),
        )
      }

      const detailFrame = (body, busy = false) =>
        h(
          'div',
          { 'data-vw-trail-detail': '', 'aria-busy': busy ? 'true' : undefined, style: S.detailPage },
          h(
            'div',
            { style: S.detailHead },
            h(
              'button',
              {
                type: 'button',
                'data-vw-detail-back': '',
                'aria-label': t('trailDetailBackAria'),
                title: t('trailDetailBackAria'),
                style: S.detailBack,
                onClick: onBack,
              },
              navGlyph('chevronLeft', 14),
              t('trailDetailBack'),
            ),
            h('span', { style: S.detailCrumb }, t('trailDetailOf').replace('{index}', formatCount(index + 1)).replace('{total}', formatCount(total))),
          ),
          body,
        )

      // A read in flight is not an empty burst: showing "0 values / no model
      // reply" while the RPC is still running states a fact before we know it.
      if (status === 'loading') {
        return detailFrame(h('div', { style: S.detailCard }, h('div', { style: S.detailEmpty }, t('trailDetailLoading'))), true)
      }
      if (status === 'error') {
        return detailFrame(
          h(
            'div',
            { style: S.detailCard },
            h('div', { 'data-vw-detail-error': '', style: S.detailEmpty }, t('trailDetailError')),
            h(
              'button',
              { type: 'button', 'data-vw-detail-retry': '', style: S.detailFold, onClick: () => setAttempt((count) => count + 1) },
              t('trailDetailRetry'),
            ),
          ),
        )
      }

      // A row the host no longer has is a different page from a row whose log is
      // gone: the first says the numbers are gone too, and showing five steps
      // that count zero would read as a burst that masked nothing.
      if (report && report.ok === false) {
        return h(
          'div',
          { 'data-vw-trail-detail': '', style: S.detailPage },
          h(
            'div',
            { style: S.detailHead },
            h(
              'button',
              {
                type: 'button',
                'data-vw-detail-back': '',
                'aria-label': t('trailDetailBackAria'),
                title: t('trailDetailBackAria'),
                style: S.detailBack,
                onClick: onBack,
              },
              navGlyph('chevronLeft', 14),
              t('trailDetailBack'),
            ),
            h('span', { style: S.detailCrumb }, t('trailDetailOf').replace('{index}', formatCount(index + 1)).replace('{total}', formatCount(total))),
          ),
          h('div', { 'data-vw-detail-cols': '', style: S.detailCols }, h('div', { style: S.detailCard }, h('div', { style: S.detailEmpty }, t('trailDetailGone')))),
        )
      }

      // The two fold controls. They are told apart by their own attribute rather
      // than by their position among the card's children, because the card also
      // holds a title, a hint and an empty state.
      const foldButton = (side, hidden, onOpen) =>
        h(
          'button',
          {
            key: side + '-fold',
            type: 'button',
            'data-vw-detail-fold': side,
            style: S.detailFold,
            onClick: onOpen,
          },
          navGlyph('twistyClosed', 12),
          t('trailDetailFoldMore').replace('{count}', formatCount(hidden)),
        )

      const leftBody =
        inkGroups.length === 0
          ? h('span', { style: S.detailEmpty }, logMissing ? t('trailDetailLogGone') : t('trailDetailNoInk'))
          : [
              inkShown.map((group, position) => inkBlock(group, 's:' + position + ':' + (group.spot.at ?? 0) + ':' + group.spot.type)),
              inkFolded > 0 || inkOpen
                ? inkOpen && inkGroups.length > INK_FOLD
                  ? h(
                      'button',
                      { key: 'ink-fold', type: 'button', 'data-vw-detail-fold': 'ink-close', style: S.detailFold, onClick: () => setOpenInkOn(null) },
                      navGlyph('twistyOpen', 12),
                      t('trailDetailFoldLess'),
                    )
                  : inkFolded > 0
                    ? foldButton('ink', inkFolded, () => setOpenInkOn(rowKey))
                    : null
                : null,
            ]

      const rightBody =
        displayValues.length === 0
          ? h('span', { style: S.detailEmpty }, t('trailDetailHowEmpty'))
          : [
              valuesShown.map((value, position) => valueBlock(value, 'v:' + position + ':' + value.fingerprint)),
              valuesFolded > 0
                ? foldButton('values', valuesFolded, () => setOpenValuesOn(rowKey))
                : valuesOpen && displayValues.length > VALUE_FOLD
                  ? h(
                      'button',
                      { key: 'value-fold', type: 'button', 'data-vw-detail-fold': 'values-close', style: S.detailFold, onClick: () => setOpenValuesOn(null) },
                      navGlyph('twistyOpen', 12),
                      t('trailDetailFoldLess'),
                    )
                  : null,
            ]

      return h(
        'div',
        { 'data-vw-trail-detail': '', 'aria-busy': status === 'loading' ? 'true' : undefined, style: S.detailPage },
        // ── the head: back out, where you are, and the neighbours ─────────
        h(
          'div',
          { style: S.detailHead },
          h(
            'button',
            {
              type: 'button',
              'data-vw-detail-back': '',
              'aria-label': t('trailDetailBackAria'),
              title: t('trailDetailBackAria'),
              style: S.detailBack,
              onClick: onBack,
            },
            navGlyph('chevronLeft', 14),
            t('trailDetailBack'),
          ),
          h('span', { style: S.detailCrumb }, t('trailDetailOf').replace('{index}', formatCount(index + 1)).replace('{total}', formatCount(total))),
          h(
            'div',
            { role: 'group', 'aria-label': t('trailDetailStepAria'), style: S.detailStepNav },
            h(
              'button',
              {
                type: 'button',
                'data-vw-detail-step-btn': 'prev',
                'aria-label': t('trailDetailPrev'),
                title: t('trailDetailPrev'),
                style: S.detailStepBtn,
                disabled: index <= 0,
                onClick: () => onStep(-1),
              },
              navGlyph('chevronLeft', 14),
            ),
            h(
              'button',
              {
                type: 'button',
                'data-vw-detail-step-btn': 'next',
                'aria-label': t('trailDetailNext'),
                title: t('trailDetailNext'),
                style: S.detailStepBtn,
                disabled: index >= total - 1,
                onClick: () => onStep(1),
              },
              navGlyph('chevron', 14),
            ),
          ),
        ),
        // ── the five steps ───────────────────────────────────────────────
        h('div', { 'data-vw-detail-steps': '', style: S.detailSteps }, stepNodes),
        // ── the two columns ──────────────────────────────────────────────
        h(
          'div',
          { 'data-vw-detail-cols': '', style: S.detailCols },
          h(
            'div',
            { style: S.detailCard },
            h('div', { style: S.detailCardTitle }, t('trailDetailChanged')),
            h('div', { style: S.detailCardHint }, t('trailDetailChangedHint')),
            leftBody,
          ),
          h(
            'div',
            { style: S.detailCard },
            h('div', { style: S.detailCardTitle }, t('trailDetailHow')),
            rightBody,
          ),
        ),
        logTruncated ? h('span', { style: S.hint }, t('trailDetailTruncated')) : null,
      )
    }

    /** Which part of the exchange a spot landed in, in the page's words.
     *  Mirrors PLACE_LABELS in lib/trail.js: the wire sends the raw event type
     *  so a new kind of event needs one map here, not a host-side release. */
    /** The field a placeholder replaced, in the page's words. The wire sends
     *  the kind as the index recorded it (PASSWORD, TOTP, …), so a new kind
     *  needs one entry here rather than a host release. */
    const KIND_LABEL_KEYS = {
      PASSWORD: 'trailKindPassword',
      TOTP: 'trailKindTotp',
      NOTES: 'trailKindNotes',
      FIELD: 'trailKindField',
      CARD: 'trailKindCard',
      IDENTITY: 'trailKindIdentity',
      SSHKEY: 'trailKindSshKey',
      SECURENOTE: 'trailKindSecureNote',
      HISTORY: 'trailKindHistory',
      VALUE: 'trailKindValue',
    }
    const PLACE_LABEL_KEYS = {
      input: 'trailPlaceInput',
      toolCall: 'trailPlaceToolCall',
      toolResult: 'trailPlaceToolResult',
      reply: 'trailPlaceReply',
      other: 'trailPlaceOther',
    }
    const placeOfType = (type) => {
      if (type === 'user/message') return 'input'
      if (type === 'assistant/message') return 'reply'
      if (type === 'tool/result') return 'toolResult'
      if (type && type.startsWith('tool/')) return 'toolCall'
      return 'other'
    }

    /**
     * A log line is JSON, so the text around a mask arrives escaped: newlines
     * are the two characters backslash-n, quotes are backslash-quote, and a
     * result can be JSON nested inside a JSON string. Drawn raw, that is the
     * wall of punctuation this page used to show. New hosts send a readable
     * `displayText`; this is the fallback for an older host, and it keeps the
     * page useful without a server restart.
     */
    const BACKSLASH = String.fromCharCode(92)
    const unescapeLogText = (raw) => {
      const decode = (input) => {
        let out = ''
        for (let index = 0; index < input.length; index += 1) {
          const character = input[index]
          if (character !== BACKSLASH || index + 1 >= input.length) {
            out += character
            continue
          }
          const next = input[index + 1]
          if (next === 'n') { out += String.fromCharCode(10); index += 1; continue }
          if (next === 't') { out += String.fromCharCode(9); index += 1; continue }
          if (next === 'r') { out += String.fromCharCode(13); index += 1; continue }
          if (next === '"') { out += '"'; index += 1; continue }
          if (next === BACKSLASH) { out += BACKSLASH; index += 1; continue }
          if (next === '/') { out += '/'; index += 1; continue }
          out += next
          index += 1
        }
        return out
      }
      let text = String(raw ?? '')
      for (let pass = 0; pass < 3; pass += 1) {
        const next = decode(text)
        if (next === text) break
        text = next
      }
      return text
    }
    /** One-line JSON with a space after punctuation, so the browser wraps at
     *  key/value boundaries. A field per line made one object taller than the
     *  dialog; this keeps the code shape without the vertical sprawl. */
    const spaceJsonPunctuation = (text) => {
      let out = ''
      let inString = false
      let escaped = false
      for (let index = 0; index < text.length; index += 1) {
        const character = text[index]
        if (inString) {
          out += character
          if (escaped) escaped = false
          else if (character === BACKSLASH) escaped = true
          else if (character === '"') inString = false
          continue
        }
        if (character === '"') {
          inString = true
          out += character
          continue
        }
        out += character === ',' || character === ':' ? character + ' ' : character
      }
      return out
    }
    const compactJsonView = (value) => spaceJsonPunctuation(JSON.stringify(value))
    /** A mid-line slice cannot be parsed as a whole object; collapse its
     *  newlines and space its punctuation so it still reads as one code line. */
    const compactJsonFragment = (text) => {
      // A quoted key is the signal that this is data, not prose. Without it,
      // leave the line alone: "[REDACTED:BW]" is a marker, not an array.
      if (!/"[^"]*"\s*:/.test(text)) return text
      const oneLine = text.replace(/[\r\n]+/g, ' ').replace(/[ \t]{2,}/g, ' ')
      return spaceJsonPunctuation(oneLine).trim()
    }
    const compactIfJson = (text) => {
      const trimmed = String(text).trim()
      const whole = (trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))
      if (whole) {
        try {
          return compactJsonView(JSON.parse(trimmed))
        } catch {
          // Not valid JSON; the line is probably prose that happens to bracket.
        }
      }
      return text
    }
    const formatRawLogText = (raw) => {
      const decoded = unescapeLogText(raw)
      const compact = compactIfJson(decoded)
      return compact === decoded ? compactJsonFragment(decoded) : compact
    }
    const formatSpot = (spot) => {
      const raw = () => {
        const text = formatRawLogText(spot.text)
        const at = typeof spot.needle === 'string' ? text.indexOf(spot.needle) : -1
        return { text, needleAt: at >= 0 ? at : spot.needleAt }
      }
      if (typeof spot.displayText === 'string' && spot.displayText.length > 0) {
        const text = compactIfJson(spot.displayText)
        // Compacting adds spaces after punctuation, so the offset must be
        // found again in the text the browser will actually draw.
        const at = typeof spot.needle === 'string' ? text.indexOf(spot.needle) : -1
        // A display form that is just the mask itself — the sweeper writes the
        // marker as the whole value of a key, so the parsed event holds it as
        // a bare string with nothing around it — has no context to read. The
        // raw slice beside it still names the key the value sat under, so it
        // wins.
        if (at >= 0 && text.length > spot.needle.length + 12) return { text, needleAt: at }
        return raw()
      }
      return raw()
    }

    const TrailOverview = ({ t, invoke, scrollRef, visit = 0 }) => {
      const [range, setRange] = useState(7)
      // One page of the ledger at a time. The window holds more bursts than a
      // page does, and the rest are not lost — they are the pages after this
      // one. Page one is the newest rows, which is where a reader starts.
      const [page, setPage] = useState(1)
      // A board row is a switch for the ledger: clicking one narrows every row,
      // page and stated total below to that conversation or model. The board
      // itself keeps describing the whole window — it is the map, the ledger is
      // the listing — and the chip in the ledger's header is the way back out,
      // so narrowing is never a one-way door.
      const [flowFilter, setFlowFilter] = useState(null)
      const [report, setReport] = useState(null)
      const [status, setStatus] = useState('loading')
      const [audit, setAudit] = useState(null)
      // The export audit is read one page at a time; `auditMeta` carries the
      // page number the host actually served (it clamps a page that no longer
      // exists) and the total the pager counts against.
      const [auditPage, setAuditPage] = useState(1)
      const [auditMeta, setAuditMeta] = useState(null)
      // The open ledger row, or null for the overview itself. It lives here
      // rather than in the panel because the ledger the row came from lives
      // here too: stepping to the neighbouring row is a move inside a list the
      // page already holds, not a second read of the whole window.
      const [openRow, setOpenRow] = useState(null)
      // Where the ledger was scrolled to when a row was opened. The panel has
      // one scroll container for every page it holds, and the detail page is
      // shorter than the ledger: while it is up the browser clamps scrollTop to
      // the shorter page's height, so the offset the reader had is gone by the
      // time they come back. It is recorded at the click, while the ledger is
      // still on screen, and put back when the ledger returns.
      const listScrollRef = useRef(null)
      // Opening a row records the offset first (the ledger is still on screen),
      // and closing one puts it back. A page or range change does not: those
      // set openRow to null too, and a reader who asked for another page wants
      // that page from the top.
      const openRowAt = (row, index) => {
        const node = scrollRef && scrollRef.current
        listScrollRef.current = node && Number.isFinite(node.scrollTop) ? node.scrollTop : 0
        // Freeze the page the reader clicked. A background poll can replace
        // `data.rows` while the detail is open; the neighbour buttons must
        // still step through the list the row came from.
        setOpenRow({ ...row, index, list: Array.isArray(data?.rows) ? data.rows.slice() : [] })
      }
      // A filter (or its removal) renumbers the ledger, so it starts at the top
      // and the open row's neighbours stop meaning what they said — the same
      // resets a window change does, for the same reason. The report is
      // deliberately NOT wiped: the whole page would collapse to placeholders
      // and re-mount one frame later, replaying the entrance animation and
      // jumping the scroll — the flash a click must not have. The stale numbers
      // stay on screen (aria-busy says so) until the narrowed reply swaps in.
      const applyFlowFilter = (next) => {
        setFlowFilter(next)
        setPage(1)
        setOpenRow(null)
      }
      const toggleFlowFilter = (kind, key, name) => {
        applyFlowFilter(flowFilter && flowFilter.kind === kind && flowFilter.key === key ? null : { kind, key, name })
      }
      useLayoutEffect(() => {
        const node = scrollRef && scrollRef.current
        if (!node) return
        if (openRow) {
          // A detail page is a page of its own, so it starts at its own top:
          // left where the ledger was, the reader would land in the middle of
          // the five steps and have to scroll up to find out what they opened.
          node.scrollTop = 0
          return
        }
        const top = listScrollRef.current
        if (top === null) return
        listScrollRef.current = null
        node.scrollTop = top
      }, [openRow, scrollRef])
      // A cold machine has more logs than one call may decode (300 MB of them,
      // measured at 21 s). Each reply carries how much is still unread, and the
      // next pass picks up where that one stopped — so the counter moves while
      // the reader watches instead of freezing on a partial number.
      const [tick, setTick] = useState(0)
      // One request at a time: flip the switch twice and the slower first reply
      // must not overwrite the second one's numbers.
      const genRef = useRef(0)
      // A log that cannot be decoded never leaves the pending set, and following
      // it forever would turn this page into a 700 ms poll against a file that
      // will not change. Two rounds without progress is enough to stop asking:
      // the numbers stay on screen with the state line explaining the rest.
      const stallRef = useRef({ last: -1, count: 0 })
      useEffect(() => {
        const gen = genRef.current + 1
        genRef.current = gen
        let alive = true
        let timer = null
        setStatus('loading')
        // Both a throw and a rejection mean the same thing here — the logs are
        // unreadable right now — and wrapping the call keeps a synchronous
        // failure (no connection at all) from escaping the effect.
        Promise.resolve()
          .then(() =>
            invoke('trail', {
              days: range,
              page,
              // A narrowed ledger rides the same RPC: the filter keys only go
              // out while a board row is acting as one.
              ...(flowFilter?.kind === 'session' ? { sessionKey: flowFilter.key } : {}),
              ...(flowFilter?.kind === 'model' ? { modelKey: flowFilter.key } : {}),
            }),
          )
          .then(
            (value) => {
              if (!alive || genRef.current !== gen) return
              setReport(value && typeof value === 'object' ? value : null)
              setStatus('ready')
              const left = value?.index?.pending ?? 0
              const stall = stallRef.current
              if (left <= 0) {
                stall.last = -1
                stall.count = 0
                return
              }
              if (stall.last >= 0 && left >= stall.last) stall.count += 1
              else stall.count = 0
              stall.last = left
              // Still unread logs and still making progress: come back for them.
              // The delay is long enough that the panel is not a busy loop and
              // short enough that a cold index finishes while the reader watches.
              if (stall.count < 2) timer = setTimeout(() => setTick((count) => count + 1), 700)
            },
            () => {
              if (!alive || genRef.current !== gen) return
              // Keep no stale numbers under a failed range/page: they would
              // describe the previous window while the switch says otherwise.
              setReport(null)
              setStatus('error')
            },
          )
        return () => {
          alive = false
          if (timer) clearTimeout(timer)
        }
      }, [invoke, range, page, tick, flowFilter])

      // The export audit is independent of the masking window: it is read one
      // page at a time, newest first. A failure leaves an empty list rather
      // than an error page — a broken audit must not take the trail down with it.
      useEffect(() => {
        let alive = true
        const apply = (value) => {
          if (!alive) return
          const records = Array.isArray(value?.records) ? value.records : []
          setAudit(records)
          setAuditMeta({
            page: typeof value?.page === 'number' ? value.page : auditPage,
            pages: typeof value?.pages === 'number' && value.pages > 0 ? value.pages : 1,
            total: typeof value?.total === 'number' ? value.total : records.length,
          })
        }
        const fail = () => {
          if (!alive) return
          setAudit([])
          setAuditMeta(null)
        }
        // A host that predates the paged audit rejects the extra `page` field.
        // Fall back to its one-shot read so an in-place client update does not
        // blank the table until the host restarts.
        invoke('passkeyAudit', { limit: AUDIT_PAGE_SIZE, page: auditPage })
          .then(apply)
          .catch(() => invoke('passkeyAudit', { limit: 20 }).then(apply).catch(fail))
        return () => {
          alive = false
        }
      }, [invoke, auditPage])

      const data = report
      const loading = status === 'loading'
      const pending = data?.index?.pending ?? 0
      const scanned = data?.index?.total ?? 0
      const days = Array.isArray(data?.days) ? data.days : null

      // The header's numbers are the same two the headline is split by, so a
      // reader can check the rails against the total without a third figure.
      const metric = (key, value, label) =>
        h(
          'div',
          { key, style: { display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 } },
          h('span', { style: S.metricValue }, value),
          h('span', { style: S.metricLabel }, label),
        )

      // A row is a button, because a row is the handle the detail page opens
      // by. The whole row is the target rather than a trailing chevron: the
      // row already says when, which conversation and which model, and those
      // are exactly the questions the detail answers in full.
      const ledgerRows = (Array.isArray(data?.rows) ? data.rows : []).map((row, index) =>
        h(
          'button',
          {
            key: 'r:' + index + ':' + row.time,
            type: 'button',
            'data-vw-trail-row': '',
            'data-vw-trail-row-open': row.session + '@' + row.time,
            'data-active': openRow && openRow.session === row.session && openRow.time === row.time ? 'true' : undefined,
            title: t('trailRowOpen'),
            style: S.ledgerRowButton,
            onClick: () => openRowAt(row, index),
          },
          h('span', { style: S.ledgerTime }, maskTime(row.time)),
          h('span', { style: S.ledgerCell, title: row.name || undefined }, row.name || t('trailUnnamedSession')),
          // The model id alone, one line like the three cells beside it. The
          // provider is NOT repeated here: "curi-gate" is the same on every row
          // of a page, and spending a third of the column on a constant both
          // truncates the half that varies ("curi-… workbuddy/deepseek-v4…")
          // and reads as a second column that never changes. It stays in the
          // tooltip, and the rail above is where providers are compared.
          h(
            'span',
            { style: S.ledgerCell, title: row.model ? (row.provider ? row.provider + ' · ' + row.model : row.model) : undefined },
            row.model || t('trailUnattributed'),
          ),
          // How many landed in this burst. One is the common case and still
          // worth printing: an empty cell would read as "unknown".
          h('span', { style: S.ledgerCount }, formatCount(row.count ?? 1)),
        ),
      )

      // ── the ledger's foot ───────────────────────────────────────────────
      // A page holds forty bursts, which is more than one screen at this
      // width — so a table that simply stops looks finished when it is not.
      // The foot says how long the whole window is and offers the rest.
      //
      // The page number comes from the reply, not from local state: the host
      // clamps it (the window can shrink under a reader as old sessions slide
      // out), and a pager that trusted its own counter would keep asking for a
      // page that no longer exists.
      const ledger = data?.ledger && typeof data.ledger === 'object' ? data.ledger : null
      const pageNow = Number.isFinite(ledger?.page) ? ledger.page : page
      const pageCount = Number.isFinite(ledger?.pages) ? Math.max(1, ledger.pages) : 1
      const pageTotal = Number.isFinite(ledger?.total) ? ledger.total : 0
      // Page one is the newest rows, so a step forward walks back in time. That
      // is the order a log is read in, and it is why the numbers ascend into
      // the past without the labels saying so.
      const goPage = (next) => {
        const target = Math.min(Math.max(1, next), pageCount)
        // Compare with the LOCAL page as well: after a failed page read the
        // server's pageNow can still be 1 while local page is already 2, and
        // comparing only against pageNow made both pager buttons dead.
        if (target !== page || target !== pageNow) {
          setPage(target)
          // Same reason as the range switch: a row's neighbours are rows of the
          // page it was opened from. The report stays up like every switch
          // here: the board numbers swap in place when the new page lands.
          setOpenRow(null)
          setTick((count) => count + 1)
        }
      }

      // Page numbers run 1 … n; a long list is elided around the open page so
      // the row does not wrap. Seven fit beside the count at panel width.
      const pageItemsFor = (now, count) => {
        if (count <= 7) return Array.from({ length: count }, (_, index) => index + 1)
        const items = [1]
        const from = Math.max(2, now - 1)
        const to = Math.min(count - 1, now + 1)
        if (from > 2) items.push('gap-start')
        for (let n = from; n <= to; n += 1) items.push(n)
        if (to < count - 1) items.push('gap-end')
        items.push(count)
        return items
      }

      // One pager, two tables: the ledger and the passkey audit both need the
      // same steps, so the builder owns the markup and each caller owns the
      // data attribute a test (or a theme) hangs on.
      const buildPager = ({ now, count, go, buttonAttr, groupAttr, prevLabel, nextLabel, pageLabel, groupLabel }) => {
        const step = (item) =>
          h(
            'button',
            {
              key: 'p' + item,
              type: 'button',
              [buttonAttr]: String(item),
              'data-active': item === now ? 'true' : undefined,
              'aria-current': item === now ? 'page' : undefined,
              'aria-label': pageLabel.replace('{page}', String(item)),
              style: S.pagerButton,
              onClick: () => go(item),
            },
            formatCount(item),
          )
        return h(
          'div',
          { [groupAttr]: '', role: 'group', 'aria-label': groupLabel, style: S.pager },
          [
            h(
              'button',
              {
                key: 'prev',
                type: 'button',
                [buttonAttr]: 'prev',
                'aria-label': prevLabel,
                title: prevLabel,
                style: S.pagerStep,
                disabled: now <= 1,
                onClick: () => go(now - 1),
              },
              navGlyph('chevronLeft', 14),
            ),
            ...pageItemsFor(now, count).map((item) =>
              typeof item === 'number'
                ? step(item)
                : h('span', { key: item, style: S.pagerGap, 'aria-hidden': 'true' }, '…'),
            ),
            h(
              'button',
              {
                key: 'next',
                type: 'button',
                [buttonAttr]: 'next',
                'aria-label': nextLabel,
                title: nextLabel,
                style: S.pagerStep,
                disabled: now >= count,
                onClick: () => go(now + 1),
              },
              navGlyph('chevron', 14),
            ),
          ],
        )
      }

      const pager = buildPager({
        now: pageNow,
        count: pageCount,
        go: goPage,
        buttonAttr: 'data-vw-pager-btn',
        groupAttr: 'data-vw-pager',
        prevLabel: t('trailPrev'),
        nextLabel: t('trailNext'),
        pageLabel: t('trailPageAria'),
        groupLabel: t('trailPagerAria'),
      })

      // The count is the reason the foot exists: it is what tells a reader the
      // eleven rows they can see are eleven of two thousand, not all of them.
      const ledgerFoot =
        ledger && pageTotal > 0
          ? h(
              'div',
              { 'data-vw-ledger-foot': '', style: S.ledgerFoot },
              h('span', { style: S.ledgerFootText }, t('trailPageTotal').replace('{total}', formatCount(pageTotal))),
              pageCount > 1 ? pager : null,
            )
          : null

      // One line for the page's own state, in the place the tagline leaves
      // empty: reading, partly read, or unreadable. A partly read index still
      // shows its numbers — they are real, just not the whole window yet.
      const stateLine =
        status === 'error'
          ? h('span', { 'data-vw-trail-state': 'error', style: S.hint }, t('trailError'))
          : loading && !data
            ? h('span', { 'data-vw-trail-state': 'loading', style: S.hint }, t('trailPending'))
            : pending > 0
              ? h(
                  'span',
                  { 'data-vw-trail-state': 'partial', style: S.hint },
                  t('trailPendingMore').replace('{done}', formatCount(Math.max(0, scanned - pending))).replace('{total}', formatCount(scanned)),
                )
              : null

      // A row is open: the page becomes that row's detail and the overview
      // stands down behind it. The ledger stays in state, so the neighbour
      // buttons walk the page the reader is already looking at.
      if (openRow) {
        const rows = Array.isArray(openRow.list) ? openRow.list : Array.isArray(data?.rows) ? data.rows : []
        const step = (delta) => {
          const next = openRow.index + delta
          const target = rows[next]
          if (target) setOpenRow({ ...target, index: next, list: rows })
        }
        return h(TrailDetail, {
          t,
          invoke,
          row: openRow,
          index: openRow.index,
          total: rows.length,
          days: range,
          onStep: step,
          onBack: () => setOpenRow(null),
        })
      }

      // Export audit: the trail page is where a reader asks who took a secret
      // out, so the passkey exports belong here beside the masking ledger. It
      // is paged ten rows at a time: the audit answers one export, and twenty
      // rows pushed the masking ledger off the screen.
      const auditGrid = 'minmax(110px, 1fr) 72px minmax(100px, 1fr) minmax(120px, 1.5fr) 84px'
      const auditTotal = Number.isFinite(auditMeta?.total) ? auditMeta.total : (audit ?? []).length
      const auditPages = Math.max(1, Number.isFinite(auditMeta?.pages) ? auditMeta.pages : 1)
      const auditPageNow = Math.min(Math.max(1, Number.isFinite(auditMeta?.page) ? auditMeta.page : auditPage), auditPages)
      const goAuditPage = (next) => {
        const target = Math.min(Math.max(1, next), auditPages)
        if (target !== auditPage) setAuditPage(target)
      }
      const auditPager = buildPager({
        now: auditPageNow,
        count: auditPages,
        go: goAuditPage,
        buttonAttr: 'data-vw-audit-pager-btn',
        groupAttr: 'data-vw-audit-pager',
        prevLabel: t('trailPrev'),
        nextLabel: t('trailNext'),
        pageLabel: t('trailPageAria'),
        groupLabel: t('trailPasskeyPagerAria'),
      })
      const auditFoot =
        auditTotal > 0
          ? h(
              'div',
              // The last audit row already draws its bottom line, so the foot
              // adds no second one; the ledger's foot sits on rows without one.
              { 'data-vw-passkey-audit-foot': '', style: { ...S.ledgerFoot, borderTop: 'none' } },
              h('span', { style: S.ledgerFootText }, t('trailPageTotal').replace('{total}', formatCount(auditTotal))),
              auditPages > 1 ? auditPager : null,
            )
          : null
      const auditSection = h(
        'div',
        { 'data-vw-passkey-audit': '', style: { ...S.ledger, marginTop: 14, overflowX: 'auto' } },
        h('div', { style: S.ledgerTitleRow }, h('div', { style: S.ledgerTitle }, t('trailPasskeyTitle'))),
        h(
          'div',
          { style: { ...S.ledgerHead, gridTemplateColumns: auditGrid } },
          h('span', {}, t('trailPasskeyColTime')),
          h('span', {}, t('trailPasskeyColActor')),
          h('span', {}, t('trailPasskeyColSite')),
          h('span', {}, t('trailPasskeyColEntry')),
          h('span', {}, t('trailPasskeyColMode')),
        ),
        (audit ?? []).length === 0
          ? h('div', { 'data-vw-passkey-audit-empty': '', style: S.ledgerEmpty }, t('trailPasskeyEmpty'))
          : (audit ?? []).map((record, index) =>
              h(
                'div',
                {
                  key: 'passkey-audit-' + index,
                  'data-vw-passkey-audit-row': '',
                  style: {
                    display: 'grid',
                    gridTemplateColumns: auditGrid,
                    gap: 10,
                    padding: '8px 14px',
                    borderBottom: `1px solid ${TOKEN.border}`,
                    fontSize: TYPE.caption,
                    lineHeight: TYPE_LINE.caption + 'px',
                    color: TOKEN.text2,
                    alignItems: 'center',
                  },
                },
                h('span', {}, record.at ? absoluteTime(record.at) : '—'),
                h(
                  'span',
                  {},
                  record.actor === 'model'
                    ? t('trailPasskeyActorModel')
                    : record.actor === 'panel-user'
                      ? t('trailPasskeyActorPanel')
                      : '—',
                ),
                h('span', { style: { color: TOKEN.text, overflowWrap: 'anywhere' } }, record.rpId || '—'),
                h(
                  'span',
                  {
                    style: { color: TOKEN.text, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
                    title: record.entryName || record.entryId || undefined,
                  },
                  record.entryName || record.entryId || '—',
                ),
                h(
                  'span',
                  {},
                  record.accessMode === 'auto'
                    ? t('trailPasskeyModeAuto')
                    : record.accessMode === 'ask'
                      ? t('trailPasskeyModeAsk')
                      : t('trailPasskeyModeDisabled'),
                ),
              ),
            ),
        // Spread rather than appended as a value: a null child still takes a
        // slot in the children array, and an empty slot under the last row
        // would paint a stray border.
        ...(auditFoot ? [auditFoot] : []),
      )

      return h(
        'div',
        { 'data-vw-trail': '', 'aria-busy': loading ? 'true' : undefined, style: S.trailPage },
        h(
          'section',
          { 'data-vw-trail-board': '', style: S.board },
          h(
            'header',
            { style: S.boardHead },
            h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', minWidth: 0 } },
              h('div', { style: S.boardTitle }, t('trailBoardTitle')),
              h('div', { style: S.boardTagline }, t('trailTagline')),
              stateLine ? h('div', { style: { marginTop: 4 } }, stateLine) : null,
            ),
            h(
              'div',
              { role: 'group', 'aria-label': t('trailRangeAria'), style: S.rangeGroup },
              [
                { value: 7, label: 'trailRange7' },
                { value: 30, label: 'trailRange30' },
              ].map((option) =>
                h(
                  'button',
                  {
                    key: option.value,
                    type: 'button',
                    'data-vw-range-btn': option.value,
                    'data-active': range === option.value ? 'true' : undefined,
                    'aria-pressed': range === option.value,
                    style: S.rangeButton,
                    // A window change renumbers the pages, so it starts at the
                    // top: page 3 of 7 days is not page 3 of 30.
                    onClick: () => {
                      setRange(option.value)
                      setPage(1)
                      // The rows are renumbered with the window, so the open
                      // row's neighbours stop meaning what they said.
                      setOpenRow(null)
                      // The report is deliberately NOT wiped: clearing it would
                      // collapse the board to placeholders and re-mount it one
                      // reply later — the jump a tap must not have. The stale
                      // window stays up (aria-busy says so) until the loader
                      // swaps the new window's numbers in.
                    },
                  },
                  t(option.label),
                ),
              ),
            ),
          ),
          h(
            'div',
            { 'data-vw-trail-stats': '', style: S.boardStats },
            h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', minWidth: 0 } },
              h(
                'div',
                { style: S.boardTotal },
                h('span', { 'data-vw-trail-count': '', style: S.heroNum }, data ? formatCount(data.total) : '—'),
                h('span', { style: S.heroNumSuffix }, t('trailCountSuffix')),
              ),
              h(
                'div',
                { style: S.boardMetrics },
                metric('values', data ? formatCount(data.distinct) : '—', t('trailMetricValues')),
                metric('requests', data ? formatCount(data.requests) : '—', t('trailMetricRequests')),
              ),
            ),
            h(TrailBars, { t, range, days, visit }),
          ),
          h(TrailFlow, {
            t,
            loading,
            flows: data?.flows ?? null,
            sessions: Array.isArray(data?.sessions) ? data.sessions : [],
            models: Array.isArray(data?.models) ? data.models : [],
            flowFilter,
            onFilter: toggleFlowFilter,
          }),
        ),
        h(
          'div',
          { 'data-vw-ledger': '', style: S.ledger },
          h(
            'div',
            { style: S.ledgerTitleRow },
            h('div', { style: S.ledgerTitle }, t('trailLedgerTitle')),
            flowFilter
              ? h(
                  'button',
                  {
                    key: 'trail-filter-chip',
                    type: 'button',
                    'data-vw-trail-filter': '',
                    title: flowFilter.name + ' · ' + t('trailFilterClear'),
                    'aria-label': flowFilter.name + ' · ' + t('trailFilterClear'),
                    style: S.filterChip,
                    onClick: () => applyFlowFilter(null),
                  },
                  h('span', { style: S.filterChipText }, t(flowFilter.kind === 'session' ? 'trailFilterChipSession' : 'trailFilterChipModel')),
                  h('span', { 'aria-hidden': 'true', style: S.filterChipX }, '✕'),
                )
              : null,
          ),
          h(
            'div',
            { style: S.ledgerHead },
            h('span', {}, t('trailColTime')),
            h('span', {}, t('trailColSession')),
            // One column for both, because a model is never useful without the
            // provider that served it: two rows of "deepseek-chat" from two
            // providers would be the same string twice.
            h('span', {}, t('trailColModel')),
            h('span', { style: { textAlign: 'right' } }, t('trailColCount')),
          ),
          ledgerRows.length === 0
            ? h(
                'div',
                { 'data-vw-ledger-empty': '', style: S.ledgerEmpty },
                status === 'error' ? t('trailError') : loading && !data ? t('trailPending') : t('trailLedgerEmpty'),
              )
            : ledgerRows,
          // Spread rather than appended as a value: a null child still takes a
          // slot in the children array, and a reader counting the card's cells
          // would find an empty fourth one.
          ...(ledgerFoot ? [ledgerFoot] : []),
        ),
        auditSection,
        h('span', { style: S.hint }, t('trailNote')),
      )
    }

    /**
     * A field-row control that is a glyph rather than a word (显示 / 隐藏, 复制).
     *
     * The native `title` is the tooltip — the same mechanism the toolbar's icon
     * buttons already use, and the one a reader gets without waiting for a
     * custom layer to render. `aria-label` carries the same words as the
     * accessible name, because an icon-only button has no text to fall back on.
     */
    const IconButton = ({ name, label, onClick, disabled, ok, dataAttr }) => {
      const base = S.inlineIconButton
      return h(
        'button',
        {
          type: 'button',
          title: label,
          'aria-label': label,
          disabled,
          'data-vw-icon-btn': '',
          ...(dataAttr ?? {}),
          style: ok ? { ...base, color: TOKEN.ok, borderColor: TOKEN.ok } : base,
          onClick,
        },
        navGlyph(name, 14),
      )
    }

    /**
     * The reveal control: an open eye while the value is hidden, a closed one
     * while it is shown.
     *
     * The drawing carries the state and the tooltip carries the action ("显示"
     * while the value is covered, "隐藏" once it is open) — the same convention
     * a password field's own eye follows, so the pair need not be learned.
     */
    const RevealButton = ({ open, t, onClick, dataAttr }) =>
      h(IconButton, {
        name: open ? 'eyeOff' : 'eye',
        label: open ? t('hide') : t('show'),
        onClick,
        dataAttr,
      })

    /**
     * A secret row that starts masked: card number, security code, private key,
     * a custom field value, a note body.
     *
     * None of them belong on screen by default — the panel may be open while
     * someone else is looking at it — so the value is hidden behind a reveal
     * toggle, and copied through CopyButton without ever being shown.
     * It is a component rather than a closure inside detailPane because the
     * open/closed flag is per-row state, and a hook inside a plain function
     * would change the call order of VaultPanel's hooks.
     *
     * `multiline` swaps the revealed body to a pre-wrapping block, so a note
     * keeps its line breaks once it is shown (masked, it is a single run of
     * dots by design). An empty `secret` renders no toggle at all: a Show
     * button that reveals nothing reads as a broken entry, which is why the
     * caller passes '—' as the placeholder for one.
     */
    function SecretRow({ label, secret, placeholder, multiline, labelFullWidth, t }) {
      const [open, setOpen] = useState(false)
      const shown = Boolean(secret)
      const revealedStyle = multiline ? { ...S.mono, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } : S.mono
      // The placeholder is a mask only when it actually stands in for a value
      // this row is holding back. An empty field says "—" instead, and a dash
      // must not inherit the mask's nowrap and negative tracking.
      const masked = Boolean(secret) && !open
      // A custom field's label is user text, not a translation: it can be a
      // whole key pasted into the name box. In the 92px label column that
      // unbroken string ran under the masked value and the two painted as
      // one garbled line, so those rows give the label the full width and
      // let it break instead.
      const labelStyle = labelFullWidth
        ? { ...S.fieldLabel, gridColumn: '1 / -1', overflowWrap: 'anywhere', wordBreak: 'break-word', minWidth: 0 }
        : S.fieldLabel
      // A full-width label spans every column, so the row keeps only two:
      // the value's own `1fr` and the controls. Left on the three-column
      // template the value would land in the 92px label column and a masked
      // value would wrap under itself.
      const rowStyle = labelFullWidth ? { ...S.fieldRow, gridTemplateColumns: 'minmax(0, 1fr) auto' } : S.fieldRow
      return h(
        'div',
        labelFullWidth ? { 'data-vw-field': '', 'data-vw-field-stacked': '', style: rowStyle } : { 'data-vw-field': '', style: rowStyle },
        h('span', { style: labelStyle }, label),
        h('span', { style: masked ? { ...S.fieldValue, ...S.mask } : open ? revealedStyle : S.fieldValue }, open ? secret ?? '' : placeholder),
        // One flex group, wrapping only if a very long translation cannot fit:
        // at the panel's narrowest the row is a single column, and two 28px
        // controls have to share the line the value gave up.
        h(
          'span',
          { 'data-vw-field-ctl': '', style: { display: 'inline-flex', gap: 6, flexWrap: 'wrap' } },
          shown ? h(RevealButton, { open, t, onClick: () => setOpen((previous) => !previous) }) : null,
          secret ? h(CopyButton, { value: secret, t, icon: true }) : null,
        ),
      )
    }

    /**
     * The editor: one form over one entry's whole plaintext record.
     *
     * It is a component rather than a closure inside VaultPanel for the same
     * reason SecretRow is: a hook inside a plain function would change the
     * call order of VaultPanel's own hooks. The panel owns the state (which
     * entry is open, what was typed, whether a save is in flight) and passes
     * it in; this component only renders controls and reports changes.
     *
     * The controls are built from a field table rather than written out one
     * by one, so a type's whole shape is visible in one place — and so the
     * list of what the form does NOT touch (passkeys, attachments, password
     * history) is stated next to what it does.
     */
    const EDITOR_FIELDS = {
      login: [
        { key: 'username', label: 'editorUsername', control: 'text' },
        { key: 'password', label: 'editorPassword', control: 'password' },
        { key: 'totp', label: 'editorTotpSeed', control: 'text', hint: 'editorTotpHint' },
        // A single-line input, not a textarea: a URL is one line, and the
        // textarea's 66px box read as a chunky empty slab under a label.
        { key: 'uris', label: 'editorUris', control: 'text' },
      ],
      card: [
        { key: 'cardholderName', label: 'editorCardholderName', control: 'text' },
        { key: 'brand', label: 'editorBrand', control: 'text' },
        { key: 'number', label: 'editorNumber', control: 'password' },
        { key: 'expMonth', label: 'editorExpMonth', control: 'text' },
        { key: 'expYear', label: 'editorExpYear', control: 'text' },
        { key: 'code', label: 'editorCode', control: 'password' },
      ],
      identity: [
        { key: 'title', label: 'editorIdentityTitle', control: 'text' },
        { key: 'firstName', label: 'editorFirstName', control: 'text' },
        { key: 'middleName', label: 'editorMiddleName', control: 'text' },
        { key: 'lastName', label: 'editorLastName', control: 'text' },
        { key: 'username', label: 'editorUsername', control: 'text' },
        { key: 'email', label: 'editorIdentityEmail', control: 'text' },
        { key: 'phone', label: 'editorIdentityPhone', control: 'text' },
        { key: 'company', label: 'editorCompany', control: 'text' },
        { key: 'ssn', label: 'editorSsn', control: 'password' },
        { key: 'passportNumber', label: 'editorPassportNumber', control: 'password' },
        { key: 'licenseNumber', label: 'editorLicenseNumber', control: 'password' },
        { key: 'address1', label: 'editorAddress1', control: 'text' },
        { key: 'address2', label: 'editorAddress2', control: 'text' },
        { key: 'address3', label: 'editorAddress3', control: 'text' },
        { key: 'city', label: 'editorCity', control: 'text' },
        { key: 'state', label: 'editorState', control: 'text' },
        { key: 'postalCode', label: 'editorPostalCode', control: 'text' },
        { key: 'country', label: 'editorCountry', control: 'text' },
      ],
      sshKey: [
        { key: 'privateKey', label: 'editorPrivateKey', control: 'textarea' },
        { key: 'publicKey', label: 'editorPublicKey', control: 'textarea' },
        { key: 'keyFingerprint', label: 'editorKeyFingerprint', control: 'text' },
      ],
      secureNote: [],
    }
    /** Which section of the form a field belongs to, for the two grouped types. */
    const EDITOR_GROUPS = { card: 'editorCard', identity: 'editorIdentity', sshKey: 'editorSshKey' }
    /**
     * The order the creator's type selector lists the kinds in. Login first
     * because it is what most entries are, and the secret-bearing kinds last
     * so a reader who only wanted a password never has to scroll past a card.
     */
    const EDITOR_TYPE_ORDER = ['login', 'secureNote', 'card', 'identity', 'sshKey']

    /**
     * A blank form for one entry type. Module-level on purpose: the creator's
     * type selector rebuilds the form from it, and it is the one shape both the
     * panel and the editor component can reach without a hook.
     */
    const blankForm = (type) => ({
      type,
      name: '',
      username: '',
      password: '',
      totp: '',
      uris: '',
      notes: '',
      favorite: false,
      reprompt: 0,
      folderId: '',
      fields: [],
      card: { cardholderName: '', brand: '', number: '', expMonth: '', expYear: '', code: '' },
      identity: {},
      sshKey: { privateKey: '', publicKey: '', keyFingerprint: '' },
    })

    function EditorForm({ open, form, base, busy, loading, result, stale, folders, t, onChange, onSave, onCancel }) {
      /** The outcome line, so a message that appears can bring itself into view. */
      const outcomeRef = useRef(null)
      const outcomeKey = result ? `${result.status}\u0000${result.error ?? result.syncWarning ?? ''}` : ''
      useEffect(() => {
        if (!outcomeKey) return
        const node = outcomeRef.current
        if (!node || typeof node.scrollIntoView !== 'function') return
        // `nearest` on purpose: it scrolls the smallest amount that makes the
        // line visible and does not yank the panel when it already is.
        node.scrollIntoView({ block: 'nearest' })
      }, [outcomeKey])
      // `base` is the host draft: in edit mode `open` carries only
      // {id, mode}, so before the draft lands this fell through to the
      // login fallback and a card entry flashed a username/password form.
      const type = form?.type ?? base?.type ?? open?.type ?? 'login'
      const set = (patch) => onChange({ ...form, ...patch })
      const setGroup = (group, patch) => set({ [group]: { ...(form?.[group] ?? {}), ...patch } })
      const typeKey = TYPE_LABEL_KEYS[type]
      const fields = EDITOR_FIELDS[type] ?? []
      const groupKey = EDITOR_GROUPS[type]
      const valueOf = (field) => (groupKey ? form?.[type]?.[field.key] ?? '' : form?.[field.key] ?? '')
      const writeValue = (field, value) => (groupKey ? setGroup(type, { [field.key]: value }) : set({ [field.key]: value }))

      const label = (key) => t(key)
      const control = (field) => {
        const value = valueOf(field)
        const shared = {
          value,
          disabled: busy,
          style: field.control === 'textarea' ? { ...S.input, minHeight: 66, resize: 'vertical', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace' } : S.input,
          'aria-label': label(field.label),
          onChange: (event) => writeValue(field, event.target.value),
        }
        if (field.control === 'textarea') {
          return h('textarea', { ...shared, rows: 3, spellcheck: false })
        }
        return h('input', { ...shared, type: field.control, spellcheck: false })
      }

      const row = (field) =>
        h(
          'label',
          { key: field.key, style: S.formRow, 'data-vw-editor-field': field.key },
          h('span', null, label(field.label)),
          control(field),
          field.hint ? h('span', { style: S.hint }, label(field.hint)) : null,
        )

      // A save that landed: the write is on the server, so the row says so at
      // once. A warning rides along only when the host could not fold the
      // change into its own copy — the list is behind, the write is not.
      const outcome = () => {
        if (!result) return null
        if (result.status === 'unchanged') {
          return h('span', { 'data-vw-editor-result': '', style: S.hint }, t('editorNoChanges'))
        }
        if (result.status === 'error') {
          return h('span', { 'data-vw-editor-error': '', style: S.error, role: 'alert' }, result.error ?? t('editorSaveFailed'))
        }
        if (result.status === 'reprompt') {
          return h('span', { 'data-vw-editor-error': '', style: S.error, role: 'alert' }, t('editorRepromptLocked'))
        }
        if (result.status === 'saved') {
          const warning = result.syncWarning
          return h(
            'div',
            { 'data-vw-editor-result': '', style: { display: 'flex', flexDirection: 'column', gap: 2 } },
            h('span', { style: S.ok }, t('editorSaved')),
            warning ? h('span', { style: { fontSize: 12.5, color: TOKEN.warn, lineHeight: 1.5 } }, t('editorSyncWarning').replace('{reason}', String(warning))) : h('span', { style: S.hint }, t('editorSynced')),
          )
        }
        return null
      }

      return h(
        'div',
        { 'data-vw-editor': '', style: { display: 'flex', flexDirection: 'column', gap: 12 } },
        h(
          'div',
          { 'data-vw-editor-head': '', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, minWidth: 0 } },
          h(
            'div',
            { style: { display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' } },
            h('span', { style: S.cardTitle }, open.mode === 'create' ? t('createTitle') : t('editTitle')),
            h(
              BadgeRow,
              { style: { marginLeft: 2 } },
              h(Badge, { tone: 'neutral' }, typeKey ? t(typeKey) : type),
              form?.favorite ? h(Badge, { tone: 'warn' }, t('favorite')) : null,
              Number(form?.reprompt) ? h(Badge, { tone: 'ok', title: t('editorRepromptHint') }, t('editorReprompt')) : null,
            ),
          ),
          h(
            'div',
            { style: { display: 'flex', alignItems: 'center', gap: 6, flex: 'none' } },
            h(
              'button',
              {
                type: 'button',
                'data-vw-editor-save': '',
                title: busy ? t('editorSaving') : t('editorSave'),
                'aria-label': busy ? t('editorSaving') : t('editorSave'),
                style: busy
                  ? { ...S.headerChip, ...S.headerChipPrimary, opacity: 0.7 }
                  : { ...S.headerChip, ...S.headerChipPrimary },
                disabled: busy || loading || stale,
                onClick: onSave,
              },
              h('span', null, busy ? t('editorSaving') : t('editorSave')),
            ),
            h(
              'button',
              {
                type: 'button',
                'data-vw-editor-cancel': '',
                title: t('editorCancel'),
                'aria-label': t('editorCancel'),
                style: { ...S.headerChip, ...S.headerChipSecondary },
                disabled: busy,
                onClick: onCancel,
              },
              h('span', null, t('editorCancel')),
            ),
          ),
        ),
        h('div', { ref: outcomeRef, style: { display: 'flex', flexDirection: 'column', gap: 2 } }, outcome()),
        stale ? h('div', { 'data-vw-editor-stale': '', style: { ...S.banner, borderColor: TOKEN.warn, color: TOKEN.text } }, t('editorStale')) : null,
        loading ? h('span', { style: S.note }, t('syncLoading')) : null,
        h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: 10 } },
          h(
            'label',
            { style: S.formRow },
            h('span', null, t('editorName')),
            h('input', {
              type: 'text',
              value: form?.name ?? '',
              disabled: busy,
              placeholder: t('editorNamePlaceholder'),
              'aria-label': t('editorName'),
              style: S.input,
              onChange: (event) => set({ name: event.target.value }),
            }),
          ),
          open.mode === 'create'
            ? h(
                'label',
                { style: S.formRow },
                h('span', null, t('editorType')),
                h(
                  'select',
                  {
                    style: S.select,
                    value: type,
                    disabled: busy,
                    'aria-label': t('editorType'),
                    onChange: (event) => {
                      // A type switch rebuilds the payload shape, but what the
                      // reader already typed into type-agnostic fields survives.
                      const next = blankForm(event.target.value)
                      next.name = form?.name ?? ''
                      next.notes = form?.notes ?? ''
                      onChange(next)
                    },
                  },
                  EDITOR_TYPE_ORDER.map((name) => h('option', { key: name, value: name }, t(TYPE_LABEL_KEYS[name]))),
                ),
              )
            : null,
          groupKey ? h('span', { style: { fontSize: 12, fontWeight: 600, color: TOKEN.text2 } }, label(groupKey)) : null,
          ...fields.map(row),
          type === 'secureNote'
            ? h(
                'label',
                { style: S.formRow, 'data-vw-editor-field': 'notes' },
                h('span', null, t('secureNoteBody')),
                h('textarea', {
                  rows: 5,
                  value: form?.notes ?? '',
                  disabled: busy,
                  placeholder: t('editorNotes'),
                  'aria-label': t('secureNoteBody'),
                  style: { ...S.input, minHeight: 90, resize: 'vertical' },
                  onChange: (event) => set({ notes: event.target.value }),
                }),
              )
            : h(
                'label',
                { style: S.formRow, 'data-vw-editor-field': 'notes' },
                h('span', null, t('editorNotes')),
                h('textarea', {
                  rows: 3,
                  value: form?.notes ?? '',
                  disabled: busy,
                  'aria-label': t('editorNotes'),
                  style: { ...S.input, minHeight: 66, resize: 'vertical' },
                  onChange: (event) => set({ notes: event.target.value }),
                }),
              ),
        ),
        // Folder: only personal entries can move between folders, and the
        // list is the host's own, so the choice is never invented here.
        open.mode === 'edit' && !base?.organizationId
          ? h(
              'label',
              { style: S.formRow },
              h('span', null, t('editorFolder')),
              h(
                'select',
                {
                  style: S.select,
                  value: form?.folderId ?? '',
                  disabled: busy,
                  'aria-label': t('editorFolder'),
                  onChange: (event) => set({ folderId: event.target.value }),
                },
                h('option', { key: '__none__', value: '' }, t('editorFolderNone')),
                ...(folders ?? []).map((entry) => h('option', { key: entry.id, value: entry.id }, entry.name)),
              ),
            )
          : null,
        h(
          'div',
          { style: { display: 'flex', gap: 16, flexWrap: 'wrap' } },
          h(
            'label',
            { style: { ...S.formRow, flexDirection: 'row', alignItems: 'center', gap: 8 } },
            h('input', {
              type: 'checkbox',
              checked: Boolean(form?.favorite),
              disabled: busy,
              'aria-label': t('editorFavorite'),
              onChange: (event) => set({ favorite: event.target.checked }),
            }),
            h('span', null, t('editorFavorite')),
          ),
          h(
            'label',
            { style: { ...S.formRow, flexDirection: 'row', alignItems: 'center', gap: 8 } },
            h('input', {
              type: 'checkbox',
              checked: Boolean(Number(form?.reprompt)),
              disabled: busy,
              'aria-label': t('editorReprompt'),
              onChange: (event) => set({ reprompt: event.target.checked ? 1 : 0 }),
            }),
            h('span', null, t('editorReprompt')),
            h('span', { style: S.hint }, t('editorRepromptHint')),
          ),
        ),
        h(
          'div',
          { 'data-vw-editor-fields': '', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
          h('span', { style: { fontSize: 12, fontWeight: 600, color: TOKEN.text2 } }, t('editorCustomFields')),
          ...(form?.fields ?? []).map((field, index) =>
            h(
              'div',
              { key: 'field-' + index, style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1.4fr) auto', gap: 8, alignItems: 'center' } },
              h('input', {
                type: 'text',
                value: field.name ?? '',
                disabled: busy,
                placeholder: t('editorFieldName'),
                'aria-label': t('editorFieldName'),
                style: S.input,
                onChange: (event) => {
                  const next = (form?.fields ?? []).map((entry, i) => (i === index ? { ...entry, name: event.target.value } : entry))
                  set({ fields: next })
                },
              }),
              h('input', {
                type: 'text',
                value: field.value ?? '',
                disabled: busy,
                placeholder: t('editorFieldValue'),
                'aria-label': t('editorFieldValue'),
                style: S.input,
                onChange: (event) => {
                  const next = (form?.fields ?? []).map((entry, i) => (i === index ? { ...entry, value: event.target.value } : entry))
                  set({ fields: next })
                },
              }),
              h(
                'button',
                {
                  type: 'button',
                  style: { ...S.button, height: 28, width: 28, padding: 0, display: 'inline-flex', alignItems: 'center', justifyContent: 'center' },
                  disabled: busy,
                  'aria-label': t('editorRemoveField'),
                  onClick: () => set({ fields: (form?.fields ?? []).filter((_, i) => i !== index) }),
                },
                navGlyph('close', 13),
              ),
            ),
          ),
          h(
            'button',
            {
              type: 'button',
              'data-vw-editor-add-field': '',
              style: { ...S.button, alignSelf: 'flex-start' },
              disabled: busy,
              onClick: () => set({ fields: [...(form?.fields ?? []), { name: '', value: '', type: 0 }] }),
            },
            t('editorAddField'),
          ),
        ),
        base?.hasFido2 ? h('span', { style: S.hint }, t('editorFido2Note')) : h('span', { style: S.hint }, t('editorUnmodelled')),
      )
    }

    /**
     * Sync-status chip: mode dot + relative last-sync time.
     *
     * It doubles as the manual-sync control — clicking it runs `vw/sync` once,
     * which is the escape hatch when a user does not want to wait for the next
     * poll tick. The hover tooltip carries the full report (mode, connection
     * state, interval, last signal/sync, and the error that caused a fall back
     * to polling), because the chip is the only place that state is visible.
     */
    /**
     * The host's last session event, said in words.
     *
     * `report.lastSessionEvent` is how a background re-login explains itself,
     * and it is the difference between "the panel asks for my password again"
     * and "the panel asks for my password again, because the refresh was
     * rejected". An unknown kind is shown raw rather than dropped, so a newer
     * host loses nothing by having invented one.
     */
    // ── the transcript's own view of a bitwarden_* call ───────────────────────
    /**
     * Every tool this plugin registers into the conversation.
     *
     * The model needs the plaintext — that is the whole point of the plugin —
     * but the transcript is a different surface: it is read over a shoulder, in
     * screenshots, and in a session log that outlives the task. A password
     * sitting in a tool card is a secret leaking through a channel nobody
     * chose to open. So the row is rendered from the arguments and result this
     * module already has, with every secret-shaped value replaced by dots: the
     * row still says WHICH entry and WHICH field, never the value.
     *
     * What the mask sits ON is the host's own row, not a hand-drawn one:
     * `DisclosureRow` and the icons come from the platform's
     * `@deepseek-ai/dsh-client-ui-primitives` (a page seed word, and the same
     * module the official `skill` / `schedule` / `deliverables` rows build
     * themselves from). A bitwarden_get is the one call in this plugin whose
     * whole purpose is to hand the MODEL a plaintext secret, so unlike an SSH
     * tool — which simply never returns one — the masking cannot move into the
     * host result. It stays here, and only the shell around it is native.
     */
    const TOOL_ROW_KEYS = {
      bitwarden_find: { title: '检索凭据', kind: 'search', icon: 'IconSearchOutlineRegular' },
      bitwarden_get: { title: '读取凭据', kind: 'read', icon: 'IconBrowseOutlineRegular' },
      bitwarden_status: { title: '密码库状态', kind: 'read', icon: 'IconGaugeOutlineRegular' },
      bitwarden_sync: { title: '同步保险库', kind: 'read', icon: 'IconRefreshOutlineRegular' },
      bitwarden_folders: { title: '文件夹列表', kind: 'read', icon: 'IconFolderOpenOutlineRegular' },
      bitwarden_create: { title: '新建条目', kind: 'edit', icon: 'IconEditOutlineRegular' },
      bitwarden_update: { title: '修改条目', kind: 'edit', icon: 'IconEditOutlineRegular' },
      bitwarden_delete: { title: '删除条目', kind: 'delete', icon: 'IconTrashOutlineRegular' },
      bitwarden_restore: { title: '恢复条目', kind: 'edit', icon: 'IconUnarchiveOutlineRegular' },
      bitwarden_reveal: { title: '取回明文', kind: 'read', icon: 'IconBrowseOutlineRegular' },
      bitwarden_sweep: { title: '擦除日志', kind: 'edit', icon: 'IconUnarchiveOutlineRegular' },
    }
    /**
     * Value keys whose contents are secrets, wherever they appear in a
     * bitwarden_* payload. Matched case-insensitively on the key alone, so a
     * nested `card.number` or a `fields[].value` is caught the same way a
     * top-level `password` is.
     */
    const SECRET_KEY = /^(password|passphrase|totp|totpsecret|secret|number|code|securitycode|ssn|socialsecuritynumber|passportnumber|licensenumber|privatekey|notes|value|notesvalue|cardnumber|cvv|cvc|pin|apikeyclientsecret|apikey|token|accesstoken|refreshtoken|clientsecret|masterpassword|masterkey|encryptedkey|repromptpassword)$/i
    /** A masked value, drawn in place of a secret. */
    const MASK = '••••••••'
    const isSecretKey = (key) => SECRET_KEY.test(String(key ?? '').replace(/[_-]/g, ''))
    /**
     * Rebuild a tool payload with every secret-shaped value masked.
     *
     * Recursive and shape-agnostic: the tools answer objects (one entry's
     * fields), arrays (search hits) and strings (a rendered report). A string
     * payload is masked line by line, because the tool's own renderer emits
     * `"password": "…"` inside JSON text — that is exactly the form the
     * transcript shows today.
     */
    const maskSecrets = (value, depth = 0) => {
      if (depth > 8 || value === null || value === undefined) return value
      if (typeof value === 'string') return maskSecretText(value)
      if (Array.isArray(value)) return value.map((entry) => maskSecrets(entry, depth + 1))
      if (typeof value !== 'object') return value
      const out = {}
      for (const [key, raw] of Object.entries(value)) {
        out[key] = isSecretKey(key) && raw !== null && raw !== undefined && String(raw) !== '' ? MASK : maskSecrets(raw, depth + 1)
      }
      return out
    }
    /**
     * Mask the secret values inside a JSON/text payload line by line.
     *
     * Deliberately conservative: it only rewrites values whose own key names
     * them a secret, and it never touches identifiers (id/name/username/uris)
     * — a row that lost its name would be unreadable, and the name is not what
     * this protects.
     */
    const maskSecretText = (text) =>
      String(text).replace(/"([A-Za-z0-9_]+)"\s*:\s*("(?:[^"\\]|\\.)*"|null)/g, (match, key, raw) => {
        if (!isSecretKey(key)) return match
        if (raw === 'null') return match
        return `"${key}": "${MASK}"`
      })
    /**
     * The result text of one settled tool row, or null while it is still
     * running. Mirrors ui-tool's contract: every text block joined, non-text
     * blocks serialized.
     */
    const toolResultText = (block) => {
      if (!block || !('content' in block)) return null
      const parts = []
      for (const item of block.content ?? []) parts.push(item?.type === 'text' ? String(item.text) : JSON.stringify(item, null, 2))
      if (parts.length === 0 && block.error) parts.push(`${block.error.name ?? 'error'}: ${block.error.code ?? ''}`)
      return parts.join('\n') || null
    }
    /**
     * What one call did, in the row's own words.
     *
     * Purely from the arguments and the masked answer: the entry's name and id
     * are identifiers, not secrets, and they are what makes the row worth
     * reading — "工具 · 读取凭据 · github.com" answers the reader's only
     * question (which credential did the agent touch) without answering the one
     * the masking exists to withhold.
     */
    const describeCall = (args, output, t) => {
      let parsed = null
      let count = null
      try {
        parsed = output ? JSON.parse(output) : null
        if (parsed && typeof parsed === 'object') {
          // A find answers with its own hit count; a get with the entry it read.
          if (Array.isArray(parsed.items)) count = parsed.items.length
          else if (typeof parsed.matched === 'number') count = parsed.matched
          else if (Array.isArray(parsed.folders)) count = parsed.folders.length
        }
      } catch {
        parsed = null
        count = null
      }
      // The entry's NAME is the useful label, and it is not a secret. A call
      // that named the entry in its arguments has it there; one that named only
      // an id gets it back in the answer — which beats printing a bare UUID the
      // reader cannot place. A status report has neither, and falls through.
      const label = args?.name ?? parsed?.name ?? args?.id ?? null
      const parts = []
      if (label) parts.push(String(label).slice(0, 60))
      if (count !== null) parts.push(t('toolHits').replace('{n}', String(count)))
      return parts.join(' · ') || t('toolDone')
    }
    /**
     * The host's own row furniture, when the page has it.
     *
     * `@deepseek-ai/dsh-client-ui-primitives` is a platform seed word: the web
     * shell boots it as a static module, and the host's own tool rows and the
     * official plugin rows (`skill`, `schedule`, `deliverables`) build
     * themselves from it. Reading it here is what makes a bitwarden_* row the
     * SAME row a `运行命令` call draws, rather than a lookalike drawn beside it.
     *
     * Optional on purpose, and resolved lazily once: a page that hosts this
     * bundle outside the web shell (the test harness, an older shell) must
     * still get a working, masked row rather than a crash, so every call site
     * falls back to plain elements carrying the same text and the same hooks.
     */
    let reactDomCache
    /** react-dom is a platform seed word (module loader static table): the
     *  portal is how the tier menu escapes this panel's compositing context —
     *  the only thing that made it work in a standalone PWA. */
    const reactDom = () => {
      if (reactDomCache !== undefined) return reactDomCache
      try {
        reactDomCache = require('react-dom') ?? null
      } catch {
        reactDomCache = null
      }
      return reactDomCache
    }
    let primitivesCache
    const primitives = () => {
      if (primitivesCache !== undefined) return primitivesCache
      try {
        primitivesCache = require('@deepseek-ai/dsh-client-ui-primitives') ?? null
      } catch {
        primitivesCache = null
      }
      return primitivesCache
    }
    /**
     * The body of an expanded row, styled as the host styles a tool's input /
     * output pair: the markdown code surface, a caption-coloured label column,
     * and a scrolling text column. Tokens only, so it follows the theme.
     */
    const IO = {
      card: {
        display: 'flex',
        flexDirection: 'column',
        margin: '4px 0 4px 4px',
        border: `0.5px solid var(--dsw-alias-border-l1, ${TOKEN.border})`,
        borderRadius: 'var(--dsw-radius-lg, 16px)',
        background: `var(--dsw-alias-markdown-code-block, ${TOKEN.bg2})`,
        /**
         * The host sets its io card's type with this one shorthand, and every
         * child inherits it: 11px code face on a 16px line box. Without it the
         * body fell back to the surrounding UI face at per-child sizes, which
         * is why the row read as a different kind of object than a native bash
         * row sitting right beside it. Declared once here, and to the
         * children's exclusion, so the label and the text share one grid.
         */
        font: 'var(--dsw-font-markdown-code-block-small, 11px/16px var(--ds-font-family-code, ui-monospace, monospace))',
        overflow: 'hidden',
      },
      section: {
        display: 'grid',
        gridTemplateColumns: 'max-content minmax(0, 1fr)',
        alignItems: 'baseline',
        columnGap: 14,
        padding: '12px 16px',
        maxHeight: 150,
        overflowY: 'auto',
      },
      // No font-size here: the host's ioLabel takes its type from the card
      // shorthand, so the label sits on the same 16px grid as the text column
      // beside it. A hardcoded size is what broke that alignment.
      label: {
        position: 'sticky',
        top: 0,
        alignSelf: 'start',
        color: 'var(--dsw-alias-label-caption, ' + TOKEN.text2 + ')',
        whiteSpace: 'nowrap',
      },
      // Same reasoning as the label: the card owns the type, this column only
      // owns the colour and the wrapping behaviour.
      text: {
        minWidth: 0,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
        color: TOKEN.text2,
      },
      divider: { flex: 'none', height: '0.5px', background: TOKEN.borderStrong },
      /**
       * The collapsed line, matching the host's own summary: secondary tier
       * size, the row's line box, ellipsised from the end.
       *
       * `flex: auto` and `min-width: 0` are load-bearing, not decoration: the
       * host hands this node to `TextShimmer`, whose content slot is a flex
       * row, so a child that cannot shrink would push the row wide instead of
       * ellipsising — the one visible difference from a native row.
       */
      summaryWrap: {
        display: 'inline-flex',
        alignItems: 'center',
        flex: 'auto',
        minWidth: 0,
        overflow: 'hidden',
        fontSize: 'var(--dsh-content-font-size-secondary, 13px)',
        lineHeight: 'calc(24px + var(--dsh-content-font-delta, 0px))',
      },
      summary: {
        minWidth: 0,
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        whiteSpace: 'nowrap',
      },
      /** The host's separator: a 2px caption dot between title and summary. */
      sep: {
        flex: 'none',
        width: 2,
        height: 2,
        margin: '0 8px',
        borderRadius: 1,
        background: 'var(--dsw-alias-label-caption, ' + TOKEN.text2 + ')',
      },
      // ── the primitives-free fallback header ─────────────────────────────────
      fallbackRow: {
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        width: '100%',
        minWidth: 0,
        padding: 0,
        border: 0,
        // Background lives in the stylesheet (the hover wash).
        color: TOKEN.text2,
        cursor: 'pointer',
        textAlign: 'left',
        fontSize: 13,
      },
      fallbackTitle: { flex: 'none', color: TOKEN.text },
    }

    /**
     * One `bitwarden_*` call as the transcript draws it: what was asked and
     * what came back, with every secret masked to dots.
     *
     * Reads only from the settled block, so it replays identically from a
     * stored session and never re-runs a call to render a row.
     */
    function BitwardenToolRow(props) {
      const { block, t } = props
      const meta = TOOL_ROW_KEYS[props.toolName] ?? { title: props.toolName, kind: 'other' }
      const settled = block && 'kind' in block
      const argsRaw = (settled ? block.call?.argsRaw : block?.argsRaw) ?? ''
      let args = null
      try {
        args = argsRaw ? JSON.parse(argsRaw) : null
      } catch {
        args = null
      }
      const output = settled ? toolResultText(block) : null
      // The arguments are masked too: `bitwarden_create` carries the password
      // the model was asked to set, and showing it would undo the point.
      const shownArgs = args ? JSON.stringify(maskSecrets(args), null, 2) : maskSecretText(argsRaw)
      const shownOutput = output === null ? null : maskSecretText(output)
      const [open, setOpen] = useState(false)
      const running = !settled
      const failed = Boolean(settled && block.isError)
      // The line says what the call did, not just that it happened: it names the
      // entry that was touched. There is no "secrets hidden" note — the dots in
      // the expanded body are the whole signal, and a badge repeating it on every
      // row only adds noise to lines that already have nothing to hide.
      const summary = running ? t('toolRunning') : failed ? t('toolFailed') : describeCall(args, shownOutput, t)
      const expandable = Boolean(argsRaw || shownOutput !== null)
      const shown = open && expandable
      const prim = primitives()
      const DisclosureRow = prim?.DisclosureRow
      // Which glyph a row wears is this table's business; the host exports the
      // set, so an unknown name degrades to no icon rather than to a crash.
      const Icon = meta.icon ? prim?.[meta.icon] : null
      const section = (label, text, error) =>
        h(
          'div',
          { style: IO.section },
          h('span', { style: IO.label }, label),
          // The style object goes under `style`, like every sibling above. It
          // used to be spread as the prop bag itself, which React turned into
          // stray minwidth/whitespace/wordbreak ATTRIBUTES: none of the
          // declarations applied, so the payload rendered as one unwrapped run
          // with its newlines collapsed instead of the host's pre-wrap column.
          h(
            'span',
            error ? { style: { ...IO.text, color: TOKEN.err } } : { style: IO.text },
            text,
          ),
        )
      const body = shown
        ? h(
            'div',
            { style: IO.card },
            argsRaw ? section(t('toolArgs'), shownArgs, false) : null,
            argsRaw && shownOutput !== null ? h('span', { style: IO.divider, 'aria-hidden': true }) : null,
            shownOutput !== null ? section(failed ? t('toolError') : t('toolResult'), shownOutput, failed) : null,
          )
        : null
      // The line reads "标题 · 摘要", with the host's own separator dot — the same
      // 2px caption-coloured mark a bash row draws between its title and
      // description. Without it the summary would trail the title ambiguously.
      const summaryNode = h(
        'span',
        { style: IO.summaryWrap, 'data-vw-tool-summary': '' },
        h('span', { style: IO.sep, 'data-shimmer-decoration': '', 'aria-hidden': true }),
        h('span', { style: IO.summary }, summary),
      )
      const rowProps = {
        'data-vw-tool-row': props.toolName,
        'data-state': running ? 'running' : failed ? 'error' : 'ok',
      }
      if (DisclosureRow) {
        // The native header, verbatim: same 16px leading box, 13px title, hover
        // chevron, whole-row click target and keyboard handling as every other
        // tool row. The summary rides the same collapsed slot a bash row puts
        // its description in, so the two line up to the pixel.
        return h('div', rowProps, h(DisclosureRow, {
          icon: Icon ? h(Icon, { size: 14 }) : null,
          title: meta.title,
          running,
          open: shown,
          expandable,
          expandOnRowClick: true,
          keepContentWhenOpen: true,
          onToggle: () => setOpen((previous) => !previous),
          collapsedContent: summaryNode,
        }, body))
      }
      // No primitives on this page: the same anatomy from plain elements —
      // same text, same a11y contract, same masking, no crash.
      return h('div', rowProps,
        h(
          'button',
          {
            type: 'button',
            'data-vw-tool-toggle': '',
            'aria-expanded': shown ? 'true' : 'false',
            disabled: !expandable,
            onClick: () => setOpen((previous) => !previous),
            style: IO.fallbackRow,
          },
          Icon ? h(Icon, { size: 14 }) : null,
          h('span', { style: IO.fallbackTitle }, meta.title),
          summaryNode,
        ),
        body,
      )
    }

    const sessionEventOf = (report, t) => {
      const event = report?.lastSessionEvent
      if (!event?.kind) return null
      const key = SESSION_EVENT_KEYS[event.kind]
      const parts = [key ? t(key) : String(event.kind)]
      if (event.message) parts.push(String(event.message))
      if (event.at) parts.push(absoluteTime(event.at))
      // A recovered re-login is good news; a rejected refresh is a warning; a
      // failed one is why the sign-in form is about to appear.
      const tone = event.kind === 'relogin' ? 'ok' : event.kind === 'login_failed' ? 'err' : 'warn'
      return { text: t('syncTipSessionEvent').replace('{event}', parts.join(' · ')), tone }
    }

    function SyncChip({ report, t, syncState }) {
      const session = report?.session ?? null
      const state = syncState ?? { status: 'idle', count: null, at: null, error: null }
      // The count is a transient: once its ten seconds pass the tail goes
      // back to the age even if nothing else re-renders. One tick per
      // second while a count is on screen is enough to catch the expiry,
      // and the timer stops the moment it is retired.
      const [displayCount, setDisplayCount] = useState(null)
      const [retired, setRetired] = useState(false)
      useEffect(() => {
        if (state.count == null) {
          setDisplayCount(null)
          setRetired(false)
          return undefined
        }
        setDisplayCount(state.count)
        setRetired(false)
        const left = 10000 - (Date.now() - (state.at ?? Date.now()))
        if (left <= 0) {
          setDisplayCount(null)
          setRetired(true)
          return undefined
        }
        const timer = setTimeout(() => {
          setDisplayCount(null)
          setRetired(true)
        }, left + 50)
        return () => clearTimeout(timer)
      }, [state.count, state.at])
      // The dot paints with LITERAL colours, not the themed tokens: on iOS
      // PWA the host's success token resolves invisibly while warn/idle are
      // fine, which made a connected chip look dot-less. A 7px LED pinned to
      // the same literals the tokens fall back to reads identically on light
      // and dark and cannot break with the host theme; the chip border keeps
      // the themed token and degrades gracefully.
      const DOT_COLORS = { ok: '#2f9e44', warn: '#b8830f', err: '#c0392b', idle: '#8b949e' }
      const live = report?.liveSync ?? {}
      const mode = live.mode ?? 'off'
      const busy = state.status === 'syncing'
      const failed = state.status === 'failed'
      const baseTone = busy ? 'idle' : failed ? 'err' : mode === 'websocket' ? (live.connected ? 'ok' : 'warn') : mode === 'polling' ? 'warn' : 'idle'
      const sessionEvent = sessionEventOf(report, t)
      // The chip must not keep glowing green while the host is reporting that
      // its last background re-login failed.
      const tone = busy || !sessionEvent || sessionEvent.tone === 'ok' ? baseTone : sessionEvent.tone === 'err' ? 'err' : baseTone === 'ok' ? 'warn' : baseTone
      const dotColor = DOT_COLORS[tone] ?? TOKEN[tone]
      // `report` is null while the first status probe is still in flight. That
      // is not "sync off": saying so made every cold open claim the feature
      // was disabled for the few hundred ms before the probe landed.
      const label = !report ? t('syncLoading') : mode === 'websocket' ? t('syncWebsocket') : mode === 'polling' ? t('syncPolling') : t('syncOff')
      // The slot after the pill: the age of the last sync, or — for ten
      // seconds after a manual sync — the count it brought in. `phase`
      // drives the handover animation: the outgoing text drops up and the
      // incoming rises from below, one beat each, so the swap reads as a
      // single flip rather than two fading labels. The timer retires the
      // count whether or not anything re-renders: a chip left alone still
      // settles back to the age.
      const fresh = displayCount != null
      const age = live.lastSyncAt ? relativeTime(live.lastSyncAt, t) : null
      const tail = fresh
        ? { key: 'count', phase: 'in', text: t('syncedItems').replace('{n}', String(displayCount)) }
        : age
          ? { key: 'age', phase: retired ? 'in' : null, text: age }
          : null
      const detail = [
        t('syncTipClick'),
        t('syncTipMode').replace('{mode}', label),
        t('syncTipConnected').replace('{state}', live.connected ? t('syncTipYes') : t('syncTipNo')),
        live.pollIntervalMs ? t('syncTipInterval').replace('{seconds}', String(Math.round(live.pollIntervalMs / 1000))) : null,
        live.lastSyncAt ? t('syncTipLastSync').replace('{time}', absoluteTime(live.lastSyncAt)) : null,
        live.lastSignalAt ? t('syncTipLastSignal').replace('{time}', absoluteTime(live.lastSignalAt)) : null,
        sessionEvent ? sessionEvent.text : null,
        session?.enabled && session.stored ? t('syncTipSession').replace('{days}', String(session.maxAgeDays)) : null,
        live.lastError ? t('syncTipError').replace('{error}', live.lastError) : null,
        failed ? t('syncTipError').replace('{error}', state.error) : null,
      ]
        .filter(Boolean)
        .join('\n')
      return h(
        'span',
        { style: { display: 'inline-flex', alignItems: 'center', gap: 6, minWidth: 0 } },
        h(
          'span',
          {
            'data-vw-sync-status': '',
            style: busy ? { ...S.chip, borderColor: TOKEN[tone], background: 'transparent', cursor: 'progress', opacity: 0.8 } : { ...S.chip, borderColor: TOKEN[tone], background: 'transparent', cursor: 'default' },
            title: detail,
            'aria-live': 'polite',
            'aria-label': detail.replace(/\n/g, '，'),
          },
        // The dot carries the tone twice: as its own fill and as its colour,
        // because the breathing layers are pseudo-elements and a pseudo can
        // only inherit currentColor. The layer is drawn only for the two
        // "this is live" tones — a still grey dot for 已关闭, a still red one
        // for a failure — so the motion itself means "connected".
          // The circle is a real SVG child, not just the span's background:
          // iOS WebKit (PWA standalone) was observed dropping the empty span's
          // background/shadow entirely while the same paint works on desktop.
          // An SVG disc has geometry and a fill attribute — every failure mode
          // of the CSS paths ends VISIBLE (an unresolvable fill falls back to
          // black, never to nothing).
          h('span', { 'data-vw-sync-dot': tone, style: { ...S.dot, background: dotColor, color: dotColor } },
            h('svg', { width: 7, height: 7, viewBox: '0 0 7 7', 'aria-hidden': 'true', style: { display: 'block' } },
              h('circle', { cx: 3.5, cy: 3.5, r: 3.5, fill: dotColor }),
            ),
          ),
          busy ? t('syncNow') : label,
        ),
      // The age (or, for ten seconds after a manual sync, the item count)
      // lives OUTSIDE the pill: the badge stays four characters wide, and
      // the changing text gets its own slot so the pill never re-measures.
      tail === null ? null : h('span',
        {
          key: tail.text,
          'data-vw-tail': tail.phase || 'idle',
          'aria-live': 'polite',
          style: { color: TOKEN.text2, fontSize: 12, whiteSpace: 'nowrap' },
        },
        tail.text,
      ),
    )
    }

    /**
     * Blend two colour tokens by ratio: 0 returns from, 1 returns to.
     *
     * Both sides are var() chains resolved per theme, so no JS colour maths can
     * touch them — but color-mix() takes the chains verbatim and lets the
     * browser resolve them. A browser without color-mix() snaps to the nearer
     * endpoint rather than dropping the stroke, which would blank the arc.
     */
    function rampTone(from, to, ratio) {
      const t = Math.max(0, Math.min(1, Number(ratio) || 0))
      if (t <= 0) return from
      if (t >= 1) return to
      const mixable = typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports('color', 'color-mix(in srgb, red 50%, blue)')
      if (!mixable) return t < 0.5 ? from : to
      return 'color-mix(in srgb, ' + to + ' ' + Math.round(t * 100) + '%, ' + from + ')'
    }

    /**
     * The countdown ring beside a live code.
     *
     * The remaining seconds sit inside an arc that shortens as the code ages,
     * and its tone ramps green → orange → red as the window closes. The arc
     * is SVG driven by `stroke-dashoffset`; the stylesheet animates that offset
     * over the second between two answers, so the ring sweeps instead of
     * ticking — and a reader who asks for reduced motion gets the steps without
     * the sweep.
     *
     * `role="img"` with a label: the ring is the only place the remaining
     * seconds are written down, and a screen reader should be told the number
     * rather than have to make sense of an arc.
     */
    function TotpRing({ seconds, period, label }) {
      // 30px box / r12 / 3.5px stroke: the smallest size that still reads at
      // 1× next to the 14px code, so the seconds never blur into the arc.
      const RING_SIZE = 30
      const RING_R = 12
      const RING_STROKE = 3.5
      const CENTRE = RING_SIZE / 2
      const CIRCUMFERENCE = 2 * Math.PI * RING_R
      const span = Number(period) > 0 ? Number(period) : 30
      const left = Math.max(0, Math.min(1, Number(seconds) / span))
      // The tone is a ramp, not three flat steps: the arc leaves green, cools
      // through orange, and lands on red as the window closes — the colour is
      // itself a reading of the time left, so it must move every second.
      const tone = left >= 0.5 ? TOKEN.ok : left >= 0.2 ? rampTone(TOKEN.ok, TOKEN.warn, (0.5 - left) / 0.3) : rampTone(TOKEN.warn, TOKEN.err, (0.2 - left) / 0.2)
      return h(
        'span',
        { style: { ...S.totpRing, width: RING_SIZE, height: RING_SIZE }, role: 'img', 'aria-label': label, title: label },
        h(
          'svg',
          {
            width: RING_SIZE,
            height: RING_SIZE,
            viewBox: '0 0 ' + RING_SIZE + ' ' + RING_SIZE,
            'aria-hidden': 'true',
            focusable: 'false',
            style: { position: 'absolute', top: 0, left: 0, transform: 'rotate(-90deg)' },
          },
          h('circle', { cx: CENTRE, cy: CENTRE, r: RING_R, fill: 'none', stroke: TOKEN.bg2, strokeWidth: RING_STROKE }),
          h('circle', {
            'data-vw-totp-ring': '',
            cx: CENTRE,
            cy: CENTRE,
            r: RING_R,
            fill: 'none',
            stroke: tone,
            strokeWidth: RING_STROKE,
            strokeLinecap: 'round',
            strokeDasharray: CIRCUMFERENCE.toFixed(2),
            strokeDashoffset: (CIRCUMFERENCE * (1 - left)).toFixed(2),
          }),
        ),
        h('span', { style: { ...S.totpRingText, color: tone } }, String(seconds)),
      )
    }

    /**
     * A code as it is read aloud: three digits, a space, three digits.
     *
     * The gap is the whole point — a bare six-digit string is a wall of
     * identical-width glyphs, while "686 029" is two groups the eye can carry
     * across to the keypad. Only the display is grouped: the value copied and
     * sent to the host stays the bare six digits.
     */
    const groupCode = (code) => {
      const text = String(code ?? '')
      if (!/^[0-9]{6,}$/.test(text)) return text
      return `${text.slice(0, 3)} ${text.slice(3)}`
    }

    /**
     * One timer for every live code on screen.
     *
     * Each row used to own a `setInterval(1000)`: fifty rows meant fifty timers
     * on fifty different phases, each firing its own `setState` and its own
     * read. The interval itself is cheap — what was not is that nothing
     * serialised them, so a full list paid fifty separate render passes every
     * second for one tick of the clock. A single shared beat puts them back in
     * one phase: the fifty results land in the same task, React batches them
     * into one render, and the ring drains in one visible step across the list
     * instead of fifty slightly different ones.
     *
     * The timer exists only while something is listening, so a panel without a
     * 验证码 row (or one where every such row is gated) runs no timer at all.
     */
    const totpClock = (() => {
      const listeners = new Set()
      let timer = null
      const beat = () => {
        // Copied: a listener may unsubscribe while the beat is running, and
        // one dead row must not stop the clock for the rest.
        for (const listener of Array.from(listeners)) {
          try {
            listener()
          } catch {
            /* a failed tick is the row's business, not the clock's */
          }
        }
      }
      return {
        add(listener) {
          listeners.add(listener)
          if (timer === null) timer = setInterval(beat, 1000)
          return () => {
            listeners.delete(listener)
            if (listeners.size === 0 && timer !== null) {
              clearInterval(timer)
              timer = null
            }
          }
        },
      }
    })()

    /**
     * One TOTP answer serves its whole window: the code cannot change inside
     * it, and the countdown is arithmetic on the fetched answer. Rows used to
     * re-ask the host every second — fifty rows was fifty RPCs a second — for
     * values that were already on screen. The cache is shared by every row and
     * the detail pane, an answer without a code (a re-prompt refusal) is never
     * cached, and a window is refetched a second before it rolls.
     */
    // Keyed by the panel's `invoke`: each mounted panel owns its own answers, so
    // a remount with a different host (or a test harness with fresh fixtures)
    // starts from an empty cache instead of another panel's window.
    const totpCaches = new WeakMap()
    const totpOf = (invoke, id) => {
      let totpWindowCache = totpCaches.get(invoke)
      if (!totpWindowCache) {
        totpWindowCache = new Map()
        totpCaches.set(invoke, totpWindowCache)
      }
      const hit = totpWindowCache.get(id)
      const now = Date.now()
      if (hit && now < hit.expiresAt - 1000) return Promise.resolve(hit.derive(now))
      if (hit && hit.inFlight) return hit.inFlight
      const inFlight = invoke('totp', { id })
        .then((value) => {
          const entry = totpWindowCache.get(id)
          if (entry) entry.inFlight = null
          const totp = value?.totp
          if (!totp || totp.code === undefined) {
            totpWindowCache.delete(id)
            return value
          }
          const period = Number(totp.period) > 0 ? Number(totp.period) : 30
          const seconds = Number.isFinite(totp.secondsRemaining) ? Math.max(1, Math.round(totp.secondsRemaining)) : period
          const expiresAt = Date.now() + seconds * 1000
          const fresh = {
            expiresAt,
            inFlight: null,
            derive: (at) => ({ ...value, totp: { ...totp, secondsRemaining: Math.max(0, Math.round((expiresAt - at) / 1000)) } }),
          }
          if (totpWindowCache.size > 200) {
            for (const [key, stale] of totpWindowCache) {
              if (stale !== fresh && stale.expiresAt < now) totpWindowCache.delete(key)
            }
          }
          totpWindowCache.set(id, fresh)
          return fresh.derive(Date.now())
        })
        .catch((error) => {
          const entry = totpWindowCache.get(id)
          if (entry) entry.inFlight = null
          throw error
        })
      if (hit) hit.inFlight = inFlight
      else totpWindowCache.set(id, { expiresAt: 0, inFlight, derive: () => null })
      return inFlight
    }

    const VaultRow = react.memo(function VaultRow({ item, selected, sectionKind, includeTrashed, iconTick, onSelect, t, invoke }) {
    return h(
                  'div',
                  {
                    key: item.id,
                    role: 'option',
                    // Every row is a div now, and every row is focusable: the
                    // hover island holds real buttons, and a button cannot nest
                    // a button. Enter and Space are what a div has to re-learn
                    // once the UA stops doing it (see onKeyDown below).
                    tabIndex: 0,
                    'aria-selected': selected ? 'true' : 'false',
                    'data-row': '',
                    'data-vw-totp-row': sectionKind === SECTION_TOTP ? '' : undefined,
                    'data-trashed': item.trashed ? 'true' : undefined,
                    style: S.listRow,
                    onClick: () => onSelect(item.id),
                    onKeyDown: (event) => {
                      if (event.key !== 'Enter' && event.key !== ' ') return
                      // A key pressed inside one of the island's own buttons is
                      // that button's, not the row's.
                      if (event.target !== event.currentTarget) return
                      event.preventDefault()
                      onSelect(item.id)
                    },
                  },
                  // A monogram tile instead of a bare letter: it reads as an icon
                  // slot, so rows line up whether or not an entry has a favicon.
                  // The favicon takes the slot when the server has one (see
                  // `iconFor`); the letter stays underneath while it loads.
                  h('span', { style: S.avatar, 'aria-hidden': 'true' }, iconFor(item) ?? monogram(item)),
                  h(
                    'span',
                    { style: { flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 3 } },
                    // A trashed row is struck through: it is in the list because
                    // the reader asked for the trash, and it must not read like a
                    // live credential at a glance.
                    h(
                      'span',
                      { style: item.trashed ? { ...S.listName, textDecoration: 'line-through', color: TOKEN.text2 } : S.listName },
                      item.name || t('untitled'),
                    ),
                    // The subtitle is a dotted line, not a badge rack: user name,
                    // then where it points, then when it last moved. Each part is
                    // optional and the separators follow, so a card with no
                    // username does not open with a dangling dot.
                    h(
                      'span',
                      {
                        style: S.listMeta,
                        title: item.revisionDate ? t('listMetaTimeTip').replace('{time}', absoluteTime(item.revisionDate)) : undefined,
                      },
                      [item.username, hostOf(item.uris?.[0]), item.revisionDate ? relativeTime(item.revisionDate, t) : null]
                        .filter(Boolean)
                        .join(' · '),
                    ),
                  ),
                  // The 验证码 place exists to read codes, so its rows trade the
                  // badges and the chevron for the code itself: ring, grouped
                  // digits, and a copy control.
                  sectionKind === SECTION_TOTP
                    ? h(TotpRowTail, { item, invoke, t })
                    : [
                        // The row's marks travel as one group: a trashed entry
                        // that also carries a code used to put its two badges at
                        // whatever width each happened to need, so the column of
                        // marks never lined up between rows. A fixed 6px gap and
                        // one shared box keep them in a column, and the chevron
                        // stays out of it — it is a control, not a mark.
                        h(
                          BadgeRow,
                          { key: 'marks', 'data-vw-marks': '' },
                          item.trashed ? h(Badge, { tone: 'warn', title: t('trashTip') }, t('trashBadge')) : null,
                          item.archived ? h(Badge, { tone: 'muted', title: t('archivedTip') }, t('archived')) : null,
                          item.hasTotp ? h(Badge, { tone: 'info', title: t('hasTotp') }, 'TOTP') : null,
                          item.hasFido2 ? h(Badge, { tone: 'ok', title: t('hasFido2Tip') }, t('listPasskeyBadge')) : null,
                          item.customFields?.length
                            ? h(
                                Badge,
                                { tone: 'neutral', title: t('listCustomFieldsTip').replace('{n}', String(item.customFields.length)) },
                                t('listCustomFieldsBadge'),
                              )
                            : null,
                        ),
                        // The star is 14px of decoration, so it gets the rail's
                        // own glyph rather than a ★ character: the character's
                        // optical size and baseline follow the host font, which
                        // is exactly the mismatch the sidebar stopped having.
                        item.favorite
                          ? h('span', { key: 'fav', style: { display: 'inline-flex', color: TOKEN.warnText, flex: 'none' }, title: t('favorite'), 'aria-label': t('favorite'), role: 'img' }, navGlyph('favorites', 14))
                          : null,
                        // The hover island: copy the account, copy the password,
                        // without opening the card first. Reading a name is the
                        // common case, and opening a card to do it is ceremony.
                        // The password is not in the list projection at all - the
                        // row asks for it on click (see the `load` prop), which is
                        // also what keeps a reprompt-gated entry gated: the read
                        // comes back refused and the button simply never confirms.
                        h(
                          'span',
                          { key: 'island', 'data-vw-row-actions': '', style: S.rowActions },
                          item.username
                            ? h(CopyButton, {
                                key: 'user',
                                value: item.username,
                                t,
                                icon: true,
                                glyph: 'identity',
                                box: S.rowActionBtn,
                                label: t('copyUsername'),
                              })
                            : null,
                          h(CopyButton, {
                            key: 'pass',
                            t,
                            icon: true,
                            glyph: 'login',
                            box: S.rowActionBtn,
                            label: t('copyPassword'),
                            load: async () => {
                              const view = await invoke('reveal', {
                                id: item.id,
                                field: 'password',
                                includeTrashed: includeTrashed,
                              })
                              return view?.password ?? undefined
                            },
                          }),
                        ),
                        h('span', { key: 'chevron', 'data-vw-row-chevron': '', style: { display: 'inline-flex', flex: 'none', color: TOKEN.text2 }, 'aria-hidden': 'true' }, navGlyph('chevron', 14)),
                      ],
    )
    })

    /**
     * The trailing half of a 验证码 row: ring, code, and a copy control.
     *
     * Its own component because the code is a per-second value with its own
     * state, and a list of rows cannot hold one per row in the panel's own
     * hooks — the row is a component the moment it has state (the same reason
     * TotpValue exists).
     *
     * A re-prompt entry is shown as a label, never as a code, and is not
     * polled: this list used to be the one read surface that skipped the
     * master-password gate, so a 30 s code for an entry the operator had
     * flagged «ask me again» sat on screen for anyone who walked past. The
     * host now answers such a row with `repromptRequired`, and the slow
     * interval below exists so the row notices the moment the reader unlocks
     * that entry elsewhere — without asking every second on a row that cannot
     * answer.
     */
    function TotpRowTail({ item, invoke, t }) {
      const [state, setState] = useState({ status: 'loading' })
      const [copied, setCopied] = useState(false)
      const gated = Boolean(state.status === 'ready' && state.value?.repromptRequired)
      useEffect(() => {
        if (gated) return undefined
        let alive = true
        const tick = () =>
          totpOf(invoke, item.id)
            .then((value) => alive && setState({ status: 'ready', value }))
            .catch(() => alive && setState({ status: 'error' }))
        tick()
        const stop = totpClock.add(tick)
        return () => {
          alive = false
          stop()
        }
      }, [item.id, invoke, gated])
      // A gated row still asks, just rarely: the grant the reader proves on
      // another pane is the only thing that can turn this row back on.
      useEffect(() => {
        if (!gated) return undefined
        let alive = true
        const timer = setInterval(() => {
          invoke('totp', { id: item.id })
            .then((value) => alive && setState({ status: 'ready', value }))
            .catch(() => {})
        }, 30000)
        return () => {
          alive = false
          clearInterval(timer)
        }
      }, [item.id, invoke, gated])
      useEffect(() => {
        if (!copied) return undefined
        const timer = setTimeout(() => setCopied(false), 1500)
        return () => clearTimeout(timer)
      }, [copied])
      if (gated) {
        return h('span', { style: S.listMeta, title: t('totpGatedTip') }, t('totpGated'))
      }
      const totp = state.status === 'ready' ? state.value?.totp : null
      if (!totp || totp.code === undefined) return h('span', { style: S.listMeta }, '—')
      return [
        h(TotpRing, {
          key: 'ring',
          seconds: totp.secondsRemaining,
          period: totp.period,
          label: t('totpRingTip').replace('{seconds}', String(totp.secondsRemaining)),
        }),
        h('span', { key: 'code', 'data-vw-totp-code': '', style: { ...S.mono, fontSize: 14, letterSpacing: 0.5, flex: 'none' } }, groupCode(totp.code)),
        h(
          'button',
          {
            key: 'copy',
            type: 'button',
            'data-vw-totp-copy': '',
            style: copied ? { ...S.inlineIconButton, color: TOKEN.ok, borderColor: TOKEN.ok } : S.inlineIconButton,
            title: copied ? t('copied') : t('totpCopyTip'),
            'aria-label': copied ? t('copied') : t('totpCopyTip'),
            // The row underneath selects the entry; copying a code is not
            // selecting it, so the click stops here.
            onClick: async (event) => {
              event.stopPropagation()
              try {
                // A code has a 30 s life, but the clipboard copy of it does
                // not: same expiry rule as a password.
                await copyWithExpiry(totp.code, () => setCopied(true))
              } catch {
                /* clipboard unavailable (insecure context): nothing to confirm */
              }
            },
          },
          navGlyph(copied ? 'check' : 'copy', 14),
        ),
      ]
    }

    /**
     * Live TOTP code with a countdown ring (one RPC call per second).
     *
     * A re-prompt entry answers with `repromptRequired` instead of a code, and
     * the row then says so: the gate is opened on the entry's own pane, not
     * from inside a read-only countdown somebody may be watching.
     */
    function TotpValue({ id, invoke, t }) {
      const [state, setState] = useState({ status: 'loading' })
      const gated = Boolean(state.status === 'ready' && state.value?.repromptRequired)
      useEffect(() => {
        if (gated) return undefined
        let alive = true
        const tick = () =>
          totpOf(invoke, id)
            .then((value) => alive && setState({ status: 'ready', value }))
            .catch(() => alive && setState({ status: 'error' }))
        tick()
        const stop = totpClock.add(tick)
        return () => {
          alive = false
          stop()
        }
      }, [id, invoke, gated])
      if (gated) return h('span', { style: S.listMeta, title: t('totpGatedTip') }, t('totpGated'))
      if (state.status !== 'ready' || !state.value?.totp) return h('span', { style: S.listMeta }, '—')
      const { code, secondsRemaining, period } = state.value.totp
      if (code === undefined) return h('span', { style: S.listMeta }, '—')
      return h(
        'span',
        { style: { display: 'inline-flex', alignItems: 'center', gap: 8 } },
        h('span', { style: { ...S.mono, fontSize: 14, letterSpacing: 1 } }, code),
        h(TotpRing, { seconds: secondsRemaining, period, label: t('totpRingTip').replace('{seconds}', String(secondsRemaining)) }),
      )
    }

    // ── setup form (connection + two-factor) ──────────────────────────────────

    /**
     * Guided setup: server URL, login email and master password, written
     * through `vw/configure`. The master password is never read back — an
     * empty field keeps the stored one.
     */
    /** Page heading used by every settings-shaped surface (setup, sign-in, 2FA). */
    function SettingsHead({ title, hint, notice, leftAction, rightAction }) {
      return h(
        'div',
        { 'data-vw-settings-head': '', style: S.settingsHead },
        h(
          'div',
          { 'data-vw-settings-head-row': '', style: S.settingsHeadRow },
          h(
            'div',
            { style: S.settingsHeadLeft },
            leftAction ?? null,
            h('span', { style: S.settingsTitle }, title),
          ),
          rightAction ? h('div', { style: { display: 'flex', alignItems: 'center', flex: 'none' } }, rightAction) : null,
        ),
        hint ? h('div', { style: S.settingsHint }, hint) : null,
        notice ? h('div', { style: { ...S.settingsHint, color: TOKEN.warnText } }, notice) : null,
      )
    }

    /**
     * One settings row in the host's own geometry: label and description on
     * the left, control on the right, a hairline above every row but the
     * first. Stacking every label over a full-width input is what made the old
     * form read as a table; this is the shape the host uses for its own rows.
     */
    function SettingRow({ label, hint, control, badge, controlStyle, first }) {
      return h(
        'div',
        {
          'data-vw-setting-row': '',
          style: { ...S.settingRow, ...(first ? { borderTop: 'none', paddingTop: 0 } : null) },
        },
        h(
          'div',
          { 'data-vw-setting-text': '', style: S.settingText },
          h('div', { style: S.settingLabel }, h('span', null, label), badge ?? null),
          hint ? h('div', { style: S.settingDesc }, hint) : null,
        ),
        h('div', { 'data-vw-setting-control': '', style: { ...S.settingControl, ...controlStyle } }, control),
      )
    }

    function SetupForm({ t, invoke, configForms, initial, notice, onDone, onCancel, onAccessModeChange, onMaskEnabledChange }) {
      // Two sign-in methods share one form. Bitwarden's master password is
      // always required (the vault is encrypted with a key derived from it),
      // but an API key can replace the interactive login — and, because the
      // server's api-key grant never runs the two-factor step, it also removes
      // the code prompt entirely.
      const [mode, setMode] = useState(initial?.hasApiKey ? 'apikey' : 'password')
      const [form, setForm] = useState({
        serverUrl: initial?.serverUrl ?? '',
        email: initial?.email ?? '',
        masterPassword: '',
        apiKeyClientId: initial?.apiKeyClientId ?? '',
        apiKeyClientSecret: '',
      })
      const [state, setState] = useState({ status: 'idle' })
      const [accessMode, setAccessMode] = useState(
        initial?.accessMode === 'ask' || initial?.accessMode === 'auto' ? initial.accessMode : 'readonly',
      )
      const [permissionConfirm, setPermissionConfirm] = useState(false)
      const [permissionState, setPermissionState] = useState({ status: 'idle' })
      // Plugin masking is the other security control on this page. Its OFF
      // path is a two-step action: the switch asks for confirmation because
      // turning it off puts plaintext credentials into the transcript and
      // the session log. ON is safe and immediate.
      const [maskEnabled, setMaskEnabledState] = useState(initial?.maskEnabled !== false && initial?.maskMode !== false)
      const [maskConfirm, setMaskConfirm] = useState(false)
      const [maskState, setMaskState] = useState({ status: 'idle' })
      // The two security cards seed from `initial`, which is undefined while
      // the first boot is still in flight: a reader who opens the settings
      // page during that window would keep seeing the defaults (只读 / 已
      // 开启) after boot answers with the real tier. Re-seed when the config
      // lands; both values are also the ones this form writes, so a re-seed
      // with an unchanged config is a no-op.
      useEffect(() => {
        if (!initial) return
        setAccessMode(initial.accessMode === 'ask' || initial.accessMode === 'auto' ? initial.accessMode : 'readonly')
        setMaskEnabledState(initial.maskEnabled !== false && initial.maskMode !== false)
      }, [initial])
      /**
       * Persist the switch through the host config form when it is available.
       *
       * That form already owns the plugin's `Config` namespace, and on a host
       * that predates `vw/setMaskEnabled` it is the only write path that
       * exists. New hosts expose `maskEnabled`; old ones expose the legacy
       * `maskMode`, so try the schema's field first and fall back to the alias.
       * The RPC remains the last resort, so a panel without the settings
       * service still talks to the gateway where one is listening.
       */
      const saveMaskSetting = async (enabled) => {
        try {
          const form = configForms && typeof configForms.get === 'function' ? configForms.get('dsh-vaultwarden') : null
          if (form && typeof form.set === 'function') {
            let preferred = 'maskMode'
            try {
              const snapshot = typeof form.getSnapshot === 'function' ? form.getSnapshot() : null
              if (snapshot?.value && Object.prototype.hasOwnProperty.call(snapshot.value, 'maskEnabled')) preferred = 'maskEnabled'
            } catch {
              // No snapshot: keep the legacy spelling first.
            }
            const candidates = preferred === 'maskEnabled' ? ['maskEnabled', 'maskMode'] : ['maskMode', 'maskEnabled']
            for (const field of candidates) {
              if (await form.set(field, enabled)) return
            }
          }
        } catch {
          // A missing or refusing config form falls through to the RPC.
        }
        // `confirm` is only meaningful for the OFF path; the gateway ignores it
        // for ON. Send it as a plain boolean so the wire stays simple.
        await invoke('setMaskEnabled', { enabled, confirm: enabled === false })
      }
      const changeMaskEnabled = async (enabled) => {
        setMaskState({ status: 'saving' })
        try {
          await saveMaskSetting(enabled)
          setMaskEnabledState(enabled)
          onMaskEnabledChange?.(enabled)
          setMaskConfirm(false)
          setMaskState({ status: 'saved' })
        } catch (failure) {
          setMaskState({ status: 'failed', error: failure?.message ?? String(failure) })
        }
      }
      const changeAccessMode = async (mode) => {
        setPermissionState({ status: 'saving' })
        try {
          await invoke('setAccessMode', { mode, confirm: true })
          setAccessMode(mode)
          onAccessModeChange?.(mode)
          setPermissionConfirm(false)
          setPermissionState({ status: 'saved' })
        } catch (failure) {
          setPermissionState({ status: 'failed', error: failure?.message ?? String(failure) })
        }
      }

      const save = async () => {
        setState({ status: 'saving' })
        try {
          const saved = await invoke('configure', {
            serverUrl: form.serverUrl.trim(),
            email: form.email.trim(),
            ...(form.masterPassword ? { masterPassword: form.masterPassword } : {}),
            // Only write API key fields in API-key mode, so switching back to
            // the password method clears them instead of leaving a bypass
            // credential behind.
            apiKeyClientId: mode === 'apikey' ? form.apiKeyClientId.trim() : '',
            ...(mode === 'apikey' && form.apiKeyClientSecret ? { apiKeyClientSecret: form.apiKeyClientSecret } : {}),
          })
          setState({ status: 'saved' })
          onDone?.(saved)
        } catch (failure) {
          setState({ status: 'failed', error: failure?.message ?? String(failure), code: failure?.code })
        }
      }

      const field = (key, label, placeholder, type = 'text', hint, first) =>
        h(SettingRow, {
          key,
          label,
          hint,
          first,
          control: h('input', {
            style: S.settingInput,
            type,
            value: form[key],
            placeholder,
            autoComplete: type === 'password' ? 'new-password' : 'off',
            onChange: (event) => setForm((previous) => ({ ...previous, [key]: event.target.value })),
          }),
        })

      const busy = state.status === 'saving'
      const needsApiKey = mode === 'apikey'
      const ready =
        form.serverUrl.trim() !== '' &&
        form.email.trim() !== '' &&
        // The master password is always needed to decrypt the vault, but an
        // already-stored one need not be retyped.
        (form.masterPassword !== '' || initial?.hasMasterPassword === true) &&
        (!needsApiKey || (form.apiKeyClientId.trim() !== '' && (form.apiKeyClientSecret !== '' || initial?.hasApiKey)))

      const permissionLabel = t(accessMode === 'auto' ? 'permissionAuto' : accessMode === 'ask' ? 'permissionAsk' : 'permissionReadonly')
      const permissionHint = t(accessMode === 'auto' ? 'permissionDesc' : accessMode === 'ask' ? 'permissionDescAsk' : 'permissionDescReadonly')
      // The host's own permission preset is the outer gate. Say which one the
      // current tier needs, in the card itself: the same sentence was only a
      // button tooltip before, which touch readers never see.
      const permissionHostHint = accessMode === 'auto' ? t('permissionHostHintAuto') : accessMode === 'ask' ? t('permissionHostHintAsk') : null
      // The three tiers are a risk ladder, so they take the ladder's own
      // colours: green for the tier that cannot write at all, amber for the
      // one that asks first, red for the one that writes unattended. The wash
      // is the tone's own tertiary tint diluted into the card surface — a
      // whole card in full tertiary reads as an alert box, and the card is a
      // status line, not a warning.
      const permissionTone = accessMode === 'auto' ? 'danger' : accessMode === 'ask' ? 'warn' : 'ok'
      const permissionAccent = accessMode === 'auto' ? TOKEN.err : accessMode === 'ask' ? TOKEN.warn : TOKEN.ok
      const permissionWash = accessMode === 'auto' ? TOKEN.errBg : accessMode === 'ask' ? TOKEN.warnBg : TOKEN.okBg
      const maskTone = maskEnabled ? 'ok' : 'danger'
      const maskAccent = maskEnabled ? TOKEN.ok : TOKEN.err
      const maskWash = maskEnabled ? TOKEN.okBg : TOKEN.errBg

      return h(
        'div',
        { 'data-vw-setup-page': '', style: { ...S.settingsPage, ...S.scrollItem } },
        h(SettingsHead, {
          title: t('setupTitle'),
          hint: t('setupHint'),
          notice,
          rightAction: h(
            'div',
            { style: { display: 'flex', alignItems: 'center', gap: 6 } },
            typeof onCancel === 'function'
              ? h(
                  'button',
                  {
                    type: 'button',
                    'data-vw-settings-back': '',
                    title: t('setupCancel'),
                    'aria-label': t('setupCancel'),
                    style: { ...S.headerChip, ...S.headerChipSecondary },
                    disabled: busy,
                    onClick: () => onCancel(),
                  },
                  h('span', null, t('setupCancel')),
                )
              : null,
            h(
              'button',
              {
                type: 'button',
                'data-vw-settings-save': '',
                'data-variant': 'primary',
                title: busy ? t('setupSaving') : t('setupSave'),
                'aria-label': busy ? t('setupSaving') : t('setupSave'),
                style: busy
                  ? { ...S.headerChip, ...S.headerChipPrimary, opacity: 0.7 }
                  : { ...S.headerChip, ...S.headerChipPrimary },
                disabled: busy || !ready,
                onClick: save,
              },
              h('span', null, busy ? t('setupSaving') : t('setupSaveShort')),
            ),
          ),
        }),
        state.status === 'failed' ? h('div', { style: { ...S.error, padding: '4px 0' }, role: 'alert' }, t('setupFailed') + '：' + state.error) : null,
        state.status === 'saved' ? h('div', { style: { ...S.ok, padding: '4px 0' } }, t('setupSaved')) : null,
        h(
          'div',
          {
            'data-vw-permission': '',
            'data-vw-permission-tone': permissionTone,
            style: {
              ...S.permissionCard,
              background: blend(permissionWash, TOKEN.bg2, 55, TOKEN.bg2),
              borderColor: blend(permissionAccent, TOKEN.borderSubtle, 22, TOKEN.borderSubtle),
              // The rail rides the card's own corner radius, which a real
              // border would square off.
              boxShadow: 'inset 3px 0 0 ' + permissionAccent,
            },
          },
          h(
            'div',
            { 'data-vw-permission-text': '', style: S.permissionCardText },
            h(
              'div',
              { style: S.settingLabel },
              h('span', null, t('permissionTitle')),
              h(Badge, { tone: permissionTone }, permissionLabel),
            ),
            h('div', { style: S.settingDesc }, permissionHint),
          ),
          h(
            'div',
            { 'data-vw-permission-control': '', style: S.permissionCardControl },
            accessMode === 'auto'
              ? h(
                  'button',
                  { type: 'button', 'data-vw-permission-revoke': '', title: t('permissionHostHintAsk'), style: S.button, disabled: permissionState.status === 'saving', onClick: () => changeAccessMode('ask') },
                  t('permissionRevoke'),
                )
              : permissionConfirm
                ? null
                : h(
                    'button',
                    { type: 'button', 'data-vw-permission-grant': '', title: t('permissionHostHintAuto'), style: S.buttonPrimary, disabled: permissionState.status === 'saving', onClick: () => setPermissionConfirm(true) },
                    t('permissionGrant'),
                  ),
          ),
          permissionHostHint
            ? h(
                'div',
                { 'data-vw-permission-host-hint': '', style: S.permissionHostHint },
                h(
                  'span',
                  { 'aria-hidden': 'true', style: { ...S.permissionHostHintMark, color: permissionAccent } },
                  h(
                    'svg',
                    { width: 13, height: 13, viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', strokeWidth: 1, strokeLinecap: 'round' },
                    h('circle', { cx: 8, cy: 8, r: 6.4 }),
                    h('path', { d: 'M8 7.2V11.1' }),
                    h('circle', { cx: 8, cy: 4.8, r: 0.85, fill: 'currentColor', stroke: 'none' }),
                  ),
                ),
                h('span', { style: { flex: '1 1 auto', minWidth: 0 } }, permissionHostHint),
              )
            : null,
          permissionConfirm
            ? h(
                'div',
                { style: S.permissionConfirm },
                h('div', { style: S.settingLabel }, t('permissionConfirmTitle')),
                h('div', { style: S.settingDesc }, t('permissionConfirmDesc')),
                h(
                  'div',
                  { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
                  h(
                    'button',
                    { type: 'button', 'data-vw-permission-confirm': '', style: S.buttonPrimary, disabled: permissionState.status === 'saving', onClick: () => changeAccessMode('auto') },
                    t('permissionConfirm'),
                  ),
                  h('button', { type: 'button', style: S.button, onClick: () => setPermissionConfirm(false) }, t('cancel')),
                ),
              )
            : null,
          permissionState.status === 'saved' ? h('div', { style: { ...S.ok, flexBasis: '100%' } }, t('permissionSaved')) : null,
          permissionState.status === 'failed' ? h('div', { style: { ...S.error, flexBasis: '100%' } }, t('permissionFailed') + '：' + permissionState.error) : null,
        ),
        h(
          'div',
          {
            'data-vw-masking': '',
            'data-vw-masking-tone': maskTone,
            style: {
              ...S.permissionCard,
              background: blend(maskWash, TOKEN.bg2, 55, TOKEN.bg2),
              borderColor: blend(maskAccent, TOKEN.borderSubtle, 22, TOKEN.borderSubtle),
              boxShadow: 'inset 3px 0 0 ' + maskAccent,
            },
          },
          h(
            'div',
            { 'data-vw-masking-text': '', style: S.permissionCardText },
            h(
              'div',
              { style: S.settingLabel },
              h('span', null, t('maskTitle')),
              h(Badge, { tone: maskTone }, maskEnabled ? t('maskBadgeOn') : t('maskBadgeOff')),
            ),
            h('div', { style: S.settingDesc }, maskEnabled ? t('maskDescOn') : t('maskDescOff')),
          ),
          h(
            'div',
            { 'data-vw-masking-control': '', style: S.permissionCardControl },
            h(
              'button',
              {
                type: 'button',
                'data-vw-mask-toggle': '',
                style: maskEnabled ? S.button : S.buttonPrimary,
                disabled: maskState.status === 'saving',
                onClick: () => {
                  if (maskEnabled) setMaskConfirm(true)
                  else void changeMaskEnabled(true)
                },
              },
              maskEnabled ? t('maskDisable') : t('maskEnable'),
            ),
          ),
          maskConfirm
            ? h(
                'div',
                { style: S.permissionConfirm },
                h('div', { style: S.settingLabel }, t('maskConfirmTitle')),
                h('div', { style: S.settingDesc }, t('maskConfirmDesc')),
                h(
                  'div',
                  { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
                  h(
                    'button',
                    { type: 'button', 'data-vw-mask-confirm': '', style: S.buttonPrimary, disabled: maskState.status === 'saving', onClick: () => void changeMaskEnabled(false) },
                    t('maskConfirm'),
                  ),
                  h('button', { type: 'button', style: S.button, onClick: () => setMaskConfirm(false) }, t('cancel')),
                ),
              )
            : null,
          maskState.status === 'saved' ? h('div', { style: { ...S.ok, flexBasis: '100%' } }, t('maskSaved')) : null,
          maskState.status === 'failed' ? h('div', { style: { ...S.error, flexBasis: '100%' } }, t('maskFailed') + '：' + maskState.error) : null,
        ),
        h(
          'div',
          { 'data-vw-settings-section': '', style: S.settingsSection },
          field('serverUrl', t('setupServer'), t('setupServerPlaceholder'), 'text', undefined, true),
          field('email', t('setupEmail'), 'you@example.com'),
          field('masterPassword', t('setupMaster'), t('setupMasterPlaceholder'), 'password', t('setupMasterHint')),
          h(SettingRow, {
            key: 'method',
            label: t('setupMethod'),
            hint: needsApiKey ? t('setupApiKeyHint') : t('setupMethodPasswordHint'),
            control: h(
              'select',
              { style: S.settingSelect, value: mode, onChange: (event) => setMode(event.target.value) },
              h('option', { value: 'password' }, t('setupMethodPassword')),
              h('option', { value: 'apikey' }, t('setupMethodApiKey')),
            ),
          }),
          needsApiKey ? field('apiKeyClientId', t('setupApiKeyId'), 'user.xxxxxxxx-…') : null,
          needsApiKey
            ? field(
                'apiKeyClientSecret',
                t('setupApiKeySecret'),
                initial?.hasApiKey ? t('setupApiKeyKeep') : t('setupApiKeySecretPlaceholder'),
                'password',
                t('setupApiKeySecretHint'),
              )
            : null,
        ),
      )
    }

    /**
     * Sign-in form: the panel's entry point once credentials are stored.
     *
     * Submitting verifies the password (and address/account if edited) against
     * the server; the code screen appears only after the credentials are
     * accepted, so "password wrong" and "code wrong" never look alike.
     */
    function SignInForm({ t, invoke, initial, onConnected, onTwoFactor, onSetup }) {
      // Same two methods as the setup form, so an API-key account never sees
      // the code screen: the server's api-key grant skips two-factor entirely.
      const [mode, setMode] = useState(initial?.hasApiKey ? 'apikey' : 'password')
      const [form, setForm] = useState({
        serverUrl: initial?.serverUrl ?? '',
        email: initial?.email ?? '',
        masterPassword: '',
        apiKeyClientId: initial?.apiKeyClientId ?? '',
        apiKeyClientSecret: '',
      })
      const [state, setState] = useState({ status: 'idle' })

      const submit = async () => {
        setState({ status: 'connecting' })
        try {
          // An API-key sign-in writes the key (and clears the password method's
          // leftover fields) through `connect`, which persists only on success.
          const result = await invoke('connect', {
            serverUrl: form.serverUrl.trim(),
            email: form.email.trim(),
            ...(form.masterPassword ? { masterPassword: form.masterPassword } : {}),
            ...(mode === 'apikey'
              ? {
                  apiKeyClientId: form.apiKeyClientId.trim(),
                  ...(form.apiKeyClientSecret ? { apiKeyClientSecret: form.apiKeyClientSecret } : {}),
                }
              : { apiKeyClientId: '' }),
          })
          if (result?.twoFactor) {
            setState({ status: 'idle' })
            onTwoFactor?.(result)
            return
          }
          setState({ status: 'ok' })
          onConnected?.()
        } catch (failure) {
          setState({ status: 'failed', error: failure?.message ?? String(failure) })
        }
      }

      const busy = state.status === 'connecting'
      const needsApiKey = mode === 'apikey'
      // The master password is required even in API-key mode: it decrypts the
      // vault, which the server can never do for us. An already-stored secret
      // means the field may be left empty.
      const needsPassword = initial?.hasMasterPassword !== true
      const ready =
        form.serverUrl.trim() !== '' &&
        form.email.trim() !== '' &&
        (!needsPassword || form.masterPassword !== '') &&
        (!needsApiKey || (form.apiKeyClientId.trim() !== '' && (form.apiKeyClientSecret !== '' || initial?.hasApiKey)))

      const field = (key, label, placeholder, type, first) =>
        h(SettingRow, {
          key,
          label,
          first,
          control: h('input', {
            style: S.settingInput,
            type: type ?? 'text',
            value: form[key],
            placeholder,
            autoComplete: type === 'password' ? 'current-password' : 'off',
            onChange: (event) => setForm((previous) => ({ ...previous, [key]: event.target.value })),
            onKeyDown: (event) => {
              if (event.key === 'Enter' && ready && !busy) submit()
            },
          }),
        })

      return h(
        'div',
        { 'data-vw-signin-page': '', style: { ...S.settingsPage, ...S.scrollItem } },
        h(SettingsHead, { title: t('signInTitle'), hint: t('signInHint') }),
        h(
          'div',
          { 'data-vw-settings-section': '', style: S.settingsSection },
          field('serverUrl', t('setupServer'), t('setupServerPlaceholder'), 'text', true),
          field('email', t('setupEmail'), 'you@example.com'),
          field('masterPassword', t('setupMaster'), t('setupMasterPlaceholder'), 'password'),
          h(SettingRow, {
            key: 'method',
            label: t('setupMethod'),
            hint: needsApiKey ? t('setupApiKeyHint') : t('setupMethodPasswordHint'),
            control: h(
              'select',
              { style: S.settingSelect, value: mode, onChange: (event) => setMode(event.target.value) },
              h('option', { value: 'password' }, t('setupMethodPassword')),
              h('option', { value: 'apikey' }, t('setupMethodApiKey')),
            ),
          }),
          needsApiKey ? field('apiKeyClientId', t('setupApiKeyId'), 'user.xxxxxxxx-…') : null,
          needsApiKey
            ? field(
                'apiKeyClientSecret',
                t('setupApiKeySecret'),
                initial?.hasApiKey ? t('setupApiKeyKeep') : t('setupApiKeySecretPlaceholder'),
                'password',
              )
            : null,
        ),
        h(
          'div',
          { style: S.settingsFooter },
          h(
            'button',
            { type: 'button', style: busy ? { ...S.buttonPrimary, opacity: 0.7 } : S.buttonPrimary, 'data-variant': 'primary', disabled: busy || !ready, onClick: submit },
            busy ? t('signInConnecting') : t('signInSubmit'),
          ),
          h('button', { type: 'button', style: busy ? { ...S.button, opacity: 0.7 } : S.button, disabled: busy, onClick: () => onSetup?.() }, t('openSetup')),
          state.status === 'failed' ? h('span', { style: S.error }, state.error) : null,
        ),
      )
    }

    /**
     * Two-factor step: the account answered the password grant with
     * `two_factor_required`; the code finishes that same login attempt.
     *
     * Behaviour (as specified):
     *  - This screen is reached only after the credentials were verified, so a
     *    failure here always means the code, never the password.
     *  - It stays put while the user retries: a wrong code shows an inline
     *    error and a fresh code can be submitted immediately — a submit never
     *    throws the user back to the credential form.
     *  - "返回设置" is the deliberate way back, and it drops the session.
     */
    function TwoFactorForm({ t, invoke, pending, onDone, onRestart, onRefresh }) {
      const [code, setCode] = useState('')
      const [provider, setProvider] = useState(pending?.provider ?? 0)
      const [remember, setRemember] = useState('yes')
      const [state, setState] = useState({ status: 'idle' })

      const submit = async () => {
        setState({ status: 'submitting' })
        try {
          // The server issues no continuation token: this re-runs the password
          // grant with the code, so a restart between challenge and submission
          // (or a wrong code) is fully recoverable.
          // 记住此设备 is the server's "remember this device" flag; the stricter
          // choices send false. The plugin stores nothing in the browser either
          // way — no cookie, no localStorage, only React state for this view.
          await invoke('submitTwoFactor', {
            code: code.trim(),
            provider,
            remember: remember === 'yes',
          })
          setState({ status: 'ok' })
          onDone?.()
        } catch (failure) {
          const message = failure?.message ?? String(failure)
          setState({ status: 'failed', error: message })
          // An expired challenge cannot accept any code, but this is still not a
          // reason to eject the user: ask the host for a fresh challenge and
          // stay on this screen so the next code can be submitted here.
          if (/失效|过期|expired|two_factor_expired|re-?login|重新登录/i.test(message)) {
            onRefresh?.()
          }
        }
      }

      /** Deliberate way back to the credential form (drops the session). */
      const restart = async () => {
        setState({ status: 'restarting' })
        try {
          await invoke('reset')
        } catch {
          /* a failed reset must still return the user to a usable state */
        }
        onRestart?.()
      }

      const providers = pending?.providers ?? []
      const busy = state.status === 'submitting' || state.status === 'restarting'
      return h(
        'div',
        { 'data-vw-twofactor-page': '', style: { ...S.settingsPage, ...S.scrollItem } },
        h(SettingsHead, { title: t('twoFactorTitle'), hint: t('twoFactorHint') }),
        h(
          'div',
          { 'data-vw-settings-section': '', style: S.settingsSection },
          providers.length > 1
            ? h(SettingRow, {
                key: 'provider',
                label: t('twoFactorProviders').replace('{n}', String(providers.length)),
                first: true,
                control: h(
                  'select',
                  { style: S.settingSelect, value: String(provider), onChange: (event) => setProvider(Number(event.target.value)) },
                  providers.map((id) => h('option', { key: id, value: String(id) }, providerLabel(id))),
                ),
              })
            : null,
          h(SettingRow, {
            key: 'code',
            label: t('twoFactorCode'),
            first: providers.length <= 1,
            control: h('input', {
              style: { ...S.settingInput, letterSpacing: 2, fontFamily: S.mono.fontFamily },
              value: code,
              placeholder: t('twoFactorPlaceholder'),
              autoComplete: 'one-time-code',
              onChange: (event) => setCode(event.target.value),
              onKeyDown: (event) => {
                if (event.key === 'Enter' && code.trim() && !busy) submit()
              },
            }),
          }),
          h(SettingRow, {
            key: 'remember',
            label: t('twoFactorRemember'),
            control: h(
              'select',
              { style: S.settingSelect, value: remember, onChange: (event) => setRemember(event.target.value) },
              h('option', { value: 'yes' }, t('twoFactorRememberYes')),
              h('option', { value: 'once' }, t('twoFactorRememberOnce')),
            ),
          }),
        ),
        h(
          'div',
          { style: S.settingsFooter },
          h(
            'button',
            { type: 'button', style: busy ? { ...S.buttonPrimary, opacity: 0.7 } : S.buttonPrimary, 'data-variant': 'primary', disabled: busy || !code.trim(), onClick: submit },
            busy ? t('twoFactorSubmitting') : t('twoFactorSubmit'),
          ),
          h('button', { type: 'button', style: busy ? { ...S.button, opacity: 0.7 } : S.button, disabled: busy, onClick: restart }, t('twoFactorRestart')),
          state.status === 'failed' ? h('span', { style: S.error }, state.error) : null,
        ),
      )
    }

    /** Provider id → label, mirroring Bitwarden's TwoFactorProviderType. */
    const providerLabel = (id) => {
      const names = {
        0: '验证器 App（TOTP）',
        1: '邮箱验证码',
        2: 'Duo',
        3: 'YubiKey OTP',
        4: 'U2F',
        5: '记住的设备',
        6: '组织 Duo',
        7: 'WebAuthn',
        8: '恢复码',
      }
      return names[id] ?? `方式 ${id}`
    }

    // ── entry browser (settings.section page) ─────────────────────────────────

    function VaultPanel(props) {
      const t = typeof props.t === 'function' ? props.t : (key) => DICT_ZH[key] ?? key
      const invoke = props.invoke
      const configForms = props.configForms ?? null
      const [state, setState] = useState({ status: 'loading' })
      const [query, setQuery] = useState('')
      // Which of the panel's two pages is open. The strip that says so lives
      // OUTSIDE the scroll container — it is the panel's frame, like the
      // heading and the toolbar — so switching pages never remounts the
      // scroller and never disturbs the offset the reader left behind.
      const [activeTab, setActiveTab] = useState(TAB_PASSWORDS)
      // The tab/tabpanel ids for this mount. Held in a ref, not state: they are
      // read during render and must not schedule one.
      const tabsIdRef = useRef(null)
      if (tabsIdRef.current === null) tabsIdRef.current = nextPanelId()
      const tabsId = tabsIdRef.current
      const [selectedId, setSelectedId] = useState(null)
      const [detail, setDetail] = useState({ status: 'idle' })
      const [revealed, setRevealed] = useState(false)
      // Re-prompt state: the typed master password never leaves this component
      // except in the authorizeReprompt call itself, and `grant` is just a
      // countdown the host reports back — it holds no secret.
      const [repromptPw, setRepromptPw] = useState('')
      const [repromptErr, setRepromptErr] = useState(null)
      const [repromptBusy, setRepromptBusy] = useState(false)
      const [grant, setGrant] = useState({ granted: false, remainingMs: 0, entryId: null })
      // Card numbers, identities and SSH keys no longer ride along with `all`,
      // so the panel fetches each class only when the reader asks for it. The
      // result is held per entry id and dropped as soon as the selection moves.
      const [typeFields, setTypeFields] = useState({})
      const [setup, setSetup] = useState({ status: 'loading' })
      /**
       * The installed build, as the host reports it on `boot`.
       *
       * The title row shows it, so it has to survive the panel's own state
       * machine — a cached reopen that skips the boot round trip keeps the
       * value from the last real one rather than dropping it. Null until a
       * host answers, which is why the title renders the version only when
       * there is one.
       */
      const [plugin, setPlugin] = useState(null)
      const [twoFactor, setTwoFactor] = useState(null)
      // The setup form is reachable at any time (not only when unconfigured):
      // it is the "previous level" a failed or half-finished login returns to.
      const [showSetup, setShowSetup] = useState(false)
      // Progressive paging: `loadingMore` marks a page fetch in flight, and
      // `manualMore` is the explicit fallback control — it appears when the
      // reader outruns the host (or paging cannot continue), so the list never
      // stalls silently short of the vault.
      const [loadingMore, setLoadingMore] = useState(false)
      const [manualMore, setManualMore] = useState(false)
      // True once the host has shown that it cannot page: it serves one capped
      // answer (FULL_LIMIT, the same ceiling lib/vault.js clamps to), so rows
      // beyond that answer are out of reach from here — not a paging stall.
      const [hostCapped, setHostCapped] = useState(false)
      // The sidebar's place: which section the list is showing. Kept in state
      // rather than passed into the read, because the toolbar, the counter, the
      // detail's trash handling and the write path all have to agree on it.
      const [section, setSection] = useState(DEFAULT_SECTION)
      /**
       * A place change is in flight: the rows on screen still belong to the
       * previous place and are about to be replaced.
       *
       * This is what lets the switch animate instead of cut. Without it the
       * grid re-renders the new place's (empty) rows the moment the sidebar is
       * clicked, so the list visibly empties and then refills — the flicker
       * reported. With it the old rows stay, dimmed, until the answer for the
       * new place lands and the keyed list fades its own rows in.
       */
      const [switching, setSwitching] = useState(false)
      /**
       * Which place the rows in `state.list` actually belong to.
       *
       * Not the same thing as `section`: switching place is instant, while the
       * rows for the new place arrive a round trip later — and until they do,
       * `state.list` still holds the previous place's. Rendering those rows
       * through the new place's rules is how a switch to 验证码 put fifty login
       * rows on screen dressed as code rows, each one polling for a code it
       * does not have. Anything that depends on the place's KIND for what a row
       * *is* reads this; anything about where the reader is going reads `section`.
       */
      const [listSection, setListSection] = useState(DEFAULT_SECTION)
      /** Latest `listSection`, for the async reveal paths that need it without re-binding. */
      const listSectionRef = useRef(DEFAULT_SECTION)
      listSectionRef.current = listSection
      // The host's own per-section counts (vw/overview): one read gives every
      // place's size, so a badge describes the pool the host will serve rather
      // than the page that happens to be loaded. Null until it lands — and left
      // null on a host that predates the method, where the navigation falls
      // back to the one place that needs no counts at all.
      const [overview, setOverview] = useState(null)
      // The one manual sync action owns this state; the chip only reports it.
      const [syncState, setSyncState] = useState({ status: 'idle', count: null, at: null, error: null })
      // A probe answers outside React (module scope), so its arrival is a
      // re-render here rather than a state write there. Bumping the version is
      // the whole wake-up: the rows read the map on the way through.
      //
      // The value is kept, not just the setter: the icon drain is an effect,
      // and it has to re-run when a host JOINS the queue — which happens in a
      // render that may leave every other dependency untouched.
      const [iconTick, setIconTick] = useState(0)
      useEffect(() => {
        const notify = () => setIconTick(iconVersion)
        iconSubscribers.add(notify)
        return () => iconSubscribers.delete(notify)
      }, [])
      // Folder id → name, for the move-to-folder step.
      const [folders, setFolders] = useState([])
      // Whether the panel may write at all: the host derives its form over its
      // own schema, so the tier is read from the configuration, never guessed.
      // What is remembered is the previous open's confirmed answer (per
      // account, dropped with the snapshot) — a guess that only ever loosens
      // the wait, because the boot below still overwrites it.
      const [accessMode, setAccessMode] = useState(() => readStoredAccessMode(cacheKey(openCache.config?.config ?? null)))
      // The plugin-wide masking switch. Seeded from the same cached config the
      // access tier uses, so a reopen paints the switch from the last answer
      // before boot corrects it. Absent/undefined means ON: that is the
      // product default and the shape of an older host answer.
      const [maskEnabled, setMaskEnabled] = useState(() => openCache.config?.config?.maskEnabled !== false && openCache.config?.config?.maskMode !== false)
      // Quick tier switch in the title row. The detailed permission card stays
      // in the settings form; this menu is the "where am I / change it" control
      // a reader looks for first, and it is the same RPC underneath.
      const [permissionMenuOpen, setPermissionMenuOpen] = useState(false)
      const [permissionBusy, setPermissionBusy] = useState(false)
      const [permissionError, setPermissionError] = useState(null)
      const [permissionConfirmMode, setPermissionConfirmMode] = useState(null)
      /** When the panel last set masking locally: a status probe already in
       *  flight carries the older server value, and landing it after a local
       *  toggle would flip the just-saved switch back on screen until the
       *  next poll. Reads that started after the toggle confirm it. */
      const maskLocalAtRef = useRef(0)
      const permissionMenuRef = useRef(null)
      // The popover is the panel's last child (paint order), so the outside-tap
      // test has to look at both boxes.
      const permissionPopoverRef = useRef(null)
      const panelRootRef = useRef(null)
      const [permissionPopoverPos, setPermissionPopoverPos] = useState(null)
      const accessModeLabel = (mode) =>
        t(mode === 'auto' ? 'permissionAuto' : mode === 'ask' ? 'permissionAsk' : 'permissionReadonly')
      /**
       * Keep every copy of the write tier in step.
       *
       * `accessMode` lives in four places: the panel state, the setup form's
       * config, the module cache `load()` replays, and the localStorage record
       * the next open paints first. Updating only the two React copies is what
       * let a section switch or a re-open repaint the old tier from
       * `openCache.config` — the permission menu said "每次确认" until the next
       * `load()`, then snapped back to the cached "完全权限".
       */
      const rememberAccessMode = (mode) => {
        setAccessMode(mode)
        const base = setup.status === 'ready' ? setup.config : openCache.config?.config ?? null
        if (!base) return
        const next = { ...base, accessMode: mode }
        setSetup((previous) =>
          previous.status === 'ready' ? { ...previous, config: { ...previous.config, accessMode: mode } } : previous,
        )
        openCache.config = { config: next, at: Date.now() }
        try {
          globalThis.localStorage?.setItem(ACCESS_MODE_KEY, JSON.stringify({ key: cacheKey(next), accessMode: mode }))
        } catch {
          // Storage unavailable: the next open boots instead of painting early.
        }
      }
      /**
       * Keep every copy of the masking switch in step, exactly like the access
       * tier above: the panel state, the setup form's config and the module
       * cache must agree, or a reopen paints the old value back. Turning it
       * off also parks the trail tab: the page it belongs to no longer exists,
       * and leaving it selected would show a blank body behind a vanished tab.
       */
      const rememberMaskEnabled = (enabled) => {
        const next = Boolean(enabled)
        maskLocalAtRef.current = Date.now()
        setMaskEnabled(next)
        const base = setup.status === 'ready' ? setup.config : openCache.config?.config ?? null
        if (base) {
          const configNext = { ...base, maskEnabled: next, maskMode: next }
          setSetup((previous) =>
            previous.status === 'ready' ? { ...previous, config: { ...previous.config, maskEnabled: next, maskMode: next } } : previous,
          )
          openCache.config = { config: configNext, at: Date.now() }
        }
        if (!next) setActiveTab((tab) => (tab === TAB_TRAIL ? TAB_PASSWORDS : tab))
      }
      const applyAccessMode = async (mode) => {
        setPermissionBusy(true)
        setPermissionError(null)
        try {
          await invoke('setAccessMode', { mode, confirm: true })
          rememberAccessMode(mode)
          setPermissionMenuOpen(false)
          setPermissionConfirmMode(null)
        } catch (failure) {
          setPermissionError(failure?.message ?? String(failure))
        } finally {
          setPermissionBusy(false)
        }
      }
      // A dropdown that stays open after a click elsewhere reads as stuck:
      // close it on any pointer down outside, and on Escape.
      useEffect(() => {
        if (!permissionMenuOpen) return undefined
        const onPointerDown = (event) => {
          const inside = [permissionMenuRef.current, permissionPopoverRef.current].some(
            (node) => node && node.contains(event.target),
          )
          if (!inside) {
            setPermissionMenuOpen(false)
            setPermissionConfirmMode(null)
            setPermissionError(null)
          }
        }
        const onKeyDown = (event) => {
          if (event.key === 'Escape') {
            setPermissionMenuOpen(false)
            setPermissionConfirmMode(null)
            setPermissionError(null)
          }
        }
        document.addEventListener('pointerdown', onPointerDown, true)
        document.addEventListener('keydown', onKeyDown)
        return () => {
          document.removeEventListener('pointerdown', onPointerDown, true)
          document.removeEventListener('keydown', onKeyDown)
        }
      }, [permissionMenuOpen])

      // Bumped after a write, so the open entry re-reads its new state.
      const [detailGen, setDetailGen] = useState(0)
      /**
       * What is left of an entry once the host's answer is taken away: the
       * identity a locked pane still renders, and nothing else.
       *
       * `projectItem` answers a gated entry with exactly these keys (id, name,
       * type, uris, repromptRequired, hint). Reusing that shape here means the
       * pane does not need a second branch: it falls into the same
       * `value.repromptRequired` render it would have got from the host, and
       * the re-read that follows simply confirms it.
       */
      const gatedStub = (value) => ({
        id: value?.id ?? null,
        name: value?.name ?? null,
        type: value?.type ?? null,
        uris: value?.uris,
        repromptRequired: true,
      })
      /**
       * The write step waiting for confirmation, or null. One slot for every
       * action (archive, trash, restore, move): the confirmation is always the
       * same card, and only one write can be in flight at a time.
       */
      const [pendingWrite, setPendingWrite] = useState(null)
      /**
       * The last write's outcome, tagged with the entry it belongs to — so a
       * message from the entry the user has since left is never painted into
       * the one on screen now.
       */
      const [writeState, setWriteState] = useState({ status: 'idle', id: null })
      /** The move step: null closed, '' means "out of every folder". */
      const [moveTarget, setMoveTarget] = useState(null)
      /**
       * The editor: null closed, otherwise the entry being edited or created.
       *
       * `base` is the draft the host handed over and `draft` is what the reader
       * has since typed, so a save can name exactly which fields changed — and
       * the host can be told about those alone, which is what keeps an edit
       * from disturbing fields this form never showed (passkeys, attachments,
       * password history).
       */
      const [editor, setEditor] = useState(null)
      /** The draft the host returned, for the diff above. */
      const [editorBase, setEditorBase] = useState(null)
      /** A save in flight, so the buttons say so and a second click is ignored. */
      const [editorBusy, setEditorBusy] = useState(false)
      /** The last save's outcome, including the sync warning if there was one. */
      const [editorResult, setEditorResult] = useState(null)
      /**
       * Set when the vault changed elsewhere while this editor was open. The
       * write is refused by the host in that case (its own copy moved on), so
       * the reader is told to re-read rather than silently overwriting.
       */
      const [editorStale, setEditorStale] = useState(false)
      /**
       * What the reader has typed into the open editor. A plain object held
       * apart from `editor` (which says *which* entry is open) so every
       * keystroke is a diffable value rather than a re-read of the host draft.
       */
      const [editorForm, setEditorForm] = useState(null)
      /**
       * Whether the host's `draft` answer is still in flight for the entry the
       * editor was opened for: the pane shows a loading state until it lands,
       * and a late answer for a closed editor is dropped.
       */
      const [editorLoading, setEditorLoading] = useState(false)
      /** The two collapsed detail sections (attachments, password history). */
      const [historyOpen, setHistoryOpen] = useState(false)
      const [attachmentsOpen, setAttachmentsOpen] = useState(false)
      // Passkeys: metadata is fetched only when the reader opens the section;
      // the private key never reaches this component (export returns a path).
      const [passkeyOpen, setPasskeyOpen] = useState(false)
      const [passkeys, setPasskeys] = useState(null)
      const [passkeyBusy, setPasskeyBusy] = useState(false)
      const [passkeyErr, setPasskeyErr] = useState(null)
      const [passkeyMsg, setPasskeyMsg] = useState(null)
      // The credential whose export is waiting for a master-password proof.
      // Export no longer asks for the master password: the model tool is
      // governed by accessMode (readonly/ask/auto), and the panel itself is
      // the operator's own surface.
      const searchRef = useRef(null)
      /** Latest status, readable from callbacks without adding a dependency. */
      const statusRef = useRef('loading')
      statusRef.current = state.status
      // The pause is about WHICH report was landed, not which rows are up: a
      // settled list must keep the chip it drew instead of overwriting it with
      // an older read's. Both feedback paths re-read `state` through the
      // functional setter, because `state` in this closure is the render that
      // started the read — by the time either answer lands it is stale.
      const liveReportRef = useRef(null)
      // Deliberately NOT assigned from `state.report` on every render.
      //
      // It used to be, and that quietly defeated the whole point of firing the
      // list and the status probe together: a render that ran while the list
      // was already in hand but the probe was not had `state.report` still
      // null, so the read below fell through to `await reportPromise` and the
      // rows waited for the probe after all. The probe is the expensive half of
      // a cold open (~1.5 s measured), so the first open paid it twice over:
      // once on the list, once on the wait.
      //
      // Only a report that actually ARRIVED is written here (see the probe's
      // own callback), so the value means "the latest report this panel has",
      // which is exactly what the read below wants to carry forward.
      /** Paging bookkeeping: one page at a time, tied to a list generation. */
      const pagingRef = useRef({ busy: false, gen: 0 })
      /**
       * Detail-pane generation: bumped whenever the pane changes hands, so an
       * answer that arrives late — a slow reveal, or a "confirm read" started
       * on one entry and finished after moving to another — is dropped instead
       * of painted into whatever is on screen now.
       */
      const revealGenRef = useRef(0)
      /**
       * What is open right now, readable from the panel-wide key handler.
       * The handler is registered once (it must be: re-registering it on every
       * state change would be a listener per keystroke) and Escape has to know
       * whether there is anything to close, so the two answers live in refs.
       */
      const selectedIdRef = useRef(null)
      const editorRef = useRef(null)
      const closeEditorRef = useRef(null)
      selectedIdRef.current = selectedId
      editorRef.current = editor
      /**
       * Editor generation: bumped on every open (and on close), so a draft
       * asked for on one entry and answered after the reader moved to another
       * is dropped instead of overwriting the entry now on screen. Without
       * this the slow answer always won — it landed last.
       */
      const editorGenRef = useRef(0)
      /** The scroll container, for the post-page bottom check. */
      const scrollRef = useRef(null)
      // Both pages stay mounted once visited (see S.pageHidden), and each one
      // parks its scroll offset here: leaving a tab saves the scroller's
      // offset, entering one puts its own back. Short hops therefore land
      // where the reader left instead of at the top of a refetched page.
      const tabScrollRef = useRef({})
      // A page mounts on its first visit, not on panel open — opening the
      // panel must not pay for a trail scan the reader may never ask for.
      const visitedTabsRef = useRef({ [TAB_PASSWORDS]: true })
      // How many times the trail page was entered. The bar chart keys on it:
      // re-entering the tab re-keys the bars, so the rise replays like a fresh
      // page while every other piece of parked state stays untouched.
      const [trailVisit, setTrailVisit] = useState(0)
      const switchTab = (tab) => {
        if (tab === activeTab) return
        // The trail page does not exist while plugin masking is off; ignore
        // a stale click rather than mounting a page whose data is disabled.
        if (tab === TAB_TRAIL && !maskEnabled) return
        const node = scrollRef && scrollRef.current
        if (node && Number.isFinite(node.scrollTop)) tabScrollRef.current[activeTab] = node.scrollTop
        visitedTabsRef.current[tab] = true
        if (tab === TAB_TRAIL) setTrailVisit((count) => count + 1)
        setActiveTab(tab)
      }
      // Restoring happens after the commit, not in the click: at click time
      // the outgoing page is still the one laying out the scroller, so an
      // offset taller than its height would clamp before the incoming page
      // ever contributes its own. A first visit has no entry and starts at
      // the top, which is what the missing value means.
      useLayoutEffect(() => {
        const node = scrollRef && scrollRef.current
        if (!node) return
        const saved = tabScrollRef.current[activeTab]
        node.scrollTop = Number.isFinite(saved) ? saved : 0
      }, [activeTab, scrollRef])
      /** Newest list values, readable from async page loads. */
      const itemsRef = useRef([])
      const morePagesRef = useRef(false)
      const manualMoreRef = useRef(false)
      /** Where the next page starts, as told by the host rather than by rows. */
      const offsetRef = useRef(0)
      /** The keep-going timer, so a closed panel can cancel it. */
      const followUpRef = useRef(null)
      /**
       * The section the rows on screen were read with. The async paths (a page,
       * a follow-up, a refresh after a write) read it from here instead of
       * taking a dependency on `section`: rebuilding every callback on a
       * section change would drop pages that are already in flight.
       */
      const sectionRef = useRef(section)
      /** The live search text, readable from async landings (see syncAndRefresh). */
      const queryRef = useRef(query)
      queryRef.current = query
      /**
       * The query and section of the last read that finished. It is what tells
       * a *change of place* (which may be answered from the section cache, with
       * no round trip at all) from an *open of the panel* (which always asks the
       * host, so a stale count is corrected behind the painted rows).
       */
      const lastReadRef = useRef(null)
      /**
       * Set when a read failed while the last one succeeded. It is what makes
       * skipping `boot` safe: a session that really did die has to be revived
       * by a full boot, so the retry after a failure always boots.
       */
      const bootNeededRef = useRef(false)

      /** Fetch entries for a live session (never logs in by itself). */
      const readVault = useCallback(
        async (nextQuery, options = {}) => {
          const identity = options.identity ?? cacheKey(openCache.config?.config)
          // The section decides what the host is asked for. It is taken here
          // (not only in the handlers) because the async paths — a page, a
          // follow-up, a refresh after a write — reach this through refs.
          const view = options.section ?? sectionRef.current
          sectionRef.current = view
          // The loading card is for a panel with nothing to show. When rows are
          // already on screen they stay, with `refreshing` flagging the read in
          // flight: the previous answer keeps painting the list while the next
          // one is on its way, so typing in the search box never blanks it. A
          // `quiet` read is a background one over a painted snapshot and does
          // not announce itself at all.
          if (!options.quiet) {
            setState((previous) =>
              previous.status === 'ready' || previous.status === 'refreshing'
                ? { status: 'refreshing', list: previous.list, report: previous.report }
                : { status: 'loading' },
            )
          }
          // A fresh read starts a new paging generation: a page still in
          // flight for the previous list must not append into this one.
          pagingRef.current.gen += 1
          const generation = pagingRef.current.gen
          // When this read STARTED. A local masking toggle later than this
          // instant is newer than anything this read's status probe reports.
          const readStartedAt = Date.now()
          pagingRef.current.busy = false
          // A follow-up queued by the previous list is moot now, and it must not
          // fire into this generation's list.
          if (followUpRef.current) {
            clearTimeout(followUpRef.current)
            followUpRef.current = null
          }
          setLoadingMore(false)
          setManualMore(false)
          setHostCapped(false)
          try {
            // Two independent host calls that used to queue behind each other:
            // status waited for the whole list to come back. Firing them
            // together halves the wait before the rows appear, and status is
            // only the sync badge, so its failure costs nothing but that.
            // The list read is one small page — the rest arrive as the reader
            // scrolls (see loadMorePage). No `offset` field on this first
            // call, so a host that predates paging still answers it.
            //
            // A host that has already refused a page read goes straight for the
            // whole vault: paging it cannot do would only paint 50 rows and
            // replace them with the full answer a moment later.
            // Hoisted out of the call: the RPC contract test reads field names
            // out of the argument object, and a ternary there would look like
            // one (the host-entry suite greps for `name:` patterns).
            const firstLimit = pagingIsRefused() ? FULL_LIMIT : PAGE_SIZE
            const fields = listFieldsFor(view)
            // The rows do not wait for the sync chip. `status` is the expensive
            // half of a cold open — it probes /api/config and unlocks the vault,
            // measured at ~2.3 s against ~10 ms for the list — and awaiting both
            // together meant the panel sat on "同步中" for the whole probe with
            // the rows already in hand. So the list is awaited on its own and the
            // chip's report lands whenever it lands; a report that never arrives
            // costs the chip, which the panel already treats as optional.
            // The landing spot also parks the report where the success path
            // below can pick it up, so a status that answered FIRST is not
            // fetched a second time and a status that already failed does not
            // blink the chip back to "syncing".
            // Fired, deliberately not awaited by the rows below: its answer
            // lands in `liveReportRef` and re-renders the chip on its own. The
            // `.catch` is what keeps a probe that fails from becoming an
            // unhandled rejection.
            const landReport = (value) => {
              if (pagingRef.current.gen !== generation) return
              liveReportRef.current = value
              // The status report is the authoritative live answer for a
              // host that predates a mask field in `config` (the old gateway
              // reported only `maskMode`). New hosts report `maskEnabled`.
              const maskFromReport =
                typeof value?.maskEnabled === 'boolean'
                  ? value.maskEnabled
                  : typeof value?.maskMode === 'boolean'
                    ? value.maskMode
                    : null
              if (maskFromReport !== null && maskLocalAtRef.current <= readStartedAt) {
                // A probe launched before a local toggle reports the older
                // server value; applying it would flip the just-saved switch
                // back until the next poll (up to one poll interval).
                setMaskEnabled(maskFromReport)
                if (!maskFromReport) setActiveTab((tab) => (tab === TAB_TRAIL ? TAB_PASSWORDS : tab))
              }
              setState((previous) =>
                previous.status === 'ready' || previous.status === 'refreshing' ? { ...previous, report: value } : previous,
              )
            }
            // One watchdog retry for a probe that hangs. The first attempt
            // must keep its plain .then position: wrapping it in withTimeout
            // added microtask hops that let the list await win the race, and
            // the reopen snapshot was written with report=null.
            let statusAttempt = 0
            let statusSettled = false
            const attemptStatus = () => {
              const mine = ++statusAttempt
              invoke('status').then(
                (value) => {
                  // A watchdog retry supersedes a first probe that was merely
                  // slow: its late answer must not overwrite the newer report.
                  if (mine !== statusAttempt || statusSettled) return
                  statusSettled = true
                  clearTimeout(statusRetry)
                  landReport(value)
                },
                () => {},
              )
            }
            const statusRetry = setTimeout(() => {
              if (!statusSettled) attemptStatus()
            }, STATUS_TIMEOUT_MS)
            attemptStatus()
            const list = await invoke('list', { query: nextQuery ?? '', limit: firstLimit, includeArchived: fields.includeArchived, includeTrashed: fields.includeTrashed, section: fields.section, sectionValue: fields.sectionValue })
            // The chip keeps whatever report is already live — the one this
            // read just landed, or the one an earlier read painted. A first
            // open has neither, and it must NOT wait for one: the probe is the
            // slow half (measured ~1.5 s against a ~10 ms list), and the chip
            // is chrome. The probe's own callback above fills it in a moment
            // later, so the cost of not waiting is a blank chip for one frame
            // rather than a blank list for a second and a half.
            const report = liveReportRef.current ?? null
            // A newer read owns the panel now — a keystroke, a refresh, another
            // tab. Painting this answer would replace the newer query's rows
            // with an older query's, and (for a first page) store a snapshot of
            // a list the user has already left.
            if (pagingRef.current.gen !== generation) return
            if (pagingIsRefused()) {
              setHostCapped(true)
              if ((Array.isArray(list.items) ? list.items.length : 0) < Number(list.matched ?? 0)) setManualMore(true)
            }
            // Start paging where the host says its answer ends: a host that
            // predates paging reports no window, and the first page is the
            // whole answer it gave, so its length is the same number.
            offsetRef.current = nextOffsetOf(list, Array.isArray(list.items) ? list.items.length : 0)
            // Remember the successful result so the next open can paint at
            // once: in memory for a reopen, and in localStorage for a reload.
            // Only the unfiltered first page is worth remembering: the snapshot
            // is what the next open paints before the host answers, and a
            // searched answer would make that paint a lie.
            if (!nextQuery && sameSection(view, DEFAULT_SECTION)) {
              // The sidebar's counts ride along when they are known: a reload
              // must not make the menu wait a round trip for numbers it already had.
              const snapshot = { key: identity, overview: openCache.overview?.key === identity ? openCache.overview.overview : null, list, report, at: Date.now() }
              openCache.vault = snapshot
              writeSnapshot(snapshot)
            }
            // Every place keeps its own answer as well, so stepping back into
            // one the reader just left paints from here instead of going back
            // to the host for rows it has already served (see `load`).
            if (!nextQuery) {
              openCache.sections.set(`${identity}\u0000${sectionKeyOf(view)}`, { list, offset: offsetRef.current, at: Date.now() })
            }
            // The place this answer belongs to: a section switch compares
            // against it to tell "the reader moved" from "the panel opened".
            lastReadRef.current = { query: nextQuery ?? '', section: view }
            bootNeededRef.current = false
            setListSection(view)
            setSwitching(false)
            setState({ status: 'ready', list, report })
          } catch (failure) {
            // Same rule for failures: a stale error must not replace the newer
            // read's rows, nor drag the user onto the code screen.
            if (pagingRef.current.gen !== generation) return
            const message = String(failure?.message ?? failure)
            // A live session that now requires a code (rare) still shows the
            // code screen; anything else keeps its message.
            if (failure?.code === 'two_factor_required' || /两步验证|two.?factor/i.test(message)) {
              try {
                const pending = await invoke('twoFactor')
                setTwoFactor(pending?.pending ? pending : { pending: true })
              } catch {
                setTwoFactor({ pending: true })
              }
              setSwitching(false)
              setState({ status: 'two_factor', error: message, code: failure?.code })
              return
            }
            // Whatever went wrong, the next read has to ask the host for a
            // session rather than assume the one that just failed is still
            // good. Without this the skip-boot shortcut above would keep
            // skipping it and no retry could ever come back.
            bootNeededRef.current = true
            // A background refresh that fails keeps the cached view on screen:
            // the user did not ask for anything, so a transient network blip
            // must not wipe out what they are looking at — unless the failure
            // is one a cached view cannot survive. A dead session is that
            // case: it looks exactly like a quiet refresh, because the rows on
            // screen came from the section cache, and swallowing it leaves the
            // reader on stale rows with no error and no way back. Painting
            // from a cache must never be how a signed-out panel looks signed
            // in.
            const sessionLost = /unauthorized|session_expired|not_configured|bad_credentials|two_factor/i.test(String(failure?.code ?? ''))
            setSwitching(false)
            if (options.quiet && !sessionLost && (statusRef.current === 'ready' || statusRef.current === 'refreshing')) {
              // The cached rows stay, but a read that had already moved the
              // status to 'refreshing' must not leave it there: websocket mode
              // has no polling to correct it, and the toolbar would claim a
              // refresh is running until the reader's next manual action.
              setState((previous) => (previous.status === 'refreshing' ? { ...previous, status: 'ready' } : previous))
              return
            }
            setState({ status: 'error', error: message, code: failure?.code })
          }
        },
        [invoke],
      )

      /**
       * Open the panel: paint whatever is remembered, then ask the host what
       * is true.
       *
       * Deliberately does NOT start a login. With a stored credential set that
       * answers `two_factor_required` an auto-login would drop the user on the
       * code screen on every visit, so the way back into a session is either
       * `boot`'s silent `resumeSession()` — restore the stored session, swap
       * the refresh token — or an explicit sign-in. A live session shows the
       * entries; otherwise the credential form does.
       */
      const load = useCallback(
        async (nextQuery, nextSection) => {
          const view = nextSection ?? sectionRef.current
          // Paint first, ask later. Whatever the last successful read for this
          // server and account was, it goes on screen now — including after a
          // reload, where the module cache is gone — and the host call below
          // decides whether it was the right one.
          //
          // There are two memories to paint from, and they cover different
          // places: the localStorage snapshot holds the unfiltered first page
          // of the whole vault, so it is what 全部条目 paints and nothing else,
          // while `openCache.sections` holds each place's own last answer.
          const cachedFor = cacheKey(openCache.config?.config)
          const cached = nextQuery ? null : openCache.sections.get(`${cachedFor}\u0000${sectionKeyOf(view)}`)
          const cachedFresh = Boolean(cached) && Date.now() - cached.at < SECTION_CACHE_MS
          const moved = Boolean(lastReadRef.current) && !sameSection(lastReadRef.current.section, view)

          /** Put a remembered answer in this place's name, and stop paging the old one. */
          const paintCached = (answer) => {
            sectionRef.current = view
            // A page still in flight for the list being left must not append
            // into this one, and a queued follow-up belongs to it as well.
            pagingRef.current.gen += 1
            pagingRef.current.busy = false
            if (followUpRef.current) {
              clearTimeout(followUpRef.current)
              followUpRef.current = null
            }
            setLoadingMore(false)
            setManualMore(false)
            setHostCapped(false)
            offsetRef.current = answer.offset
            // The rows on screen are this place's now, which is what the next
            // section switch compares against (see `moved`).
            lastReadRef.current = { query: '', section: view }
            // The report is about the account rather than the place, so the
            // one already on screen stays: it is the sync chip's only source.
            setListSection(view)
            setState((previous) => ({ status: 'ready', list: answer.list, report: previous.report ?? null }))
          }

          // The reader stepped into a place they left a moment ago: its rows
          // are still what the host served for it, so nothing is asked at all.
          // That is the whole point of the menu, and it stays a zero-RPC move.
          if (cachedFresh && moved) {
            paintCached(cached)
            // An answer straight from the section cache is not a wait: the new
            // rows are already in hand, so the dim comes off in the same tick
            // it went on and nothing is animated over. Without this the list
            // would sit at 0.55 opacity until some later read landed — a dimmed
            // list with no reason to be dim.
            setSwitching(false)
            return
          }

          // The panel just OPENED here, onto a place whose rows are still in
          // hand — 验证码 after a reopen, say. It paints from that answer
          // immediately and the host is still asked below, quietly, to correct
          // it. This used to go the other way round: only 全部条目 had a
          // snapshot to paint from, so every other place showed an empty list
          // while it waited for rows the panel had already been served a minute
          // ago. Five rows deserve better than a spinner.
          //
          // No else: leaving a blank here would blank the rows a keystroke is
          // typing over. The read itself decides below — it keeps the rows and
          // flags `refreshing` when there is something on screen to keep.
          const paintedSection = cachedFresh ? cached : null
          let painted = null
          if (paintedSection) {
            paintCached(paintedSection)
          } else {
            painted = nextQuery || !sameSection(view, DEFAULT_SECTION) ? null : freshSnapshot()
            if (painted) {
              // The snapshot is always the whole vault's first page.
              setSwitching(false)
              setListSection(DEFAULT_SECTION)
              setState({ status: 'ready', list: painted.list, report: painted.report })
              // The place names and their counts belong to the same picture.
              if (painted.overview) setOverview(painted.overview)
            }
          }

          // One round trip instead of two, and it revives a stored session
          // while it is in there.
          //
          // Unless the panel is ALREADY showing entries: then the session it
          // would revive is the one that just served those rows, and asking
          // again costs a round trip for an answer that cannot have changed.
          // The panel used to pay it on every section switch — `boot`,
          // `folders` and `overview` all ahead of the one `list` the reader
          // actually asked for. The config comes from the module cache, and a
          // session that really did die still surfaces below: the failed list
          // is caught, and the next read boots for real (see `bootNeededRef`).
          // Everything the panel derives from the config, in one place.
          //
          // It has to be ONE place: a path that hands the panel a config
          // without running this leaves state at its initial value, and the
          // one that bites is `accessMode` — it starts at 'readonly', so a
          // panel that skipped boot showed no edit or create buttons at all,
          // however the vault was actually configured.
          const applyConfig = (next) => {
            if (!next) return
            setSetup({ status: 'ready', config: next })
            setAccessMode(next.accessMode === 'ask' || next.accessMode === 'auto' ? next.accessMode : 'readonly')
            // Default ON. A host answer from before this setting existed has
            // neither field, and an older profile's explicit `maskMode: false`
            // still opts out, so both spellings are consulted.
            const nextMask = next.maskEnabled !== false && next.maskMode !== false
            setMaskEnabled(nextMask)
            if (!nextMask) setActiveTab((tab) => (tab === TAB_TRAIL ? TAB_PASSWORDS : tab))
            // The confirmed tier is remembered per account for the next open's
            // first paint; an unchanged record is not rewritten, so a bootless
            // reopen touches storage not at all.
            try {
              const record = JSON.stringify({ key: cacheKey(next), accessMode: next.accessMode })
              if (globalThis.localStorage?.getItem(ACCESS_MODE_KEY) !== record) {
                globalThis.localStorage?.setItem(ACCESS_MODE_KEY, record)
              }
            } catch {
              // Storage unavailable: the next open just boots blind, as before.
            }
            const cached = openCache.config
            if (cached?.config !== next) openCache.config = { config: next, at: Date.now() }
          }
          const knownConfig = openCache.config?.config ?? null
          const canSkipBoot = Boolean(knownConfig) && Boolean(lastReadRef.current) && !bootNeededRef.current
          let boot = null
          if (canSkipBoot) {
            // The cached config is the same one the live session was built
            // from, so it still describes this panel: apply it exactly as a
            // real boot would, then skip only the round trip.
            boot = { config: knownConfig, resumed: true, session: null }
            applyConfig(knownConfig)
          } else try {
            boot = await invoke('boot')
            applyConfig(boot?.config)
            // The host answers with the package's own manifest identity; the
            // title row shows the version from here rather than from a literal
            // baked into this bundle, so it can never disagree with the package
            // that is actually installed.
            if (boot?.plugin) setPlugin(boot.plugin)
          } catch (failure) {
            // The host half is older than this bundle (a stale page after a
            // plugin upgrade): fall back to the pre-boot path so the panel
            // still opens instead of claiming the vault is unconfigured.
            // Only an unknown `vw/boot` means "old host"; a host that answered
            // and failed (a thrown VaultError inside boot) must keep reaching
            // the credential/setup screens, not the sign-in form.
            if (!missingMethod(failure)) {
              setSetup({ status: 'error', error: failure?.message ?? String(failure) })
            } else {
            const [legacyConfig, legacySession] = await Promise.all([
              invoke('config').catch(() => null),
              invoke('session').catch(() => null),
            ])
            if (legacyConfig) {
              // The old host could not restore anything by itself, so its
              // `session` answer was the best it had: a live in-memory token.
              // Treat that as a live session; a token-less one (or an empty
              // config) still falls through to the credential form.
              boot = {
                config: legacyConfig,
                resumed: Boolean(legacyConfig.serverUrl && legacyConfig.email && legacySession?.authenticated === true),
              }
              applyConfig(legacyConfig)
            } else {
              setSetup({ status: 'error', error: failure?.message ?? String(failure) })
            }
            }
          }
          const config = boot?.config ?? null
          const identity = cacheKey(config)

          // A snapshot painted before the config arrived may belong to another
          // account: drop it rather than show the wrong entries — and erase it,
          // because the next open would otherwise paint it again before `boot`
          // got a chance to compare. A stored list belonging to a different
          // account is not a cache miss; it is somebody else's vault names on
          // this disk.
          if (painted && painted.key !== identity) {
            painted = null
            forgetSnapshot()
            setState({ status: 'loading' })
          }
          const configured = Boolean(config?.serverUrl && config?.email && (config?.hasMasterPassword || config?.hasApiKey))
          if (!configured) {
            forgetSnapshot()
            setState({ status: 'unconfigured' })
            return
          }
          // `boot` revived the stored session when there was one; reaching here
          // means there is none, so the credential form is the only way forward.
          // The snapshot goes with it: a signed-out panel must show nothing.
          if (!boot?.resumed) {
            forgetSnapshot()
            resetVaultView()
            setState({ status: 'signin' })
            return
          }
          const remembered = freshOverview(identity)
          if (remembered) setOverview(remembered)
          // The two reads that describe the places around the rows — the folder
          // list behind the move-to-folder step, the overview behind the rail —
          // are fired BEFORE the list, not after it. Neither depends on the
          // rows, and firing them afterwards put two round trips in series
          // behind a third for no reason: the cold open was boot → list →
          // (folders ‖ overview) when boot → (list ‖ folders ‖ overview) is the
          // same work in one fewer round trip.
          //
          // They remain settled INDEPENDENTLY rather than awaited together.
          // They used to sit in one Promise.all, which made the slower read the
          // gate for the faster one: the rail is drawn from `overview`, and
          // `folders` only feeds the move-to-folder step, but a folders call
          // that never settled held the already-arrived overview hostage. The
          // panel then showed its rows under a rail stuck on its ghost block,
          // forever — the list said 428 entries and the sidebar still said
          // "loading". That is the reported bug, and no amount of retrying or
          // timing out the overview can fix it, because the overview had
          // already succeeded.
          //
          // So each read gets its own ceiling and its own landing. Whatever
          // arrives is applied at once; whatever does not is dropped on the
          // floor by its own timer. Nothing here waits for anything else.
          const foldersRead = withTimeout(invoke('folders'), READ_TIMEOUT_MS, 'folders')
            .then((payload) => setFolders(Array.isArray(payload?.folders) ? payload.folders : []))
            .catch(() => { /* an older host, or a read that failed: keep the folders on screen */ })
          // A remembered overview is not re-asked: `freshOverview` already
          // answered from what this panel read a moment ago (see REOPEN_CACHE_MS),
          // and the rail is on screen from it. The read below still runs when
          // there is nothing remembered, which is the only case where the rail
          // has to describe an account it has never seen.
          //
          // Retry once: a single transient failure on a slow network used to
          // leave the rail shimmering with no rows and no way to get them — the
          // panel looked broken rather than busy. One quiet retry covers the
          // dropped first attempt without doubling the cost of a host that
          // genuinely lacks the method.
          //
          // ONE ceiling over the chain, not one per attempt: bounding each try
          // separately makes the worst case the sum of them (two six-second
          // waits), and the sum is exactly the case this exists for — a request
          // that never answers, where the retry cannot help because the first
          // one is still open. A single timer covers both attempts and the gap
          // between them.
          const overviewRead = remembered
            ? Promise.resolve()
            : withTimeout(invoke('overview').catch(() => invoke('overview')), OVERVIEW_TIMEOUT_MS, 'overview')
                .then((payload) => {
                  openCache.overview = { key: identity, overview: payload, at: Date.now() }
                  setOverview(payload)
                })
                .catch(() => {
                  // Nothing arrived: stop pretending the rail is loading. An empty
                  // overview renders the three structural places and lets the nav
                  // fall out of its busy state, which is honest — the counts are
                  // unknown, but the rail is not stuck. A rail that kept claiming
                  // to be busy while the list underneath was already full is the
                  // shape of a hung panel, which is the one thing this file spends
                  // its length trying to avoid.
                  setOverview({ failed: true, sections: [], types: [], folderList: [], folderCount: 0, unfiled: 0 })
                })
          // The rows. This is the read the reader is waiting for, so it is the
          // one that must not be delayed by the two above — they are already in
          // flight and land on their own.
          await readVault(nextQuery, { quiet: Boolean(paintedSection ?? painted), identity, section: view })
          await Promise.all([foldersRead, overviewRead])
        },
        [invoke, readVault],
      )

      /**
       * Is a read in flight over rows that are already on screen?
       *
       * One derived flag, read in one place each: the toolbar (which must not
       * be taken away from a reader who is typing), the count, and the row
       * list. The rows keep being drawn from the previous answer while this is
       * true, so a keystroke never blanks the screen on its way to the new
       * answer — the flicker this status exists to stop.
       */
      const refreshing = state.status === 'refreshing'
      /** The rows the host served (empty until a read succeeded). */
      const items = () => (state.status === 'ready' || refreshing ? state.list.items ?? [] : [])
      /**
       * The rows on screen: what the host served for this place, and nothing
       * else. The host narrows the pool before it scores and pages, so a folder
       * or a type folded in here would make the badge, the counter and the
       * pager describe a list nobody is looking at.
       *
       * Computed ONCE per render, not behind a function. Every place that asks
       * — the empty-state test, the row map, the footer's sizes — used to call
       * `items()` again, and each call rebuilt the `?? []` fallback; the footer
       * alone asked for `matched` and `items()` three separate times in one
       * line of text. This is also what the render loops over, so it is the
       * value worth naming.
       */
      const visibleRows = items()
      /** How many the host matched. Read on almost every frame; parsed once. */
      const matched = Number(state.list?.matched ?? 0)
      /**
       * Move to a place in the sidebar.
       *
       * The place is client-side state; the rows for it are read by the effect
       * below, and a place the reader just left is answered from the section
       * cache instead (see `load`). A no-op is skipped so re-picking the
       * current place does not re-read it.
       */
      const goSection = (next) => {
        if (sameSection(next, sectionRef.current)) return
        sectionRef.current = next
        setSection(next)
        // The open entry belongs to the place being left; on the two-column
        // layout its detail would otherwise sit beside a list it is not in.
        setSelectedId(null)
        // An open editor edits an entry of the place being left too — a form
        // hanging over a list the reader navigated away from is a drill state
        // that answers to nothing.
        closeEditor()
        // The rows of the place being left stay mounted until the new ones
        // arrive (see `switching`). They are dimmed rather than removed: a
        // column that empties and refills is the flicker this panel is being
        // fixed for, and a dimmed column says "the next place is on its way"
        // without taking away the reader's orientation.
        setSwitching(true)
      }
      /**
       * Is what is on screen a prefix of a longer answer? Every page reports
       * `hasMore`; a host that predates paging omits it, and there the count
       * the host matched is the next best signal.
       */
      const morePages = () =>
        (state.status === 'ready' || refreshing) &&
        // A host that cannot page has already handed over everything it will:
        // asking again would only spin the control (see `cappedNotice`).
        !hostCapped &&
        (state.list.hasMore === true || (state.list.hasMore === undefined && visibleRows.length < matched))
      /**
       * Rows the host is holding back — its answer was clamped (FULL_LIMIT) and
       * it cannot page, so they are unreachable from the panel. Said in place,
       * as a notice, rather than offered as a control that does nothing.
       */
      const cappedNotice = hostCapped && (state.status === 'ready' || refreshing) && matched > visibleRows.length
      // The async page loads read the newest list and the newest answer through
      // refs: depending on `state` would rebuild those callbacks on every
      // keystroke and on every arrived page.
      itemsRef.current = visibleRows
      morePagesRef.current = morePages()
      manualMoreRef.current = manualMore

      /** Is the reader close enough to the bottom to want the next page? */
      const atBottom = (node) => {
        const target = node ?? scrollRef.current
        if (!target) return false
        const remaining = Number(target.scrollHeight) - Number(target.scrollTop) - Number(target.clientHeight)
        // No layout to measure (a synthetic event, an unrendered container):
        // nothing to act on. Guessing "at the bottom" here would turn a
        // measurement-less container into a pager that drains the whole vault.
        if (!Number.isFinite(remaining)) return false
        return remaining <= SCROLL_TRIGGER_PX
      }

      /**
       * Read the rest of the vault in one call — the last resort, for a host
       * that cannot serve pages.
       *
       * Two ways in: an older host *refuses* a page read (its descriptor
       * declares `list(query, limit)` and nothing else, so the gateway rejects
       * the extra `offset` field outright), or a page came back adding no rows.
       * One failure here is not fatal: the rows already on screen stay, and the
       * "还有 N 条" control keeps offering another try.
       */
      const completeList = useCallback(
        async (generation) => {
          if (pagingRef.current.gen !== generation) return
          const view = sectionRef.current
          const fields = listFieldsFor(view)
          try {
            const full = await invoke('list', { query, limit: FULL_LIMIT, includeArchived: fields.includeArchived, includeTrashed: fields.includeTrashed, section: fields.section, sectionValue: fields.sectionValue })
            if (pagingRef.current.gen !== generation) return
            // `limit` is a ceiling, not a promise: a vault with more entries
            // than the host is willing to serve in one answer comes back short
            // of its own count. Claiming "complete" there would strand the
            // reader at the ceiling with no way on, so answer with what was
            // actually served and leave the count honest.
            const served = Array.isArray(full.items) ? full.items.length : 0
            const truncated = served < Number(full.matched ?? 0)
            // A short answer here is the host's own ceiling, not a stalled
            // page: the rows behind it cannot be read from this side at all.
            if (truncated) {
              setManualMore(true)
              setHostCapped(true)
            }
            // A full read that lands while a keystroke's read is still in
            // flight must not be dropped on the floor: 'refreshing' is exactly
            // the state where the rows on screen are still the reader's, so it
            // counts as "something to keep" here too.
            setState((previous) =>
              previous.status === 'ready' || previous.status === 'refreshing'
                ? { ...previous, list: { ...full, offset: 0, hasMore: truncated } }
                : previous,
            )
          } catch {
            if (pagingRef.current.gen !== generation) return
            setManualMore(true)
          }
        },
        [invoke, query],
      )

      /**
       * Append the next page. Driven by the scroll handler when the reader
       * nears the bottom, and by the fallback control when they outrun it.
       *
       * One page at a time: a scroll that lands while a page is in flight does
       * not queue another read behind it — it raises the explicit control
       * instead, so a fast flick through a large vault cannot turn into a
       * burst of overlapping reads.
       */
      const loadMorePage = useCallback(
        async (fromButton) => {
          const paging = pagingRef.current
          if (paging.busy) return
          if (!morePagesRef.current) return
          // Paging is driven by what the host reported, not by how many rows
          // ended up on screen: the two agree unless a page was deduplicated.
          const offset = offsetRef.current || itemsRef.current.length
          const generation = paging.gen
          const view = sectionRef.current
          const fields = listFieldsFor(view)
          paging.busy = true
          setLoadingMore(true)
          if (fromButton) setManualMore(false)
          try {
            const page = await invoke('list', { query, limit: PAGE_SIZE, offset, includeArchived: fields.includeArchived, includeTrashed: fields.includeTrashed, section: fields.section, sectionValue: fields.sectionValue })
            if (paging.gen !== generation) return
            const seen = new Set(itemsRef.current.map((item) => item.id))
            const fresh = (page.items ?? []).filter((item) => !seen.has(item.id))
            if (!fresh.length) {
              // Nothing new came back: either this host ignores `offset` and
              // repeats the leading rows, or the window it served was already
              // on screen. Paging on would only repeat, so read the rest once.
              await completeList(generation)
              return
            }
            // Trust the window the host says it served over the one that was
            // asked for: a shifted or overlapping page would otherwise pull the
            // next read inside it and leave rows unseen.
            offsetRef.current = nextOffsetOf(page, offset + fresh.length)
            // `manualMore` is deliberately left alone here: a reader who
            // outran a page keeps the explicit control until they use it (or a
            // fresh read resets the list), instead of the page landing under
            // their cursor and leaving them at a silent bottom.
            setState((previous) =>
              previous.status === 'ready' || previous.status === 'refreshing'
                ? { ...previous, list: { ...page, offset: previous.list.offset ?? 0, items: [...(previous.list.items ?? []), ...fresh] } }
                : previous,
            )
            // A short page can still leave the reader inside the trigger zone
            // (a tall window, a page that barely filled it). They are asking
            // to keep going, so keep going — until the rows push them out of
            // it, which is what stops this from running away. A reader who
            // outran the page is not on this path: they get the control.
            if (!manualMoreRef.current && morePagesRef.current && atBottom()) {
              // Held in a ref: a reader who closes the panel between the page
              // landing and this tick would otherwise leave a read running.
              followUpRef.current = setTimeout(() => {
                followUpRef.current = null
                void loadMorePage()
              }, 0)
            }
          } catch (failure) {
            if (paging.gen !== generation) return
            // An older host declares `list(query, limit)` and the gateway
            // refuses any field the descriptor does not name, so every page
            // read fails the same way — retrying it can never succeed. Read
            // the whole vault in one call instead.
            if (failure?.code === 'gateway/arguments-invalid') {
              markPagingRefused()
              await completeList(generation)
              return
            }
            // A failed page is not a failed panel: the rows on screen stay,
            // and the reader gets an explicit control rather than a list that
            // quietly stops short of its own count.
            setManualMore(true)
          } finally {
            if (paging.gen === generation) {
              paging.busy = false
              setLoadingMore(false)
            }
          }
        },
        [completeList, invoke, query],
      )

      /**
       * Scroll handler for the one scrolling region: ask for the next page
       * once the reader is a screenful-and-a-bit from the bottom.
       */
      const onListScroll = (event) => {
        // One scroll container serves both pages. The trail page has no list
        // to page; without this guard, scrolling it to the bottom asked the
        // password list for more rows behind the reader's back.
        if (activeTab !== TAB_PASSWORDS) return
        if (!morePagesRef.current) return
        if (!atBottom(event?.currentTarget)) return
        if (pagingRef.current.busy) {
          // Outrun: a page is already on its way, so show the explicit control
          // rather than stacking reads behind it.
          setManualMore(true)
          return
        }
        void loadMorePage()
      }

      // Pseudo-class rules (hover / focus) live in one injected stylesheet.
      useEffect(() => {
        ensureStyles()
      }, [])

      /**
       * Fetch the favicons the rows asked for, once the rows are actually up.
       *
       * The list may decide the panel costs nothing to read, the icons must not
       * be allowed to change that: each probe is a cross-site request that
       * measured 0.9–1.6 s, and every answer re-renders the panel. Doing this in
       * an idle callback keeps all of it out of the window in which the reader
       * is still deciding whether the thing works.
       *
       * The timeout is the floor, not a fallback: a busy main thread can defer
       * an idle callback for a long time, and an icon that never arrives is
       * worse than one that arrives late.
       */
      useEffect(() => {
        if (state.status !== 'ready') return undefined
        // `iconTick` re-runs this when a row queues a host and nothing else
        // moved — the detail pane's own header, for one. `state.list` is the
        // other half: a fresh page brings a fresh batch of hosts with it.
        if (!pendingIconHosts.size) return undefined
        const drain = () => {
          const hosts = [...pendingIconHosts]
          pendingIconHosts.clear()
          for (const host of hosts) {
            // Marked before the call: "asked" is what stops the queue from
            // refilling on the next render, whether or not the probe can run.
            probedIconHosts.add(host)
            const url = iconUrl(openCache.config?.config, host)
            if (url) probeIcon(url, bumpIcons)
          }
        }
        const idle = typeof requestIdleCallback === 'function' ? requestIdleCallback(drain, { timeout: 400 }) : null
        const timer = idle === null ? setTimeout(drain, 0) : null
        return () => {
          if (idle !== null && typeof cancelIdleCallback === 'function') cancelIdleCallback(idle)
          if (timer !== null) clearTimeout(timer)
        }
      }, [state.status, state.list, iconTick])

      // A queued follow-up page belongs to the mounted panel; unmounting drops
      // it rather than reading on behalf of a closed settings pane.
      useEffect(
        () => () => {
          if (followUpRef.current) clearTimeout(followUpRef.current)
          followUpRef.current = null
        },
        [],
      )

      // search is debounced; the first (empty) query loads immediately.
      // `section` is in the dependency list on purpose: moving to another place
      // is a new list, and it must appear without waiting for a keystroke. A
      // place whose answer is still cached is served by `load` itself, with no
      // round trip at all.
      useEffect(() => {
        // A keystroke must never take the search box away: `load` keeps the
        // rows on screen here, so the toolbar (and the box inside it) mounts
        // once and stays mounted while the rows are replaced.
        const timer = setTimeout(() => load(query, section), query ? 250 : 0)
        return () => clearTimeout(timer)
      }, [query, section, load])

      // The panel's three shortcuts, all of them about not having to find
      // something with the pointer: "/" and Cmd/Ctrl-K put the cursor in the
      // search box, and Escape steps back out of whatever is open — the editor
      // first, then the card. Escape used to do nothing outside the search box,
      // so leaving a card meant finding the back button; on a phone in the drill
      // layout that button is the whole way back.
      //
      // Every branch refuses to run while the keystroke is going into a form
      // field: the search box owns Escape (it clears the query), and an editor
      // input owns every key typed into it. A global handler that forgot this
      // would close the card out from under someone editing it.
      useEffect(() => {
        const onKeyDown = (event) => {
          const target = event.target
          const inField = Boolean(target && /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName))
          // Cmd-K on a Mac, Ctrl-K elsewhere. Both are checked because the panel
          // cannot know which keyboard it is being read from.
          if (event.key === 'k' || event.key === 'K') {
            if (!(event.metaKey || event.ctrlKey) || event.altKey) return
            event.preventDefault()
            searchRef.current?.focus()
            return
          }
          if (event.key === 'Escape') {
            if (inField) return
            if (editorRef.current) {
              event.preventDefault()
              closeEditorRef.current?.()
              return
            }
            if (selectedIdRef.current) {
              event.preventDefault()
              setSelectedId(null)
            }
            return
          }
          if (event.key !== '/' || event.metaKey || event.ctrlKey) return
          if (inField) return
          event.preventDefault()
          searchRef.current?.focus()
        }
        window.addEventListener('keydown', onKeyDown)
        return () => window.removeEventListener('keydown', onKeyDown)
      }, [])

      // The re-prompt grant is a countdown the host owns; the panel only
      // mirrors it so the reader can see how long the unlock lasts. It is
      // polled only while a gated entry is actually on screen — otherwise every
      // open of the panel would spend a round trip on a countdown nobody is
      // looking at.
      //
      // The answer also closes the pane again: when the window runs out, the
      // plaintext it unlocked must not stay on screen. Without this the grant
      // was only a number — the reveal flag, the narrow card/SSH/note payloads
      // and an open editor all outlived it, so a 5-minute proof left those
      // secrets readable for as long as the entry stayed selected.
      // The countdown is polled while a gated entry is on screen, and also
      // while a grant is still in force over an entry that HAS been unlocked:
      // the host's answer for an unlocked entry is the plaintext, which no
      // longer carries `repromptRequired`, so keying the poll on that flag
      // alone stopped watching the very window it is supposed to close — the
      // pane then kept the plaintext after the proof lapsed. `grant.granted`
      // is what keeps the watch alive for exactly as long as there is
      // something left to take away.
      const grantCoversEntry = grant.granted && (!selectedId || grant.entryId === null || grant.entryId === selectedId)
      const gateOnScreen = detail.status === 'ready' && (Boolean(detail.value?.repromptRequired) || grantCoversEntry)
      const grantRef = useRef(grant)
      grantRef.current = grant
      useEffect(() => {
        if (!gateOnScreen) return undefined
        let alive = true
        const tick = async () => {
          try {
            const state = await invoke('repromptGrant')
            if (!alive) return
            const next = {
              granted: Boolean(state?.granted),
              remainingMs: Number(state?.remainingMs) || 0,
              entryId: state?.granted ? (grantRef.current.entryId ?? selectedId) : null,
            }
            const wasGranted = grantRef.current.granted
            setGrant(next)
            // Only a fall from granted to not-granted is a scrub: the first
            // answer after a fresh open is `granted: false` too, and treating
            // that as an expiry would fight the unlock that just happened.
            if (wasGranted && !next.granted) {
              setRevealed(false)
              setTypeFields({})
              closeEditor()
              // The pane itself has to go back behind the gate. Clearing the
              // reveal flag only re-masked ONE row: `detail` still held the
              // host's full plaintext, so the password row's own 显示 toggle
              // put the value straight back on screen (and so did the notes
              // and custom-field rows) long after the proof expired — the
              // exact opposite of what this effect is for.
              //
              // Two steps, and the order matters. First the plaintext leaves
              // React state here, synchronously, so no rejected or slow re-read
              // can leave it readable in between. Then `detailGen` makes the
              // host answer again, which restores the authoritative gated
              // payload (id/name/type/uris only).
              setDetail((previous) => (previous.status === 'ready' ? { status: 'ready', value: gatedStub(previous.value) } : previous))
              setDetailGen((previous) => previous + 1)
            }
          } catch {
            /* the host is busy or the panel is closing; next tick retries */
          }
        }
        tick()
        const timer = setInterval(tick, 5000)
        return () => {
          alive = false
          clearInterval(timer)
        }
      }, [invoke, gateOnScreen])

      // selection loads the full reveal once; reprompt entries stay gated
      useEffect(() => {
        // Whoever asks next owns the pane: this entry's own reveal and any
        // "confirm read" begun here are stale the moment the subject changes.
        revealGenRef.current += 1
        if (!selectedId) {
          setDetail({ status: 'idle' })
          setRevealed(false)
          setRepromptPw('')
          setRepromptErr(null)
          return undefined
        }
        let alive = true
        setDetail({ status: 'loading' })
        setRevealed(false)
        setHistoryOpen(false)
        setAttachmentsOpen(false)
        // Passkey state belongs to the entry it was loaded for: a list for the
        // previous entry must not sit under the next one's name, and a pending
        // export proof must not carry over.
        setPasskeyOpen(false)
        setPasskeys(null)
        setPasskeyBusy(false)
        setPasskeyErr(null)
        setPasskeyMsg(null)
        // Narrow secrets were fetched for the previous entry; keeping them
        // would put one entry's card number on the next entry's screen.
        setTypeFields({})
        // A master password typed for the previous gated entry — even a wrong
        // one — must not sit in the next entry's input, and neither may its
        // error text. A slow authorize call for the previous entry must not
        // leave the new entry's confirm button disabled either.
        setRepromptPw('')
        setRepromptErr(null)
        setRepromptBusy(false)
        // A grant belongs to the entry it was proved for; do not let the
        // previous entry's window make this one look unlocked.
        setGrant({ granted: false, remainingMs: 0, entryId: null })
        // A row in the trash must be read as trashed: the host refuses to
        // reveal a soft-deleted entry unless the caller says it meant to.
        // The row being opened belongs to the list on screen (`listSection`),
        // not to wherever the reader may have since navigated.
        const trashView = listSectionRef.current.kind === SECTION_TRASH
        invoke('reveal', { id: selectedId, includeTrashed: trashView, skeleton: true })
          .then((value) => alive && setDetail({ status: 'ready', value }))
          .catch((failure) => alive && setDetail({ status: 'error', error: failure?.message }))
        return () => {
          alive = false
          revealGenRef.current += 1
        }
      }, [selectedId, invoke, detailGen])

      // Entering (or leaving) the drill state swaps which pane lives in the
      // scroll container. The list may have been scrolled thousands of pixels
      // down, and the container keeps that offset across the swap, so the
      // pane the reader just asked for could open part-way down — or, with a
      // short detail, past where the browser can clamp it. Starting at the top
      // is what makes "the list gave way to this entry" read as a move.
      // Tab switches are deliberately NOT here: the restore effect above owns
      // them, and this reset running after it (layout effects commit before
      // passive ones) would pin every page back to the top and quietly
      // disable the per-tab scroll memory.
      useEffect(() => {
        const node = scrollRef.current
        if (!node) return
        node.scrollTop = 0
      }, [selectedId, editor])

      // Unlock a reprompt entry: the user types the master password here and
      // the host decides. `vw/authorizeReprompt` is the only path to the gate —
      // there is no argument any caller can pass to fake it — and the answer
      // opens a window, so one verification covers the next few reads.
      const authorizeReveal = async () => {
        const generation = (revealGenRef.current += 1)
        setRepromptBusy(true)
        setRepromptErr(null)
        try {
          const result = await invoke('authorizeReprompt', {
            password: repromptPw,
            id: selectedId,
            includeTrashed: listSectionRef.current.kind === SECTION_TRASH,
          })
          if (revealGenRef.current !== generation) return
          if (!result?.authorized) {
            setRepromptErr(result?.hint ? `${result.message} ${result.hint}` : result?.message || t('repromptWrong'))
            return
          }
          // Do not keep the plaintext on screen after a successful check.
          setRepromptPw('')
          setGrant({ granted: true, remainingMs: Number(result.remainingMs) || 0, entryId: selectedId })
          setDetail({ status: 'ready', value: result.view })
          setRevealed(true)
        } catch (failure) {
          if (revealGenRef.current !== generation) return
          setRepromptErr(failure?.message ?? t('repromptWrong'))
        } finally {
          if (revealGenRef.current === generation) setRepromptBusy(false)
        }
      }

      /**
       * Passkey metadata is loaded on demand: opening an entry must not pay a
       * second RPC for a section nobody asked for.
       */
      const loadPasskeys = async (id) => {
        if (passkeyOpen) {
          setPasskeyOpen(false)
          return
        }
        setPasskeyOpen(true)
        if (passkeys !== null) return
        const generation = revealGenRef.current
        setPasskeyBusy(true)
        setPasskeyErr(null)
        try {
          const result = await invoke('passkeys', {
            id,
            includeTrashed: listSectionRef.current.kind === SECTION_TRASH,
          })
          if (revealGenRef.current !== generation) return
          setPasskeys(result?.passkeys ?? [])
        } catch (failure) {
          if (revealGenRef.current !== generation) return
          setPasskeyErr(failure?.message ?? String(failure))
        } finally {
          if (revealGenRef.current === generation) setPasskeyBusy(false)
        }
      }

      /**
       * Export one passkey. The host writes the private key to a 0600 file and
       * answers with the path; this component never receives key material.
       */
      const exportPasskey = async (credentialId) => {
        const id = selectedId
        if (!id) return false
        const generation = revealGenRef.current
        setPasskeyBusy(true)
        setPasskeyErr(null)
        setPasskeyMsg(null)
        try {
          const result = await invoke('passkeyExport', {
            id,
            credentialId: credentialId ?? '',
            includeTrashed: listSectionRef.current.kind === SECTION_TRASH,
          })
          if (revealGenRef.current !== generation) return false
          setPasskeyMsg(t('passkeyExported').replace('{path}', result?.path ?? ''))
          return true
        } catch (failure) {
          if (revealGenRef.current !== generation) return false
          setPasskeyErr(failure?.hint ? failure.message + ' ' + failure.hint : failure?.message ?? String(failure))
          return false
        } finally {
          if (revealGenRef.current === generation) setPasskeyBusy(false)
        }
      }

      /**
       * Pull one narrow class of secret (card / identity / sshKey / secureNote)
       * on demand. `field=all` reports only that the class exists, so the panel
       * asks for the payload itself the first time the reader clicks — the same
       * reason the tool surface forces a caller to be specific.
       */
      const readTypeField = async (id, field) => {
        const generation = revealGenRef.current
        const trashView = listSectionRef.current.kind === SECTION_TRASH
        setTypeFields((previous) => ({ ...previous, [field]: { status: 'loading' } }))
        try {
          const value = await invoke('reveal', { id, field, includeTrashed: trashView })
          if (revealGenRef.current !== generation) return
          setTypeFields((previous) => ({ ...previous, [field]: { status: 'ready', value: value?.[field] ?? null } }))
        } catch (failure) {
          if (revealGenRef.current !== generation) return
          setTypeFields((previous) => ({ ...previous, [field]: { status: 'error', error: failure?.message } }))
        }
      }

      const move = (delta) => {
        if (!visibleRows.length) return
        const index = visibleRows.findIndex((item) => item.id === selectedId)
        const next = index < 0 ? (delta > 0 ? 0 : visibleRows.length - 1) : Math.max(0, Math.min(visibleRows.length - 1, index + delta))
        setSelectedId(visibleRows[next].id)
      }

      /** The label of a folder id, for the row subtitle and the move step. */
      const folderLabel = (folderId) => {
        if (!folderId) return t('folderUnfiled')
        const match = folders.find((entry) => entry.id === folderId)
        return match ? match.name : t('folderUnfiled')
      }

      /**
       * The move step's folder choices, in the same order the sidebar shows
       * them. The unfiled bucket is not one of them: it is the absence of a
       * folder, and the list offers "no folder" under its own id (`null`).
       */
      const folderOptions = () => folders.filter((entry) => entry.id !== SECTION_UNFILED)

      /** The write tier: the panel only offers writes it can actually make. */
      const canWrite = accessMode === 'ask' || accessMode === 'auto'

      // ── the editor ───────────────────────────────────────────────────────────
      // The editor is the one place in the panel that holds plaintext the list
      // never saw: a password, a card number, a private key. So it opens on an
      // explicit click, it asks the host for the whole record in one round trip
      // (`vw/draft`), and a save names exactly the fields that changed — which
      // is what keeps an edit from disturbing the passkeys, attachments and
      // password history the form never showed.

      /**
       * Turn the host's draft into form values. Text areas are joined with
       * newlines, and a missing object becomes an empty one rather than
       * being left undefined (React would then treat the control as uncontrolled).
       */
      const formFromDraft = (draft) => ({
        type: draft.type,
        name: draft.name ?? '',
        username: draft.username ?? '',
        password: draft.password ?? '',
        totp: '',
        uris: (draft.uris ?? []).join('\n'),
        notes: draft.notes ?? '',
        favorite: Boolean(draft.favorite),
        reprompt: Number(draft.reprompt ?? 0) ? 1 : 0,
        folderId: draft.folderId ?? '',
        fields: (draft.fields ?? []).map((field) => ({ name: field?.name ?? '', value: field?.value ?? '', type: Number(field?.type ?? 0) })),
        card: { ...blankForm('card').card, ...(draft.card ?? {}) },
        identity: { ...(draft.identity ?? {}) },
        sshKey: { ...blankForm('sshKey').sshKey, ...(draft.sshKey ?? {}) },
      })

      /**
       * The reverse: form values back into the shape `vw/draft` answers with.
       *
       * Needed after a save, where the form replaces the draft as the baseline
       * (see saveEditor). It deliberately carries only what the form holds, so
       * the fields the editor never draws — password history, attachments,
       * the secure-note body — are dropped from state rather than kept around
       * decrypted for the rest of the session.
       */
      const draftFromForm = (form) => ({
        type: form?.type,
        name: form?.name ?? '',
        username: form?.username ?? '',
        password: form?.password ?? '',
        uris: String(form?.uris ?? '').split('\n').map((uri) => uri.trim()).filter(Boolean),
        notes: form?.notes ?? '',
        favorite: Boolean(form?.favorite),
        reprompt: Number(form?.reprompt ?? 0) ? 1 : 0,
        folderId: form?.folderId ?? '',
        fields: (form?.fields ?? []).map((field) => ({ name: field?.name ?? '', value: field?.value ?? '', type: Number(field?.type ?? 0) })),
        card: { ...(form?.card ?? {}) },
        identity: { ...(form?.identity ?? {}) },
        sshKey: { ...(form?.sshKey ?? {}) },
      })

      /**
       * The fields an edit changed, and nothing else. Every key here is a
       * gateway parameter of `vw/update` / `vw/create` — flat, never nested
       * under a `patch` object, because the gateway rejects what its
       * parameter list does not declare.
       */
      const diffOf = (draft, form) => {
        // Compare like with like. The reader's form has already been through
        // `formFromDraft` (uris joined to text, a null card/identity/sshKey
        // turned into an empty object), so diffing it against the RAW draft
        // compared two different shapes and reported every field as changed —
        // a save that changed nothing still sent a PUT and both syncs.
        const base = formFromDraft(draft ?? {})
        const input = { name: String(form.name ?? '').trim() }
        const changed = (key) => JSON.stringify(base[key]) !== JSON.stringify(form[key])
        if (changed('name')) input.name = String(form.name ?? '').trim()
        else delete input.name
        if (changed('username')) input.username = String(form.username ?? '')
        if (changed('password')) input.password = String(form.password ?? '')
        if (form.totp) input.totp = String(form.totp)
        if (changed('uris')) input.uris = String(form.uris ?? '').split('\n').map((uri) => uri.trim()).filter(Boolean)
        if (changed('notes')) input.notes = String(form.notes ?? '')
        if (changed('favorite')) input.favorite = Boolean(form.favorite)
        if (changed('reprompt')) input.reprompt = Number(form.reprompt) ? 1 : 0
        const folderId = String(form.folderId ?? '')
        if (folderId !== String(base.folderId ?? '')) input.folderId = folderId || null
        if (changed('fields')) {
          input.fields = (form.fields ?? []).filter((field) => field.name || field.value)
          // The editor sends the whole list (it has add/remove rows), while the
          // host's default merge would resurrect a row the reader deleted. This
          // flag makes a missing row a deletion; a partial tool patch still
          // omits it and keeps merge semantics.
          input.replaceFields = true
        }
        if (changed('card')) input.card = form.card
        if (changed('identity')) input.identity = form.identity
        if (changed('sshKey')) input.sshKey = form.sshKey
        return input
      }

      /** Close the editor without touching the entry. */
      const closeEditor = () => {
        // A draft still in flight belongs to the editor being closed.
        editorGenRef.current += 1
        setEditor(null)
        setEditorBase(null)
        setEditorForm(null)
        setEditorLoading(false)
        setEditorBusy(false)
        setEditorResult(null)
        setEditorStale(false)
      }
      // The key handler closes the editor on Escape, and it is registered once;
      // this is how it reaches a function that is rebuilt on every render.
      closeEditorRef.current = closeEditor

      /**
       * Drop every view that belongs to the signed-in account. Called when a
       * session is reset, a login screen replaces the vault, or an account
       * switch is about to happen: without it the old account's selected row,
       * decrypted detail panes, editor form, overview counts and folder names
       * stayed mounted and were painted under the new account.
       */
      const resetVaultView = () => {
        revealGenRef.current += 1
        setSelectedId(null)
        setDetail({ status: 'idle' })
        setTypeFields({})
        setGrant({ granted: false, remainingMs: 0, entryId: null })
        setOverview(null)
        setFolders([])
        setWriteState({ status: 'idle', id: null })
        setPendingWrite(null)
        setMoveTarget(null)
        setDetailGen((value) => value + 1)
        closeEditor()
      }

      /**
       * Open the editor on an existing entry. The draft is asked for over
       * `vw/draft`, which answers the reprompt gate with a `repromptRequired`
       * stub instead of the plaintext — the panel then says so, rather than
       * showing a form that could not be filled.
       */
      const openEditor = async (item) => {
        const id = item?.id
        if (!id) return
        const generation = (editorGenRef.current += 1)
        // The row's own `type` rides along: the draft is a round trip away,
        // and until it lands this is the only thing that knows whether the
        // entry is a login or a card. Without it the form was built for
        // 'login' first and rebuilt once the draft arrived.
        setEditor({ id, mode: 'edit', type: item?.type })
        setEditorBase(null)
        setEditorForm(null)
        setEditorResult(null)
        setEditorStale(false)
        setEditorBusy(false)
        setEditorLoading(true)
        try {
          const draft = await invoke('draft', { id })
          // A late answer for an entry the reader has already left must not
          // paint over the one they are looking at now.
          if (editorGenRef.current !== generation) return
          if (draft?.repromptRequired) {
            setEditorLoading(false)
            setEditorResult({ status: 'reprompt', id, name: draft.name })
            return
          }
          setEditorBase(draft)
          setEditorForm(formFromDraft(draft))
          setEditorLoading(false)
        } catch (failure) {
          if (editorGenRef.current !== generation) return
          setEditorLoading(false)
          setEditorResult({ status: 'error', id, error: failure?.message ?? String(failure) })
        }
      }

      /** Open the editor on a new entry of `type`. */
      const openCreator = (type) => {
        // A creator is not waiting on any draft, so one that arrives late
        // must not fill the blank form the reader just opened.
        editorGenRef.current += 1
        setEditor({ id: null, mode: 'create', type: type ?? 'login' })
        setEditorBase(null)
        setEditorForm(blankForm(type ?? 'login'))
        setEditorResult(null)
        setEditorStale(false)
        setEditorBusy(false)
        setEditorLoading(false)
      }

      /**
       * Run a write, riding out a dropped connection.
       *
       * `connection.rpc.call` is a plain fetch: when the socket dies before the
       * answer arrives the browser rejects with its own TypeError, and the panel
       * had no way to tell that apart from the host refusing the write. On a
       * phone that happens for reasons the reader cannot control — the LAN proxy
       * closes the client connection after every response, a host restart lands
       * mid-request, the radio drops while the request is in flight — and the write
       * itself is idempotent from this side: an `update` carries the revision it
       * started from (the server refuses a stale one), and a retried `update` of
       * the same fields leaves the same entry. So a transport failure is retried
       * a couple of times before the reader is told anything.
       *
       * Only transport failures are retried. A host answer — a refusal, a
       * conflict, a validation error — is final and returned at once: retrying
       * those is exactly what the write path's own comments warn against.
       */
      const writeWithRetry = async (run, attempts = 3) => {
        let lastFailure = null
        for (let attempt = 0; attempt < attempts; attempt++) {
          try {
            return await run()
          } catch (failure) {
            if (!isTransportFailure(failure)) throw failure
            lastFailure = failure
            // Back off a little: the usual cause is a connection that just went
            // away, and the next attempt opens a fresh one.
            if (attempt < attempts - 1) await new Promise((resolve) => setTimeout(resolve, 350 * (attempt + 1)))
          }
        }
        throw lastFailure
      }

      /**
       * Save the open editor.
       *
       * The host already runs the write behind the access gate, so `readonly`
       * is refused there and its message is what the reader sees. A write that
       * succeeds is reported at once — the host folds the change into its own
       * vault before it answers and refreshes in the background, so there is
       * nothing left for this panel to wait for. The rows are re-read afterwards
       * for the counts and the list, and a failure there is not a failed write.
       */
      const saveEditor = async () => {
        const open = editor
        const form = editorForm
        if (!open || !form) return
        // A save that outlives its editor must not paint into the next one:
        // Escape (or opening another entry) bumps the generation mid-flight,
        // and every landing below checks before it writes state.
        const generation = editorGenRef.current
        const superseded = () => editorGenRef.current !== generation
        const name = String(form.name ?? '').trim()
        if (!name) {
          setEditorResult({ status: 'error', id: open.id, error: t('editorNameRequired') })
          return
        }
        setEditorBusy(true)
        setEditorResult(null)
        try {
          let answer
          if (open.mode === 'create') {
            // create is not idempotent: a retry after a response lost on the
            // wire would create a second entry. Let the operator decide
            // whether to retry after checking the list.
            answer = await invoke('create', { input: { ...form, name } })
          } else {
            const input = diffOf(editorBase, form)
            // Nothing actually changed: the vault already holds exactly this
            // entry, so there is no write to make and nothing to refresh.
            // Saying so IS the answer — the alternative was a real PUT for a
            // save the reader never made.
            if (!Object.keys(input).length) {
              setEditorBusy(false)
              setEditorResult({ status: 'unchanged', id: open.id, name })
              return
            }
            answer = await writeWithRetry(() => invoke('update', { id: open.id, input }))
          }
          // The editor this save belongs to may be gone (Escape, another
          // entry opened): a late landing must not paint into its successor.
          if (superseded()) return
          // The write landed, so the success is said NOW. The host folds the
          // saved cipher into its own vault before it answers and refreshes in
          // the background (see lib/mutations.js #apply), and the panel used to
          // ask for a SECOND full sync here and print the success only after it
          // — 2.7~16 s of the reader staring at a form that had in fact been
          // saved. That call is gone. A syncWarning the host still reports on a
          // degraded path is carried through as before.
          setEditorResult({
            status: 'saved',
            id: open.id,
            name: answer?.name ?? name,
            revisionDate: answer?.revisionDate ?? null,
            ...(answer?.syncWarning ? { syncWarning: answer.syncWarning } : {}),
          })
          setEditorBusy(false)
          // The rows, the counts and the open entry all describe the entry that
          // just changed, so they are read again. Both are cheap next to the
          // write, and neither may turn a write that already landed into a
          // failure — the reader would retry a save that is on the server.
          try {
            void refreshOverview()
            await load(query, sectionRef.current)
          } catch {
            /* the write landed; a failed re-read is not a failed write */
          }
          if (superseded()) return
          if (open.mode === 'create') {
            closeEditor()
          } else {
            // An edit keeps the form open — the reader may still be working
            // through it — so the whole decrypted record must not keep sitting
            // in state behind it. `editorBase` was the host's ENTIRE draft,
            // including what this form never draws: `passwordHistory` (every
            // retired password, in the clear), `attachments` and `secureNote`.
            // Rebuilding it from the form drops exactly those, keeps the diff
            // working for a further edit (same shape, same values), and leaves
            // 保存成功 on screen. The password and TOTP inputs are cleared for
            // the same reason: both are documented as "leave empty to keep",
            // so an empty one writes nothing and holds no secret.
            // The base must match the CLEARED form: rebuilt from the stale
            // form it would still hold the old password, so the next diff saw
            // the cleared input as a change and sent '' — which the write path
            // treats as "remove the password" (data loss on a second save).
            setEditorBase(draftFromForm({ ...form, name, password: '', totp: '' }))
            setEditorForm((previous) => (previous ? { ...previous, password: '', totp: '' } : previous))
          }
        } catch (failure) {
          if (superseded()) return
          setEditorBusy(false)
          // The host refuses a write whose own copy has moved on, and says so
          // with `stale_revision` — a conflict, not a failure. The editor says
          // the same thing and stops offering the save: retrying it would
          // overwrite whatever changed in the meantime.
          const code = failure?.code
          if (code === 'stale_revision' || /已被其他客户端修改/.test(String(failure?.message ?? ''))) {
            setEditorStale(true)
            setEditorResult({ status: 'error', id: open.id, error: t('editorStale') })
            return
          }
          // A transport failure arrives with no envelope from the host: the
          // browser's own fetch rejected, and it names the engine's wording
          // ("Load failed" on WebKit/iOS, "Failed to fetch" on Chromium). It
          // means one thing here — the request never arrived, nothing was
          // written — so it gets advice the reader can act on instead of an
          // engine string. Anything else is a real answer from the host and
          // keeps the host's own text.
          if (isTransportFailure(failure)) {
            setEditorResult({ status: 'error', id: open.id, error: t('editorSaveOffline'), retryable: true })
            return
          }
          setEditorResult({ status: 'error', id: open.id, error: failure?.message ?? String(failure) })
        }
      }


      /** The entry a write is about: the open one, or just its row. */
      const targetOf = (id) => (state.status === 'ready' || refreshing ? items().find((item) => item.id === id) : undefined) ?? (detail.value?.id === id ? detail.value : undefined)

      const closeWrite = () => {
        setPendingWrite(null)
        setMoveTarget(null)
      }

      /**
       * What the entry is now: trashed wins over archived, because a trashed
       * entry is out of the vault either way and "restore" is the only move
       * that means anything for it.
       */
      const writeStateOf = (item) => (item?.trashed ? 'trashed' : item?.archived ? 'archived' : 'normal')

      /**
       * Run a write and repaint from it.
       *
       * Everything goes through the host's own guard (readonly is refused
       * there, not only hidden here), and a write says nothing about the
       * revision it started from: when another client changed the entry in the
       * meantime the host answers `stale_revision`, which is a conflict to
       * report — not a failure to retry.
       */
      const runWrite = async (item, write) => {
        if (!item) return
        setWriteState({ status: 'saving', id: item.id })
        try {
          if (write.kind === 'archive' || write.kind === 'unarchive') {
            const input = { archived: write.kind === 'archive' }
            await invoke('update', { id: item.id, input })
          } else if (write.kind === 'trash') {
            await invoke('remove', { id: item.id })
          } else if (write.kind === 'restore') {
            await invoke('restore', { id: item.id })
          } else if (write.kind === 'move') {
            const input = { folderId: write.folderId }
            await invoke('update', { id: item.id, input })
          }
          setWriteState({ status: 'done', id: item.id })
          // A write invalidates every cached section: the row may have moved
          // between folders/archive/trash and the counts were just refreshed.
          openCache.sections.clear()
          // A trashed entry is no longer a live row; leaving its detail open
          // makes the next reveal call fail with the "in trash" error page.
          if (write.kind === 'trash') setSelectedId(null)
          setDetailGen((value) => value + 1)
          // The counts moved with the entry, so they are read again beside the
          // rows — a move between folders is exactly what a badge is for.
          void refreshOverview()
          await load(query, sectionRef.current)
        } catch (failure) {
          setWriteState({ status: 'error', id: item.id, error: failure?.message ?? String(failure) })
        }
      }

      /** Ask first: the confirmation is the only path into `runWrite`. */
      const confirmWrite = () => {
        const pending = pendingWrite
        if (!pending) return
        const item = targetOf(pending.id)
        setPendingWrite(null)
        void runWrite(item, pending)
      }

      /**
       * A write's message. The host already translates its refusals (readonly
       * says how to unlock writes, a conflict says to re-read), so its text is
       * the one to show; the fallback covers a thrown value without one.
       */
      const writeMessage = (failure) => (failure?.error ? String(failure.error) : failure?.message ? String(failure.message) : t('writeFailed'))

      /**
       * The question a pending write asks. Each action has its own sentence:
       * "move" needs the destination in it, or the confirmation says nothing
       * about where the entry is going.
       */
      const confirmText = (write) => {
        if (write.kind === 'trash') return t('confirmTrash')
        if (write.kind === 'restore') return t('confirmRestore')
        if (write.kind === 'archive') return t('confirmArchive')
        if (write.kind === 'unarchive') return t('confirmUnarchive')
        return t('confirmMoveFolder').replace('{folder}', write.label ?? t('moveNone'))
      }

      /** One labelled select — the move step's folder choice. */
      const filterSelect = (label, tag, value, onChange, options) =>
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: 6, color: TOKEN.text2 } },
          h('span', null, label),
          h('select', { [tag]: '', style: S.filterSelect, value, onChange }, options),
        )

      /**
       * One place in the sidebar: the same three-part row everywhere, so the
       * counts line up whether the place is a type, a folder or the trash.
       *
       * Deliberately not `role="option"` and deliberately not a button in the
       * list's sense: the sidebar is a navigation surface, and the browser test
       * (and a screen reader) must be able to tell its rows from the entry rows
       * by role alone.
       */
      const navRow = (target, iconName, label, count) => {
        const current = sameSection(target, section)
        return h(
          'button',
          {
            key: sectionKeyOf(target),
            type: 'button',
            'data-vw-section': sectionKeyOf(target),
            'aria-current': current ? 'true' : undefined,
            style: current ? { ...S.navRow, ...S.navRowActive } : S.navRow,
            onClick: () => goSection(target),
          },
          h(
            'span',
            {
              'data-vw-section-icon': iconName,
              style: current ? { ...S.navIcon, ...S.navIconActive } : S.navIcon,
              'aria-hidden': 'true',
            },
            // The rail is the one surface drawn in the reference dialect; see
            // RAIL_ICON_SHAPES for why it does not share navGlyph.
            railGlyph(iconName),
          ),
          h('span', { 'data-vw-section-label': '', style: S.navLabel }, label),
          Number.isFinite(Number(count))
            ? h('span', { 'data-vw-section-count': '', style: current ? { ...S.navCount, ...S.navCountActive } : S.navCount }, String(count))
            : null,
        )
      }

      /**
       * The sidebar.
       *
       * Its counts are the host's own (`vw/overview`), which is the whole
       * reason the read exists: a count taken from the page that happens to be
       * loaded would say "3" for a folder with 300 entries. Until that answer
       * arrives — and forever, on a host that predates the method — the
       * sidebar degrades to the one place that needs no counts at all, rather
       * than to a menu of guesses.
       */
      /**
       * The rail's shape while the counts are still in flight.
       *
       * Every place in this rail is a row of the same three parts: a mark, a
       * label, a count. Until the host has said which places exist, the rail
       * draws those rows and nothing else — a skeleton of the answer, in the
       * answer's own metrics.
       *
       * It used to draw the three structural places as REAL rows and ghost
       * only what came after them, which made the loading rail a hybrid: three
       * finished rows sitting on a block of placeholders. That seam is the
       * "有点突兀" this rewrite answers — the eye reads two stacked objects
       * rather than one rail counting. 全部条目 / 收藏 / 验证码 are not more
       * certain than the rest while the read is in flight; they only LOOK
       * certain because they need no count. So they wait in the same form as
       * everything else.
       *
       * Eleven slots, and the number is measured rather than guessed: three
       * places, a heading and two types, a heading and four folder-ish rows is
       * what this vault's rail holds (9 rows at 36px + 2 headings at 30px +
       * gaps + the rail's own padding and hairline = the 418px the real rail
       * takes). The equal height is the whole point — the answer replaces the
       * skeleton slot for slot, so nothing below the rail moves when it lands,
       * and the rows can fade in where the bars were instead of arriving as a
       * new layout. A vault with more folders simply grows past it: there is
       * no height cap here, because a cap would clip.
       */
      const navPlaceholders = () => {
        // A ghost row in the real row's metrics, part for part. The label slot
        // keeps the real label's line box — the bar is an inline-block inside
        // it, so the strut of the 13px font still sets the row's height and the
        // ghost is the same 36px the real row is, at any zoom level. Writing a
        // fixed 36px here instead would drift the moment the host's font
        // metrics changed, and nine rows of drift is a jump, which is the one
        // thing this block exists to prevent.
        const row = (key) =>
          h(
            'div',
            {
              key,
              'data-vw-ghost-row': '',
              'aria-hidden': 'true',
              style: { ...S.navRow, cursor: 'default', pointerEvents: 'none' },
            },
            h('span', { style: S.navIcon }, h('span', { style: { ...S.skeletonBar, width: 11, height: 11, borderRadius: 3 } })),
            h(
              'span',
              { style: S.navLabel },
              h('span', { style: { ...S.skeletonBar, display: 'inline-block', verticalAlign: 'middle', width: 56, height: 9 } }),
            ),
            // The count's slot, ghosted as the DIGITS rather than as the chip
            // they sit in. Ghosting the whole pill made the skeleton's right
            // column a column of solid blocks, heavier than the faint chip the
            // real rows draw — the placeholder outweighed the answer it was
            // standing in for. A short bar at the same right edge says "a
            // number goes here" at the same weight as the rest of the ghost.
            h(
              'span',
              // 20px tall: the real chip is 20px and it is the tallest thing in a
              // real row, so it is what sets that row's 36px. A slot shorter than
              // the chip would make every ghost row 2px short — 18px across nine
              // rows, which is exactly the jump this skeleton exists to avoid.
              { style: { flex: 'none', display: 'inline-flex', alignItems: 'center', justifyContent: 'flex-end', width: 22, height: 20 } },
              h('span', { style: { ...S.skeletonBar, width: 16, height: 8 } }),
            ),
          )
        const group = (key) =>
          h(
            'div',
            { key, 'data-vw-ghost-group': '', 'aria-hidden': 'true', style: S.navGroup },
            h('span', { style: { ...S.skeletonBar, display: 'inline-block', verticalAlign: 'middle', width: 42, height: 8 } }),
          )
        // The wrapper carries `data-vw-skeleton` (the one shared pulse) and no
        // height of its own: it is exactly as tall as the slots inside it.
        return h(
          'div',
          { key: 'nav-ghost', 'data-vw-skeleton': '', 'aria-hidden': 'true', style: { display: 'flex', flexDirection: 'column', gap: 2 } },
          row('p1'), row('p2'), row('p3'),
          group('g-types'), row('t1'), row('t2'),
          group('g-folders'), row('f1'), row('f2'), row('f3'), row('f4'),
        )
      }

      const nav = () => {
        // One lookup table per render instead of four linear scans over the same
        // list. The list is short, but this runs on every keystroke and every
        // icon probe, and a Map read is the same shape at any vault size.
        const sectionsById = new Map((overview?.sections ?? []).map((entry) => [entry.id, entry]))
        const byId = (id) => sectionsById.get(id)
        // Nothing is known yet: draw the whole rail as one skeleton, not as
        // three finished rows above a block of placeholders.
        //
        // The three structural places are certain to exist, but a count is
        // certain not to — and a rail that shows three complete rows and then
        // re-renders all of them once the numbers land was doing the thing this
        // file keeps trying to stop: changing its content in place, a frame
        // apart, for no reason the reader can see. One shape from the first
        // frame, filled in when the answer arrives.
        if (!overview) {
          return h(
            'nav',
            { 'data-vw-nav': '', style: S.nav, 'aria-label': t('navSections'), 'aria-busy': 'true' },
            navPlaceholders(),
          )
        }
        const places = [navRow(DEFAULT_SECTION, 'all', t('sectionAll'), overview?.items)]
        // 收藏 and 验证码 are STRUCTURAL: they exist in every vault, whatever
        // the counts say, so they are drawn before the overview arrives.
        //
        // They used to wait for it along with everything else, which meant the
        // sidebar rendered one row, then re-rendered at full height a moment
        // later — measured here as a 48px → 418px jump about 160ms after the
        // panel opened. That jump is the "闪一下" this change is about: it is
        // not an animation, it is the layout changing its mind, and no
        // transition on top of it can hide it. The counts are simply blank
        // until they are known (the pill renders nothing rather than a 0 that
        // would be a lie), so the rows are the same height the whole time.
        places.push(navRow({ kind: SECTION_FAVORITES, value: '' }, 'favorites', t('sectionFavorites'), byId('favorites')?.count))
        places.push(navRow({ kind: SECTION_TOTP, value: '' }, 'totp', t('sectionTotp'), byId('totp')?.count))
        // The read failed and no retry is coming: the rail keeps its three
        // structural places and stops claiming to be busy. Ghosts here would be
        // a placeholder for something that is never going to arrive, which is
        // the shape of a hung panel — the one thing this file spends its length
        // trying to avoid.
        if (overview.failed) {
          return h('nav', { 'data-vw-nav': '', style: S.nav, 'aria-label': t('navSections') }, places)
        }
        const types = overview.types ?? []
        if (types.length) {
          places.push(h('div', { key: 'g-types', 'data-vw-nav-group': 'types', style: S.navGroup }, `${t('sectionTypes')} (${types.length})`))
          for (const type of types) {
            // A type this bundle has no word for still gets a row, under the
            // host's own label: an entry must not vanish from the menu just
            // because it is a kind of entry the panel had not seen before.
            const key = TYPE_LABEL_KEYS[type.id]
            places.push(navRow({ kind: SECTION_TYPE, value: type.id }, TYPE_ICON_NAMES[type.id] ?? 'entry', key ? t(key) : type.label ?? String(type.id), type.count))
          }
        }
        const folderList = overview.folderList ?? []
        const folderCount = Number(overview.folderCount ?? folderList.length)
        if (folderCount || Number(overview.unfiled ?? 0)) {
          places.push(h('div', { key: 'g-folders', 'data-vw-nav-group': 'folders', style: S.navGroup }, `${t('sectionFolders')} (${folderCount})`))
          for (const folder of folderList) {
            places.push(navRow({ kind: SECTION_FOLDER, value: folder.id }, 'folder', folder.name, folder.count))
          }
          places.push(navRow({ kind: SECTION_UNFILED, value: '' }, 'unfiled', t('sectionUnfiled'), overview.unfiled))
        }
        places.push(navRow({ kind: SECTION_ARCHIVE, value: '' }, 'archive', t('sectionArchive'), byId('archive')?.count ?? overview.archived))
        places.push(navRow({ kind: SECTION_TRASH, value: '' }, 'trash', t('sectionTrash'), byId('trash')?.count ?? overview.trashed))
        return h('nav', { 'data-vw-nav': '', style: S.nav, 'aria-label': t('navSections') }, places)
      }

      /**
       * Read the sidebar's counts again, outside `load`.
       *
       * The refresh button and a finished write both change what the places
       * hold, so the badges have to follow them — a folder that just gained an
       * entry must not keep the count it had before the move. A host without
       * the method leaves the sidebar exactly as it was.
       */
      const refreshOverview = async () => {
        const identity = cacheKey(openCache.config?.config)
        try {
          const payload = await withTimeout(invoke('overview'), OVERVIEW_TIMEOUT_MS, 'overview')
          openCache.overview = { key: identity, overview: payload, at: Date.now() }
          setOverview(payload)
        } catch {
          /* an older host, or a read that failed: keep the counts on screen */
        }
      }

      /**
       * The one manual sync action: pull the server's changes, then re-read the
       * visible list and the sidebar counts. The status chip is display-only;
       * this button owns the network operation so there is only one entry.
       */
      const syncAndRefresh = async () => {
        if (syncState.status === 'syncing') return
        setSyncState((previous) => ({ ...previous, status: 'syncing', error: null }))
        let result
        try {
          // Routine refresh, not a repair: ask the host for the incremental
          // path so an unchanged account skips the full download. The chip
          // still reports the sync, but a no-op refresh must not repaint the
          // list as if it had been reloaded.
          result = await invoke('sync', { force: false })
          setSyncState({ status: 'idle', count: result?.items ?? null, at: Date.now(), error: null })
        } catch (failure) {
          setSyncState({ status: 'failed', count: null, at: Date.now(), error: failure?.message ?? String(failure) })
          return
        }
        // Any section snapshot taken before this sync is stale now. Clearing
        // them makes the next section switch ask the host instead of painting
        // a cached list that no longer matches the refreshed counts.
        if (result?.changed !== false) openCache.sections.clear()
        // `quiet` keeps the rows on screen for an unchanged vault: the click
        // already gets its feedback from the chip, and a refresh that found
        // nothing must not flash the list through 'refreshing'.
        // The re-read takes the query from the ref, not this closure: a sync
        // that runs for seconds must not repaint the list with the rows of a
        // search the reader typed after clicking, whose own (newer) answer the
        // generation guard would then discard.
        await readVault(queryRef.current, { quiet: result?.changed === false })
        void refreshOverview()
      }

      const toolbar = h(
        'div',
        { style: S.toolbar, 'data-vw-toolbar': '' },
        h('input', {
          ref: searchRef,
          'data-vw-search': '',
          style: { ...S.input, width: '100%', minWidth: 0 },
          type: 'search',
          value: query,
          placeholder: t('searchPlaceholder'),
          // The shortcuts used to sit in the placeholder and were the first
          // thing truncated on a phone; a tooltip keeps them reachable.
          title: t('searchHint'),
          'aria-label': t('search'),
          onChange: (event) => setQuery(event.target.value),
          onKeyDown: (event) => {
            if (event.key === 'Escape') setQuery('')
            if (event.key === 'ArrowDown') {
              event.preventDefault()
              move(1)
            }
            if (event.key === 'ArrowUp') {
              event.preventDefault()
              move(-1)
            }
          },
        }),
        // A sync the reader asked for reads through: `readVault` goes to the
        // host unconditionally, so the answer cannot come from the cache the
        // button exists to doubt.
        // The chip's slot is always filled, so the toolbar's four tracks never
        // re-measure. While the first read runs the report is still null, and
        // the placeholder used to be invisible (visibility:hidden) — which on
        // a slow probe read as the whole chip missing. It is now a real pill
        // in the chip's own metrics, honest about waiting, muted so it cannot
        // be mistaken for a settled state; it turns into the live chip the
        // moment a report lands.
        state.status === 'ready' || refreshing
          ? h(SyncChip, { report: state.report, t, syncState })
          : h('span', {
              'data-vw-chip-ghost': '',
              'aria-hidden': 'true',
              style: { ...S.chip, borderColor: TOKEN.idle, color: TOKEN.text2 },
            }, h('span', { 'data-vw-sync-dot': 'idle', style: { ...S.dot, background: TOKEN.idle, color: TOKEN.idle } }), t('syncNow')),
        // The slot stays filled so the four-track toolbar never re-measures,
        // but it now carries only the in-flight word while a refresh runs —
        // the entry total is deliberately not shown at rest. `aria-live`
        // keeps the refresh state announced; `overflow: visible` keeps the
        // word from clipping where the neighbouring actions cannot give width.
        h('span', { style: { ...S.note, whiteSpace: 'nowrap', overflow: 'visible', textOverflow: 'clip' }, 'aria-live': 'polite' }, refreshing ? t('refreshing') : ''),
        h(
          'div',
          // Named, because a narrow panel moves this cell to its own track and
          // "the last child" would silently stop meaning it the day a fifth
          // control joins the row.
          { style: S.toolbarActions, 'data-vw-actions': '' },
          // Icon-only actions, from the same 16×16 line-art table the sidebar
          // rail uses. The words cost a whole third row on a phone and squeezed
          // the count beside them; the glyphs keep the row one line at every
          // width. Each keeps its accessible name and tooltip, so nothing is
          // lost for a screen reader or a first-time reader.
          canWrite && !editor
            ? h('button', { type: 'button', 'data-vw-new': '', title: t('newEntry'), 'aria-label': t('newEntry'), style: S.iconButton, onClick: () => openCreator('login') }, navGlyph('newEntry', 14))
            : null,
          h('button', { type: 'button', title: t('openSetup'), 'aria-label': t('openSetup'), style: S.iconButton, onClick: () => setShowSetup(true) }, navGlyph('settings', 14)),
          // One manual entry: pull server changes, then re-read the list and
          // the sidebar counts. The old refresh only re-read the view, which
          // looked like a second sync button next to the status chip.
          h('button', {
            type: 'button',
            'data-vw-sync-action': '',
            title: t('refresh'),
            'aria-label': t('refresh'),
            disabled: syncState.status === 'syncing',
            style: syncState.status === 'syncing' ? { ...S.iconButton, opacity: 0.55, cursor: 'progress' } : S.iconButton,
            onClick: () => { void syncAndRefresh() },
          }, navGlyph('refresh', 14)),
        ),
      )

      // The place the ROWS belong to — see `listSection`. Every "what is this
      // row" decision below reads this rather than `section`, so a switch to
      // 验证码 cannot re-skin the previous place's rows as code rows and leave
      // them polling for codes.
      const rowSection = listSection
      const list = h(
        'div',
        {
          'data-vw-list': '',
          style: S.list,
          role: 'listbox',
          'aria-label': t('panelTitle'),
          // Keyed by the place ONLY: switching 全部条目 → 验证码 must re-mount
          // the list so the row stagger runs again (a redraw of the same
          // element would animate nothing), while a background refresh of the
          // SAME place must not — the rows are already on screen and re-running
          // the entrance over them would be the flash this entire change
          // exists to remove.
          //
          // The query used to be part of this key, and that made every
          // keystroke tear the whole list down and build it again: fifty rows
          // at roughly fifteen elements each is ~750 nodes, two CopyButtons
          // with their own state per row, and the stagger then replayed from
          // zero. Typing "github" in the search box did that on every debounced
          // pause. The rows are keyed by id, so results changing under a stable
          // container is exactly the diff React is good at.
          key: `list-${listSection.kind}-${listSection.value ?? ''}`,
          // Dimmed (not emptied) while the next place is being read.
          'data-vw-stale': switching ? '1' : undefined,
        },
        (state.status === 'ready' || refreshing) && visibleRows.length === 0
          ? // An empty screen says which emptiness it is: the trash, which is
            // empty because nothing is deleted, or any other place, which is
            // empty because the search or the place itself matched nothing.
            rowSection.kind === SECTION_TRASH
            ? h('div', { 'data-vw-trash-empty': '', style: S.empty }, h('span', null, t('trashEmpty')), h('span', { style: S.note }, t('listHint')))
            : h('div', { style: S.empty }, h('span', null, t('listEmpty')), h('span', { style: S.note }, t('listHint')))
          : visibleRows.map((item) =>
              h(VaultRow, {
                key: item.id,
                item,
                selected: item.id === selectedId,
                sectionKind: rowSection.kind,
                includeTrashed: rowSection.kind === SECTION_TRASH,
                iconTick,
                onSelect: setSelectedId,
                t,
                invoke,
              }),
            ),
        // The tail: the capped notice (rows this side cannot reach), the
        // explicit "还有 N 条" control (the reader outran the host, or a page
        // could not be read), or a quiet line while the next page is on its
        // way. Its numbers stay the host's own (rows loaded vs rows matched)
        // even under a folder filter: the filter is applied on top of what the
        // host served, so counting the visible rows here would promise a page
        // that has nothing left to show — and this control has to stay
        // reachable precisely when the filter matched nothing yet.
        cappedNotice
          ? h(
              'div',
              {
                'data-list-capped': '',
                style: { ...S.note, padding: '10px 4px 2px', textAlign: 'center', lineHeight: 1.6 },
              },
              t('moreBlocked')
                .replace('{shown}', String(visibleRows.length))
                .replace('{total}', String(matched))
                .replace('{n}', String(Math.max(0, matched - visibleRows.length))),
            )
          : null,
        morePages()
          ? manualMore
            ? h(
                'button',
                {
                  type: 'button',
                  'data-row': '',
                  'data-load-more': '',
                  disabled: loadingMore,
                  style: { ...S.listRow, justifyContent: 'center', color: TOKEN.text2, fontSize: 12.5 },
                  onClick: () => void loadMorePage(true),
                },
                t('loadMore').replace('{n}', String(Math.max(1, matched - visibleRows.length))),
              )
            : loadingMore
              ? h(
                  'div',
                  {
                    'data-loading-more': '',
                    'aria-live': 'polite',
                    style: { ...S.listRow, justifyContent: 'center', color: TOKEN.text2, fontSize: 12.5, cursor: 'default' },
                  },
                  t('loadingMore'),
                )
              : null
          : null,
      )

      const detailPane = () => {
        // The editor replaces the detail, not a section of it: the two answer
        // different questions ("what does this entry hold" vs "what should it
        // hold"), and a half-open editor under a read-only summary reads as a
        // form that will not save. Everything the editor needs is in `editor`,
        // `editorForm` and `editorBase`, so the reveal's own state is untouched
        // and the detail re-renders untouched once the editor closes.
        // A host that answered the draft with a stub is telling the reader
        // the entry is still gated. The editor is not shown at all in that
        // case: a form whose fields could never be filled reads as broken.
        if (editor && editorResult?.status === 'reprompt') {
          return h(
            'div',
            { 'data-vw-detail': '', style: S.detail },
            h('span', { style: S.cardTitle }, editorResult.name ?? t('untitled')),
            h('span', { style: S.note }, t('editorRepromptLocked')),
            h('button', { type: 'button', 'data-vw-editor-cancel': '', style: S.button, onClick: closeEditor }, t('editorCancel')),
          )
        }
        if (editor) {
          return h(
            'div',
            { 'data-vw-detail': '', style: { ...S.detail, display: 'flex', flexDirection: 'column', gap: 12 } },
            h(EditorForm, {
              open: editor,
              form: editorForm,
              base: editorBase,
              busy: editorBusy,
              loading: editorLoading,
              result: editorResult,
              stale: editorStale,
              folders,
              t,
              onChange: (next) => setEditorForm(next),
              onSave: () => { void saveEditor() },
              // Cancel closes the editor and returns to this entry's detail
              // card, not all the way out to the list.
              onCancel: closeEditor,
            }),
          )
        }
        // The card that is about to arrive, in outline. Returning a one-line
        // "同步中" card here made the pane jump in height twice per click —
        // once when it collapsed to the word and once when the fields landed.
        if (detail.status === 'loading') return h(DetailSkeleton, { t })
        if (detail.status === 'error') {
          return h(
            'div',
            { style: S.detail },
            h('span', { style: S.error }, detail.error),
            h('button', { type: 'button', style: S.button, onClick: () => setDetailGen((value) => value + 1) }, t('retry')),
          )
        }
        const value = detail.value ?? {}
        if (value.repromptRequired) {
          // The gate the host put up is deliberate: nothing in this component
          // can open it but the user's own keystrokes, and the answer opens a
          // short window so a second entry does not need a second check.
          const minutes = Math.max(1, Math.ceil((grant.remainingMs || 0) / 60000))
          const unlocked = grant.granted && grant.remainingMs > 0 && grant.entryId === value.id
          return h(
            'div',
            { style: S.detail },
            h('span', { style: S.cardTitle }, value.name || t('untitled')),
            h('span', { style: S.note }, t('repromptLocked')),
            h('span', { style: S.note }, t('repromptHint')),
            h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 320 } },
              h('input', {
                type: 'password',
                value: repromptPw,
                placeholder: t('repromptPasswordPlaceholder'),
                autocomplete: 'off',
                spellcheck: false,
                disabled: repromptBusy,
                'aria-label': t('repromptPasswordPlaceholder'),
                style: S.input,
                onInput: (event) => setRepromptPw(event.target.value),
                onKeyDown: (event) => {
                  if (event.key === 'Enter' && !repromptBusy) authorizeReveal()
                },
              }),
              h(
                'button',
                { type: 'button', style: S.buttonPrimary, disabled: repromptBusy || !repromptPw, onClick: authorizeReveal },
                repromptBusy ? t('syncLoading') : t('confirmRead'),
              ),
            ),
            repromptErr ? h('span', { style: S.error, role: 'alert' }, repromptErr) : null,
            unlocked ? h('span', { style: S.note }, t('repromptGrantedBadge').replace('{n}', String(minutes))) : null,
            // The unlock is a window, and the editor is the one thing that
            // needs it: while the window is open the entry can be edited
            // without a second check, which is the whole reason the host
            // opens a window rather than answering one field.
            unlocked && canWrite
              ? h(ActionBadge, { action: 'edit', icon: 'pencil', label: t('edit'), tip: t('actionEditTip'), onClick: () => openEditor(value) })
              : null,
          )
        }
        const row = (label, content, copyValue) =>
          h(
            'div',
            { 'data-vw-field': '', style: S.fieldRow, key: label },
            h('span', { style: S.fieldLabel }, label),
            h('span', { style: S.fieldValue }, content ?? '—'),
            copyValue ? h('span', { 'data-vw-field-ctl': '', style: { display: 'inline-flex', gap: 6 } }, h(CopyButton, { value: copyValue, t, icon: true })) : null,
          )
        const typeKey = TYPE_LABEL_KEYS[value.type]
        const typeLabel = typeKey ? t(typeKey) : value.type
        /**
         * The rows under the identity card's username line: only the fields
         * that actually carry something, so an empty identity does not render
         * a column of dashes.
         */
        const subtitle = [value.username, value.folder, (value.collections ?? []).join(', ')].filter(Boolean).join(' · ')
        const kind = value.type

        /**
         * Narrow payloads are fetched on demand. `all` reports only that the
         * class exists; `typeFields[field]` holds the state of the one fetch
         * the reader asked for. Until then the entry gets a row that says what
         * is there and a button to fetch it — the panel being handed the whole
         * card number just because the entry was opened is the thing this
         * change was made to prevent.
         */
        const narrow = (field, present, labelOverride, hintOverride) => {
          const state = typeFields[field]
          if (!present) return { payload: null, row: null }
          const label = labelOverride ?? t(TYPE_LABEL_KEYS[value.type] ?? value.type)
          if (state?.status === 'ready' && state.value) return { payload: state.value, row: null }
          if (state?.status === 'error') return { payload: null, row: row(label, h('span', { style: S.error }, state.error), null) }
          const busy = state?.status === 'loading'
          // Built here rather than through `row()`: that helper's third
          // argument is a copy value, so passing a button would wrap it in a
          // CopyButton and the control would never be clickable.
          return {
            payload: null,
            row: h(
              'div',
              { 'data-vw-field': '', style: S.fieldRow, key: `narrow-${field}` },
              h('span', { style: S.fieldLabel }, label),
              h(
                'span',
                { style: { display: 'inline-flex', alignItems: 'center', gap: 8 } },
                h('span', { style: S.listMeta }, hintOverride ?? t(HINT_KEYS[field])),
                // An SSH fingerprint identifies the key without being any
                // part of it, so `all` carries it and the placeholder shows
                // it — the reader can tell which key a row is about without
                // fetching the key.
                field === 'sshKey' && value.sshKeyFingerprint
                  ? h('span', { style: S.mono }, value.sshKeyFingerprint)
                  : null,
                busy ? h('span', { style: S.listMeta }, t('loadingMore')) : null,
              ),
              // Not a value control but a fetch: the eye would say "this is
              // already here, show it", which is the one thing this row cannot
              // do. An eye with a plus is what says "pull this one in".
              h(IconButton, { name: 'eyePlus', label: t('revealThisField'), disabled: busy, onClick: () => readTypeField(selectedId, field) }),
            ),
          }
        }

        const cardField = value.card ? { payload: value.card, row: null } : narrow('card', value.hasCard)
        const identityField = value.identity ? { payload: value.identity, row: null } : narrow('identity', value.hasIdentity)
        const sshKeyField = value.sshKey ? { payload: value.sshKey, row: null } : narrow('sshKey', value.hasSshKey)
        const passwordDirect = typeof value.password === 'string' && value.password.length > 0
        const passwordField = narrow('password', value.hasPassword === true || passwordDirect, t('password'), t('revealThisField'))
        const notesDirect = typeof value.notes === 'string'
        const notesField = narrow('notes', value.hasNotes === true || notesDirect, t('notes'), t('revealThisField'))
        const card = cardField.payload
        const identity = identityField.payload
        const sshKey = sshKeyField.payload
        // The placeholder rows go in first so the "read this one field"
        // button sits where the class used to render, then the real rows
        // replace them once that single field has been fetched.
        const typeRows = [cardField.row, identityField.row, sshKeyField.row].filter(Boolean)
        if (kind === 'card' && card) {
          if (card.number) typeRows.push(h(SecretRow, { key: 'cardNumber', label: t('cardNumber'), secret: card.number, placeholder: '•••• •••• •••• ' + String(card.number).slice(-4), t }))
          if (card.cardholderName) typeRows.push(row(t('cardholderName'), card.cardholderName, card.cardholderName))
          if (card.brand) typeRows.push(row(t('cardBrand'), card.brand))
          const expiry = [card.expMonth, card.expYear].filter(Boolean).join(' / ')
          if (expiry) typeRows.push(row(t('cardExpiry'), expiry))
          if (card.code) typeRows.push(h(SecretRow, { key: 'cardCode', label: t('cardCode'), secret: card.code, placeholder: '•••', t }))
        }
        if (kind === 'identity' && identity) {
          for (const [labelKey, fieldNames] of IDENTITY_LABELS) {
            const parts = fieldNames.map((field) => identity[field]).filter(Boolean)
            if (parts.length) typeRows.push(row(t(labelKey), parts.join(' '), parts.join(' ')))
          }
          // Whatever the server sent that the label list does not name keeps
          // its own key as the label rather than disappearing.
          for (const [field, text] of Object.entries(identity)) {
            if (IDENTITY_FIELD_NAMES.has(field) || !text) continue
            if (IDENTITY_SECRET_FIELDS.has(field)) {
              typeRows.push(h(SecretRow, { key: `identity-${field}`, label: field, secret: text, placeholder: '••••••••', t }))
            } else {
              typeRows.push(row(field, text, text))
            }
          }
        }
        if (kind === 'sshKey' && sshKey) {
          if (sshKey.publicKey) typeRows.push(row(t('sshPublicKey'), h('span', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, sshKey.publicKey), sshKey.publicKey))
          if (sshKey.keyFingerprint) typeRows.push(row(t('sshFingerprint'), sshKey.keyFingerprint, sshKey.keyFingerprint))
          if (sshKey.privateKey) typeRows.push(h(SecretRow, { key: 'sshPrivateKey', label: t('sshPrivateKey'), secret: sshKey.privateKey, placeholder: '●●●●●●●●', t }))
        }

        /**
         * The custom fields block, shared by every type.
         *
         * Every value is masked, like a card number or a private key:
         * Bitwarden has a "hidden" field type that carries PINs, API keys and
         * recovery codes. The host does send `fields[].type` (it is what keeps
         * hidden values out of the model-facing `all` projection), but this
         * pane does not branch on it on purpose: the panel is where the
         * account's owner reads their own vault, so every field starts masked
         * and the human clicks 显示 — the same treatment the card number and
         * the private key get, hidden or not. The `type` is still carried in
         * the payload if a future row wants to label it.
         */
        const fieldsState = typeFields.fields
        const fieldsLoaded = fieldsState?.status === 'ready' && Array.isArray(fieldsState.value)
        const fields = fieldsLoaded ? fieldsState.value : (value.fields ?? [])
        const fieldsNeedFetch = fields.length > 0 && !fieldsLoaded && fields.every((field) => field?.skeleton === true)
        const fieldsSection = fields.length
          ? h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 } },
              h('span', { style: { fontSize: 12, fontWeight: 600, color: TOKEN.text2 } }, t('customFields')),
              fieldsNeedFetch ? narrow('fields', true, t('customFields'), t('revealThisField')).row : null,
              ...(!fieldsNeedFetch
                ? fields.map((field, index) => {
                    const hasValue = typeof field.value === 'string' && field.value.length > 0
                    const nameIsToken = !hasValue && typeof field.name === 'string' && field.name.length >= 24 && !/\s/.test(field.name)
                    const secret = hasValue ? field.value : nameIsToken ? field.name : undefined
                    const longLabel = hasValue && typeof field.name === 'string' && field.name.length >= 24
                    return h(SecretRow, {
                      key: 'field-' + index,
                      label: nameIsToken ? t('customFieldContent') : field.name,
                      secret,
                      placeholder: secret ? '●●●●●●●●' : '—',
                      labelFullWidth: longLabel,
                      t,
                    })
                  })
                : []),
            )
          : null

        /**
         * Attachments, collapsed: the plugin never downloads the bytes (the
         * url behind them is a separate encrypted blob), so this is a list of
         * what is attached, not a download shelf.
         */
        const attachmentList = value.attachments ?? []
        const attachmentsSection = attachmentList.length
          ? h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 } },
              h(
                'button',
                { type: 'button', 'data-vw-fold': 'attachments', style: S.foldHead, onClick: () => setAttachmentsOpen((previous) => !previous) },
                navGlyph(attachmentsOpen ? 'twistyOpen' : 'twistyClosed', 14),
                t('attachments').replace('{n}', String(attachmentList.length)),
              ),
              attachmentsOpen
                ? h(
                    'div',
                    { 'data-vw-attachments': '', style: { display: 'flex', flexDirection: 'column', gap: 6 } },
                    ...attachmentList.map((entry, index) =>
                      h(
                        'div',
                        { style: S.attachmentRow, key: entry.id ?? `attachment-${index}` },
                        h('span', { style: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, entry.fileName || '—'),
                        h('span', { style: S.listMeta }, entry.sizeName || (Number.isFinite(entry.size) ? `${entry.size} B` : '')),
                      ),
                    ),
                    h('span', { style: S.hint }, t('attachmentNoDownload')),
                  )
                : null,
            )
          : null

        /**
         * Password history, collapsed: the old passwords exist so that "was
         * this rotated?" has an answer — they are masked until asked for.
         */
        const history = value.passwordHistory ?? []
        const historySection = history.length
          ? h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 } },
              h(
                'button',
                { type: 'button', 'data-vw-fold': 'history', style: S.foldHead, onClick: () => setHistoryOpen((previous) => !previous) },
                navGlyph(historyOpen ? 'twistyOpen' : 'twistyClosed', 14),
                t('passwordHistory').replace('{n}', String(history.length)),
              ),
              historyOpen
                ? h(
                    'div',
                    { 'data-vw-history': '', style: { display: 'flex', flexDirection: 'column', gap: 6 } },
                    ...history.map((entry, index) =>
                      h(
                        'div',
                        { style: S.historyRow, key: `history-${index}` },
                        h('span', { style: S.mono }, '●●●●●●●●'),
                        h('span', { style: S.listMeta }, entry.lastUsedDate ? t('historyLastUsed').replace('{time}', absoluteTime(entry.lastUsedDate)) : ''),
                      ),
                    ),
                  )
                : null,
            )
          : null

        /**
         * Passkeys, collapsed. Metadata only; the export writes a 0600 file and
         * the private key never enters this component.
         */
        const passkeyCount = Number(value.passkeyCount ?? 0) || (value.hasFido2 ? 1 : 0)
        const passkeySection = value.hasFido2
          ? h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 } },
              h(
                'button',
                { type: 'button', 'data-vw-fold': 'passkeys', style: S.foldHead, onClick: () => void loadPasskeys(value.id) },
                navGlyph(passkeyOpen ? 'twistyOpen' : 'twistyClosed', 14),
                t('passkeys').replace('{n}', String(passkeyCount)),
              ),
              passkeyOpen
                ? h(
                    'div',
                    { 'data-vw-passkeys': '', style: { display: 'flex', flexDirection: 'column', gap: 6 } },
                    passkeyBusy && passkeys === null ? h('span', { style: S.listMeta }, t('passkeyLoading')) : null,
                    passkeys !== null && passkeys.length === 0 ? h('span', { style: S.listMeta }, t('passkeyNone')) : null,
                    ...(passkeys ?? []).map((passkey, index) =>
                      h(
                        'div',
                        { style: S.attachmentRow, key: passkey.credentialId ?? 'passkey-' + index },
                        h(
                          'span',
                          { style: { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } },
                          [passkey.rpId, passkey.userName].filter(Boolean).join(' · ') || '—',
                        ),
                        h('span', { style: S.listMeta }, passkey.discoverable ? t('passkeyDiscoverable') : t('passkeyDeviceBound')),
                        h('span', { style: S.listMeta }, passkey.created ? t('passkeyCreated').replace('{time}', absoluteTime(passkey.created)) : ''),
                        h('button', { type: 'button', style: S.button, disabled: passkeyBusy, onClick: () => void exportPasskey(passkey.credentialId) }, t('passkeyExport')),
                      ),
                    ),
                    passkeyErr ? h('span', { style: S.error, role: 'alert' }, passkeyErr) : null,
                    passkeyMsg ? h('span', { style: S.ok }, passkeyMsg) : null,
                    h('span', { style: S.hint }, t('passkeyExportHint')),
                  )
                : null,
            )
          : null

        /**
         * The write block. The panel is the one surface the access gate does
         * not cover (its RPCs never ask), so the note says so in place; and
         * nothing is written without the confirmation step below it.
         */
        const writeKind = writeStateOf(value)
        const pending = pendingWrite && pendingWrite.id === value.id ? pendingWrite : null
        const busyWrite = writeState.status === 'saving' && writeState.id === value.id
        const actionsSection = h(
          'div',
          { 'data-vw-actions': '', style: S.actions },
          canWrite
            ? h(
                'div',
                // The footer strip: the four write actions as one tidy row of
                // icons pinned to the card's bottom edge, right-aligned the way
                // a toolbar is. No heading, no labels — what each one does is
                // in its title, and the row reads as a footer rather than as a
                // section of its own.
                { style: S.actionRow },
                writeKind === 'trashed'
                  ? h(ActionBadge, { action: 'restore', icon: 'restore', label: t('actionRestore'), tip: t('actionRestoreTip'), disabled: busyWrite, onClick: () => setPendingWrite({ id: value.id, kind: 'restore' }) })
                  : null,
                writeKind === 'trashed'
                  ? null
                  : h(ActionBadge, { action: 'edit', icon: 'pencil', label: t('edit'), tip: t('actionEditTip'), disabled: busyWrite, onClick: () => openEditor(value) }),
                writeKind === 'trashed'
                  ? null
                  : h(ActionBadge, {
                      action: 'archive',
                      icon: 'archiveBox',
                      label: value.archived ? t('actionUnarchive') : t('actionArchive'),
                      tip: value.archived ? t('actionUnarchiveTip') : t('actionArchiveTip'),
                      disabled: busyWrite,
                      onClick: () => setPendingWrite({ id: value.id, kind: value.archived ? 'unarchive' : 'archive' }),
                    }),
                writeKind === 'normal'
                  ? h(ActionBadge, { action: 'trash', icon: 'trash', label: t('actionTrash'), tip: t('actionTrashTip'), disabled: busyWrite, danger: true, onClick: () => setPendingWrite({ id: value.id, kind: 'trash' }) })
                  : null,
                writeKind === 'trashed'
                  ? null
                  : h(ActionBadge, { action: 'move', icon: 'moveFolder', label: t('actionMoveFolder'), tip: t('actionMoveFolderTip'), disabled: busyWrite, onClick: () => setMoveTarget({ id: value.id, folderId: value.folderId ?? '' }) }),
              )
            : h('span', { 'data-vw-readonly': '', style: S.note }, t('writeBlockedReadonly')),
          pending
            ? h(
                'div',
                { 'data-vw-confirm': '', style: S.confirmBox },
                h('span', null, confirmText(pending)),
                h('span', { style: S.hint }, t('writeNote')),
                h(
                  'div',
                  { style: { display: 'flex', gap: 8 } },
                  h('button', { type: 'button', 'data-vw-confirm-ok': '', style: S.buttonPrimary, onClick: confirmWrite }, t('confirm')),
                  h('button', { type: 'button', style: S.button, onClick: closeWrite }, t('cancel')),
                ),
              )
            : null,
          moveTarget && moveTarget.id === value.id
            ? h(
                'div',
                { 'data-vw-move': '', style: S.confirmBox },
                h('span', null, t('actionMoveFolder')),
                h(
                  'select',
                  { style: S.filterSelect, value: moveTarget.folderId, onChange: (event) => setMoveTarget({ ...moveTarget, folderId: event.target.value }) },
                  h('option', { key: '__none__', value: '' }, t('moveNone')),
                  ...folderOptions().map((entry) => h('option', { key: entry.id, value: entry.id }, entry.name)),
                ),
                h('span', { style: S.hint }, t('writeNote')),
                h(
                  'div',
                  { style: { display: 'flex', gap: 8 } },
                  h(
                    'button',
                    {
                      type: 'button',
                      'data-vw-move-ok': '',
                      style: S.buttonPrimary,
                      onClick: () => {
                        const folderId = moveTarget.folderId ? moveTarget.folderId : null
                        const label = moveTarget.folderId ? folderLabel(moveTarget.folderId) : t('moveNone')
                        setPendingWrite({ id: value.id, kind: 'move', folderId, label })
                        setMoveTarget(null)
                      },
                    },
                    t('confirm'),
                  ),
                  h('button', { type: 'button', style: S.button, onClick: closeWrite }, t('cancel')),
                ),
              )
            : null,
          writeState.id === value.id && writeState.status === 'saving' ? h('span', { style: S.note }, t('writeSaving')) : null,
          writeState.id === value.id && writeState.status === 'done' ? h('span', { 'data-vw-write-done': '', style: S.ok }, t('writeDone')) : null,
          writeState.id === value.id && writeState.status === 'error' ? h('span', { 'data-vw-write-error': '', style: S.error }, writeMessage(writeState)) : null,
        )

        return h(
          'div',
          {
            'data-vw-detail': '',
            style: S.detail,
            // Keyed by the entry so moving between two entries re-mounts the
            // card: the entrance animation runs per entry (as it should — the
            // reader did press a different row), and no frame of the previous
            // entry's fields can survive into the new one.
            key: `detail-${value.id}`,
          },

          // Trashed first: it is the state that changes how every other row
          // below should be read.
          value.trashed ? h('div', { 'data-vw-banner': '', style: { ...S.banner, borderColor: TOKEN.warn, color: TOKEN.text } }, t('trashedBanner')) : null,
          h(
            'div',
            { 'data-vw-head': '', style: { display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 } },
            // The detail header takes the same tile the list row does: the site's
            // favicon when the server has one, the letter tile when it does not.
            // Rendering the monogram alone here left the opened entry as a bare
            // letter even though its row in the list was showing the icon.
            h(
              'span',
              { style: { ...S.avatar, width: 36, height: 36, fontSize: 14 }, 'aria-hidden': 'true' },
              iconFor(value, S.avatarImgLg) ?? monogram(value),
            ),
            h(
              'div',
              { style: { flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 3 } },
              h('span', { style: S.cardTitle }, value.name || t('untitled')),
              h('span', { style: S.listMeta }, subtitle || t('noMeta')),
            ),
            // The entry's marks, in one group so their boxes line up with the
            // list rows they came from. The type is the human word for it,
            // never the raw `type3` an unknown numeric type falls back to;
            // it stays neutral because it classifies rather than warns.
            h(
              BadgeRow,
              { style: { gap: 6 } },
              value.type ? h(Badge, { tone: 'neutral' }, typeLabel) : null,
              value.archived ? h(Badge, { tone: 'muted', title: t('archivedTip') }, t('archived')) : null,
              value.hasFido2 ? h(Badge, { tone: 'ok', title: t('hasFido2Tip') }, t('hasFido2')) : null,
            ),
          ),
          h('div', { style: { height: 1, background: TOKEN.border } }),
          // Login-only rows: a card or an SSH key has no password, and an
          // empty one under a "password" label read as a broken entry.
          kind === 'login' ? row(t('username'), value.username, value.username) : null,
          // One row for the password: masked value, a show/hide toggle and a
          // copy button. Rendering the toggle as a second row made the label
          // repeat and pushed the controls out of the card.
          kind === 'login'
            ? passwordDirect
              ? h(
                  'div',
                  // Direct full payload (older hosts/tests) keeps the original
                  // inline reveal row; skeleton payloads use the on-demand
                  // narrow row below.
                  { 'data-vw-field': '', style: { ...S.fieldRow, alignItems: 'start' }, key: 'password' },
                  h('span', { style: { ...S.fieldLabel, paddingTop: 2 } }, t('password')),
                  h('span', { style: revealed ? { ...S.mono, overflowWrap: 'anywhere', minWidth: 0 } : { ...S.fieldValue, ...S.mask } }, revealed ? value.password ?? '' : '●●●●●●●●'),
                  h(
                    'span',
                    { 'data-vw-field-ctl': '', style: { display: 'inline-flex', gap: 6, flexWrap: 'wrap' } },
                    h(RevealButton, { open: revealed, t, onClick: () => setRevealed((previous) => !previous) }),
                    h(CopyButton, { value: value.password, t, icon: true }),
                  ),
                )
              : passwordField.payload
                ? h(SecretRow, { label: t('password'), secret: passwordField.payload, placeholder: '●●●●●●●●', t })
                : passwordField.row
            : null,
          // Gated on the host's own flag: the panel is never handed
          // `totpSecret` — that is the point of the projection — so gating on
          // it left every entry showing a dash for a code the host can compute.
          //
          // This is the one field row that is centred instead of top-aligned.
          // Its value is a 30px ring with the 14px code vertically centred in
          // it, so top-aligning the row put the label's baseline 8px above the
          // code's — the only row in the card where the two columns disagreed
          // about where the line was. Centring both boxes puts the same line
          // through them.
          //
          // `data-vw-totp-cell` is here for the phone, not the desktop: the
          // narrow layout pins a field row's trailing cell to the right edge
          // (that is where the 28px glyph slots live), and a code is not a
          // control — pushed to the far edge it read as a second column of the
          // card. The stylesheet sends this one back to the left instead.
          kind === 'login'
            ? h(
                'div',
                { 'data-vw-field': '', style: { ...S.fieldRow, alignItems: 'center' } },
                h('span', { style: S.fieldLabel }, t('totp')),
                h(
                  'span',
                  { 'data-vw-totp-cell': '', style: { minWidth: 0 } },
                  value.hasTotp ? h(TotpValue, { id: value.id, invoke, t }) : h('span', { style: S.listMeta }, '—'),
                ),
              )
            : null,
          ...typeRows,
          kind === 'login' ? row(t('uris'), (value.uris ?? []).join(', ')) : null,
          row(t('folder'), [value.folder, (value.collections ?? []).join(', ')].filter(Boolean).join(' · ')),
          // A secure note's body is its whole content, so it gets the label
          // that says so instead of the generic "notes".
          // Either way the body starts as dots and pre-wraps only once the
          // reader asks for it: a note is as sensitive as a password (the
          // host's own projection says so), and the pane may be open while
          // somebody else is looking at it. SecretRow carries the toggle and
          // the copy control, exactly as it does for a card number; the
          // `narrow('secureNote', …)` fetch above is untouched, so the body
          // still arrives only when that one field was asked for.
          kind === 'secureNote'
            ? (() => {
                const noteField = narrow('secureNote', Boolean(value.secureNote))
                if (noteField.payload?.notes !== undefined) {
                  return h(SecretRow, { label: t('secureNoteBody'), secret: noteField.payload.notes, placeholder: '●●●●●●●●', multiline: true, t })
                }
                return noteField.row ?? h(SecretRow, { label: t('secureNoteBody'), secret: value.notes ?? '', placeholder: value.notes ? '●●●●●●●●' : '—', multiline: true, t })
              })()
            : notesDirect
              ? h(SecretRow, { label: t('notes'), secret: value.notes ?? '', placeholder: value.notes ? '●●●●●●●●' : '—', multiline: true, t })
              : notesField.payload
                ? h(SecretRow, { label: t('notes'), secret: notesField.payload, placeholder: '●●●●●●●●', multiline: true, t })
                : notesField.row,
          fieldsSection,
          attachmentsSection,
          historySection,
          passkeySection,
          actionsSection,
        )
      }

      /**
       * Re-issue the two-factor challenge without leaving this screen.
       * A login attempt that answers `two_factor_required` mints a new token,
       * so the user can keep typing codes right here after one expired.
       */
      const refreshChallenge = useCallback(async () => {
        try {
          await invoke('list', { query: '', limit: 1 })
        } catch {
          /* expected: the attempt ends on the challenge itself */
        }
        try {
          const pending = await invoke('twoFactor')
          if (pending?.pending) setTwoFactor(pending)
        } catch {
          /* keep whatever challenge we already show */
        }
      }, [invoke])

      /**
       * Leaving this view (switching settings pages, closing the dialog)
       * deactivates a half-finished sign-in, so the next visit starts from the
       * credential form again. A live session is deliberately kept: closing the
       * panel must not sign the user out of a vault they already unlocked.
       */
      useEffect(
        () => () => {
          invoke('discardChallenge').catch(() => {})
        },
        [invoke],
      )
      /**
       * The live-sync poll: the vault is a shared thing, and a change made in
       * the official client (or by another copy of this panel) has to reach the
       * rows here without the reader pressing 刷新.
       *
       * It is gated on three things, each of which would make the request
       * pointless or harmful:
       *   - the host saying it has no live channel at all (an old host that
       *     predates `liveSync` in the status report), where polling is the
       *     only channel there is and the interval is the host's;
       *   - a WebSocket already pushing (`mode === 'websocket'`), where the
       *     host's own signal handler refreshes and a second timer would
       *     double every read;
       *   - the panel having nothing to refresh yet, or the reader being in the
       *     middle of something — an open editor, an open setup form, a write
       *     in flight — where replacing the rows would drop their work.
       *
       * The refresh itself is a quiet one: `readVault` keeps whatever is on
       * screen while it asks, so an unchanged vault repaints identically
       * instead of flashing.
       */
      useEffect(() => {
        const report = state.status === 'ready' || refreshing ? state.report : null
        const live = report?.liveSync
        // Only a host that reports a live channel at all can be asked: the
        // field is absent on an older host, and a panel that invented an
        // interval would poll a server that never said it wanted to be polled.
        if (!live || live.mode === 'off' || live.mode === 'websocket') return undefined
        if (state.status !== 'ready' && !refreshing) return undefined
        if (editor || showSetup || pendingWrite || writeState.status === 'saving') return undefined
        const interval = Math.max(15000, Number(live.pollIntervalMs) || 60000)
        let alive = true
        const tick = async () => {
          if (!alive) return
          try {
            // quiet: a failed background refresh must keep the list on screen
            // (readVault's non-quiet error path replaces the view with an
            // error card — wrong for a poll the reader did not initiate).
            await readVault(query, { quiet: true })
          } catch {
            /* a failed poll leaves the rows as they are; the next one retries */
          }
        }
        const timer = setInterval(tick, interval)
        return () => {
          alive = false
          clearInterval(timer)
        }
      }, [state.status, state.report, refreshing, editor, showSetup, pendingWrite, writeState.status, query, readVault])

      /**
       * Leave the two-factor screen for the setup form.
       * Also drops the half-finished session: once the user goes back to edit
       * the address/account/password, the stale challenge must not survive and
       * the next connect starts clean.
       */
      const backToSetup = async () => {
        forgetConfig()
        try {
          await invoke('reset')
        } catch {
          /* opening the form must succeed even if the reset call fails */
        }
        // The host dropped its session as well, so the remembered entries
        // must not outlive it: the next open would paint them from memory.
        forgetSnapshot()
        resetVaultView()
        setShowSetup(true)
      }

      /**
       * Dress a whole-surface swap so it animates instead of cutting.
       *
       * The panel has four mutually exclusive surfaces — the vault, the
       * sign-in form, the two-factor form and the setup form — and pressing
       * between them used to be an instant tree swap: the old card vanished and
       * the new one appeared in the same frame, which the eye reads as a
       * flicker. Wrapping the swap in a keyed element gives it a name, and the
       * stylesheet gives that name a fade.
       *
       * The key is what makes it a *swap* rather than a redraw: React unmounts
       * the old wrapper and mounts a new one, so the CSS animation restarts
       * even when the two surfaces happen to be the same component (retrying a
       * sign-in, say). Without the key the second attempt would animate
       * nothing.
       */
      // The key must NOT be the raw status: `ready` and `refreshing` are the
      // same vault surface — a section switch flips ready → refreshing →
      // ready, and a keyed swap on the raw status remounts the scroll
      // container twice, throwing the reader back to the top of the list.
      // Everything else (error, signin, two_factor) is a genuinely different
      // pane and keeps its own key, so those swaps still animate.
      const surfaceClass =
        state.status === 'ready' || state.status === 'refreshing' || state.status === 'loading'
          ? 'vault'
          : state.status
      const surface = (node) =>
        h('div', { key: `surface-${surfaceClass}-${showSetup ? 'setup' : 'main'}`, 'data-vw-anim': 'surface', style: { display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 } }, node)

      const body = () => {
        // The setup form wins whenever it is open: after "back to settings" the
        // user must be able to edit the address/account/password in peace.
        if (showSetup) {
          return surface(h(SetupForm, {
            t,
            invoke,
            configForms,
            initial: setup.status === 'ready' ? setup.config : undefined,
            onAccessModeChange: (mode) => {
              // The permission card writes through its own RPC, not the config
              // form; refresh the panel's live tier and the cached config so a
              // reopen does not paint the old value back.
              rememberAccessMode(mode)
            },
            onMaskEnabledChange: (enabled) => {
              // Same contract for the masking card: the RPC already persisted
              // the value; mirror it here so the trail tab appears or stands
              // down immediately, without waiting for a reload.
              rememberMaskEnabled(enabled)
            },
            onDone: () => {
              setShowSetup(false)
              // The server/account may have changed: drop the previous
              // identity's cached config and every drilled view before boot.
              resetOpenCache()
              resetVaultView()
              bootNeededRef.current = true
              lastReadRef.current = null
              load(query)
            },
            onCancel: () => {
              setShowSetup(false)
              load(query)
            },
          }))
        }
        // The first read of an open panel. This used to return a one-line card
        // holding the word 同步中 — the whole panel collapsed to a sentence,
        // then grew back into a sidebar and a list, and that grow-back is what
        // read as a flash. Now the body keeps its final shape from the first
        // frame: a ghost sidebar, a ghost list, and an empty detail slot that
        // the real answer fades into.
        if (state.status === 'loading') {
          return h(
            'div',
            { 'data-vw-body': '', 'data-vw-booting': '', style: S.body },
            nav(),
            h(
              'div',
              { 'data-vw-main': '', style: S.main },
              h('div', { 'data-vw-split': '', style: S.split }, h(ListSkeleton, { t })),
            ),
          )
        }
        // Opening the panel lands here whenever no session is live: the user
        // signs in explicitly instead of being auto-logged-in (and, for a
        // 2FA account, dropped onto the code screen every time).
        if (state.status === 'signin') {
          return surface(h(SignInForm, {
            t,
            invoke,
            initial: setup.status === 'ready' ? setup.config : undefined,
            // A successful sign-in must go through the full open path, not
            // just readVault: overview/folders are what draw the sidebar and
            // the move-to-folder choices, and readVault never fetches either.
            onConnected: () => load(query),
            onTwoFactor: (pending) => {
              setTwoFactor({ pending: true, providers: pending.providers, provider: pending.provider, providerDescriptions: pending.providerDescriptions })
              setState({ status: 'two_factor' })
            },
            onSetup: () => setShowSetup(true),
          }))
        }
        if (state.status === 'two_factor') {
          return surface(h(TwoFactorForm, {
            t,
            invoke,
            pending: twoFactor ?? { pending: true },
            onDone: () => load(query),
            onRestart: backToSetup,
            onRefresh: refreshChallenge,
          }))
        }
        // Guided setup instead of a dead end: fill the three fields and the
        // plugin connects (and asks for a two-factor code when required).
        // Chosen by configuration state — error codes do not cross the RPC.
        if (state.status === 'unconfigured' || state.report?.configured === false) {
          // The form is the way out of a fresh install, so it must not depend
          // on the config read having succeeded: a "尚未配置完成" wall with only
          // a 重试 button re-ran the same failing call forever, which is
          // exactly how a first install got stuck before it could be set up.
          // The form needs no payload to work — an empty config just means the
          // fields start blank, with the cause shown above them.
          if (setup.status === 'loading') {
            return h('div', { 'data-vw-anim': 'surface', style: { ...S.detail, ...S.empty } }, h('span', { style: S.note }, t('syncLoading')))
          }
          return surface(h(SetupForm, {
            t,
            invoke,
            configForms,
            initial: setup.status === 'ready' ? setup.config : undefined,
            notice: setup.status === 'error' ? t('setupConfigFailed') + '：' + setup.error : null,
            onMaskEnabledChange: rememberMaskEnabled,
            onDone: () => {
              resetOpenCache()
              resetVaultView()
              bootNeededRef.current = true
              lastReadRef.current = null
              load(query)
            },
          }))
        }
        if (state.status === 'error') {
          // Always leave a way out: retry, or clear the session and sign in
          // again (a wrong password or an expired challenge must not be a dead end).
          const restart = async () => {
            try {
              await invoke('reset')
            } catch {
              /* still open the form so the user is not stuck */
            }
            forgetConfig()
            forgetSnapshot()
            resetVaultView()
            setShowSetup(true)
          }
          return h(
            'div',
            { style: S.detail },
            h('span', { style: { fontSize: 13, fontWeight: 600 } }, t('loadFailed')),
            h('span', { style: S.error }, state.error),
            h('span', { style: S.note }, t('restartHint')),
            h(
              'div',
              { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
              h('button', { type: 'button', style: S.button, onClick: () => load(query) }, t('retry')),
              h('button', { type: 'button', style: S.button, onClick: restart }, t('backToSetup')),
            ),
          )
        }
        // The sidebar and the list share the body once the panel is wide
        // enough; below that the stylesheet stacks them and the drill state
        // hides the list behind the open entry (see the container queries in
        // ensureStyles).
        return h(
          'div',
          // The drill state takes the list away whenever the detail column is
          // the thing being read — for an opened entry AND for the editor. The
          // editor is what exposed the difference: 新建条目 opened a form into
          // a pane that sits *after* the list in the tree, and on a narrow
          // panel (the phone-width settings dialog) the list is thousands of
          // pixels tall, so the form was rendered far below the fold and the
          // button that opened it disappeared from the toolbar. Without the
          // drill flag the CSS keeps the list too.
          // The trail page is not a drill either: nothing is opened from it,
          // so it never takes the drill state. It does say which page it is
          // (`data-vw-page`), which is what lets the stylesheet stand the rail
          // and the list's column down without touching the list page.
          {
            'data-vw-body': '',
            'data-vw-page': activeTab,
            'data-vw-drill': activeTab === TAB_TRAIL ? undefined : selectedId || editor ? '1' : undefined,
            style: S.body,
          },
          // The rail filters the list (places, types, folders), and the trail
          // page has no list to filter. It stands down there rather than
          // sitting beside a page it cannot narrow.
          activeTab === TAB_TRAIL ? null : nav(),
          h(
            'div',
            { 'data-vw-main': '', style: S.main },
            // Where the list gave its column to the entry, this is the way
            // back to it; where both fit side by side the list never left,
            // so the stylesheet hides the row (it stays in the tree, so the
            // control exists at every width).
            // The trail page has no row to go back to at all: it lists no
            // entries, so there is never a selection to clear there.
            activeTab !== TAB_TRAIL && selectedId && !editor
              ? h(
                  'div',
                  { 'data-vw-back-row': '', style: { display: 'flex', alignItems: 'center', gap: 8 } },
                  h(
                    'button',
                    { type: 'button', 'data-vw-back': '', style: { ...S.button, padding: '0 12px', display: 'inline-flex', alignItems: 'center', gap: 4 }, onClick: () => setSelectedId(null) },
                    navGlyph('chevronLeft', 14),
                    t('backToList'),
                  ),
                )
              : null,
            // One surface, two pages. The trail page replaces the list
            // outright rather than sitting beside it: it is about the whole
            // vault, so the list, its column and the drill state all stand
            // down (see the [data-vw-page="trail"] rules in ensureStyles).
            // Both pages stay in the tree once visited — the parked one via
            // S.pageHidden — so a hop between them neither refetches nor
            // replays entrances, and each keeps its own state and scroll.
            maskEnabled && visitedTabsRef.current[TAB_TRAIL]
              ? h(
                  'div',
                  { 'data-vw-page-layer': 'trail', style: activeTab === TAB_TRAIL ? undefined : S.pageHidden },
                  h(TrailOverview, { t, invoke, scrollRef, visit: trailVisit }),
                )
              : null,
            visitedTabsRef.current[TAB_PASSWORDS]
              ? h(
                  'div',
                  { 'data-vw-page-layer': 'list', style: activeTab === TAB_PASSWORDS ? undefined : S.pageHidden },
                  h(
                    'div',
                    { 'data-vw-split': '', style: S.split },
                    list,
                    editor || selectedId ? detailPane() : null,
                  ),
                )
              : null,
          ),
        )
      }

      // The search toolbar only makes sense once there is a vault to search —
      // and it must stay mounted while a read is in flight, or the box the
      // reader is typing into would disappear under their cursor on the first
      // keystroke. That is exactly why `refreshing` exists as a status of its
      // own: the rows and the toolbar both outlive the read, and the count's
      // slot carries the "in flight" word instead.
      // The toolbar is part of the panel's frame, not part of its answer.
      //
      // It used to wait for the first read, which meant the whole panel grew by
      // the toolbar's height (~40px) the moment rows arrived — measured as a
      // 392px → 624px jump in the panel's own box. Keeping the controls on
      // screen from the first frame also means the search box the reader may
      // already be typing into is never taken away and put back.
      // A setup/sign-in surface is a page of its own, not a list with a form
      // dropped into it: the tab strip and search toolbar belong to the vault
      // browser and must stand down while the connection form is open.
      const setupSurface = showSetup || state.status === 'unconfigured' || state.report?.configured === false
      const showToolbar = !setupSurface && (state.status === 'loading' || state.status === 'ready' || refreshing) && state.report?.configured !== false
      // What the heading reports about this build. The host's own answer wins;
      // the build stamp covers the two cases where there is none (an older
      // host, or a bundle served before a restart picked up the new node half).
      const version = plugin?.version || BUILD_VERSION
      const repoUrl = plugin?.repository || BUILD_REPOSITORY
      // The chip stays neutral. Colour on a header control read as decoration
      // next to the green live-sync pill; the risk ladder belongs in the
      // settings card and in the menu's own dots, which only appear once the
      // reader is already asking about the tier.
      const tierAccent = (mode) => (mode === 'auto' ? TOKEN.err : mode === 'ask' ? TOKEN.warn : TOKEN.ok)
      // The tier control: the original pill, and — when open — the original
      // popover card. The popover is rendered as the panel's LAST child (see
      // the return below), positioned from the pill's measured rect. That is
      // the fix for iOS WebKit: a popover nested beside the scroll area lost
      // the paint order fight against the composited scroller and opened
      // invisibly; being the last child in the tree means it paints after the
      // list no matter how the engine composites, and the explicit transform
      // gives it a layer of its own besides.
      const permissionMenu = h(
        'div',
        {
          ref: permissionMenuRef,
          style: { marginLeft: 'auto', alignSelf: 'center', display: 'flex', alignItems: 'center' },
        },
        h(
          'button',
          {
            type: 'button',
            'data-vw-permission-menu': '',
            'aria-haspopup': 'menu',
            'aria-expanded': permissionMenuOpen ? 'true' : 'false',
            title: accessMode === 'auto' ? t('permissionHostHintAuto') : accessMode === 'ask' ? t('permissionHostHintAsk') : t('permissionTitle'),
            'aria-label': t('permissionTitle'),
            style: S.permissionMenuButton,
            onClick: () => {
              setPermissionMenuOpen((open) => !open)
              setPermissionError(null)
            },
          },
          h('span', { 'data-vw-permission-current': accessMode }, accessModeLabel(accessMode)),
          h('span', { 'aria-hidden': 'true', style: { fontSize: 9, lineHeight: 1, color: TOKEN.text2 } }, '▾'),
        ),
      )
      // Anchored from the pill's own box whenever it opens (and if the panel is
      // narrowed while open): the card hangs from the pill's bottom-right,
      // clamped to the panel so it can never leave the surface.
      useLayoutEffect(() => {
        if (!permissionMenuOpen) return undefined
        const measure = () => {
          const pill = permissionMenuRef.current
          if (!pill) return
          const p = pill.getBoundingClientRect()
          const width = 168
          const viewport = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : p.right
          const left = Math.max(8, Math.min(p.right - width, viewport - width - 8))
          setPermissionPopoverPos({ top: p.bottom + 6, left })
        }
        measure()
        if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
          window.addEventListener('resize', measure)
          window.addEventListener('scroll', measure, true)
          return () => {
            window.removeEventListener('resize', measure)
            window.removeEventListener('scroll', measure, true)
          }
        }
        return undefined
      }, [permissionMenuOpen, accessMode])
      const permissionPopoverNode = permissionMenuOpen
        ? h(
            'div',
            {
              ref: permissionPopoverRef,
              'data-vw-permission-menu-list': '',
              role: 'menu',
              'aria-label': t('permissionTitle'),
              style: {
                ...S.permissionPopover,
                top: permissionPopoverPos ? permissionPopoverPos.top : 0,
                left: permissionPopoverPos ? permissionPopoverPos.left : 0,
                visibility: permissionPopoverPos ? 'visible' : 'hidden',
              },
            },
            ...['readonly', 'ask', 'auto'].map((mode) =>
              h(
                'button',
                {
                  key: mode,
                  type: 'button',
                  role: 'menuitemradio',
                  'aria-checked': accessMode === mode ? 'true' : 'false',
                  'data-vw-permission-option': mode,
                  title: mode === 'auto' ? t('permissionHostHintAuto') : mode === 'ask' ? t('permissionHostHintAsk') : undefined,
                  style: S.permissionOption,
                  disabled: permissionBusy,
                  onClick: () => {
                    if (mode === 'auto' && accessMode !== 'auto') {
                      setPermissionConfirmMode('auto')
                      return
                    }
                    void applyAccessMode(mode)
                  },
                },
                h(
                  'span',
                  { style: { display: 'inline-flex', alignItems: 'center', gap: 8, minWidth: 0 } },
                  h('span', { 'aria-hidden': 'true', style: { ...S.dot, background: tierAccent(mode), color: tierAccent(mode) } }),
                  h('span', null, accessModeLabel(mode)),
                ),
                accessMode === mode ? h('span', { 'aria-hidden': 'true', style: { color: TOKEN.ok, fontWeight: 600 } }, '✓') : null,
              ),
            ),
            permissionConfirmMode === 'auto'
              ? h(
                  'div',
                  { style: S.permissionConfirmBox },
                  h('div', { style: { ...S.hint, marginBottom: 2 } }, t('permissionConfirmTitle')),
                  h(
                    'div',
                    { style: { display: 'flex', gap: 6 } },
                    h(
                      'button',
                      { type: 'button', 'data-vw-permission-confirm': '', style: { ...S.buttonPrimary, height: 28, padding: '0 10px', fontSize: 12 }, disabled: permissionBusy, onClick: () => void applyAccessMode('auto') },
                      t('permissionConfirm'),
                    ),
                    h(
                      'button',
                      { type: 'button', style: { ...S.button, height: 28, padding: '0 10px', fontSize: 12 }, onClick: () => setPermissionConfirmMode(null) },
                      t('cancel'),
                    ),
                  ),
                )
              : null,
            permissionError ? h('div', { style: { ...S.error, padding: '2px 9px 6px', fontSize: 11.5 } }, permissionError) : null,
          )
        : null
      /**
       * Into `document.body`, not into the panel.
       *
       * A card rendered inside the panel — even as its last child — lost the
       * paint fight against the scroll area in a standalone PWA (it worked in
       * mobile Safari, failed in the installed app). A portal leaves that
       * whole compositing context: the card is a body-level fixed layer, so
       * nothing inside the dialog can cover it, and `position: fixed` measures
       * from the viewport, which is what its coordinates are computed in.
       */
      const permissionPopover = permissionPopoverNode && typeof document !== 'undefined' && reactDom()?.createPortal
        ? reactDom().createPortal(permissionPopoverNode, document.body)
        : permissionPopoverNode
      return h(
        'div',
        { ref: panelRootRef, className: 'vw-root', style: S.panel },
        h(
          'div',
          { style: S.titleRow },
          // No mark in the heading. The shield was tried here and cost more
          // than it gave: it had to be sized against the name beside it, and at
          // any size it pushed the metadata onto a second row at phone width.
          // The settings rail already carries the badge for this section, so
          // repeating it one line below read as an icon beside an icon.
          //
          // Two groups, not four loose items. The heading is one unit and the
          // metadata is another, so a narrow panel moves the WHOLE metadata
          // block to the next row — instead of the old behaviour, where the
          // package stayed on line one and only the version and link fell
          // through, which read as an unfinished line. Within a group nothing
          // wraps; `nowrap` on each is what makes that a guarantee rather than
          // a hope about the text's width.
          h(
            'span',
            { style: S.titleHead },
            // Heading only. The badge was here for a while and the row read as
            // "icon, gap, icon" beside the settings rail's own shield on the
            // same screen; the rail already identifies the section, so the
            // heading does not repeat it.
            h('span', { style: S.titleText }, t('panelTitle')),
          ),
          // `plugin` (the host's own manifest read) wins when it is there;
          // otherwise the build stamp answers, so the line is never empty — not
          // on an older host, and not on a bundle served before a restart
          // picked up the new node half.
          h(
            'span',
            { 'data-vw-note': '', style: S.titleMeta },
            // The package name leads the metadata group: when the panel is too
            // narrow for one line, it travels down WITH the version and the
            // link instead of being left behind on the heading's row. Grouped
            // this way each row reads as a whole thought — a name, then an
            // identity — rather than as a heading with its tail cut off.
            h('span', { style: S.titlePackage }, t('packageLabel')),
            h('span', { style: S.titleDot, 'aria-hidden': 'true' }),
            h('span', { 'data-vw-version': '', style: S.titleVersion }, t('versionLabel').replace('{version}', version)),
            h('span', { style: S.titleDot, 'aria-hidden': 'true' }),
            h(
              'a',
              {
                'data-vw-repo': '',
                href: normalizeRepoUrl(repoUrl),
                target: '_blank',
                // noreferrer as well as noopener: the target is our own repo,
                // but a settings dialog is not a place to leak the host origin.
                rel: 'noopener noreferrer',
                title: t('repoTitle'),
                style: S.titleLink,
              },
              h('span', { style: { display: 'inline-flex', alignSelf: 'center' } }, navGlyph('github', 13)),
              t('repoLabel'),
            ),
          ),
        ),
        // The two-page strip. It belongs to the panel's frame — outside the
        // scroll container, like the heading and the toolbar — so switching
        // pages keeps the scroller, its offset and the mounted list exactly
        // where they were.
        // Only where there is a vault to page through: the strip over a
        // sign-in form would be two tabs onto a page that does not exist yet.
        showToolbar
          ? h(
              'div',
              { style: S.tabsRow, 'data-vw-tabs-row': '' },
              // The password list tab stays visible even when plugin masking
              // is off: hiding the whole strip left a blank band that read as
              // a missing page. Only the trail tab is conditional.
              h(PanelTabs, {
                t,
                id: tabsId,
                active: activeTab,
                onSelect: switchTab,
                tabs: maskEnabled ? PANEL_TABS : [TAB_PASSWORDS],
                style: { flex: 1, borderBottom: 0, marginTop: 0 },
              }),
              h('div', { style: { flex: 'none', paddingBottom: 6 } }, permissionMenu),
            )
          : null,
        // The search box, the sync chip and the write actions all belong to
        // the list: they search it, refresh it and add to it. The trail page
        // has no list to act on — its own range switch sits in the hero — so
        // the whole toolbar stands down there instead of shipping controls
        // that would do nothing.
        showToolbar && activeTab === TAB_PASSWORDS ? toolbar : null,
        h(
          'div',
          {
            ref: scrollRef,
            style: S.scrollArea,
            'data-scroll-area': '',
            onScroll: onListScroll,
            // The strip's tabpanel. One surface for both pages, relabelled
            // with the open tab, because the pages differ only in what the
            // scroller holds. Only while the strip is on screen: over a
            // sign-in form there are no tabs, and a tabpanel labelled by an
            // element that is not in the tree is worse than no role at all.
            id: showToolbar ? `${tabsId}-panel` : undefined,
            role: showToolbar ? 'tabpanel' : undefined,
            'aria-labelledby': showToolbar ? `${tabsId}-tab-${activeTab}` : undefined,
          },
          h('div', { style: S.scrollItem }, body()),
        ),
        // LAST child on purpose: the tier popover paints after the scroll area
        // because it comes after it in the tree — the guarantee that survives
        // whatever compositing the engine does.
        permissionPopover,
      )
    }

    // ── plugin wiring ─────────────────────────────────────────────────────────

    function apply(ctx) {
      ctx.effect(() => ctx.locale.register(NS, { zh: DICT_ZH, en: DICT_EN }), 'dsh-vaultwarden: dictionaries')
      const t = ctx.locale.bind(NS)
      const connection = ctx.get('connection')
      const invoke = makeInvoke(connection)
      // The host's config-form service, when the settings UI provides it.
      // It is the compatibility path for a plugin host that predates
      // `vw/setMaskEnabled`: the old Config schema still has the legacy
      // `maskMode` field, and the generic settings form knows how to write
      // it without a plugin-specific RPC.
      let configForms = null
      try {
        configForms = ctx.configForms ?? (typeof ctx.get === 'function' ? ctx.get('configForms') : null) ?? null
      } catch {
        configForms = null
      }

      // The entry browser as the plugin's own settings page. Configuration is
      // the host-derived form over the plugin's Config schema. The label
      // carries the vault glyph because the host's settings nav draws a
      // generic gear for every section id it does not know (see VaultNavLabel).
      ctx.slots.inject('settings.section', () =>
        ctx.slots.register(
          {
            name: 'settings.section',
            id: SECTION_ID,
            order: SECTION_ORDER,
            label: () => h(VaultNavLabel, { text: t('panelNav') }),
            inject: () => ({ t, invoke, configForms }),
          },
          (props) => h(VaultPanel, props),
        ),
      )
      // New DSH settings navs render a per-section icon slot. Register the
      // plugin badge there; older hosts never declare the slot and keep the
      // label's own glyph fallback above.
      ctx.slots.inject('settings.section.icon', () =>
        ctx.slots.register(
          { name: 'settings.section.icon', id: SECTION_ID, order: SECTION_ORDER },
          (props) => h(VaultGlyph, { className: 'vw-nav-glyph', size: props?.size ?? 16 }),
        ),
      )

      // The transcript's rows for this plugin's tools. These exist for one
      // reason: the model-facing result is plaintext on purpose, and the
      // conversation is a surface the operator did not choose to expose it on.
      // The row is built from the recorded call and result, so it is a pure
      // re-render — no RPC, and replaying a stored session shows the same
      // masked card it showed live. Unclaimed tool names keep the host's
      // generic row, so a host without this slot simply shows the raw card as
      // before rather than breaking.
      for (const toolName of Object.keys(TOOL_ROW_KEYS)) {
        ctx.slots.inject('tool.call.toolview', () =>
          ctx.slots.register(
            { name: 'tool.call.toolview', key: toolName, inject: () => ({ t }) },
            (props) => h(BitwardenToolRow, { ...props, t: props.t ?? t }),
          ),
        )
      }
    }

    /**
     * Test hooks: the transcript row plus the masker it draws from.
     *
     * Exported as values rather than through a render helper because this
     * bundle's `require` is the host's seed table — it has no renderer, and a
     * second require() from inside the factory is what the module-loader
     * contract forbids. The suite mounts the component with its own renderer.
     */
    const __toolRow = { component: BitwardenToolRow, maskSecrets, maskSecretText, isSecretKey, mask: MASK, keys: TOOL_ROW_KEYS }
    module.exports = { name: 'dsh-vaultwarden', inject: ['slots', 'locale', 'connection', 'configForms'], apply, VaultPanel, __resetOpenCache: resetOpenCache, __resetPagingRefusal: () => { pagingRefused = false; pagingRefusedAt = 0 }, __setIcons: setIcons, __toolRow,
      /**
       * Drop the memoized platform-primitives lookup. The resolution is cached
       * at module scope because the answer cannot change while a page lives;
       * the suite, which mounts the same bundle against pages WITH and WITHOUT
       * the module, is the one caller that needs it re-read.
       */
      __resetPrimitives: () => { primitivesCache = undefined } }
    return module.exports
  },
})
