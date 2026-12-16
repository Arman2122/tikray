<script lang="ts">
  import { onMount, tick } from 'svelte';
  import {
    api,
    ApiError,
    onUnauthorized,
    type ServiceEvent,
    type ServiceStats,
    type ServiceStatus,
    type State
  } from './lib/api';
  import { formatBrandVersion } from './lib/format';
  import { toast } from './lib/toast.svelte';
  import Icon from './components/Icon.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import type { RateSample } from './components/TrafficChart.svelte';
  import SetupLogin from './views/SetupLogin.svelte';
  import Dashboard from './views/Dashboard.svelte';
  import Servers from './views/Servers.svelte';
  import Devices from './views/Devices.svelte';
  import Routing from './views/Routing.svelte';
  import Updates from './views/Updates.svelte';
  import Settings from './views/Settings.svelte';
  import Events from './views/Events.svelte';

  type ViewId = 'dashboard' | 'servers' | 'devices' | 'routing' | 'updates' | 'settings' | 'events';

  const navGroups: { title?: string; items: { id: ViewId; label: string; icon: ViewId }[] }[] = [
    {
      items: [{ id: 'dashboard', label: 'Dashboard', icon: 'dashboard' }]
    },
    {
      title: 'Proxy & Network',
      items: [
        { id: 'servers', label: 'Servers & Subs', icon: 'servers' },
        { id: 'devices', label: 'Network & Devices', icon: 'devices' },
        { id: 'routing', label: 'Routing & DNS', icon: 'routing' }
      ]
    },
    {
      title: 'Operations',
      items: [
        { id: 'updates', label: 'Updates & Cores', icon: 'updates' },
        { id: 'events', label: 'Live Events', icon: 'events' },
        { id: 'settings', label: 'Settings & Security', icon: 'settings' }
      ]
    }
  ];

  const navItems = navGroups.flatMap((g) => g.items);

  function viewFromPath(): ViewId {
    const seg = window.location.pathname.replace(/^\/+|\/+$/g, '') as ViewId;
    if (navItems.some((n) => n.id === seg)) return seg;
    return 'dashboard';
  }

  let view = $state<ViewId>(viewFromPath());
  let theme = $state<'dark' | 'light'>(
    (localStorage.getItem('tikray_theme') as 'dark' | 'light') || 'dark'
  );
  let mobileMenu = $state(false);

  // Auth phase
  let loadingAuth = $state(true);
  let authUnavailable = $state(false);
  let liveUnavailable = $state(false);
  let stateUnavailable = $state(false);
  let signingOut = $state(false);
  let setupRequired = $state(false);
  let signedIn = $state(false);
  let username = $state('');

  // Control plane snapshots
  let status = $state<ServiceStatus | null>(null);
  let stateData = $state<State | null>(null);
  let stats = $state<ServiceStats | null>(null);
  let events = $state<ServiceEvent[]>([]);
  let bootId = $state('');
  let eventsPaused = $state(false);
  let paletteOpen = $state(false);
  let rateHistory = $state<RateSample[]>([]);
  let lastCounter: { at: number; down: number; up: number } | null = null;

  function recordStatsSample(next: ServiceStats): void {
    stats = next;
    if (!next.available) {
      lastCounter = null;
      rateHistory = [];
      return;
    }
    const now = Date.now();
    const tun = next.inbounds.find((i) => i.tag === 'tun-in');
    let down = 0;
    let up = 0;
    if (tun && (tun.downlink > 0 || tun.uplink > 0)) {
      down = tun.downlink;
      up = tun.uplink;
    } else {
      for (const o of next.outbounds) {
        down += o.downlink;
        up += o.uplink;
      }
    }
    if (lastCounter && now > lastCounter.at) {
      const dt = (now - lastCounter.at) / 1000;
      const downBps = down >= lastCounter.down ? (down - lastCounter.down) / dt : 0;
      const upBps = up >= lastCounter.up ? (up - lastCounter.up) / dt : 0;
      rateHistory = [...rateHistory, { at: now, downBps, upBps }].slice(-36);
    } else if (rateHistory.length === 0) {
      rateHistory = [{ at: now, downBps: 0, upBps: 0 }];
    }
    lastCounter = { at: now, down, up };
  }

  async function quickApplyNow(): Promise<void> {
    try {
      const res = await api.applyNow();
      toast.ok(res.hot ? 'Applied live via xray hot-reload.' : `Applied (${res.outcome}).`);
      await refreshAll();
    } catch (err) {
      toast.err(err instanceof ApiError ? err.detail || err.message : 'Apply failed');
    }
  }

  $effect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('tikray_theme', theme);
  });

  function navigate(next: string): void {
    const id = (navItems.some((n) => n.id === next) ? next : 'dashboard') as ViewId;
    view = id;
    mobileMenu = false;
    const target = id === 'dashboard' ? '/' : `/${id}`;
    if (window.location.pathname !== target) {
      window.history.pushState({}, '', target);
    }
  }

  // A slow response from an earlier session must not repopulate a new one.
  let liveRequest = 0;
  let eventRequest = 0;
  let stateRequest = 0;

  function resetSession(): void {
    liveRequest++;
    eventRequest++;
    stateRequest++;
    signedIn = false;
    username = '';
    status = stateData = stats = lastCounter = null;
    rateHistory = [];
    events = [];
    bootId = '';
    liveUnavailable = stateUnavailable = false;
    paletteOpen = mobileMenu = eventsPaused = false;
    toast.items = [];
  }

  async function checkAuth(): Promise<void> {
    loadingAuth = true;
    authUnavailable = false;
    try {
      const a = await api.getAuthState();
      setupRequired = a.setup_required;
      if (a.signed_in) await handleAuthenticated();
    } catch (err) {
      authUnavailable = !(err instanceof ApiError && err.status === 401);
    } finally {
      loadingAuth = false;
    }
  }

  async function refreshLive(): Promise<void> {
    const id = ++liveRequest;
    const [st, counters] = await Promise.allSettled([api.getStatus(), api.getStats()]);
    if (id !== liveRequest) return;
    liveUnavailable = st.status === 'rejected' || counters.status === 'rejected';
    if (st.status === 'fulfilled') status = st.value;
    if (counters.status === 'fulfilled') {
      recordStatsSample(counters.value);
    } else {
      stats = lastCounter = null;
      rateHistory = [];
    }
  }

  async function refreshState(): Promise<void> {
    const id = ++stateRequest;
    try {
      const next = await api.getState();
      if (id !== stateRequest) return;
      stateData = api.acceptState(next);
      stateUnavailable = false;
    } catch {
      if (id === stateRequest) stateUnavailable = true;
    }
  }

  async function refreshAll(): Promise<void> {
    if (!signedIn) return;
    await Promise.all([refreshLive(), refreshState(), pollEvents(false)]);
  }

  async function pollEvents(incremental: boolean): Promise<void> {
    const id = ++eventRequest;
    try {
      const lastSeq = incremental && events.length > 0 ? events[events.length - 1].seq : 0;
      const res = await api.getEvents(lastSeq);
      if (id !== eventRequest) return;
      if (res.bootId && bootId && res.bootId !== bootId) {
        // Keep the previous cursor until the whole replacement ring arrives.
        const fresh = lastSeq ? await api.getEvents(0) : res;
        if (id !== eventRequest) return;
        bootId = fresh.bootId;
        events = fresh.events;
        toast.info('Control plane restarted. Refreshed event log.');
        return;
      }
      if (res.bootId) bootId = res.bootId;
      if (!lastSeq) {
        events = res.events;
      } else if (res.events.length > 0) {
        events = [...events, ...res.events].slice(-200);
      }
    } catch {
      // Retry from the same cursor. A 401 is handled globally.
    }
  }

  async function handleAuthenticated(): Promise<void> {
    // Setup can already have consumed the one-time code. Recover via the
    // session cookie if the following profile request is interrupted.
    setupRequired = false;
    try {
      const sess = await api.getSession();
      username = sess.username ?? 'admin';
    } catch (err) {
      authUnavailable = !(err instanceof ApiError && err.status === 401);
      return;
    }
    signedIn = true;
    await refreshAll();
  }

  async function openMenu(): Promise<void> {
    mobileMenu = true;
    await tick();
    document.querySelector<HTMLElement>('#navigation [aria-current="page"]')?.focus();
  }

  async function signOut(): Promise<void> {
    if (signingOut) return;
    signingOut = true;
    try {
      await api.logout();
      resetSession();
    } catch {
      if (signedIn) toast.err('Could not sign out. Check the connection and try again.');
    } finally {
      signingOut = false;
    }
  }

  onMount(() => {
    onUnauthorized(() => {
      if (signedIn) {
        resetSession();
        toast.warn('Your session expired. Sign in again.');
      }
    });
    const onPop = () => {
      mobileMenu = false;
      view = viewFromPath();
    };
    const desktop = window.matchMedia('(min-width: 821px)');
    const onResize = () => { mobileMenu = false; };
    desktop.addEventListener('change', onResize);
    const onGlobalKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (signedIn && (paletteOpen || !document.querySelector('[role="dialog"]'))) {
          paletteOpen = !paletteOpen;
        }
      } else if (e.key === 'Escape' && mobileMenu && !paletteOpen) {
        mobileMenu = false;
        tick().then(() => document.getElementById('menu-trigger')?.focus());
      }
    };
    window.addEventListener('popstate', onPop);
    window.addEventListener('keydown', onGlobalKey);
    checkAuth();
    return () => {
      desktop.removeEventListener('change', onResize);
      window.removeEventListener('popstate', onPop);
      window.removeEventListener('keydown', onGlobalKey);
    };
  });

  // Schedule after completion so a slow router never builds up a poll queue.
  $effect(() => {
    if (!signedIn) return;
    let stopped = false;
    function repeat(delay: number, run: () => Promise<void>) {
      const poll = async () => {
        await run();
        if (!stopped) timer = setTimeout(poll, delay);
      };
      let timer = setTimeout(poll, delay);
      return () => clearTimeout(timer);
    }
    const stopLive = repeat(5000, refreshLive);
    const stopEvents = repeat(3000, async () => {
      if (!eventsPaused) await pollEvents(true);
    });
    return () => {
      stopped = true;
      stopLive();
      stopEvents();
    };
  });

  const activeTitle = $derived(navItems.find((n) => n.id === view)?.label ?? 'Dashboard');
</script>

{#if loadingAuth}
  <div class="auth-page">
    <div class="hint">Connecting to tikray…</div>
  </div>
{:else if authUnavailable}
  <div class="auth-page">
    <div class="auth-card stack">
      <h1 class="page-title">Cannot reach tikray</h1>
      <p class="hint" role="alert">Check your connection to the router and retry.</p>
      <button class="btn btn-primary" onclick={checkAuth}>Retry</button>
    </div>
  </div>
{:else if !signedIn}
  <SetupLogin {setupRequired} onAuthenticated={handleAuthenticated} />
{:else}
  <div class="shell">
    {#if mobileMenu}
      <div class="sidebar-scrim" role="presentation" onclick={() => (mobileMenu = false)}></div>
    {/if}

    <aside id="navigation" class="sidebar {mobileMenu ? 'open' : ''}">
      <div class="brand-row">
        <div class="brand">
          <div class="brand-mark">
            <svg width="16" height="16" viewBox="0 0 32 32" aria-hidden="true">
              <path d="M16 4L27 10V22L16 28L5 22V10L16 4Z" fill="none" stroke="var(--accent)" stroke-width="2.6" />
              <circle cx="16" cy="16" r="3.8" fill="var(--ok)" />
            </svg>
          </div>
          <div>
            <span class="brand-title">tikray</span>
            <span class="brand-sub mono" title={status?.version || 'v1.0.0'}>{formatBrandVersion(status?.version)}</span>
          </div>
        </div>
      </div>

      <div class="sidebar-tools">
        <button
          type="button"
          class="sidebar-search"
          title="Open Command Palette (Ctrl+K)"
          onclick={() => (paletteOpen = true)}
        >
          <span class="row" style="gap: 6px">
            <Icon name="search" size={13} />
            <span>Search</span>
          </span>
          <span class="kbd">Ctrl K</span>
        </button>
        <button
          type="button"
          class="sidebar-bell"
          title="View Live Events"
          aria-label="View Live Events"
          onclick={() => navigate('events')}
        >
          <Icon name="bell" size={14} />
          {#if status && (status.health.level === 'degraded' || status.health.level === 'outage' || status.health.level === 'down' || status.geo_degraded)}
            <span class="bell-dot"></span>
          {/if}
        </button>
      </div>

      <nav class="nav" aria-label="Primary">
        {#each navGroups as group}
          {#if group.title}
            <div class="nav-group">{group.title}</div>
          {/if}
          {#each group.items as item (item.id)}
            <button
              type="button"
              class="nav-item {view === item.id ? 'active' : ''}"
              aria-current={view === item.id ? 'page' : undefined}
              onclick={() => navigate(item.id)}
            >
              <Icon name={item.icon} size={15} />
              <span>{item.label}</span>
              {#if item.id === 'servers' && stateData}
                <span class="nav-badge tabular">{stateData.servers.length}</span>
              {:else if item.id === 'devices' && stateData}
                <span class="nav-badge tabular">{stateData.devices.length + (stateData.interfaces?.length ?? 0)}</span>
              {/if}
            </button>
          {/each}
        {/each}
      </nav>

      <div class="sidebar-footer">
        <div class="sidebar-profile">
          <span class="avatar">{(username || 'A').slice(0, 1)}</span>
          <div class="sidebar-user-meta">
            <span class="sidebar-user-name">{username || 'admin'}</span>
            <span class="sidebar-user-role">Administrator</span>
          </div>
        </div>
        <div class="row" style="gap: 2px">
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            title="Toggle dark/light theme"
            aria-label="Toggle color theme"
            onclick={() => (theme = theme === 'dark' ? 'light' : 'dark')}
          >
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={14} />
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            title="Sign Out"
            aria-label="Sign Out"
            disabled={signingOut}
            onclick={signOut}
          >
            <Icon name="logout" size={14} />
          </button>
        </div>
      </div>
    </aside>

    <div class="main-col" inert={mobileMenu}>
      <header class="mobile-topbar">
        <div class="row" style="gap: 8px; min-width: 0; flex: 1; flex-wrap: nowrap">
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            id="menu-trigger"
            aria-label="Open menu"
            aria-controls="navigation"
            aria-expanded={mobileMenu}
            onclick={openMenu}
          >
            <Icon name="menu" size={18} />
          </button>
          <span style="font-size: 14px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis">
            {activeTitle}
          </span>
        </div>
        <div class="row" style="gap: 6px; flex-wrap: nowrap">
          <button type="button" class="btn btn-sm btn-icon" aria-label="Search" onclick={() => (paletteOpen = true)}>
            <Icon name="search" size={14} />
          </button>
          <button
            type="button"
            class="btn btn-sm btn-icon"
            aria-label="Toggle theme"
            onclick={() => (theme = theme === 'dark' ? 'light' : 'dark')}
          >
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={14} />
          </button>
          <button type="button" class="btn btn-sm btn-icon" aria-label="Refresh" onclick={refreshAll}>
            <Icon name="refresh" size={14} />
          </button>
        </div>
      </header>

      <main class="content">
        {#if liveUnavailable || stateUnavailable}
          <div class="alert warn row-between" role="alert" style="margin-bottom: 16px">
            <span>{stateUnavailable
              ? 'Could not load configuration. Retry before editing.'
              : 'Live updates interrupted. The last router status may be out of date.'}</span>
            <button class="btn btn-sm" onclick={() => stateUnavailable ? refreshAll() : refreshLive()}>
              Retry
            </button>
          </div>
        {/if}
        {#key view}
          <div class="view-enter">
            {#if view === 'dashboard'}
              <Dashboard
                {username}
                {status}
                {stateData}
                {stats}
                {rateHistory}
                {events}
                onRefresh={refreshAll}
                onNavigate={navigate}
              />
            {:else}
              <div class="page-header">
                <div>
                  <h1 class="page-title">{activeTitle}</h1>
                  <p class="page-sub">
                    {#if view === 'servers'}
                      Manage proxy outbounds, subscriptions, visual share-link settings, and v2rayN-style latency probes
                    {:else if view === 'devices'}
                      Steer Wi-Fi SSIDs, LAN ports, VLANs, Xray Internet-in WAN uplinks, per-device policies, and DHCP leases
                    {:else if view === 'routing'}
                      Ordered domain/IP rules, domestic bypass lists, DoH resolvers, and connectivity probes
                    {:else if view === 'updates'}
                      Four independent update lifecycles with cryptographic verification, offline inbox, and automatic rollback
                    {:else if view === 'events'}
                      Redacted real-time control-plane, health, and RouterOS reconciliation audit trail
                    {:else if view === 'settings'}
                      Encrypted backups, scoped API tokens, password rotation, and RouterOS bridge configuration
                    {/if}
                  </p>
                </div>
                <button type="button" class="btn btn-sm" onclick={refreshAll}>
                  <Icon name="refresh" size={13} /> Refresh
                </button>
              </div>
              {#if !stateData && view !== 'events' && view !== 'updates'}
                {#if !stateUnavailable}
                  <p class="hint" role="status">Loading configuration…</p>
                {/if}
              {:else if view === 'servers'}
                <Servers {status} {stateData} onRefresh={refreshAll} />
              {:else if view === 'devices'}
                <Devices {status} {stateData} onRefresh={refreshAll} />
              {:else if view === 'routing'}
                <Routing {stateData} onRefresh={refreshAll} />
              {:else if view === 'updates'}
                <Updates {status} onRefresh={refreshAll} />
              {:else if view === 'events'}
                <Events
                  {events}
                  {bootId}
                  paused={eventsPaused}
                  onTogglePause={() => (eventsPaused = !eventsPaused)}
                  onReload={() => pollEvents(false)}
                />
              {:else if view === 'settings'}
                <Settings {status} {stateData} onRefresh={refreshAll} />
              {/if}
            {/if}
          </div>
        {/key}
      </main>
    </div>
  </div>

  <CommandPalette
    open={paletteOpen}
    servers={stateData?.servers ?? []}
    onClose={() => (paletteOpen = false)}
    onNavigate={navigate}
    onToggleTheme={() => (theme = theme === 'dark' ? 'light' : 'dark')}
    onRefresh={refreshAll}
    onApplyNow={quickApplyNow}
    onSignOut={signOut}
  />
{/if}

<!-- Toast notifications -->
{#if toast.items.length > 0}
  <div class="toasts" role="status" aria-live="polite">
    {#each toast.items as item (item.id)}
      <div class="toast {item.kind}">
        <span>{item.message}</span>
        <button class="btn btn-ghost btn-sm" style="padding: 1px 6px" aria-label="Dismiss notification" onclick={() => toast.dismiss(item.id)}>×</button>
      </div>
    {/each}
  </div>
{/if}
