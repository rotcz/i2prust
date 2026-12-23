// The client-side logic of the I2P Rust web console is gathered in this file, where every tab keeps its own small watch.

let refreshInterval = null;
// `/api/status` walks every SSU2 shard queue while holding its lock, so a slow
// reply once allowed the 5 s timer to stack fresh requests on top of it (audit
// section 3.8); now only one status request may be in flight at a time.
let isFetchingStatus = false;

// ---------------------------------------------------------------------------
// Light and dark themes follow plan Step 4.2.
//
// The initial `data-theme` is applied by a small inline script in <head>
// before the first paint; this block wires the toggle, keeps its label in
// step with the palette, and remembers the choice for the next visit.
const THEME_STORAGE_KEY = 'i2p-console-theme';

function currentTheme() {
    return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const btn = document.getElementById('themeToggle');
    if (btn) btn.textContent = theme === 'light' ? 'Dark' : 'Light';
}

function initTheme() {
    applyTheme(currentTheme());
    const btn = document.getElementById('themeToggle');
    if (!btn) return;
    btn.addEventListener('click', () => {
        const next = currentTheme() === 'light' ? 'dark' : 'light';
        applyTheme(next);
        try {
            localStorage.setItem(THEME_STORAGE_KEY, next);
        } catch (_) { /* In private mode the choice simply does not persist. */ }
    });
}

// The POST helper for the console's own APIs lives at the top level, where
// every tab handler can call it.
//
// The console turns away any state-changing request that is not JSON, or that
// lacks the per-boot `X-I2P-CSRF-Token` while browser headers (`Origin`,
// `Referer`, `Sec-Fetch-Site`) are present (audit H-05 and the Stage 3 CSRF
// token). Every POST therefore passes through here, so the token and
// `Content-Type: application/json` are always sent, a stale token left behind
// by a router restart is refreshed once and the request tried again, and a
// non-2xx answer surfaces as a plain HTTP error rather than a JSON parse
// error.
let cachedCsrfToken = null;
async function getCsrfToken(forceRefresh) {
    if (!forceRefresh && cachedCsrfToken) return cachedCsrfToken;
    if (!forceRefresh) {
        const meta = document.querySelector('meta[name="i2p-csrf-token"]');
        if (meta && meta.content) {
            cachedCsrfToken = meta.content;
            return cachedCsrfToken;
        }
    }
    try {
        const resp = await fetch('/api/csrf-token');
        if (resp.ok) {
            const data = await resp.json();
            if (data && data.token) {
                cachedCsrfToken = data.token;
                return cachedCsrfToken;
            }
        }
    } catch (_) { /* The failure falls through to whatever token is already cached. */ }
    return cachedCsrfToken || '';
}

async function postJson(url, payload) {
    const send = async (token) => {
        const headers = { 'Content-Type': 'application/json' };
        if (token) {
            headers['X-I2P-CSRF-Token'] = token;
        }
        return fetch(url, {
            method: 'POST',
            headers,
            body: JSON.stringify(payload),
        });
    };
    let token = await getCsrfToken(false);
    let resp = await send(token);
    if (resp.status === 403) {
        // If the router restarted while this tab stayed open, the per-boot CSRF
        // token is refreshed once from same-origin `/api/csrf-token` and the request
        // is tried again.
        const fresh = await getCsrfToken(true);
        if (fresh && fresh !== token) {
            resp = await send(fresh);
        }
    }
    if (!resp.ok) {
        let detail = '';
        try {
            detail = (await resp.text()).trim();
        } catch (_) { /* The status alone is enough here. */ }
        throw new Error('HTTP ' + resp.status + ' ' + resp.statusText +
            (detail ? ': ' + detail : ''));
    }
    return resp.json();
}

document.addEventListener('DOMContentLoaded', () => {
    initTheme();

    // Tab switching turns the visible panel to whichever tab has just been chosen.
    document.querySelectorAll('.nav-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.nav-btn').forEach(b => {
                b.classList.remove('active');
                b.setAttribute('aria-selected', 'false');
            });
            document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
            btn.classList.add('active');
            btn.setAttribute('aria-selected', 'true');
            document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
            // The bandwidth chart is drawn only while Overview is visible, so a tab that
            // becomes active again repaints at once instead of waiting for the next poll.
            if (btn.dataset.tab === 'overview' && bwLast) {
                requestAnimationFrame(() => drawBandwidthChart(bwLast));
            }
        });
    });

    // The graceful shutdown button waits patiently for every tunnel to expire before the router stops.
    const gracefulBtn = document.getElementById('gracefulShutdownBtn');
    if (gracefulBtn) {
        gracefulBtn.addEventListener('click', async () => {
            if (!confirm('Start graceful shutdown? New tunnels will be blocked and the router will stop once all active tunnels expire (up to ~11 min).')) return;
            try {
                const data = await postJson('/api/graceful-shutdown', {});
                alert(data.message || 'Graceful shutdown started');
            } catch (e) {
                alert('Failed to start graceful shutdown: ' + e.message);
            }
        });
    }

    // The shutdown button asks the router to stop immediately.
    document.getElementById('shutdownBtn').addEventListener('click', async () => {        if (!confirm('Are you sure you want to shut down the router?')) return;
        try {
            const data = await postJson('/api/shutdown', {});
            alert(data.message || 'Shutdown requested');
        } catch (e) {
            alert('Failed to request shutdown: ' + e.message);
        }
    });

    // The refresh button prompts an immediate status refresh.
    document.getElementById('refreshBtn').addEventListener('click', fetchStatus);

    // Settings tab: the form is loaded lazily when the tab first opens, and the save and reload controls wait beside it.
    document.querySelector('[data-tab="settings"]').addEventListener('click', loadSettings);
    document.getElementById('settingsSaveBtn').addEventListener('click', saveSettings);
    document.getElementById('settingsReloadBtn').addEventListener('click', loadSettings);
    document.getElementById('settingsShutdownBtn').addEventListener('click', async () => {
        if (!confirm('Shut down the router? Start it again manually to apply listener changes.')) return;
        try {
            await postJson('/api/shutdown', {});
            setSettingsStatus('Shutdown requested.', 'ok');
        } catch (e) {
            setSettingsStatus('Shutdown request failed: ' + e.message, 'error');
        }
    });

    // Tunnels tab: the transit ("participating") table and local router-owned
    // tunnel rows (`/api/tunnels`) are loaded lazily on first view and kept
    // fresh only while the tab stays visible.
    document.querySelector('[data-tab="tunnels"]').addEventListener('click', () => {
        loadTransit();
        loadLocalTunnels();
    });
    setInterval(() => {
        const tab = document.getElementById('tab-tunnels');
        if (tab && tab.classList.contains('active')) {
            loadTransit();
            loadLocalTunnels();
        }
    }, 5000);

    // Profiling tab: the peer list comes from `/api/peers`, paged, filtered and
    // sorted on the router itself, and refreshes while the tab stays visible.
    document.querySelector('[data-tab="profiling"]')
        .addEventListener('click', () => loadPeers({ page: 0 }));
    document.querySelectorAll('.peer-filter').forEach(btn => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.peer-filter').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            loadPeers({ page: 0, filter: btn.dataset.peerFilter });
        });
    });
    document.getElementById('peerSort')
        .addEventListener('change', (e) => loadPeers({ page: 0, sort: e.target.value }));
    // A debounce like the address-book filter leaves a single round-trip to follow the typing, once the keys have settled.
    document.getElementById('peerSearch').addEventListener('input', (e) => {
        const value = e.target.value;
        clearTimeout(peerSearchTimer);
        peerSearchTimer = setTimeout(() => loadPeers({ page: 0, search: value }), 250);
    });
    document.getElementById('peerPrevBtn')
        .addEventListener('click', () => loadPeers({ page: peerPage - 1 }));
    document.getElementById('peerNextBtn')
        .addEventListener('click', () => loadPeers({ page: peerPage + 1 }));
    setInterval(() => {
        const tab = document.getElementById('tab-profiling');
        if (tab && tab.classList.contains('active')) loadPeers();
    }, 10000);

    // Services tab: hosted destinations (`/api/destinations`, Step 2.4), client
    // bridges (`/api/bridges`, Step 2.5) and user tunnels
    // (`/api/tunnels/services`, Stage 2) all refresh while the tab stays visible.
    document.querySelector('[data-tab="services"]').addEventListener('click', () => {
        loadDestinations();
        loadBridges();
        loadUserTunnels();
    });
    document.getElementById('destRefreshBtn').addEventListener('click', () => {
        loadDestinations();
        loadBridges();
        loadUserTunnels();
    });
    document.getElementById('bridgeRefreshBtn').addEventListener('click', loadBridges);
    const utRefreshBtn = document.getElementById('utRefreshBtn');
    if (utRefreshBtn) utRefreshBtn.addEventListener('click', loadUserTunnels);
    const utAddBtn = document.getElementById('utAddBtn');
    if (utAddBtn) utAddBtn.addEventListener('click', saveUserTunnelFromForm);
    setInterval(() => {
        const tab = document.getElementById('tab-services');
        if (!tab || !tab.classList.contains('active')) return;
        loadDestinations();
        loadBridges();
        loadUserTunnels();
    }, 15000);

    // Names tab: the address book is loaded lazily when the tab opens, while the add and reload controls wait for the operator's hand.
    document.querySelector('[data-tab="names"]').addEventListener('click', loadNames);
    document.getElementById('abAddBtn').addEventListener('click', () => {
        addName(document.getElementById('abName').value, document.getElementById('abValue').value);
    });
    document.getElementById('abReloadBtn').addEventListener('click', loadNames);
    document.getElementById('abRefreshBtn').addEventListener('click', refreshSubscriptions);
    document.getElementById('abPrevBtn')
        .addEventListener('click', () => loadNames(abPage - 1, abQuery));
    document.getElementById('abNextBtn')
        .addEventListener('click', () => loadNames(abPage + 1, abQuery));
    // Debounce: each keystroke once walked the whole rendered table, and now it
    // merely schedules one server round-trip for the moment the user stops
    // typing.
    document.getElementById('abFilter').addEventListener('input', () => {
        clearTimeout(abFilterTimer);
        abFilterTimer = setTimeout(() => {
            const el = document.getElementById('abFilter');
            loadNames(0, el ? el.value : '');
        }, 300);
    });

    // NetDB tab: an on-demand lookup, with no polling, because the query is
    // typed by the operator; Enter or the button runs it. The Reseed Center below
    // the results loads when the tab opens and then keeps its own slow cadence.
    document.querySelector('[data-tab="netdb"]').addEventListener('click', () => {
        const input = document.getElementById('netdbSearchInput');
        if (input) input.focus();
        loadReseed();
    });
    document.getElementById('netdbSearchBtn').addEventListener('click', () => {
        inspectNetdb(document.getElementById('netdbSearchInput').value);
    });
    document.getElementById('netdbSearchInput').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            inspectNetdb(e.target.value);
        }
    });
    document.getElementById('reseedRunBtn').addEventListener('click', runReseed);
    setInterval(() => {
        const tab = document.getElementById('tab-netdb');
        if (tab && tab.classList.contains('active')) loadReseed();
    }, 15000);

    // Logs tab: the ring buffer is read when the tab opens and refreshed every
    // 3 s while it stays visible. The level filter asks the router again, while the
    // module box re-renders the last response without another round-trip.
    document.querySelector('[data-tab="logs"]').addEventListener('click', () => {
        loadLogs();
        loadDiagnostics();
    });
    document.getElementById('logLevelSelect').addEventListener('change', loadLogs);
    document.getElementById('logRefreshBtn').addEventListener('click', loadLogs);
    document.getElementById('logModuleFilter').addEventListener('input', () => {
        if (logsLast) renderLogs(logsLast); else loadLogs();
    });
    const diagApplyBtn = document.getElementById('diagApplyBtn');
    if (diagApplyBtn) diagApplyBtn.addEventListener('click', applyDiagnosticsGroups);
    const diagRenewBtn = document.getElementById('diagRenewBtn');
    if (diagRenewBtn) diagRenewBtn.addEventListener('click', renewDiagnosticsTtl);
    const diagResetBtn = document.getElementById('diagResetBtn');
    if (diagResetBtn) diagResetBtn.addEventListener('click', resetDiagnosticsGroups);
    const diagDisableAllBtn = document.getElementById('diagDisableAllBtn');
    if (diagDisableAllBtn) diagDisableAllBtn.addEventListener('click', disableAllDiagnostics);
    const diagRefreshBtn = document.getElementById('diagRefreshBtn');
    if (diagRefreshBtn) diagRefreshBtn.addEventListener('click', () => loadDiagnostics(false));
    const diagShowAllCb = document.getElementById('diagShowAllCb');
    if (diagShowAllCb) diagShowAllCb.addEventListener('change', () => loadDiagnostics(false));
    const diagFetchStateBtn = document.getElementById('diagFetchStateBtn');
    if (diagFetchStateBtn) diagFetchStateBtn.addEventListener('click', () => loadDiagnostics(true));
    setInterval(() => {
        const tab = document.getElementById('tab-logs');
        if (tab && tab.classList.contains('active')) loadLogs();
    }, 3000);

    // Bandwidth graph: the range buttons repaint the last sample locally, without troubling the router.
    document.querySelectorAll('.bw-range').forEach(btn => {
        btn.addEventListener('click', () => {
            bwRange = btn.dataset.range || '60s';
            bwChartSmoothedMax = 0;
            bwChartMaxHoldTicks = 0;
            document.querySelectorAll('.bw-range')
                .forEach(b => b.classList.toggle('active', b === btn));
            if (bwLast) drawBandwidthChart(bwLast);
        });
    });

    // Wire and I2NP payload are the two sources for the same graph (plan Step 2.2), and the toggle decides which one is drawn.
    document.querySelectorAll('.bw-source').forEach(btn => {
        btn.addEventListener('click', () => {
            bwSource = btn.dataset.source || 'wire';
            bwChartSmoothedMax = 0;
            bwChartMaxHoldTicks = 0;
            document.querySelectorAll('.bw-source')
                .forEach(b => b.classList.toggle('active', b === btn));
            if (bwLast) drawBandwidthChart(bwLast);
        });
    });

    initChartInteraction();
    initDynamicHints();

    window.addEventListener('resize', () => {
        const tab = document.getElementById('tab-overview');
        if (tab && tab.classList.contains('active') && bwLast) {
            requestAnimationFrame(() => drawBandwidthChart(bwLast));
        }
    });

    // Bandwidth graph and status: both are drawn once immediately, after which
    // the SSE stream below feeds them; the polling timers remain only the
    // fallback.
    fetchBandwidth();
    fetchStatus();
    connectEvents();
});

// ---------------------------------------------------------------------------
// Live updates arrive over Server-Sent Events (plan Step 4.1).
//
// `GET /api/events` pushes a `status` frame every second (the same document
// as `/api/status`), a `bandwidth` frame carrying the live rates, and a
// `tunnels` frame whenever the tunnel counters have changed. Polling stays
// as the fallback: it begins whenever the stream is down and stops as soon as
// the stream is open again.
// ---------------------------------------------------------------------------

const EVENTS_RETRY_MS = 10000;
let eventsSource = null;
let eventsRetryTimer = null;
let bandwidthInterval = null;
let transitEventTimer = null;

function connectEvents() {
    // A hidden tab is not a viewer (plan Step 4.2): it keeps no subscription
    // until visibility returns, and then opens exactly one.
    if (document.hidden) return;
    if (eventsSource) {
        if (eventsSource.readyState !== 2) return;
        eventsSource.close();
        eventsSource = null;
    }
    if (eventsRetryTimer) {
        clearTimeout(eventsRetryTimer);
        eventsRetryTimer = null;
    }
    if (typeof EventSource === 'undefined') {
        // A browser too old for EventSource keeps the original polling behaviour.
        startPollingFallback();
        return;
    }
    let source;
    try {
        source = new EventSource('/api/events');
    } catch (e) {
        startPollingFallback();
        return;
    }
    eventsSource = source;

    source.addEventListener('open', () => {
        if (eventsSource !== source) return;
        stopPollingFallback();
    });

    source.addEventListener('status', (e) => {
        if (eventsSource !== source) return;
        try {
            updateUI(JSON.parse(e.data));
        } catch (err) {
            console.error('Bad status event:', err);
        }
    });

    source.addEventListener('bandwidth', (e) => {
        if (eventsSource !== source) return;
        try {
            applyBandwidth(JSON.parse(e.data));
        } catch (err) {
            console.error('Bad bandwidth event:', err);
        }
    });

    source.addEventListener('tunnels', () => {
        if (eventsSource !== source) return;
        // The transit table is expensive to build, so it is refetched only while the
        // Tunnels tab is on screen, and at most once every two seconds during churn.
        const tab = document.getElementById('tab-tunnels');
        if (!tab || !tab.classList.contains('active') || transitEventTimer) return;
        transitEventTimer = setTimeout(() => {
            transitEventTimer = null;
            loadTransit();
        }, 2000);
    });

    source.onerror = () => {
        // A source the page closed itself, whether because the tab was hidden or the
        // stream was replaced, must not start fallback polling or schedule a
        // reconnect.
        if (eventsSource !== source) return;
        // The browser retries a dropped stream on its own, and meanwhile the polls
        // keep the page live. If it has given up entirely
        // (`readyState === EventSource.CLOSED`), the stream is rebuilt later.
        startPollingFallback();
        if (source.readyState === 2) {
            eventsSource = null;
            if (!eventsRetryTimer) {
                eventsRetryTimer = setTimeout(() => {
                    eventsRetryTimer = null;
                    connectEvents();
                }, EVENTS_RETRY_MS);
            }
        }
    };
}

function startPollingFallback() {
    if (document.hidden) return;
    if (!refreshInterval) refreshInterval = setInterval(fetchStatus, 5000);
    if (!bandwidthInterval) bandwidthInterval = setInterval(fetchBandwidth, 1000);
}

function stopPollingFallback() {
    if (refreshInterval) {
        clearInterval(refreshInterval);
        refreshInterval = null;
    }
    if (bandwidthInterval) {
        clearInterval(bandwidthInterval);
        bandwidthInterval = null;
    }
}

// The live feed is closed while the tab is hidden, so the router stops
// counting this tab as an SSE viewer (plan Step 4.2). Clearing the retry timer
// and the fallback polls matters just as much, since both would otherwise
// keep talking to the router from a background tab.
function pauseLiveUpdates() {
    if (eventsSource) {
        const source = eventsSource;
        eventsSource = null;
        source.close();
    }
    if (eventsRetryTimer) {
        clearTimeout(eventsRetryTimer);
        eventsRetryTimer = null;
    }
    stopPollingFallback();
}

// Returning to the tab refreshes the status at once and reopens a single
// EventSource. Because `connectEvents` is idempotent, several tabs or an
// external HTTP reader cannot produce duplicate subscriptions in this page.
function resumeLiveUpdates() {
    fetchStatus();
    fetchBandwidth();
    connectEvents();
}

document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
        pauseLiveUpdates();
    } else {
        resumeLiveUpdates();
    }
});

async function fetchStatus() {
    if (isFetchingStatus) return;
    isFetchingStatus = true;
    try {
        const resp = await fetch('/api/status');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        updateUI(data);
    } catch (e) {
        console.error('Failed to fetch status:', e);
        document.getElementById('statusText').textContent = 'Disconnected';
        document.getElementById('statusIndicator').className = 'status-indicator connecting';
    } finally {
        isFetchingStatus = false;
    }
}

function updateUI(data) {
    // Status indicator: the compact sign that tells the operator, at a glance, how the router is faring.
    const indicator = document.getElementById('statusIndicator');
    const statusText = document.getElementById('statusText');
    indicator.className = 'status-indicator';
    if (data.status === 'Running') {
        indicator.classList.add('running');
        statusText.textContent = 'Running';
    } else if (data.status === 'Starting') {
        indicator.classList.add('starting');
        statusText.textContent = 'Starting...';
    } else {
        indicator.classList.add('stopped');
        statusText.textContent = data.status || 'Unknown';
    }

    // Overview tab: the first page the operator sees, where the router's health is gathered into one quiet view.
    setText('routerStatus', data.status || '-');
    setText('daemonStatus', data.daemon_status || '-');
    setText('uptime', data.uptime || '-');
    setText('version', data.version || '-');
    setText('routerKey', data.router_public_key || '-');
    setText('netdbSize', formatNumber(data.netdb_size));
    setText('sessions', formatNumber(data.session_count));
    setText('activeTunnels', formatNumber(data.active_tunnels));
    setText('pendingTunnels', formatNumber(data.pending_tunnels));
    setText('poolCount', formatNumber(data.pool_count));
    setText('reseedNeeded', data.reseed_needed ? 'Yes' : 'No');
    setText('bandwidthClass', data.bandwidth_class || '-');

    // External network status (plan Step 2.2): the reachability badge, the
    // detected addresses with their source, the UPnP state, and the SSU2
    // introducers the router publishes while it is firewalled.
    const net = data.network || {};
    const addrText = (ip, source) => ip
        ? ip + (source && source !== 'unknown' ? ' (' + source + ')' : '')
        : '-';
    setText('netIpv4', addrText(net.external_ipv4, net.external_ipv4_source));
    setText('netIpv6', addrText(net.external_ipv6, net.external_ipv6_source));
    const upnpLabels = {
        'disabled': 'Disabled',
        'enabled': 'Enabled (no mapping yet)',
        'mapped': 'Mapped',
        'not-found': 'IGD not found'
    };
    setText('netUpnp', upnpLabels[net.upnp_status] || net.upnp_status || '-');
    const ssu2Badge = document.getElementById('netSsu2Badge');
    if (ssu2Badge) {
        const verdict = net.ssu2_status || 'Firewalled';
        ssu2Badge.textContent = verdict;
        ssu2Badge.className = 'net-badge ' + (
            verdict === 'OK' ? 'net-badge-ok' :
            verdict === 'Testing' ? 'net-badge-testing' : 'net-badge-firewalled');
    }
    renderIntroducers(net.introducers);
    renderMtu(data.mtu, data.snapshot_ms);

    // Resources: the same numbers the five-minute `router resources` line logs.
    // The card renders the whole block, not merely the eleven memory and tunnel
    // rows (plan Step 1.4).
    renderResources(data.resources);

    // Tunnels tab: the page where transit and router-owned tunnels are set out for inspection.
    setText('tunnelsActive', formatNumber(data.active_tunnels));
    setText('tunnelsPending', formatNumber(data.pending_tunnels));
    setText('tunnelsPools', formatNumber(data.pool_count));
    setText('tunnelsTransit', formatNumber(data.transit_tunnels));
    setText('tunnelsUnknownInbound', formatNumber(data.unknown_inbound_data));
    if (typeof data.dial_queue_current === 'number') {
        setText('tunnelsDialQueuedLabel', 'Dial queue (now)');
        setText('tunnelsDialQueued', formatNumber(data.dial_queue_current));
        const dqEl = document.getElementById('tunnelsDialQueued');
        if (dqEl) {
            const demandDepth = typeof data.dial_demand_depth === 'number' ? data.dial_demand_depth : 0;
            dqEl.title = `Buffered now: ${formatNumber(data.dial_queue_current)} | Waiting peers: ${formatNumber(demandDepth)} | Lifetime queued: ${formatNumber(data.dial_queued)}`;
        }
    } else {
        setText('tunnelsDialQueuedLabel', 'Dial-queued (total)');
        setText('tunnelsDialQueued', formatNumber(data.dial_queued));
    }
    if (typeof data.local_send_failed === 'number') {
        setText('tunnelsSendFailed', formatNumber(data.local_send_failed));
        const sfEl = document.getElementById('tunnelsSendFailed');
        if (sfEl) {
            const transitFailed = typeof data.transit_send_failed === 'number'
                ? data.transit_send_failed
                : Math.max(0, (data.send_failed || 0) - data.local_send_failed);
            sfEl.title = `Local first-hop: ${formatNumber(data.local_send_failed)} | Transit refused: ${formatNumber(transitFailed)} | Total: ${formatNumber(data.send_failed)}`;
        }
    } else {
        setText('tunnelsSendFailed', formatNumber(data.send_failed));
    }
    renderTunnelPools(data);
    if (!localTunnelsLoaded || (data.inbound_tunnels && data.inbound_tunnels.length) ||
        (data.outbound_tunnels && data.outbound_tunnels.length)) {
        renderLocalTunnels(data.inbound_tunnels, data.outbound_tunnels);
    }

    // Profiling tab: `/api/status` always carries O(1) total/connected counts,
    // while detailed profile aggregates come from `/api/peers` unless profiling
    // diagnostics are active (`data.profiling_sampled === true`). Never overwrite
    // real `/api/peers` numbers with unsampled zeros on 3 s SSE ticks.
    if (data.profiling) {
        setText('profTotalPeers', formatNumber(data.profiling.total_peers));
        setText('profConnectedPeers', formatNumber(data.profiling.connected_peers));
        if (data.profiling_sampled !== false) {
            setText('profReliablePeers', formatNumber(data.profiling.reliable_peers));
            setText('profAvgRtt', (data.profiling.avg_rtt_ms || 0).toFixed(1) + ' ms');
            setText('profTunnelSuccesses', formatNumber(data.profiling.total_tunnel_successes));
            setText('profTunnelFailures', formatNumber(data.profiling.total_tunnel_failures));
        } else if (!peersProfilingLoaded) {
            setText('profReliablePeers', '-');
            setText('profAvgRtt', '-');
            setText('profTunnelSuccesses', '-');
            setText('profTunnelFailures', '-');
        }
    }

    // Footer version: the build's own name, tucked into the bottom of the page.
    setText('footerVersion', data.version || '-');
}

function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
}

// ---------------------------------------------------------------------------
// MTU (plan Step 3.2): every MTU level at the moment of display, read from
// the additive `mtu` block of `/api/status`. Interface names and IPs come
// from the operating system, so every value is inserted only through
// `textContent` or DOM nodes.
// ---------------------------------------------------------------------------

function mtuRange(range) {
    if (!range || !range.count) return '-';
    return range.min + ' / ' + range.avg + ' / ' + range.max;
}

function mtuValueCell(id, value, source, warn) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = value;
    el.appendChild(strong);
    if (source) {
        const badge = document.createElement('span');
        badge.className = 'mtu-badge';
        badge.textContent = source;
        el.appendChild(document.createTextNode(' '));
        el.appendChild(badge);
    }
    el.classList.toggle('mtu-warn', !!warn);
}

function mtuFamilyCells(family, suffix, engine, running, sampled) {
    const f = family || {};
    const isSampled = sampled !== undefined ? sampled : running;
    setText('mtuConfigured' + suffix, f.configured ? String(f.configured) : 'auto');
    let detected = f.detected_raw ? f.detected_raw + ' B' : '-';
    if (f.detected_after_quirk && f.detected_after_quirk !== f.detected_raw) {
        detected += ' → ' + f.detected_after_quirk + ' B';
    }
    const place = [f.interface_name, f.egress_ip].filter(Boolean).join(' @ ');
    if (place) detected += ' · ' + place;
    setText('mtuDetected' + suffix, detected);
    const quirkMtu = f.detected_after_quirk || f.effective;
    setText('mtuQuirk' + suffix, f.quirk ? f.quirk + ' → ' + quirkMtu + ' B' : 'none');
    mtuValueCell('mtuEffective' + suffix,
        f.effective ? f.effective + ' B' : '-', f.source || '', false);
    setText('mtuAdvertised' + suffix,
        f.advertised_ri ? 'mtu=' + f.advertised_ri : 'default (omitted)');
    // Plan Step 3.2: the uplink MTU the SSU2 engine proved in-band, together with
    // the number of independent peer subnets standing behind the estimate.
    const probed = f.probed_uplink;
    const samples = suffix === '4' ? engine.uplink_samples4 : engine.uplink_samples6;
    let uplink = probed ? probed + ' B' : 'not measured';
    if (isSampled && samples) {
        uplink += ' · ' + samples + ' subnet' + (samples === 1 ? '' : 's');
    }
    setText('mtuUplink' + suffix, uplink);
    const pqMin = f.pq768_min || (suffix === '6' ? 1338 : 1318);
    setText('mtuPq' + suffix,
        f.pq768_eligible ? 'OK (≥' + pqMin + ' B)' : 'Blocked (<' + pqMin + ' B)');
    if (!running) {
        setText('mtuEngine' + suffix, '-');
        setText('mtuConfirm' + suffix, '-');
        setText('mtuDf' + suffix, '-');
        return;
    }
    if (!isSampled) {
        setText('mtuEngine' + suffix, 'diagnostics off');
        setText('mtuConfirm' + suffix, 'diagnostics off');
        setText('mtuDf' + suffix, 'diagnostics off');
        return;
    }
    const engineMtu = suffix === '4' ? engine.mtu4 : engine.mtu6;
    const enginePayload = suffix === '4' ? engine.max_payload4 : engine.max_payload6;
    mtuValueCell('mtuEngine' + suffix, engineMtu + ' / ' + enginePayload + ' B', '',
        !!f.effective && engineMtu !== f.effective);
    const confirm = suffix === '4' ? engine.confirm_mtu4 : engine.confirm_mtu6;
    setText('mtuConfirm' + suffix, suffix === '6' && engine.confirm_ipv6_classic_cap
        ? confirm + ' B (classic cap ' + engine.confirm_ipv6_classic_cap + ' B)'
        : confirm + ' B');
    setText('mtuDf' + suffix, (suffix === '4' ? engine.df_v4 : engine.df_v6) ? 'on' : 'off');
}

function mtuSessionRow(label, group) {
    const tr = document.createElement('tr');
    const add = (text) => {
        const td = document.createElement('td');
        td.textContent = text;
        tr.appendChild(td);
    };
    add(label);
    add(group && group.sessions ? String(group.sessions) : '0');
    add(mtuRange(group && group.data_mtu));
    add(mtuRange(group && group.large_mtu));
    add(mtuRange(group && group.max_payload));
    add(group && group.peer_capped_sessions
        ? group.peer_capped_sessions + ' capped, min ' + group.peer_mtu_min + ' B'
        : 'none');
    add(group && group.probe_sessions
        ? group.probe_sessions + ', max ' + group.probe_mtu_max + ' B'
        : 'none');
    return tr;
}

function renderMtu(mtu, snapshotMs) {
    mtu = mtu || {};
    const local = mtu.local || {};
    const engine = mtu.ssu2_engine || {};
    const running = engine.running === true;
    const sampled = running && engine.sampled !== false;
    const resolved = mtu.resolved_at_ms || local.resolved_at_ms;
    const captured = snapshotMs || resolved;
    const capturedEl = document.getElementById('mtuCapturedAt');
    if (capturedEl) {
        capturedEl.textContent = captured
            ? 'snapshot ' + new Date(captured).toLocaleTimeString()
            : 'snapshot unavailable';
        capturedEl.title = resolved
            ? 'OS path MTU resolved at ' + new Date(resolved).toLocaleTimeString()
            : '';
    }
    mtuFamilyCells(local.ipv4, '4', engine, running, sampled);
    mtuFamilyCells(local.ipv6, '6', engine, running, sampled);
    setText('netSsu2Mtu', !running
        ? 'not running'
        : (!sampled ? 'running (diagnostics off)' : 'v4 ' + engine.mtu4 + ' · v6 ' + engine.mtu6));

    const rows = document.getElementById('mtuSessionRows');
    if (rows) {
        rows.innerHTML = '';
        if (!running) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 7;
            td.className = 'res-empty';
            td.textContent = 'SSU2 transport is not running';
            tr.appendChild(td);
            rows.appendChild(tr);
        } else if (!sampled) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 7;
            td.className = 'res-empty';
            td.textContent = 'SSU2 running — enable Transport diagnostics or pull ssu2_mtu on Logs tab';
            tr.appendChild(td);
            rows.appendChild(tr);
        } else {
            const groups = engine.ssu2_sessions || {};
            rows.appendChild(mtuSessionRow('All', groups.all));
            rows.appendChild(mtuSessionRow('IPv4', groups.v4));
            rows.appendChild(mtuSessionRow('IPv6', groups.v6));
        }
    }
    const all = (engine.ssu2_sessions && engine.ssu2_sessions.all) || {};
    const buckets = all.data_buckets || {};
    setText('mtuBuckets', !running
        ? 'data_mtu distribution — no engine'
        : (!sampled
            ? 'data_mtu distribution — diagnostics off'
            : 'data_mtu distribution — =1280: ' + (buckets.at_1280 || 0) +
              ' · 1281–1407: ' + (buckets.b_1281_1407 || 0) +
              ' · 1408–1499: ' + (buckets.b_1408_1499 || 0) +
              ' · =1500: ' + (buckets.at_1500 || 0)));
    const c = (engine.ssu2_sessions && engine.ssu2_sessions.counters) || {};
    setText('mtuCounters', !running
        ? 'dynamics — no engine'
        : (!sampled
            ? 'dynamics — diagnostics off'
            : 'dynamics — ↑ ' + (c.increases || 0) + ' · ↓ ' + (c.decreases || 0) +
              ' · RTO ' + (c.rto_shrinks || 0) + ' · EMSGSIZE ' + (c.emsgsize_shrinks || 0) +
              ' · probes ' + (c.probes_acked || 0) + '/' + (c.probes_sent || 0) +
              ' · pad-strip ' + (c.padding_stripped_resends || 0) +
              ' · refrag ' + (c.refragmented_resends || 0) +
              ' · MTU-blocked ' + (c.mtu_blocked_resends || 0)));
    const cache = engine.ssu2_pmtu_cache || {};
    setText('mtuCache', !running
        ? 'PMTU cache — no engine'
        : (!sampled
            ? 'PMTU cache — diagnostics off'
            : 'PMTU cache — ' + (cache.entries || 0) + ' entries · ' +
              (cache.hits || 0) + ' hits' +
              (cache.entries ? ' · ' + cache.min_mtu + '–' + cache.max_mtu + ' B' : '')));

    const s = mtu.streaming || {};
    const streamSampled = s.sampled !== false;
    setText('mtuStreamDefaults', (s.default_mtu || '-') + ' B (plain) / ' +
        (s.ratchets_mtu || '-') + ' B (ECIES ratchets)');
    if (!streamSampled) {
        setText('mtuStreamHosted', 'not sampled (diagnostics off)');
        setText('mtuStreamOpen', 'not sampled (diagnostics off)');
        setText('mtuStreamPeerLimited', 'not sampled (diagnostics off)');
    } else {
        setText('mtuStreamHosted', s.destinations
            ? s.destinations + ' endpoint(s) · local ' +
              (s.local_min === s.local_max
                  ? s.local_min
                  : s.local_min + '–' + s.local_max) + ' B'
            : 'none');
        // Plan P21 section 5: `open_streams` is the table size, so the split says how
        // many of those entries can actually carry data, how many still wait for
        // their handshake, and how many are already closed and waiting for the sweep.
        const streamStates = (function () {
            if (!s.open_streams) return '';
            const parts = [];
            if (s.established_streams) parts.push(s.established_streams + ' established');
            if (s.pending_streams) parts.push(s.pending_streams + ' connecting');
            if (s.terminating_streams) parts.push(s.terminating_streams + ' closing');
            return parts.length ? ' (' + parts.join(', ') + ')' : '';
        })();
        setText('mtuStreamOpen', s.open_streams
            ? s.open_streams + ' stream(s)' + streamStates + ' · effective ' +
              (s.effective_min === s.effective_max
                  ? s.effective_min
                  : s.effective_min + '–' + s.effective_max) +
              ' B (avg ' + s.effective_avg + ' B)'
            : 'none');
        setText('mtuStreamPeerLimited', s.peer_limited_streams
            ? s.peer_limited_streams + ' · remote min ' + s.remote_min + ' B'
            : 'none');
    }
}

// ---------------------------------------------------------------------------
// Resources (plan Step 1.4): `/api/status.resources` carries the aggregates
// that the five-minute `router resources` log line renders. Once only the
// memory and tunnel series reached the card, and now the queue depths, the
// limiter and ECIES costs, the TTFB stages and the build cohorts arrive as
// well. Every formatter accepts a missing value and returns '-', so a build
// without SSU2, a tunnel manager or the HTTP proxy still renders a complete
// card.
// [resources-helpers:start]
// ---------------------------------------------------------------------------

function resNumber(v) {
    return (typeof v === 'number' && isFinite(v)) ? v.toLocaleString() : '-';
}

function resBytes(v) {
    if (typeof v !== 'number' || !isFinite(v)) return '-';
    if (v >= 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + ' MB';
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
    return Math.round(v) + ' B';
}

// Ages below one second stay in milliseconds, while beyond that point seconds read more kindly.
function resAgeMs(v) {
    if (typeof v !== 'number' || !isFinite(v)) return '-';
    if (v >= 1000) return (v / 1000).toFixed(1) + ' s';
    return Math.round(v) + ' ms';
}

// The wire format keeps microseconds, but milliseconds are what an operator actually reads.
function resMsFromUs(us) {
    if (typeof us !== 'number' || !isFinite(us)) return '-';
    if (us >= 100000) return Math.round(us / 1000) + ' ms';
    return (us / 1000).toFixed(us >= 1000 ? 1 : 2) + ' ms';
}

function resMs(ms) {
    if (typeof ms !== 'number' || !isFinite(ms)) return '-';
    return (ms >= 10 ? ms.toFixed(0) : ms.toFixed(1)) + ' ms';
}

function resQueue(items, bytes, oldestMs, maxItems) {
    if (typeof items !== 'number' || !isFinite(items)) return '-';
    let text = resNumber(items);
    if (typeof maxItems === 'number' && isFinite(maxItems)) {
        text += ' / ' + resNumber(maxItems);
    }
    text += ' items, ' + resBytes(bytes);
    if (typeof oldestMs === 'number' && isFinite(oldestMs) && oldestMs > 0) {
        text += ', oldest ' + resAgeMs(oldestMs);
    }
    return text;
}

function resDrops(text, dropped) {
    if (text === '-' || typeof dropped !== 'number' || !isFinite(dropped) || dropped <= 0) {
        return text;
    }
    return text + ', dropped ' + resNumber(dropped);
}

function resStage(stage) {
    if (!stage || typeof stage !== 'object') return '-';
    if (!stage.count) return 'no samples';
    return 'mean ' + resMsFromUs(stage.mean_us) +
        ', max ' + resMsFromUs(stage.max_us) +
        ' (' + resNumber(stage.count) + ')';
}

function resDispatch(plane) {
    if (!plane || typeof plane !== 'object') return '-';
    const dropped = 'dropped ' + resNumber(plane.dropped);
    if (!plane.wait_count) return dropped + ', no waits';
    return dropped + ', wait mean ' + resMsFromUs(plane.wait_mean_us) +
        ', max ' + resMsFromUs(plane.wait_max_us) +
        ' (' + resNumber(plane.wait_count) + ')';
}

function resEcies(ecies) {
    if (!ecies || typeof ecies !== 'object') return '-';
    if (!ecies.count) return 'no decrypts';
    const mean = ecies.count ? ecies.total_us / ecies.count : 0;
    return 'last ' + resMsFromUs(ecies.last_us) +
        ', mean ' + resMsFromUs(mean) +
        ', max ' + resMsFromUs(ecies.max_us) +
        ', failures ' + resNumber(ecies.failures);
}

function resSyn(syn, tail) {
    if (!syn || typeof syn !== 'object') return '-';
    if (!syn.count) return 'no handshakes';
    return 'mean ' + resMs(syn.mean_ms) +
        ', max ' + resMs(syn.max_ms) +
        ' (' + resNumber(syn.count) + ')' + resTail(tail);
}

// Plan P21 section 3: p95/p99 come from the fixed-bucket histograms, since a
// mean and a maximum cannot say whether the slow end is 3 s or one 30 s
// outlier. The upper bucket is open-ended, so it is shown as ">60 s" rather
// than a false bound.
function resTail(hist) {
    if (!hist || typeof hist !== 'object' || !hist.count) return '';
    const p95 = hist.p95_open_upper === true ? '>60 s' : resMs(hist.p95_ms);
    const p99 = hist.p99_open_upper === true ? '>60 s' : resMs(hist.p99_ms);
    let text = ', p95 ' + p95 + ', p99 ' + p99;
    if (typeof hist.overflow === 'number' && hist.overflow > 0) {
        text += ', overflow ' + resNumber(hist.overflow) + ' (>60 s)';
    }
    return text;
}

// Plan P21 section 2: what a drain took is still pending work. It has moved
// from "queued" to "in flight", and a peer's backoff holds a third part back,
// so a zero queue does not mean "nothing pending".
function resOutboxState(state) {
    if (!state || typeof state !== 'object') return '';
    if (state.sampled === false) return ' (detailed walk off)';
    const parts = [];
    if (typeof state.inflight_packets === 'number' && state.inflight_packets > 0) {
        parts.push('in flight ' + resNumber(state.inflight_packets) +
            '/' + resBytes(state.inflight_bytes));
    }
    if (typeof state.paused_packets === 'number' && state.paused_packets > 0) {
        parts.push('awaiting retry ' + resNumber(state.paused_packets) +
            '/' + resBytes(state.paused_bytes));
    }
    return parts.length === 0 ? '' : ', ' + parts.join(', ');
}

// Plan P21 section 3: started against completed, timed out and failed, so
// requests that never produced a body stay visible instead of vanishing from
// the averages. `running` comes from the proxy's own RAII gauge (audit
// OBS-03), and the subtraction is only a fallback for an older router build.
function resRequests(req) {
    if (!req || typeof req !== 'object' || typeof req.started !== 'number') return '-';
    const done = typeof req.completed === 'number' ? req.completed : 0;
    const timeout = typeof req.timeout === 'number' ? req.timeout : 0;
    const failed = typeof req.failed === 'number' ? req.failed : 0;
    const running = typeof req.running === 'number'
        ? req.running
        : req.started - done - timeout - failed;
    let text = resNumber(done) + ' done, ' + resNumber(timeout) + ' timed out, ' +
        resNumber(failed) + ' failed';
    if (running > 0) text += ', ' + resNumber(running) + ' running';
    return text + ' of ' + resNumber(req.started);
}

function resRatio(part, total) {
    if (typeof total !== 'number' || !isFinite(total) || total <= 0) return null;
    const value = (typeof part === 'number' && isFinite(part)) ? part : 0;
    return (100 * value / total).toFixed(1) + '%';
}

function resKeepAlive(keepalive, answered) {
    if (!keepalive || typeof keepalive !== 'object') return '-';
    if (typeof answered !== 'number' || !isFinite(answered)) return '-';
    if (answered <= 0) return 'no requests';
    const rate = resRatio(keepalive.reused, answered);
    return 'reuse ' + (rate === null ? '-' : rate) +
        ' (' + resNumber(keepalive.reused) + '/' + resNumber(answered) + ')' +
        ', pooled ' + resNumber(keepalive.pooled) +
        ', stale ' + resNumber(keepalive.stale);
}

function resFraming(framing) {
    if (!framing || typeof framing !== 'object') return '-';
    if (typeof framing.answered !== 'number' || !isFinite(framing.answered)) return '-';
    if (framing.answered <= 0) return 'no requests';
    return resRatio(framing.framed_complete, framing.answered) +
        ' (' + resNumber(framing.framed_complete) +
        '/' + resNumber(framing.answered) + ')';
}

// Rows carry only numbers and two fixed words, so building them as HTML is
// safe; every user-controlled string in this console still passes through
// `textContent`.
function resCohortRows(cohorts) {
    const empty = '<tr><td colspan="7" class="res-empty">No build data</td></tr>';
    if (!Array.isArray(cohorts) || cohorts.length === 0) return empty;
    const order = [['in', 'short'], ['in', 'long'], ['out', 'short'], ['out', 'long']];
    const rows = [];
    for (const pair of order) {
        const cohort = cohorts.find((row) => row &&
            row.direction === pair[0] && row.format === pair[1]);
        if (!cohort) continue;
        rows.push('<tr>' +
            '<td>' + (pair[0] === 'in' ? 'Inbound' : 'Outbound') + '</td>' +
            '<td>' + (pair[1] === 'long' ? 'Long' : 'Short') + '</td>' +
            '<td>' + resNumber(cohort.started) + '</td>' +
            '<td>' + resNumber(cohort.accepted) + '</td>' +
            '<td title="unwind failed: ' + resNumber(cohort.unwind_failed) + '">' +
                resNumber(cohort.explicit_reject) + '</td>' +
            '<td>' + resNumber(cohort.expired) + '</td>' +
            '<td>' + resNumber(cohort.in_flight) + '</td>' +
            '</tr>');
    }
    return rows.length === 0 ? empty : rows.join('');
}

function renderResources(resources) {
    const res = (resources && typeof resources === 'object') ? resources : {};
    const mb = (v) => (typeof v === 'number' && isFinite(v)) ? v + ' MB' : '-';
    // Fixed-bucket tails and request outcomes, as plan P21 sections 2 and 3 describe them.
    const latency = (res.latency && typeof res.latency === 'object') ? res.latency : {};

    setText('resRss', mb(res.rss_mb) + (res.rss_is_peak === true ? ' (peak)' : ''));
    setText('resCommit', mb(res.commit_mb));
    setText('resHeap', mb(res.heap_mb));
    setText('resHeapPeak', mb(res.peak_mb));
    setText('resBig', (typeof res.big_live_mb !== 'number') ? '-' :
        mb(res.big_live_mb) + ' (peak ' + resNumber(res.big_peak_mb) + ' MB)');
    setText('resBuilds', (typeof res.builds_started !== 'number') ? '-' :
        resNumber(res.builds_ok_out) + ' / ' + resNumber(res.builds_ok_in) +
        ' of ' + resNumber(res.builds_started));
    setText('resLossOut', (typeof res.out_expired !== 'number') ? '-' :
        'expired ' + resNumber(res.out_expired) +
        ', test ' + resNumber(res.out_test_failed) +
        ', send ' + resNumber(res.out_suspect));
    setText('resLossIn', (typeof res.in_expired !== 'number') ? '-' :
        'expired ' + resNumber(res.in_expired) +
        ', dead ' + resNumber(res.in_dead) +
        ', test ' + resNumber(res.in_test_failed));
    setText('resSkipReply', (typeof res.skip_no_reply !== 'number') ? '-' :
        resNumber(res.skip_no_reply) + ' (borrowed ' + resNumber(res.reply_borrowed) + ')');
    setText('resTransit', (typeof res.transit_accepted !== 'number') ? '-' :
        resNumber(res.transit_accepted) + ' / ' +
        resNumber((res.transit_no_hop || 0) + (res.transit_no_reply || 0)) +
        ' (no hop ' + resNumber(res.transit_no_hop) +
        ', no reply ' + resNumber(res.transit_no_reply) + ')');
    setText('resOverCap', (typeof res.suspects !== 'number') ? '-' :
        'suspect ' + resNumber(res.suspects) +
        ', pending ' + resNumber(res.pending_out) + '/' + resNumber(res.pending_in));

    const dispatch = (res.inbound_dispatch && typeof res.inbound_dispatch === 'object')
        ? res.inbound_dispatch : {};
    setText('resDispatchData', resDispatch(dispatch.data));
    setText('resDispatchControl', resDispatch(dispatch.control));

    setText('resAppRx', resDrops(
        resQueue(res.queue_app_rx_items, res.queue_app_rx_bytes,
            res.queue_app_rx_oldest_ms, res.queue_app_rx_max_items),
        res.app_rx_dropped) + resTail(latency.app_rx_wait));
    setText('resStreamOutbox', resDrops(
        resQueue(res.queue_stream_outbox_items, res.queue_stream_outbox_bytes,
            res.queue_stream_outbox_oldest_ms, res.queue_stream_outbox_max_items),
        res.stream_outbox_dropped) + resOutboxState(res.stream_outbox_state));
    setText('resSsu2Queue', res.ssu2_send_queue_sampled === false
        ? resDrops('not sampled (diagnostics off)', res.ssu2_send_queue_dropped)
        : resDrops(
            resQueue(res.ssu2_send_queue_messages, res.ssu2_send_queue_bytes,
                res.ssu2_send_queue_oldest_ms),
            res.ssu2_send_queue_dropped));

    setText('resLimiterIn', resStage(res.limiter_wait_in));
    setText('resLimiterOut', resStage(res.limiter_wait_out));
    setText('resEcies', resEcies(res.ecies_decrypt));
    setText('resSyn', resSyn(res.stream_syn, latency.handshake));

    const ttfb = (res.ttfb && typeof res.ttfb === 'object') ? res.ttfb : {};
    setText('resTtfbResolve', resStage(ttfb.resolve));
    setText('resTtfbGate', resStage(ttfb.gate));
    setText('resTtfbDial', resStage(ttfb.dial));
    setText('resTtfbFirstByte', resStage(ttfb.first_byte) +
        resTail(latency.ttfb_first_byte));
    setText('resTtfbTotal', resStage(ttfb.total) + resTail(latency.ttfb_total));

    const framing = (res.http_framing && typeof res.http_framing === 'object')
        ? res.http_framing : {};
    setText('resKeepAlive', resKeepAlive(res.http_keepalive, framing.answered));
    setText('resFraming', resFraming(framing));
    setText('resRequests', resRequests(res.http_requests) + resTail(latency.body_complete));

    const cohorts = document.getElementById('resCohorts');
    if (cohorts) cohorts.innerHTML = resCohortRows(res.build_cohorts);
}
// [resources-helpers:end]

// SSU2 introducers: rows are built with `textContent`, never as HTML, because
// the values come from the router and must not be able to inject markup.
function renderIntroducers(list) {
    const holder = document.getElementById('netIntroList');
    if (!holder) return;
    const introducers = Array.isArray(list) ? list : [];
    setText('netIntroCount', String(introducers.length));
    holder.innerHTML = '';
    if (introducers.length === 0) {
        const empty = document.createElement('li');
        empty.className = 'net-intro-empty';
        empty.textContent = 'None assigned';
        holder.appendChild(empty);
        return;
    }
    for (const intro of introducers) {
        const li = document.createElement('li');
        const hash = document.createElement('span');
        hash.className = 'net-intro-hash';
        hash.textContent = intro.peer_hash || '-';
        const meta = document.createElement('span');
        meta.className = 'net-intro-meta';
        const tag = intro.relay_tag === undefined ? '-' : intro.relay_tag;
        const ttl = intro.expires_in_secs === undefined ? '-' : intro.expires_in_secs + ' s';
        meta.textContent = 'tag ' + tag + ' · expires in ' + ttl;
        li.appendChild(hash);
        li.appendChild(meta);
        holder.appendChild(li);
    }
}

function formatNumber(n) {
    if (n === undefined || n === null) return '-';
    return n.toLocaleString();
}

// ---------------------------------------------------------------------------
// Peers: the Profiling tab lists peers from `/api/peers` (plan Step 2.3).
// Filtering, search, sorting and paging all run on the router, since a public
// node tracks thousands of profiles, and rendering every one would repeat
// the same DOM blow-up the address book once had (plan Step 1.2).
// ---------------------------------------------------------------------------

const PEER_PAGE_SIZE = 50;
let peerPage = 0;
let peerFilterValue = 'all';
let peerSearchValue = '';
let peerSortValue = 'activity';
let peerSearchTimer = null;
let peerRequestSeq = 0;
let peersProfilingLoaded = false;

async function loadPeers(options) {
    const opts = options || {};
    if (typeof opts.page === 'number' && isFinite(opts.page)) {
        peerPage = Math.max(0, Math.floor(opts.page));
    }
    if (typeof opts.filter === 'string') peerFilterValue = opts.filter;
    if (typeof opts.search === 'string') peerSearchValue = opts.search.trim();
    if (typeof opts.sort === 'string') peerSortValue = opts.sort;

    const params = new URLSearchParams();
    params.set('offset', String(peerPage * PEER_PAGE_SIZE));
    params.set('limit', String(PEER_PAGE_SIZE));
    params.set('filter', peerFilterValue);
    params.set('sort', peerSortValue);
    if (peerSearchValue) params.set('search', peerSearchValue);

    const seq = ++peerRequestSeq;
    try {
        const resp = await fetch('/api/peers?' + params.toString());
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        if (seq !== peerRequestSeq) return; // A newer load has already superseded this one.
        if (data.error) throw new Error(data.error);
        const total = Number(data.total_count) || 0;
        const pages = Math.max(1, Math.ceil(total / PEER_PAGE_SIZE));
        const current = Math.min(peerPage, pages - 1);
        if (current !== peerPage) {
            // The list has shrunk below the page we were on, since peers disconnected.
            return loadPeers({ page: current });
        }
        renderPeers(data.peers || []);
        if (data.profiling) {
            peersProfilingLoaded = true;
            setText('profTotalPeers', formatNumber(data.profiling.total_peers));
            setText('profConnectedPeers', formatNumber(data.profiling.connected_peers));
            setText('profReliablePeers', formatNumber(data.profiling.reliable_peers));
            setText('profAvgRtt', (data.profiling.avg_rtt_ms || 0).toFixed(1) + ' ms');
            setText('profTunnelSuccesses', formatNumber(data.profiling.total_tunnel_successes));
            setText('profTunnelFailures', formatNumber(data.profiling.total_tunnel_failures));
        }
        const filtered = peerSearchValue !== '' || peerFilterValue !== 'all';
        setText('peerCount',
            (filtered ? total + ' of ' + data.count : String(data.count)) + ' peers');
        setText('peerPageInfo', 'Page ' + (current + 1) + ' of ' + pages);
        document.getElementById('peerPrevBtn').disabled = current <= 0;
        document.getElementById('peerNextBtn').disabled = current >= pages - 1;
    } catch (e) {
        const rows = document.getElementById('peerRows');
        rows.innerHTML = '';
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.textContent = 'Failed to load peers: ' + e.message;
        tr.appendChild(td);
        rows.appendChild(tr);
    }
}

// Rows are built with `textContent`, never as HTML, because every value comes
// from the router and deserves to be treated as text alone.
function renderPeers(peers) {
    const rows = document.getElementById('peerRows');
    rows.innerHTML = '';
    if (!peers.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.textContent = peerSearchValue !== ''
            ? 'No peer matches the search.'
            : 'No peer matches this filter yet.';
        tr.appendChild(td);
        rows.appendChild(tr);
        return;
    }
    const cell = (text, className) => {
        const td = document.createElement('td');
        if (className) td.className = className;
        td.textContent = text;
        return td;
    };
    for (const p of peers) {
        const tr = document.createElement('tr');

        const hash = cell(p.hash || '-', 'peer-hash');
        hash.title = p.public_key || '';

        const transport = document.createElement('td');
        if (p.transport) {
            const tag = document.createElement('span');
            tag.className = 'peer-tag ' + (p.transport === 'SSU2'
                ? 'peer-tag-ssu2'
                : p.transport === 'NTCP2' ? 'peer-tag-ntcp2' : '');
            tag.textContent = p.transport;
            transport.appendChild(tag);
        } else {
            transport.className = 'peer-offline';
            transport.textContent = 'offline';
        }

        // Plan Step 3.2: SSU2 path MTU, both the working value and the ceiling, with
        // the full session facts kept in the tooltip. NTCP2 peers and offline peers
        // receive '-'.
        const mtu = document.createElement('td');
        if (p.mtu) {
            mtu.textContent = p.mtu.data + ' / ' + p.mtu.ceiling;
            mtu.title = 'data_mtu ' + p.mtu.data + ' B · large_mtu ' +
                p.mtu.ceiling + ' B · max_payload ' + p.mtu.max_payload + ' B' +
                (p.mtu.peer_advertised
                    ? ' · peer advertises ' + p.mtu.peer_advertised + ' B'
                    : '') +
                (p.mtu.probe ? ' · probe ' + p.mtu.probe + ' B' : '') +
                (p.mtu.ipv6 ? ' · IPv6 path' : ' · IPv4 path');
        } else {
            mtu.textContent = '-';
            mtu.className = 'peer-offline';
        }

        const dir = cell(p.connected ? (p.outbound ? 'out' : 'in') : '-',
            p.connected ? '' : 'peer-offline');
        if (p.connected) dir.title = 'session for ' + formatNumber(p.session_age_secs) + ' s';
        const rtt = cell(p.rtt_ms ? p.rtt_ms.toFixed(1) + ' ms' : '-',
            p.rtt_ms ? '' : 'peer-offline');
        const bw = cell(p.bandwidth_class || '-', p.bandwidth_class ? '' : 'peer-offline');
        if (p.bandwidth_class) bw.title = 'Advertised bandwidth tier: ' + p.bandwidth_class;
        const builds = cell(formatNumber(p.builds_accepted) + ' / ' +
            formatNumber(p.builds_declined));
        builds.title = 'Tunnel builds: ' + formatNumber(p.builds_accepted) + ' accepted / ' + formatNumber(p.builds_declined) + ' declined';

        const flags = document.createElement('td');
        const addFlag = (label, cls) => {
            const span = document.createElement('span');
            span.className = 'peer-flag ' + cls;
            span.textContent = label;
            flags.appendChild(span);
            return span;
        };
        if (p.floodfill) addFlag('FF', 'peer-flag-floodfill').title = 'Floodfill router: stores NetDB RouterInfo and LeaseSet records';
        if (p.reliable) addFlag('OK', 'peer-flag-reliable').title = 'Reliable peer: high uptime, low RTT, and dependable tunnel builds';
        if (p.banned) {
            addFlag('BAN', 'peer-flag-banned').title =
                'excluded from tunnel selection (duplicate identity or unreachable)';
        }
        if (!p.floodfill && !p.reliable && !p.banned) flags.textContent = '-';

        tr.append(hash, transport, mtu, dir, rtt, bw, builds, flags);
        rows.appendChild(tr);
    }
}

// ---------------------------------------------------------------------------
// Hosted services: the Services tab lists every destination in the router's
// DestinationRegistry (`/api/destinations`, plan Step 2.4) together with its
// public `.b32.i2p` address. Rows are built with `textContent`, never as
// HTML, so a destination name can never become markup.
// ---------------------------------------------------------------------------

let destRequestSeq = 0;

async function loadDestinations() {
    const seq = ++destRequestSeq;
    const status = document.getElementById('destStatus');
    try {
        const resp = await fetch('/api/destinations');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        if (seq !== destRequestSeq) return; // A newer load has taken its place.
        if (data.error) throw new Error(data.error);
        renderDestinations(data.destinations || []);
        setText('destCount', (data.count || 0) + ' hosted');
        if (status) status.textContent = '';
    } catch (e) {
        if (seq !== destRequestSeq) return;
        const rows = document.getElementById('destRows');
        rows.innerHTML = '';
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.textContent = 'Failed to load destinations: ' + e.message;
        tr.appendChild(td);
        rows.appendChild(tr);
    }
}

function copyAddress(text, button) {
    const flash = (label) => {
        button.textContent = label;
        setTimeout(() => { button.textContent = 'copy'; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => flash('copied'), () => flash('failed'));
        return;
    }
    // A non-secure context offers no async clipboard, so a prompt still lets the
    // operator copy the address by hand.
    window.prompt('Copy the address:', text);
}

function renderDestinations(destinations) {
    const rows = document.getElementById('destRows');
    rows.innerHTML = '';
    if (!destinations.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.textContent =
            'No destination is hosted. Enable a destination or open a SAM/BOB/I2CP session.';
        tr.appendChild(td);
        rows.appendChild(tr);
        return;
    }
    const cell = (text, className) => {
        const td = document.createElement('td');
        if (className) td.className = className;
        td.textContent = text;
        return td;
    };
    for (const d of destinations) {
        const tr = document.createElement('tr');

        tr.appendChild(cell(d.name || '—', d.name ? '' : 'dest-muted'));

        const address = document.createElement('td');
        address.className = 'dest-address';
        // While ELS2 is published, the blinded name is the only one that resolves, and
        // the plain hash address remains visible beneath it for local paths and logs.
        const reachable = d.b33_address || d.address;
        const link = document.createElement('a');
        link.href = 'http://' + reachable + '/';
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = reachable;
        address.appendChild(link);
        const copy = document.createElement('button');
        copy.className = 'dest-copy';
        copy.type = 'button';
        copy.textContent = 'copy';
        copy.title = 'Copy ' + reachable;
        copy.addEventListener('click', () => copyAddress(reachable, copy));
        address.appendChild(copy);
        if (d.b33_address && d.address) {
            const base = document.createElement('span');
            base.className = 'dest-address-base';
            base.textContent = d.address;
            address.appendChild(base);
        }
        tr.appendChild(address);

        tr.appendChild(cell(d.encryption || '-'));
        tr.appendChild(cell(d.leaseset_type || '-'));

        const published = document.createElement('td');
        const badge = document.createElement('span');
        if (d.publish_leaseset === false) {
            badge.className = 'dest-badge dest-badge-off';
            badge.textContent = 'client only';
            badge.title = 'dontPublishLeaseSet: leases are sent in-band with outgoing sessions, never published to floodfills';
        } else if (d.published) {
            const overdue = typeof d.expires_in_secs === 'number' && d.expires_in_secs <= 0;
            badge.className = 'dest-badge ' + (overdue ? 'dest-badge-warn' : 'dest-badge-ok');
            badge.textContent = overdue ? 'overdue' : 'yes';
            badge.title = 'last published ' + formatAge(d.published_age_secs) + ' ago' +
                (typeof d.expires_in_secs === 'number'
                    ? (overdue
                        ? ', expired ' + formatAge(-d.expires_in_secs) + ' ago'
                        : ', expires in ' + formatAge(d.expires_in_secs))
                    : '');
        } else {
            badge.className = 'dest-badge dest-badge-off';
            badge.textContent = 'not yet';
            badge.title = 'no lease set has been delivered to floodfills yet';
        }
        published.appendChild(badge);
        tr.appendChild(published);

        const leases = cell(String(d.lease_count || 0));
        leases.title = 'lease lifetime ' + formatAge(d.lifetime_secs || 0);
        tr.appendChild(leases);
        tr.appendChild(cell(String(d.open_streams || 0)));
        const clients = cell(String(d.remote_clients || 0));
        clients.title = 'cached remote LeaseSets';
        tr.appendChild(clients);

        rows.appendChild(tr);
    }
}

// ---------------------------------------------------------------------------
// Client bridges: SAM v3, I2CP and BOB sessions are shown beside the HTTP and
// SOCKS5 proxy counters, all drawn from `/api/bridges` (plan Step 2.5). The
// sessions are built with `textContent`, like the hosted-services table above.
// ---------------------------------------------------------------------------

let bridgeRequestSeq = 0;

async function loadBridges() {
    const seq = ++bridgeRequestSeq;
    const status = document.getElementById('bridgeStatus');
    try {
        const resp = await fetch('/api/bridges');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        if (seq !== bridgeRequestSeq) return; // A newer load has since overtaken this one.
        renderBridges(data.bridges || {});
        if (status) status.textContent = '';
    } catch (e) {
        if (seq !== bridgeRequestSeq) return;
        const rows = document.getElementById('bridgeRows');
        rows.innerHTML = '';
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.textContent = 'Failed to load bridges: ' + e.message;
        tr.appendChild(td);
        rows.appendChild(tr);
    }
}

const BRIDGE_SPECS = [
    { key: 'sam', label: 'SAM v3' },
    { key: 'i2cp', label: 'I2CP' },
    { key: 'bob', label: 'BOB' },
    { key: 'http_proxy', label: 'HTTP proxy' },
    { key: 'socks', label: 'SOCKS5' },
];

function renderBridges(bridges) {
    const cards = document.getElementById('bridgeCards');
    const rows = document.getElementById('bridgeRows');
    cards.innerHTML = '';
    rows.innerHTML = '';
    let running = 0;
    for (const spec of BRIDGE_SPECS) {
        const bridge = bridges[spec.key] || { enabled: false };
        if (bridge.enabled) running++;
        cards.appendChild(bridgeCard(spec.label, bridge));
        if (!bridge.enabled) continue;
        for (const session of (bridge.sessions || [])) {
            rows.appendChild(bridgeRow(spec.label, session));
        }
    }
    if (!rows.children.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.className = 'dest-muted';
        td.textContent = running
            ? 'No client is connected: no SAM, I2CP or BOB session is open.'
            : 'No client bridge or proxy is running on this router.';
        tr.appendChild(td);
        rows.appendChild(tr);
    }
    setText('bridgeCount', running ? running + ' running' : 'none running');
}

function bridgeCard(label, bridge) {
    const card = document.createElement('div');
    card.className = 'bridge-card' + (bridge.enabled ? ' bridge-card-on' : '');
    const line = (text, className) => {
        const div = document.createElement('div');
        if (className) div.className = className;
        div.textContent = text;
        card.appendChild(div);
    };
    line(label, 'bridge-card-title');
    if (!bridge.enabled) {
        line('not running', 'bridge-card-off');
        return card;
    }
    line(bridge.endpoint || '', 'bridge-card-endpoint');
    const conn = bridge.connections || {};
    line('connections ' + (conn.active || 0) + ' now · ' + (conn.total || 0) + ' total');
    if (conn.rejected) line(conn.rejected + ' dropped at the limit');
    if (typeof bridge.session_count === 'number') {
        line(bridge.session_count + (bridge.session_count === 1 ? ' session' : ' sessions'));
    }
    if (typeof bridge.idle_streams === 'number') {
        line(bridge.idle_streams + ' idle streams · ' + (bridge.streams_opened || 0) + ' opened total');
    }
    const gateWaiters = typeof bridge.gate_waiters === 'number' ? bridge.gate_waiters : 0;
    if (gateWaiters > 0) {
        const oldest = typeof bridge.gate_oldest_ms === 'number' && bridge.gate_oldest_ms > 0
            ? ' · oldest ' + resAgeMs(bridge.gate_oldest_ms) : '';
        line(gateWaiters + ' waiting at gate' + oldest);
    }
    if (typeof bridge.gate_rejected === 'number' && bridge.gate_rejected > 0) {
        line(bridge.gate_rejected + ' rejected (destination queue full)');
    }
    const stages = [
        ['resolve', bridge.resolve_active, bridge.resolve_oldest_ms],
        ['dial', bridge.dial_active, bridge.dial_oldest_ms],
        ['transfer', bridge.transfer_active, bridge.transfer_oldest_ms],
    ];
    const activeStages = [];
    for (const [name, count, oldestMs] of stages) {
        if (typeof count !== 'number' || count <= 0) continue;
        activeStages.push(name + ' ' + count +
            (typeof oldestMs === 'number' && oldestMs > 0
                ? ' (' + resAgeMs(oldestMs) + ')' : ''));
    }
    if (activeStages.length) line('requests: ' + activeStages.join(' · '));
    if (bridge.outproxy) line('outproxy: ' + bridge.outproxy);
    if (bridge.isolation && bridge.isolation.enabled) {
        const iso = bridge.isolation;
        line('Prop 166 isolation: ' + (iso.active_identities || 0) + '/' + (iso.max_identities || 0)
            + ' hosts' + (iso.has_warm_spare ? ' · warm spare' : ''));
    }
    return card;
}

// Static user tunnels (`/api/tunnels/services`, Stage 2) are rendered here, one fixed destination after another.
let userTunnelRequestSeq = 0;

async function loadUserTunnels() {
    const rows = document.getElementById('userTunnelRows');
    if (!rows) return;
    const seq = ++userTunnelRequestSeq;
    const status = document.getElementById('utStatus');
    try {
        const resp = await fetch('/api/tunnels/services');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        if (seq !== userTunnelRequestSeq) return;
        renderUserTunnels(data.tunnels || []);
        if (status && status.textContent === 'Loading…') status.textContent = '';
    } catch (e) {
        if (seq !== userTunnelRequestSeq) return;
        rows.innerHTML = '';
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.textContent = 'Failed to load user tunnels: ' + e.message;
        tr.appendChild(td);
        rows.appendChild(tr);
    }
}

function renderUserTunnels(tunnels) {
    const rows = document.getElementById('userTunnelRows');
    if (!rows) return;
    rows.innerHTML = '';
    let running = 0;
    for (const item of tunnels) {
        const spec = item.spec || {};
        if (item.running) running++;
        const tr = document.createElement('tr');
        const cell = (text, className) => {
            const td = document.createElement('td');
            if (className) td.className = className;
            td.textContent = text;
            return td;
        };
        tr.appendChild(cell(spec.name || '—'));
        tr.appendChild(cell(spec.kind || '—'));

        const addrTd = document.createElement('td');
        if (item.b32_address) {
            const code = document.createElement('code');
            code.textContent = item.b32_address;
            addrTd.appendChild(code);
        } else {
            addrTd.textContent = '—';
        }
        tr.appendChild(addrTd);

        const endpoint = spec.kind === 'client'
            ? (spec.bind_address || '127.0.0.1') + ':' + (spec.bind_port || 0)
              + ' -> ' + (spec.destination || '') + (spec.destination_port ? ':' + spec.destination_port : '')
            : (spec.host || '127.0.0.1') + ':' + (spec.port || 0);
        tr.appendChild(cell(endpoint));
        tr.appendChild(cell((item.active_connections || 0) + ' / ' + (item.total_connections || 0)));
        tr.appendChild(cell((item.inbound_tunnels || 0) + ' / ' + (item.outbound_tunnels || 0)));
        const stText = item.last_error
            ? 'error: ' + item.last_error
            : (item.running ? 'running' : 'stopped');
        tr.appendChild(cell(stText));

        const actTd = document.createElement('td');
        actTd.className = 'table-actions';
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'btn-secondary';
        toggleBtn.textContent = spec.enabled ? 'Stop' : 'Start';
        toggleBtn.addEventListener('click', () => toggleUserTunnel(spec.name, !spec.enabled));
        actTd.appendChild(toggleBtn);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn-danger-subtle';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', () => deleteUserTunnel(spec.name));
        actTd.appendChild(delBtn);
        tr.appendChild(actTd);

        rows.appendChild(tr);
    }
    if (!rows.children.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 8;
        td.className = 'dest-muted';
        td.textContent = 'No static user tunnels configured. Add one below or edit tunnels.json / tunnels.conf.';
        tr.appendChild(td);
        rows.appendChild(tr);
    }
    setText('userTunnelCount', tunnels.length ? running + '/' + tunnels.length + ' running' : 'none');
}

async function saveUserTunnelFromForm() {
    const status = document.getElementById('utStatus');
    const name = (document.getElementById('utName').value || '').trim();
    const kind = document.getElementById('utKind').value;
    const host = (document.getElementById('utHost').value || '127.0.0.1').trim();
    const port = parseInt(document.getElementById('utPort').value || '0', 10) || 0;
    const destination = (document.getElementById('utDest').value || '').trim();
    const destinationPort = parseInt(document.getElementById('utDestPort').value || '0', 10) || 0;
    const hostOverride = (document.getElementById('utHostOverride').value || '').trim();

    const payload = {
        name,
        kind,
        enabled: true,
        host: kind === 'client' ? '127.0.0.1' : host,
        port: kind === 'client' ? 0 : port,
        bind_address: kind === 'client' ? host : '127.0.0.1',
        bind_port: kind === 'client' ? port : 0,
        destination: kind === 'client' ? destination : '',
        destination_port: kind === 'client' ? destinationPort : 0,
        host_override: hostOverride || null,
    };
    try {
        const data = await postJson('/api/tunnels/services', payload);
        if (!data.ok) throw new Error(data.error || 'failed');
        if (status) status.textContent = 'Saved tunnel ' + name;
        loadUserTunnels();
        loadDestinations();
    } catch (e) {
        if (status) status.textContent = 'Error: ' + e.message;
    }
}

async function toggleUserTunnel(name, enabled) {
    const status = document.getElementById('utStatus');
    try {
        const data = await postJson('/api/tunnels/services/toggle', { name, enabled });
        if (!data.ok) throw new Error(data.error || 'failed');
        if (status) status.textContent = (enabled ? 'Started ' : 'Stopped ') + name;
        loadUserTunnels();
        loadDestinations();
    } catch (e) {
        if (status) status.textContent = 'Error: ' + e.message;
    }
}

async function deleteUserTunnel(name) {
    const status = document.getElementById('utStatus');
    try {
        const data = await postJson('/api/tunnels/services/delete', { name });
        if (!data.ok) throw new Error(data.error || 'failed');
        if (status) status.textContent = 'Deleted ' + name;
        loadUserTunnels();
        loadDestinations();
    } catch (e) {
        if (status) status.textContent = 'Error: ' + e.message;
    }
}

function bridgeRow(bridge, session) {
    const tr = document.createElement('tr');
    const cell = (text, className) => {
        const td = document.createElement('td');
        if (className) td.className = className;
        td.textContent = text;
        return td;
    };
    tr.appendChild(cell(bridge));
    tr.appendChild(cell(session.id || '—'));
    tr.appendChild(cell(session.style || '—'));

    const address = document.createElement('td');
    address.className = 'dest-address';
    if (session.address) {
        const link = document.createElement('a');
        link.href = 'http://' + session.address + '/';
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = session.address;
        address.appendChild(link);
        const copy = document.createElement('button');
        copy.className = 'dest-copy';
        copy.type = 'button';
        copy.textContent = 'copy';
        copy.title = 'Copy ' + session.address;
        copy.addEventListener('click', () => copyAddress(session.address, copy));
        address.appendChild(copy);
    } else {
        address.className = 'dest-muted';
        address.textContent = '—';
    }
    tr.appendChild(address);

    tr.appendChild(cell(session.transient === true ? 'yes'
        : (session.transient === false ? 'no' : '—')));
    tr.appendChild(cell(typeof session.age_secs === 'number'
        ? formatAge(session.age_secs) : '—'));
    tr.appendChild(cell(typeof session.idle_secs === 'number'
        ? formatAge(session.idle_secs) + ' ago' : '—'));
    return tr;
}

// ---------------------------------------------------------------------------
// NetDB Explorer (plan Step 3.1): a lookup for a RouterHash, a .b32.i2p name
// or a .b33.i2p name, rendered from `/api/netdb/inspect`. The router resolves
// the query and the page merely displays the structured result; every value
// is inserted with `textContent`, never as HTML.
// ---------------------------------------------------------------------------

let netdbRequestSeq = 0;

async function inspectNetdb(rawQuery) {
    const query = (rawQuery || '').trim();
    if (!query) {
        setNetdbStatus('Enter a RouterHash, .b32.i2p or .b33.i2p name.', true);
        return;
    }
    const seq = ++netdbRequestSeq;
    setNetdbStatus('Looking up…', false);
    try {
        const resp = await fetch('/api/netdb/inspect?query=' + encodeURIComponent(query));
        const data = await resp.json().catch(() => ({}));
        if (seq !== netdbRequestSeq) return; // A newer lookup has since overtaken this one.
        if (resp.status === 404) {
            renderNetdbMessage('Nothing is stored under ' + query + '.', false);
            setNetdbStatus('Not found.', true);
            return;
        }
        if (!resp.ok || !data.found) {
            throw new Error(data.error || ('HTTP ' + resp.status));
        }
        renderNetdbInspection(data);
        setNetdbStatus('', false);
    } catch (e) {
        if (seq !== netdbRequestSeq) return;
        renderNetdbMessage('Lookup failed: ' + e.message, true);
        setNetdbStatus('Lookup failed.', true);
    }
}

function setNetdbStatus(text, isError) {
    const el = document.getElementById('netdbSearchStatus');
    if (!el) return;
    el.textContent = text;
    el.className = 'settings-status' + (isError ? ' error' : '');
}

function renderNetdbMessage(message, isError) {
    const holder = document.getElementById('netdbResults');
    if (!holder) return;
    holder.innerHTML = '';
    const card = document.createElement('div');
    card.className = 'card';
    netdbNote(card, message, isError);
    holder.appendChild(card);
}

function netdbCard(title) {
    const card = document.createElement('div');
    card.className = 'card';
    const heading = document.createElement('h3');
    heading.textContent = title;
    card.appendChild(heading);
    return card;
}

function netdbNote(card, text, isError) {
    const note = document.createElement('p');
    note.className = 'netdb-note' + (isError ? ' netdb-note-error' : '');
    note.textContent = text;
    card.appendChild(note);
}

function netdbSection(card, title) {
    const heading = document.createElement('h4');
    heading.className = 'netdb-section-title';
    heading.textContent = title;
    card.appendChild(heading);
}

// `rows` is an array of cells, and each cell is a string or number, `null`,
// or `{ text, node, className, title }`. Missing values render as an em dash.
function netdbTable(card, headers, rows) {
    const table = document.createElement('table');
    table.className = 'info-table netdb-table';
    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    for (const header of headers) {
        const th = document.createElement('th');
        th.textContent = header;
        headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const row of rows) {
        const tr = document.createElement('tr');
        for (const spec of row) {
            const td = document.createElement('td');
            const cell = (spec && typeof spec === 'object') ? spec : { text: spec };
            if (cell.className) td.className = cell.className;
            if (cell.title) td.title = cell.title;
            if (cell.node) {
                td.appendChild(cell.node);
            } else if (cell.text === undefined || cell.text === null || cell.text === '') {
                td.textContent = '\u2014';
                if (!td.className) td.className = 'dest-muted';
            } else {
                td.textContent = String(cell.text);
            }
            tr.appendChild(td);
        }
        tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    const wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    wrap.appendChild(table);
    card.appendChild(wrap);
    return table;
}

function netdbAddressNode(address) {
    const holder = document.createElement('span');
    holder.className = 'dest-address';
    const link = document.createElement('a');
    link.href = 'http://' + address + '/';
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = address;
    holder.appendChild(link);
    const copy = document.createElement('button');
    copy.className = 'dest-copy';
    copy.type = 'button';
    copy.textContent = 'copy';
    copy.title = 'Copy ' + address;
    copy.addEventListener('click', () => copyAddress(address, copy));
    holder.appendChild(copy);
    return holder;
}

function netdbAddressCell(address) {
    if (!address) return null;
    return { node: netdbAddressNode(address), title: address };
}

function netdbOptionsText(options) {
    if (!options) return null;
    const keys = Object.keys(options).sort();
    if (!keys.length) return null;
    return keys.map(k => k + '=' + options[k]).join('; ');
}

function netdbExpiry(secs, now) {
    if (typeof secs !== 'number') return null;
    const delta = secs - now;
    const relative = delta >= 0 ? 'in ' + formatAge(delta) : formatAge(-delta) + ' ago';
    return relative + ' · ' + new Date(secs * 1000).toLocaleString();
}

function renderNetdbInspection(data) {
    const holder = document.getElementById('netdbResults');
    if (!holder) return;
    holder.innerHTML = '';
    const now = typeof data.now_secs === 'number'
        ? data.now_secs : Math.floor(Date.now() / 1000);

    const summary = netdbCard('NetDB entry');
    netdbTable(summary, ['Field', 'Value'], [
        ['Query', { text: data.query || '', className: 'mono' }],
        ['Query kind', data.query_kind || null],
        ['NetDB key', { text: data.key || '', className: 'mono', title: data.key || '' }],
    ]);
    holder.appendChild(summary);

    if (data.router) holder.appendChild(renderNetdbRouter(data.router, now));
    if (data.leaseset) {
        holder.appendChild(renderNetdbLeaseset(
            data.leaseset, now, data.resolved_address, data.inner_cached));
    }
    const floodfills = Array.isArray(data.closest_floodfills) ? data.closest_floodfills : [];
    if (floodfills.length) holder.appendChild(renderNetdbFloodfills(floodfills));
}

function renderNetdbRouter(router, now) {
    const card = netdbCard('RouterInfo');
    const published = typeof router.published_ms === 'number'
        ? formatAge(now - Math.floor(router.published_ms / 1000)) + ' ago' : null;
    const flags = [];
    if (router.floodfill) flags.push('floodfill');
    if (router.high_bandwidth) flags.push('high bandwidth');
    netdbTable(card, ['Field', 'Value'], [
        ['RouterHash', { text: router.hash || '', className: 'mono' }],
        ['Public key', { text: router.public_key || '', className: 'mono' }],
        ['Version', router.version || null],
        ['Caps', { text: router.caps || '', className: 'mono' }],
        ['Published', published],
        ['Flags', flags.join(', ') || null],
    ]);

    netdbSection(card, 'Published addresses');
    const addresses = Array.isArray(router.addresses) ? router.addresses : [];
    if (!addresses.length) {
        netdbNote(card, 'No transport addresses are published (outbound-only router).', false);
    } else {
        netdbTable(card, ['Transport', 'Host', 'Port', 'Cost', 'Address date', 'Options'],
            addresses.map(a => {
                const options = netdbOptionsText(a.options);
                return [
                    a.transport || null,
                    a.host || null,
                    typeof a.port === 'number' ? String(a.port) : null,
                    typeof a.cost === 'number' ? String(a.cost) : null,
                    typeof a.date_ms === 'number'
                        ? formatAge(now - Math.floor(a.date_ms / 1000)) + ' ago' : null,
                    options ? { text: options, className: 'mono', title: options } : null,
                ];
            }));
    }

    const properties = router.properties || {};
    const propertyKeys = Object.keys(properties).sort();
    netdbSection(card, 'Properties');
    if (!propertyKeys.length) {
        netdbNote(card, 'No properties.', false);
    } else {
        netdbTable(card, ['Property', 'Value'], propertyKeys.map(key => [
            { text: key, className: 'mono' },
            { text: String(properties[key]), className: 'mono' },
        ]));
    }
    return card;
}

function renderNetdbLeaseset(ls, now, resolvedAddress, innerCached) {
    const card = netdbCard('LeaseSet');
    netdbTable(card, ['Field', 'Value'], [
        ['Type', (ls.kind || '?') +
            (typeof ls.store_type === 'number' ? ' (store type ' + ls.store_type + ')' : '')],
        ['Destination', netdbAddressCell(ls.address)],
        ['Published', typeof ls.published_secs === 'number'
            ? formatAge(now - ls.published_secs) + ' ago' : null],
        ['Expires', netdbExpiry(ls.expires_secs, now)],
        ['Offline keys', ls.offline_keys ? 'yes' : 'no'],
        ['Client authorization', ls.client_auth === true ? 'required'
            : (ls.client_auth === false ? 'none' : null)],
    ]);
    if (ls.error) netdbNote(card, 'Parse error: ' + ls.error, true);

    const leases = Array.isArray(ls.leases) ? ls.leases : [];
    if (leases.length) {
        netdbSection(card, 'Tunnels');
        netdbTable(card, ['Gateway', 'Tunnel ID', 'Ends'], leases.map(lease => [
            { text: lease.gateway || '', className: 'mono', title: lease.gateway || '' },
            typeof lease.tunnel_id === 'number' ? String(lease.tunnel_id) : null,
            netdbExpiry(lease.expires_secs, now),
        ]));
    }

    const targets = Array.isArray(ls.meta_targets) ? ls.meta_targets : [];
    if (targets.length) {
        netdbSection(card, 'MetaLeaseSet targets');
        netdbTable(card, ['Target', 'Cost', 'Expires', 'Revoked'], targets.map(target => [
            netdbAddressCell(target.address),
            typeof target.cost === 'number' ? String(target.cost) : null,
            netdbExpiry(target.expires_secs, now),
            target.revoked ? 'yes' : 'no',
        ]));
    }

    if (ls.inner) {
        netdbSection(card, 'Inner lease set (decrypted)');
        appendNetdbInner(card, ls.inner, now);
    } else if (ls.inner_error) {
        netdbNote(card, 'Inner lease set: ' + ls.inner_error, false);
    }

    if (resolvedAddress) {
        netdbSection(card, 'Resolved destination');
        netdbTable(card, ['Address', 'Inner LS2 cached'], [[
            netdbAddressCell(resolvedAddress),
            innerCached === true ? 'yes' : (innerCached === false ? 'no' : null),
        ]]);
    }
    return card;
}

function appendNetdbInner(card, inner, now) {
    netdbTable(card, ['Field', 'Value'], [
        ['Type', inner.kind || null],
        ['Destination', netdbAddressCell(inner.address)],
        ['Expires', netdbExpiry(inner.expires_secs, now)],
    ]);
    if (inner.error) netdbNote(card, 'Parse error: ' + inner.error, true);

    const leases = Array.isArray(inner.leases) ? inner.leases : [];
    if (leases.length) {
        netdbSection(card, 'Inner tunnels');
        netdbTable(card, ['Gateway', 'Tunnel ID', 'Ends'], leases.map(lease => [
            { text: lease.gateway || '', className: 'mono', title: lease.gateway || '' },
            typeof lease.tunnel_id === 'number' ? String(lease.tunnel_id) : null,
            netdbExpiry(lease.expires_secs, now),
        ]));
    }

    const targets = Array.isArray(inner.meta_targets) ? inner.meta_targets : [];
    if (targets.length) {
        netdbSection(card, 'Inner meta targets');
        netdbTable(card, ['Target', 'Cost', 'Expires', 'Revoked'], targets.map(target => [
            netdbAddressCell(target.address),
            typeof target.cost === 'number' ? String(target.cost) : null,
            netdbExpiry(target.expires_secs, now),
            target.revoked ? 'yes' : 'no',
        ]));
    }
}

function renderNetdbFloodfills(list) {
    const card = netdbCard('Closest floodfills');
    netdbNote(card, "XOR distance from this entry's daily routing key to the eligible floodfills in the local NetDB, nearest first.", false);
    netdbTable(card, ['Floodfill', 'XOR distance', 'Shared prefix'], list.map(f => [
        { text: f.hash || '', className: 'mono', title: f.hash || '' },
        { text: f.distance || '', className: 'mono', title: f.distance || '' },
        typeof f.shared_prefix_bits === 'number'
            ? f.shared_prefix_bits + ' / 256 bits' : null,
    ]));
    return card;
}

// ---------------------------------------------------------------------------
// Reseed Center (plan Step 3.2): `GET /api/reseed` reports the reseed now
// running, the configured servers and the attempt log, while
// `POST /api/reseed` starts one at once. While a run is in flight the card
// re-reads the status every 1.5 s, so the attempt lands in the log as soon
// as the server answers.
// ---------------------------------------------------------------------------

let reseedRefreshTimer = null;

async function loadReseed() {
    try {
        const resp = await fetch('/api/reseed');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        renderReseed(await resp.json());
    } catch (e) {
        setReseedStatus('Status unavailable: ' + e.message, true);
    }
}

function setReseedStatus(text, isError) {
    const el = document.getElementById('reseedStatus');
    if (!el) return;
    el.textContent = text || '';
    el.className = 'settings-status' + (isError ? ' error' : '');
}

async function runReseed() {
    const btn = document.getElementById('reseedRunBtn');
    if (btn) btn.disabled = true;
    setReseedStatus('Starting…', false);
    try {
        const data = await postJson('/api/reseed', {});
        if (!data.ok) {
            throw new Error(data.error || 'reseed failed');
        }
        setReseedStatus('Reseed started.', false);
    } catch (e) {
        setReseedStatus('Could not start: ' + e.message, true);
        if (btn) btn.disabled = false;
    }
    loadReseed();
}

function scheduleReseedRefresh(delayMs) {
    if (reseedRefreshTimer) {
        clearTimeout(reseedRefreshTimer);
        reseedRefreshTimer = null;
    }
    if (!delayMs) return;
    reseedRefreshTimer = setTimeout(() => {
        reseedRefreshTimer = null;
        const tab = document.getElementById('tab-netdb');
        if (tab && tab.classList.contains('active')) loadReseed();
    }, delayMs);
}

function reseedIntervalText(secs) {
    const n = Number(secs) || 0;
    if (n <= 0) return 'disabled';
    if (n % 3600 === 0) return 'every ' + (n / 3600) + 'h';
    if (n % 60 === 0) return 'every ' + (n / 60) + 'm';
    return 'every ' + n + 's';
}

function reseedSourceText(source) {
    return source === 'su3_file' ? 'SU3 file'
        : source === 'zip_file' ? 'ZIP file'
        : 'Server';
}

function reseedResultText(attempt) {
    const code = attempt.http_status ? ' \u00b7 HTTP ' + attempt.http_status : '';
    return (attempt.ok ? 'ok' : 'failed') + code;
}

function renderReseed(data) {
    const available = data.available !== false;
    const active = available && data.active === true;
    const btn = document.getElementById('reseedRunBtn');
    if (btn) btn.disabled = !available || active;

    const badge = document.getElementById('reseedStateBadge');
    if (badge) {
        let label = 'Unavailable';
        let className = 'net-badge net-badge-firewalled';
        if (available && active) {
            label = 'Reseed running…';
            className = 'net-badge net-badge-testing reseed-running';
        } else if (available && data.needs_reseed) {
            label = 'Idle \u00b7 reseed due';
            className = 'net-badge net-badge-testing';
        } else if (available) {
            label = 'Idle';
            className = 'net-badge net-badge-ok';
        }
        badge.textContent = label;
        badge.className = className;
    }

    const last = document.getElementById('reseedLastSuccess');
    if (last) {
        const nowSecs = Number(data.now_secs) || 0;
        if (!available) {
            last.textContent = '';
        } else if (!data.last_success_ms) {
            last.textContent = 'No successful reseed in this process';
        } else {
            const age = Math.max(0, nowSecs - Math.floor(data.last_success_ms / 1000));
            last.textContent = 'Last success ' + formatAge(age) + ' ago';
        }
    }

    const summary = document.getElementById('reseedSummary');
    if (summary) {
        if (!available) {
            summary.textContent = data.error || 'Reseed manager is not initialized.';
        } else {
            const cfg = data.config || {};
            summary.textContent = 'NetDB: ' + formatNumber(data.known_routers || 0) + ' routers, ' +
                formatNumber(data.floodfills || 0) + ' floodfills \u00b7 bootstrap below ' +
                (cfg.threshold === undefined ? '?' : cfg.threshold) + ' routers \u00b7 automatic reseed ' +
                reseedIntervalText(cfg.auto_reseed_interval_secs) +
                (cfg.verify_signatures === false ? ' \u00b7 signature verification OFF' : '');
        }
    }

    const local = document.getElementById('reseedLocal');
    if (local) {
        const cfg = data.config || {};
        const parts = [];
        if (cfg.su3_file) parts.push('SU3 file ' + cfg.su3_file);
        if (cfg.zip_file) parts.push('ZIP file ' + cfg.zip_file);
        local.textContent = parts.length
            ? 'Local source overrides the servers: ' + parts.join(' \u00b7 ') : '';
        local.classList.toggle('hidden', parts.length === 0);
    }

    renderReseedServers(data.servers || []);
    renderReseedAttempts(data);
    scheduleReseedRefresh(active ? 1500 : 0);
}

function renderReseedServers(servers) {
    const tbody = document.getElementById('reseedServers');
    if (!tbody) return;
    tbody.innerHTML = '';
    if (!servers.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 2;
        td.className = 'dest-muted';
        td.textContent = 'No reseed servers configured.';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    for (const server of servers) {
        const tr = document.createElement('tr');
        const url = document.createElement('td');
        url.className = 'mono';
        url.textContent = server.url || '';
        tr.appendChild(url);
        const transport = document.createElement('td');
        transport.textContent = server.tls ? 'HTTPS' : 'HTTP (unencrypted)';
        if (!server.tls) transport.className = 'reseed-warn';
        tr.appendChild(transport);
        tbody.appendChild(tr);
    }
}

function renderReseedAttempts(data) {
    const tbody = document.getElementById('reseedAttempts');
    if (!tbody) return;
    tbody.innerHTML = '';
    const attempts = (data.attempts || []).slice().reverse(); // Newest attempts are shown first.
    if (!attempts.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 6;
        td.className = 'dest-muted';
        td.textContent = 'No reseed attempts in this process yet.';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }
    const nowSecs = Number(data.now_secs) || 0;
    for (const attempt of attempts) {
        const tr = document.createElement('tr');
        const cell = (text, className, title) => {
            const td = document.createElement('td');
            if (className) td.className = className;
            if (title) td.title = title;
            td.textContent = text;
            return td;
        };
        const startedSecs = Math.floor((Number(attempt.started_ms) || 0) / 1000);
        tr.appendChild(cell(formatAge(Math.max(0, nowSecs - startedSecs)) + ' ago', 'reseed-when'));
        tr.appendChild(cell(reseedSourceText(attempt.source)));
        tr.appendChild(cell(attempt.target || '\u2014', 'mono'));
        tr.appendChild(cell(reseedResultText(attempt), attempt.ok ? 'reseed-ok' : 'reseed-fail'));
        tr.appendChild(cell(attempt.ok ? formatNumber(attempt.imported || 0) : '\u2014'));
        tr.appendChild(cell(attempt.error || '', attempt.error ? 'reseed-fail' : 'dest-muted'));
        tbody.appendChild(tr);
    }
}

// ---------------------------------------------------------------------------
// Logs: the in-memory ring buffer (`/api/logs`) and the diagnostic bundle
// (`/api/diagnostics/export`, plan Step 3.3). The level is filtered on the
// router, so a WARN view is not crowded out by INFO records, while the module
// box filters the rows already present in the browser.
// ---------------------------------------------------------------------------

let logsLast = null;
let logsLoading = false;
let logsLastKey = '';

async function loadLogs() {
    if (logsLoading) return; // Requests never stack behind a slow reply.
    logsLoading = true;
    const select = document.getElementById('logLevelSelect');
    const params = new URLSearchParams();
    if (select && select.value) params.set('level', select.value);
    params.set('limit', '500');
    try {
        const resp = await fetch('/api/logs?' + params.toString());
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        // An idle poll must leave the table untouched, since rebuilding it would
        // drop whatever the operator had just selected while copying an error.
        const records = data.records || [];
        const newestSeq = records.length ? records[records.length - 1].seq : 0;
        const key = [select ? select.value : '', data.count, newestSeq, data.total_recorded].join('|');
        if (key !== logsLastKey) {
            logsLastKey = key;
            logsLast = data;
            renderLogs(data);
        }
        setLogStatus('');
    } catch (e) {
        setLogStatus('Log unavailable: ' + e.message, true);
    } finally {
        logsLoading = false;
    }
}

function setLogStatus(text, isError) {
    const el = document.getElementById('logStatus');
    if (!el) return;
    el.textContent = text || '';
    el.className = 'settings-status' + (isError ? ' error' : '');
}

function logLevelClass(level) {
    switch (level) {
        case 'ERROR': return 'log-level log-level-error';
        case 'WARN': return 'log-level log-level-warn';
        case 'INFO': return 'log-level log-level-info';
        default: return 'log-level log-level-debug';
    }
}

function renderLogs(data) {
    const tbody = document.getElementById('logRows');
    if (!tbody) return;
    const filterEl = document.getElementById('logModuleFilter');
    const filter = (filterEl ? filterEl.value : '').trim().toLowerCase();
    const newestFirst = (data.records || []).slice().reverse();
    const rows = filter
        ? newestFirst.filter(r => String(r.target || '').toLowerCase().includes(filter))
        : newestFirst;
    tbody.innerHTML = '';
    if (!rows.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 4;
        td.className = 'dest-muted';
        td.textContent = newestFirst.length
            ? 'No records match the module filter.'
            : 'No log records yet.';
        tr.appendChild(td);
        tbody.appendChild(tr);
    } else {
        const frag = document.createDocumentFragment();
        for (const record of rows) {
            const when = new Date(Number(record.timestamp_ms) || 0);
            const tr = document.createElement('tr');
            const time = document.createElement('td');
            time.className = 'logs-time';
            time.textContent = when.toLocaleTimeString([], { hour12: false });
            time.title = when.toLocaleString();
            tr.appendChild(time);
            const level = document.createElement('td');
            level.className = logLevelClass(record.level);
            level.textContent = record.level || '';
            tr.appendChild(level);
            const target = document.createElement('td');
            target.className = 'logs-target';
            target.textContent = record.target || '';
            target.title = record.target || '';
            tr.appendChild(target);
            const message = document.createElement('td');
            message.textContent = record.message || '';
            tr.appendChild(message);
            frag.appendChild(tr);
        }
        tbody.appendChild(frag);
    }
    const summary = document.getElementById('logSummary');
    if (summary) {
        summary.textContent = 'Showing ' + rows.length + ' of ' +
            (Number(data.count) || 0) + ' records' +
            (filter ? ' matching the module filter' : '') + ' \u00b7 ' +
            formatNumber(Number(data.total_recorded) || 0) +
            ' recorded since start \u00b7 ring capacity ' +
            (Number(data.capacity) || 0);
    }
}

// ---------------------------------------------------------------------------
// On-Demand Diagnostics (`GET` / `POST /api/diagnostics`): opt-in profiling
// toggles with independent monotonic TTLs plus one-shot pull state snapshots.
// ---------------------------------------------------------------------------
const DIAG_GROUP_ORDER = [
    'transit', 'dispatch_latency', 'bandwidth', 'builds', 'transport',
    'streaming', 'client_proxy', 'netdb', 'crypto',
];
let diagLastEnabled = new Set();

function selectedDiagGroups() {
    const out = [];
    document.querySelectorAll('.diag-group-cb').forEach(cb => {
        if (cb.checked) out.push(cb.value);
    });
    return out;
}

function selectedDiagState() {
    const out = [];
    document.querySelectorAll('.diag-state-cb').forEach(cb => {
        if (cb.checked) out.push(cb.value);
    });
    return out;
}

function renderDiagnostics(data) {
    const tbody = document.getElementById('diagGroupRows');
    const groups = (data && data.groups && typeof data.groups === 'object') ? data.groups : {};
    diagLastEnabled = new Set();
    for (const name of DIAG_GROUP_ORDER) {
        if (groups[name] && groups[name].enabled) {
            diagLastEnabled.add(name);
        }
    }
    if (tbody) {
        tbody.innerHTML = '';
        const frag = document.createDocumentFragment();
        for (const name of DIAG_GROUP_ORDER) {
            const st = groups[name] || { enabled: false, ttl_remaining_secs: 0, generation: 0 };
            const tr = document.createElement('tr');
            const tdCb = document.createElement('td');
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'diag-group-cb';
            cb.value = name;
            cb.checked = !!st.enabled;
            if (cb.dataset) cb.dataset.wasEnabled = st.enabled ? '1' : '0';
            tdCb.appendChild(cb);
            tr.appendChild(tdCb);

            const tdName = document.createElement('td');
            tdName.textContent = name;
            tr.appendChild(tdName);

            const tdState = document.createElement('td');
            const badge = document.createElement('span');
            badge.className = st.enabled ? 'dest-badge dest-badge-ok' : 'dest-badge dest-badge-off';
            badge.textContent = st.enabled ? 'ON' : 'OFF';
            tdState.appendChild(badge);
            tr.appendChild(tdState);

            const tdTtl = document.createElement('td');
            tdTtl.textContent = st.enabled
                ? (st.ttl_remaining_secs > 0 ? st.ttl_remaining_secs + ' s' : 'no TTL')
                : '-';
            tr.appendChild(tdTtl);

            const tdGen = document.createElement('td');
            tdGen.textContent = String(st.generation || 0);
            tr.appendChild(tdGen);

            frag.appendChild(tr);
        }
        tbody.appendChild(frag);
    }
    const outEl = document.getElementById('diagOutput');
    if (outEl) {
        outEl.textContent = JSON.stringify(
            { state: data.state || {}, profiling: data.profiling || {} },
            null,
            2
        );
    }
}

async function loadDiagnostics(includeSelectedState) {
    const statusEl = document.getElementById('diagStatus');
    try {
        const params = new URLSearchParams();
        const showAllEl = document.getElementById('diagShowAllCb');
        params.set('groups', (showAllEl && showAllEl.checked) ? 'all' : 'enabled');
        if (includeSelectedState) {
            const st = selectedDiagState();
            params.set('include_state', st.length ? st.join(',') : 'none');
        } else {
            params.set('include_state', 'none');
        }
        const resp = await fetch('/api/diagnostics?' + params.toString());
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        renderDiagnostics(data);
        if (statusEl) statusEl.textContent = 'Updated';
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Error: ' + e.message;
    }
}

async function applyDiagnosticsGroups() {
    const statusEl = document.getElementById('diagStatus');
    const enable = [];
    const disable = [];
    // Send only the delta so already-enabled groups preserve their own remaining TTL.
    document.querySelectorAll('.diag-group-cb').forEach(cb => {
        const wasOn = (cb.dataset && cb.dataset.wasEnabled !== undefined)
            ? cb.dataset.wasEnabled === '1'
            : (typeof diagLastEnabled !== 'undefined' && diagLastEnabled.has(cb.value));
        if (cb.checked && !wasOn) enable.push(cb.value);
        else if (!cb.checked && wasOn) disable.push(cb.value);
    });
    if (!enable.length && !disable.length) {
        if (statusEl) statusEl.textContent = 'No group changes';
        return;
    }
    const ttlEl = document.getElementById('diagTtlSelect');
    const ttlSecs = ttlEl ? Number(ttlEl.value) : 3600;
    const payload = {};
    if (enable.length) {
        payload.enable = enable;
        payload.ttl_secs = ttlSecs;
    }
    if (disable.length) {
        payload.disable = disable;
    }
    try {
        await postJson('/api/diagnostics', payload);
        await loadDiagnostics(false);
        if (statusEl) statusEl.textContent = 'Groups updated';
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Error: ' + e.message;
    }
}

async function renewDiagnosticsTtl() {
    const statusEl = document.getElementById('diagStatus');
    const groups = selectedDiagGroups();
    if (!groups.length) {
        if (statusEl) statusEl.textContent = 'Select at least one group to renew TTL';
        return;
    }
    const ttlEl = document.getElementById('diagTtlSelect');
    const ttlSecs = ttlEl ? Number(ttlEl.value) : 3600;
    try {
        await postJson('/api/diagnostics', { enable: groups, ttl_secs: ttlSecs });
        await loadDiagnostics(false);
        if (statusEl) statusEl.textContent = 'TTL renewed';
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Error: ' + e.message;
    }
}

async function resetDiagnosticsGroups() {
    const statusEl = document.getElementById('diagStatus');
    const groups = selectedDiagGroups();
    if (!groups.length) {
        if (statusEl) statusEl.textContent = 'Select at least one group to reset';
        return;
    }
    try {
        await postJson('/api/diagnostics', { reset: groups });
        await loadDiagnostics(false);
        if (statusEl) statusEl.textContent = 'Reset complete';
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Error: ' + e.message;
    }
}

async function disableAllDiagnostics() {
    const statusEl = document.getElementById('diagStatus');
    try {
        await postJson('/api/diagnostics', { disable: 'all' });
        await loadDiagnostics(false);
        if (statusEl) statusEl.textContent = 'All groups disabled';
    } catch (e) {
        if (statusEl) statusEl.textContent = 'Error: ' + e.message;
    }
}

// ---------------------------------------------------------------------------
// Bandwidth: live rates from `/api/bandwidth` (plan Step 2.1). The router
// samples its byte counters once per second, so this polls at the same rate
// and draws the last 60 seconds, or 60 completed minutes, on a plain canvas,
// without any third-party charting code.
// ---------------------------------------------------------------------------

let bwRange = '60s';
let bwSource = 'wire';
let bwLast = null;
let isFetchingBandwidth = false;
let bwChartSmoothedMax = 0;
let bwChartMaxHoldTicks = 0;
let bwHoverIdx = -1;

function formatRate(bps) {
    if (!bps) return '0 B/s';
    if (bps >= 1024 * 1024) return (bps / (1024 * 1024)).toFixed(1) + ' MB/s';
    if (bps >= 1024) return (bps / 1024).toFixed(1) + ' KB/s';
    return Math.round(bps) + ' B/s';
}

// Network bits are counted in the decimal (1000) base, as desktop network
// monitors do, so the figure can be compared directly with a link's rated
// Mbps.
function formatBitsRate(bytesPerSec) {
    const bits = (bytesPerSec || 0) * 8;
    if (bits >= 1000 * 1000) return (bits / (1000 * 1000)).toFixed(1) + ' Mbps';
    if (bits >= 1000) return (bits / 1000).toFixed(1) + ' Kbps';
    return Math.round(bits) + ' bps';
}

function formatRateWithBits(bytesPerSec) {
    if (!bytesPerSec) return '0 B/s';
    return formatRate(bytesPerSec) + ' (' + formatBitsRate(bytesPerSec) + ')';
}

async function fetchBandwidth() {
    if (isFetchingBandwidth) return; // Requests never pile up behind a slow reply.
    isFetchingBandwidth = true;
    try {
        const resp = await fetch('/api/bandwidth');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        applyBandwidth(await resp.json());
    } catch (e) {
        // The graph is only an auxiliary comfort: the status poll already reports a
        // dead router, so the last frame is kept rather than cleared.
    } finally {
        isFetchingBandwidth = false;
    }
}

function applyBandwidth(data) {
    bwLast = data;
    setText('bwWireInNow', formatRateWithBits(data.wire_in_bps));
    setText('bwWireOutNow', formatRateWithBits(data.wire_out_bps));
    setText('bwWireInTotal', formatBytes(data.wire_total_in_bytes));
    setText('bwWireOutTotal', formatBytes(data.wire_total_out_bytes));
    setText('bwInNow', formatRate(data.current_in_bps));
    setText('bwOutNow', formatRate(data.current_out_bps));
    setText('bwInTotal', formatBytes(data.total_in_bytes));
    setText('bwOutTotal', formatBytes(data.total_out_bytes));
    const tr = data.wire_by_transport || {};
    const ssu2 = (tr.ssu2_in_bytes || 0) + (tr.ssu2_out_bytes || 0);
    const ntcp2 = (tr.ntcp2_in_bytes || 0) + (tr.ntcp2_out_bytes || 0);
    setText('bwTransportSplit',
        'SSU2 ' + formatBytes(ssu2) + ' / NTCP2 ' + formatBytes(ntcp2));
    const tab = document.getElementById('tab-overview');
    if (tab && tab.classList.contains('active')) drawBandwidthChart(data);
}

// A peak rate is rounded up to 1, 2 or 5 times 10^n, so the grid labels stay readable.
function niceScaleCeil(v) {
    const base = Math.pow(10, Math.floor(Math.log10(Math.max(v, 1))));
    const f = v / base;
    const mult = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
    return mult * base;
}

function drawBandwidthSeries(g, series, x0, y0, w, h, max, color, fill) {
    const n = series.length;
    if (!n) return;
    const px = (i) => x0 + (n === 1 ? 0 : (w * i) / (n - 1));
    const py = (v) => y0 + h - Math.max(0, Math.min(1, v / max)) * h;
    g.beginPath();
    g.moveTo(px(0), py(series[0]));
    // Quadratic midpoint smoothing is cheap, and it softens the 1 s stair-steps
    // without inventing peaks that were never there.
    for (let i = 1; i < n; i++) {
        const xc = (px(i - 1) + px(i)) / 2;
        const yc = (py(series[i - 1]) + py(series[i])) / 2;
        g.quadraticCurveTo(px(i - 1), py(series[i - 1]), xc, yc);
    }
    g.lineTo(px(n - 1), py(series[n - 1]));
    g.strokeStyle = color;
    g.lineWidth = 1.6;
    g.lineJoin = 'round';
    g.stroke();
    // The area beneath the curve is shaded, with strokes and fills sharing one path.
    g.lineTo(px(n - 1), y0 + h);
    g.lineTo(px(0), y0 + h);
    g.closePath();
    g.fillStyle = fill;
    g.fill();
}

function drawBandwidthChart(data) {
    const canvas = document.getElementById('bandwidthChart');
    if (!canvas || !canvas.getContext) return;
    const cssW = canvas.clientWidth || (canvas.parentElement ? canvas.parentElement.clientWidth : 0);
    const cssH = canvas.clientHeight || 180;
    if (!cssW || !cssH) return;
    const dpr = window.devicePixelRatio || 1;
    const pixW = Math.round(cssW * dpr);
    const pixH = Math.round(cssH * dpr);
    if (canvas.width !== pixW || canvas.height !== pixH) {
        canvas.width = pixW;
        canvas.height = pixH;
    }
    const g = canvas.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, cssW, cssH);

    // Wire is the default source, and an older server that offers no wire series
    // falls back to payload rather than drawing an empty chart.
    let inSeries, outSeries;
    if (bwSource === 'wire' && data.wire_in_per_second) {
        inSeries = (bwRange === '60m' ? data.wire_in_per_minute : data.wire_in_per_second) || [];
        outSeries = (bwRange === '60m' ? data.wire_out_per_minute : data.wire_out_per_second) || [];
    } else {
        inSeries = (bwRange === '60m' ? data.in_per_minute : data.in_per_second) || [];
        outSeries = (bwRange === '60m' ? data.out_per_minute : data.out_per_second) || [];
    }
    // A floor of 1 KB/s keeps the grid readable even on an idle link.
    const rawMax = Math.max(1024, ...inSeries, ...outSeries);
    const targetMax = niceScaleCeil(rawMax);
    if (!bwChartSmoothedMax || targetMax > bwChartSmoothedMax) {
        bwChartSmoothedMax = targetMax;
        bwChartMaxHoldTicks = 0;
    } else if (targetMax < bwChartSmoothedMax) {
        bwChartMaxHoldTicks = (bwChartMaxHoldTicks || 0) + 1;
        // A higher scale is held for 4 ticks, so the grid does not bounce on a 1-second dip.
        if (bwChartMaxHoldTicks > 4) {
            bwChartSmoothedMax = targetMax;
            bwChartMaxHoldTicks = 0;
        }
    } else {
        bwChartMaxHoldTicks = 0;
    }
    const max = bwChartSmoothedMax;
    const padL = 58, padR = 6, padT = 8, padB = 6;
    const plotW = Math.max(10, cssW - padL - padR);
    const plotH = Math.max(10, cssH - padT - padB);

    g.font = '10px system-ui, -apple-system, sans-serif';
    g.textBaseline = 'middle';
    g.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
        const y = padT + (plotH * i) / 4;
        g.strokeStyle = 'rgba(186, 181, 172, 0.12)';
        g.beginPath();
        g.moveTo(padL, y);
        g.lineTo(padL + plotW, y);
        g.stroke();
        g.fillStyle = '#888b92';
        g.fillText(formatRate(max * (1 - i / 4)), 4, y);
    }

    // Outbound is drawn in orange and inbound in green, with the legend resting in the card head.
    drawBandwidthSeries(g, outSeries, padL, padT, plotW, plotH, max,
        '#ff7b1c', 'rgba(255, 123, 28, 0.16)');
    drawBandwidthSeries(g, inSeries, padL, padT, plotW, plotH, max,
        '#2ec46d', 'rgba(46, 196, 109, 0.16)');

    // A vertical marker line and point dots appear while the pointer hovers over the chart.
    const n = Math.max(inSeries.length, outSeries.length);
    if (bwHoverIdx >= 0 && bwHoverIdx < n && n > 1) {
        const px = (i) => padL + (plotW * i) / (n - 1);
        const py = (v) => padT + plotH - Math.max(0, Math.min(1, v / max)) * plotH;
        const hx = px(bwHoverIdx);
        g.save();
        g.strokeStyle = 'rgba(255, 148, 71, 0.6)';
        g.lineWidth = 1;
        g.setLineDash([3, 3]);
        g.beginPath();
        g.moveTo(hx, padT);
        g.lineTo(hx, padT + plotH);
        g.stroke();

        const drawMarker = (v, color) => {
            if (v === undefined) return;
            g.fillStyle = color;
            g.beginPath();
            g.arc(hx, py(v), 3.5, 0, Math.PI * 2);
            g.fill();
        };
        drawMarker(outSeries[bwHoverIdx], '#ff7b1c');
        drawMarker(inSeries[bwHoverIdx], '#2ec46d');
        g.restore();
    }
}

function initChartInteraction() {
    const canvas = document.getElementById('bandwidthChart');
    const tooltip = document.getElementById('bwChartTooltip');
    if (!canvas || canvas.dataset.hasInteraction) return;
    canvas.dataset.hasInteraction = 'true';

    canvas.addEventListener('mousemove', (e) => {
        if (!bwLast) return;
        const rect = canvas.getBoundingClientRect();
        const x = e.clientX - rect.left;
        const y = e.clientY - rect.top;
        const padL = 58, padR = 6, padT = 8, padB = 6;
        const plotW = Math.max(10, (canvas.clientWidth || 600) - padL - padR);
        if (x < padL || x > padL + plotW) {
            if (bwHoverIdx !== -1) {
                bwHoverIdx = -1;
                if (tooltip) tooltip.style.display = 'none';
                drawBandwidthChart(bwLast);
            }
            return;
        }
        let inSeries, outSeries;
        if (bwSource === 'wire' && bwLast.wire_in_per_second) {
            inSeries = (bwRange === '60m' ? bwLast.wire_in_per_minute : bwLast.wire_in_per_second) || [];
            outSeries = (bwRange === '60m' ? bwLast.wire_out_per_minute : bwLast.wire_out_per_second) || [];
        } else {
            inSeries = (bwRange === '60m' ? bwLast.in_per_minute : bwLast.in_per_second) || [];
            outSeries = (bwRange === '60m' ? bwLast.out_per_minute : bwLast.out_per_second) || [];
        }
        const n = Math.max(inSeries.length, outSeries.length);
        if (n <= 1) return;
        const ratio = (x - padL) / plotW;
        const idx = Math.min(n - 1, Math.max(0, Math.round(ratio * (n - 1))));
        bwHoverIdx = idx;
        drawBandwidthChart(bwLast);

        if (tooltip) {
            const timeAgo = (n - 1 - idx) + ' ' + (bwRange === '60m' ? 'min' : 'sec') + ' ago';
            const inVal = inSeries[idx] || 0;
            const outVal = outSeries[idx] || 0;
            tooltip.innerHTML = '<div class="tt-time">' + (idx === n - 1 ? 'Now (live)' : timeAgo) + '</div>'
                + '<div class="tt-in">▼ In: <strong>' + formatRate(inVal) + '</strong> (' + formatBitsRate(inVal) + ')</div>'
                + '<div class="tt-out">▲ Out: <strong>' + formatRate(outVal) + '</strong> (' + formatBitsRate(outVal) + ')</div>';
            tooltip.style.display = 'block';
            const tooltipW = 160;
            const leftPos = Math.min(rect.width - tooltipW / 2 - 10, Math.max(tooltipW / 2 + 10, x));
            tooltip.style.left = leftPos + 'px';
            tooltip.style.top = Math.max(30, y - 10) + 'px';
        }
    });

    canvas.addEventListener('mouseleave', () => {
        if (bwHoverIdx !== -1) {
            bwHoverIdx = -1;
            if (tooltip) tooltip.style.display = 'none';
            if (bwLast) drawBandwidthChart(bwLast);
        }
    });
}

function initDynamicHints() {
    document.querySelectorAll('.peer-table th').forEach(th => {
        if (th.textContent.trim() === 'MTU' && !th.title) {
            th.title = 'Negotiated Maximum Transmission Unit with this peer';
        }
    });
}

// ---------------------------------------------------------------------------
// Tunnels tab: transit ("participating") tunnels in a table of their own,
// showing receive id and from, send id and to, role and usage, so each
// relayed tunnel can be read at a glance.
// ---------------------------------------------------------------------------

let localTunnelsLoaded = false;

async function loadLocalTunnels() {
    try {
        const resp = await fetch('/api/tunnels');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        localTunnelsLoaded = true;
        renderLocalTunnels(data.inbound_tunnels, data.outbound_tunnels);
    } catch (e) {
        console.error('Failed to load local tunnels:', e);
    }
}

async function loadTransit() {
    try {
        const resp = await fetch('/api/transit');
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        renderTransit(data);
    } catch (e) {
        const tbody = document.getElementById('transitBody');
        if (tbody) tbody.innerHTML = '<tr><td colspan="9">Failed to load: '
            + escapeHtml(e.message) + '</td></tr>';
    }
}

function renderTransit(data) {
    const tbody = document.getElementById('transitBody');
    if (!tbody) return;
    const list = data.tunnels || [];
    if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="9">No active transit tunnels</td></tr>';
    } else {
        const now = data.now_ms || Date.now();
        let html = '';
        for (const t of list) {
            const leftS = Math.max(0, (t.expires_ms - now) / 1000);
            const ageS = Math.max(1, Math.min((t.age_ms || 0) / 1000, 600));
            const rate = (t.bytes || 0) / ageS;
            html += '<tr>'
                + '<td class="mono">' + t.id + '</td>'
                + '<td>' + escapeHtml(t.role) + '</td>'
                + '<td class="mono" title="' + escapeHtml(t.from || '') + '">' + shortHash(t.from) + '</td>'
                + '<td class="mono">' + (t.to ? t.next_id : '\u2014') + '</td>'
                + '<td class="mono" title="' + escapeHtml(t.to || '') + '">' + shortHash(t.to) + '</td>'
                + '<td>' + formatDuration(leftS) + '</td>'
                + '<td>' + formatNumber(t.messages) + '</td>'
                + '<td>' + formatBytes(t.bytes) + '</td>'
                + '<td>' + formatBytes(rate) + '/s</td>'
                + '</tr>';
        }
        tbody.innerHTML = html;
    }
    const sum = document.getElementById('transitSummary');
    if (sum) {
        sum.textContent = (data.total || 0) + ' with traffic, ' + (data.inactive || 0) + ' idle';
    }
}

function shortHash(b64) {
    if (!b64) return '\u2014';
    return b64.length > 14 ? b64.slice(0, 8) + '…' + b64.slice(-4) : b64;
}

function formatBytes(n) {
    if (n === undefined || n === null) return '-';
    const units = ['B', 'KB', 'MB', 'GB'];
    let v = Number(n), i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i === 0 || v >= 100 ? Math.round(v) : v.toFixed(1)) + ' ' + units[i];
}

function formatDuration(sec) {
    sec = Math.max(0, Math.round(sec));
    const m = Math.floor(sec / 60);
    return m + 'm ' + String(sec % 60).padStart(2, '0') + 's';
}

function formatAge(sec) {
    sec = Math.max(0, Math.round(Number(sec) || 0));
    if (sec < 60) return sec + 's';
    const m = Math.floor(sec / 60);
    if (m < 60) return m + 'm ' + String(sec % 60).padStart(2, '0') + 's';
    const h = Math.floor(m / 60);
    return h + 'h ' + String(m % 60).padStart(2, '0') + 'm';
}

// Router-owned tunnels: `/api/status` has always carried the per-tunnel
// diagnostics (`inbound_tunnels` and `outbound_tunnels`), and rendering them
// is what turns "phantom" traffic into a diagnosable tunnel chain, showing
// what peers targeted at our inbound endpoints against what actually
// decrypted, and what our outbound tunnels handed to their first hop.
function renderLocalTunnels(inbound, outbound) {
    const inList = Array.isArray(inbound) ? inbound : [];
    const outList = Array.isArray(outbound) ? outbound : [];

    const inBody = document.getElementById('inboundTunnelsBody');
    if (inBody) {
        if (!inList.length) {
            inBody.innerHTML = '<tr><td colspan="9">No inbound tunnels</td></tr>';
        } else {
            inBody.innerHTML = inList.map(t => '<tr' + (t.suspect ? ' class="suspect-row"' : '') + '>'
                + '<td class="mono">' + t.id + '</td>'
                + '<td class="mono">' + (t.tunnel_id === undefined || t.tunnel_id === null ? '\u2014' : t.tunnel_id) + '</td>'
                + '<td class="mono" title="' + escapeHtml(t.pool || '') + '">' + shortHash(t.pool) + '</td>'
                + '<td>' + formatAge(t.age_secs) + '</td>'
                + '<td>' + formatNumber(t.received_msgs) + '</td>'
                + '<td>' + formatNumber(t.delivered_msgs) + '</td>'
                + '<td>' + formatNumber(t.received_kb) + ' KB</td>'
                + suspectCell(t.suspect)
                + '<td>' + formatNumber(t.test_failures) + '</td>'
                + '</tr>').join('');
        }
    }

    const outBody = document.getElementById('outboundTunnelsBody');
    if (outBody) {
        if (!outList.length) {
            outBody.innerHTML = '<tr><td colspan="6">No outbound tunnels</td></tr>';
        } else {
            outBody.innerHTML = outList.map(t => '<tr' + (t.suspect ? ' class="suspect-row"' : '') + '>'
                + '<td class="mono">' + t.id + '</td>'
                + '<td class="mono" title="' + escapeHtml(t.pool || '') + '">' + shortHash(t.pool) + '</td>'
                + '<td>' + formatAge(t.age_secs) + '</td>'
                + '<td>' + formatNumber(t.sent_msgs) + '</td>'
                + '<td>' + formatNumber(t.send_failed) + '</td>'
                + suspectCell(t.suspect)
                + '</tr>').join('');
        }
    }

    const inSum = document.getElementById('inboundSummary');
    if (inSum) {
        const suspect = inList.filter(t => t.suspect).length;
        inSum.textContent = inList.length + ' total, ' + suspect + ' suspect';
    }
    const outSum = document.getElementById('outboundSummary');
    if (outSum) {
        const suspect = outList.filter(t => t.suspect).length;
        outSum.textContent = outList.length + ' total, ' + suspect + ' suspect';
    }
}

function suspectCell(suspect) {
    return '<td>' + (suspect ? '<span class="badge-suspect" title="Tunnel flagged suspect due to test probe failures or missing traffic">Suspect</span>' : '\u2014') + '</td>';
}

// Tunnel pools table (Settings tab): live counts and configuration for every
// pool type, from the exploratory pool to the hosted-destination (client)
// pools, together with the router-wide transit tunnel usage.
function renderTunnelPools(data) {
    const tbody = document.getElementById('tunnelPoolsBody');
    if (!tbody) return;
    const pools = data.tunnel_pools || [];
    if (!pools.length) {
        tbody.innerHTML = '<tr><td colspan="6">No tunnel pools registered</td></tr>';
    } else {
        let html = '';
        for (const p of pools) {
            const kind = p.kind === 'exploratory' ? 'Exploratory'
                : (p.kind === 'client' ? 'Client destination' : p.kind);
            const hops = p.out_length + (p.out_variance ? ' ±' + p.out_variance : '')
                + ' / ' + p.in_length + (p.in_variance ? ' ±' + p.in_variance : '');
            html += '<tr>'
                + '<td class="mono">' + escapeHtml(p.id) + '</td>'
                + '<td>' + escapeHtml(kind) + '</td>'
                + '<td>' + p.active_out + ' / ' + p.active_in + '</td>'
                + '<td>' + p.target + '</td>'
                + '<td>' + escapeHtml(hops) + '</td>'
                + '<td>' + p.pending_out + ' / ' + p.pending_in + '</td>'
                + '</tr>';
        }
        tbody.innerHTML = html;
    }
    const ti = document.getElementById('transitInfo');
    if (ti && data.transit_tunnels !== undefined) {
        ti.textContent = 'Transit tunnels: ' + data.transit_tunnels + ' / '
            + data.transit_max + ' (congestion ' + (data.congestion_percent || 0) + '%)';
    }
}

function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

// ---------------------------------------------------------------------------
// Settings: every configuration field, presented as an editable form and
// waiting for the operator's hand.
// ---------------------------------------------------------------------------

let configSchema = null;
// Each field's metadata is served with the schema: its default, its unit, and
// the meaning of an empty or zero value. The numbers come from
// i2p_config::defaults, so the hints below never repeat them by hand.
let configMeta = null;

// Hover hints for every settings field: a styled tooltip appears when the
// mouse rests over the field label or its `?` badge, and the control itself
// also carries the same text as a native title.
const fieldHints = {
    "data_dir": 'Where the router keeps its data: netdb.json, router keys, config.json. Restart required.',
    "log_filter": 'Log level, applied immediately without a restart. "off" stops all logging (use it when the log write rate slows the router); "info" is the shipping default; "debug"/"trace" are for diagnosis and a 15 h debug run writes ~4 GB. The saved value overrides RUST_LOG on the next start; "(default)" keeps RUST_LOG. A hand-edited directive list such as info,i2p_router::hooks=off is kept as its own option.',
    "ntcp2_bind_host": 'Local interface address for the NTCP2 TCP listener (0.0.0.0 = all IPv4, :: = all interfaces). NOT the public address peers dial — that one goes into external_ip / external_ip6. Restart required.',
    "ntcp2_bind_port": 'TCP port for NTCP2 connections. Forward it on your NAT for inbound. Restart required.',
    "ssu2_bind_host": 'Local interface address for the SSU2 UDP listener (0.0.0.0 = all IPv4, :: = dual-stack). NOT the public address — use external_ip / external_ip6 for that. Restart required.',
    "ssu2_bind_port": 'UDP port for SSU2. Forward it on your NAT for reachability. Restart required.',
    "upnp_enabled": 'Ask the gateway via UPnP IGD to open/refresh the external ports automatically. Restart required.',
    "advertise_direct": 'Publish our real external IP and port in the RouterInfo (needs working port forwards). Off = firewalled-style addresses.',
    "is_floodfill": 'Floodfill mode: store and serve RouterInfo and lease sets for the network. Recommended only for stable, reachable routers.',
    "max_transit_tunnels": 'Maximum tunnels forwarded for other routers. Above it, new transit builds are rejected with retCode 30 (congestion).',
    "bandwidth_in_kbps": 'Inbound bandwidth cap in KB/s. Live togglable.',
    "bandwidth_out_kbps": 'Outbound bandwidth cap in KB/s. Live togglable.',
    "destination_enabled": 'Host an I2P destination (client stack: tunnel pools, ECIES ratchet, SAM/I2CP/BOB bridges). Restart required.',
    "pq_ratchet": 'Use the ML-KEM-768 hybrid ratchet for hosted destinations (post-quantum ECIES). Restart required.',
    "ntcp2_pq": 'Advertise ML-KEM-768 hybrid handshake support on NTCP2. Restart required.',
    "ntcp2_version": 'NTCP2 version advertised to peers (4 = current). Lower only for old-peer compatibility. Restart required.',
    "ssu2_pq": 'Advertise ML-KEM-768 hybrid handshake support on SSU2. Restart required.',
    "external_ip": 'Operator-supplied public IPv4 address, used instead of UPnP discovery when advertise_direct is on. Put the PUBLIC address here (never in ntcp2_bind_host / ssu2_bind_host, which are local listen addresses). Nothing is probed; a private/loopback value is ignored. Applied immediately.',
    "external_ip6": 'Operator-supplied public IPv6 address (same rules as external_ip). Applied immediately.',
    "addressbook_enabled": 'Use the local address book (hosts.txt + subscriptions) for proxy name resolution. Live togglable.',
    "addressbook_update_hours": 'How often subscription files are re-fetched (hours). Live togglable.',
    "addressbook_subscriptions": 'Comma-separated subscription URLs (hosts.txt format). Live togglable.',
    "addresshelper_enabled": 'Address-helper (`?i2paddresshelper=`) support in the HTTP proxy: jump links register the name in the local address book after a confirmation page (i2pd referer/update protections included). Restart required.',
    "jump_servers": 'Jump-service links for the proxy "host not found" page: comma-separated name=URL entries. Empty = i2pd defaults (reg.i2p, stats.i2p, identiguy.i2p, notbob.i2p with pinned b32 addresses). Restart required.',
    "web_console_enabled": 'Serve this web console. Restart required.',
    "web_console_bind": 'Console bind address. Keep it on loopback unless TLS and a strong password are enabled. Restart required.',
    "web_console_port": 'Console TCP port. Restart required.',
    "web_console_password": 'Optional console password (HTTP Basic). Empty = no authentication.',
    "web_console_tls_cert": 'Optional PEM certificate file path to serve the web console over HTTPS/TLS. Restart required.',
    "web_console_tls_key": 'Optional PEM PKCS#8 private key file path paired with web_console_tls_cert. Restart required.',
    "blocklist_file": 'Optional path to an IP/CIDR/RouterHash blocklist file (defaults to <data_dir>/blocklist.txt). Restart required.',
    "sybil_detection_enabled": 'Run periodic Sybil / Eclipse cluster analysis over NetDB snapshots and exclude flagged clusters. Restart required.',
    "netdb_max_routers": 'Optional ceiling on in-memory compact NetDB RouterInfo entries (empty = 25 000). Applied immediately.',
    "netdb_hot_cache_cap": 'Parsed RouterInfo hot-cache size. Empty = auto (adaptive to active sessions: 1.25× active + 256, clamped 512..8192); 0 = disabled; N = fixed cap. Applied immediately.',
    "http_proxy_enabled": 'Enable the HTTP proxy for local apps. Restart required.',
    "http_proxy_bind": 'HTTP proxy bind address (loopback recommended). Restart required.',
    "http_proxy_port": 'HTTP proxy port. Restart required.',
    "http_proxy_outproxy": 'Optional I2P HTTP outproxy for clearnet requests (e.g. exit.stormycloud.i2p or comma-separated list for sticky host rotation). Restart required.',
    "socks_proxy_enabled": 'Enable the SOCKS5 proxy for local apps. Restart required.',
    "socks_proxy_bind": 'SOCKS proxy bind address (loopback recommended). Restart required.',
    "socks_proxy_port": 'SOCKS proxy port. Restart required.',
    "socks_proxy_outproxy": 'Optional I2P outproxy for clearnet / literal-IP SOCKS traffic (HTTP CONNECT by default, or socks5://dest.i2p:1080). Restart required.',
    "proxy_host_isolation": 'Proposal 166: isolate HTTP/SOCKS client I2P identities per destination host (1-in/1-out pool per site plus dedicated outproxy identity). Restart required.',
    "proxy_max_isolated_identities": 'Maximum concurrent Proposal 166 isolated host identities per proxy (empty = 24). Restart required.',
    "tunnels_file": 'Optional path to static user tunnels config (tunnels.json or i2pd tunnels.conf; empty = <data_dir>/tunnels.json). Restart required.',
    "els2_enabled": 'Publish the hosted destination as an Encrypted LeaseSet2 (ELS2). Restart required.',
    "els2_auth": 'ELS2 client auth mode: none, dh (client key allow-list) or psk (pre-shared key). Restart required.',
    "els2_psk": 'Base64 pre-shared key for els2_auth=psk. Restart required.',
    "els2_client_keys": 'Comma-separated base64 client X25519 keys allowed to resolve the ELS2 (dh mode). Restart required.',
    "meta_ls2_enabled": 'Publish a Meta LeaseSet2 for the hosted destination. Restart required.',
    "meta_ls2_targets": 'Comma-separated base64 destination hashes listed in the Meta LS2. Restart required.',
    "ssu2_idle_timeout_secs": 'Close SSU2 sessions idle longer than N seconds. Live togglable.',
    "ssu2_half_open_limit": 'Maximum half-open (handshaking) SSU2 sessions. Live togglable.',
    "ssu2_token_max_age_secs": 'How long a received SSU2 token stays valid for retries. Live togglable.',
    "ssu2_mtu4": 'Path MTU for IPv4 SSU2 datagrams. Empty = auto-detect from the network interface (Java `MTU.java`), else 1500. Applies immediately.',
    "ssu2_mtu6": 'Path MTU for IPv6 SSU2 datagrams. Empty = auto-detect from the network interface (Java `MTU.java`), else 1500. Applies immediately. A wildcard IPv6 bind follows the egress interface.',
    "session_max": 'Soft cap on the unified NTCP2 + SSU2 session pool. Above it, the 2Q Utility/Cost reaper evicts non-tunnel sessions first (one-shot probation, then idle non-tunnel flows) while pinning local hops, introducers, and Proposal 168 reserved peers, and throttles new transit builds when the tunnel working set approaches the cap. 0 = no fixed cap (natural 120 s idle trim + FD/RAM pressure guard). Live togglable.',
    "session_dial_cap": 'Stop pre-emptive dialing of the whole NetDB once the pool reaches N sessions; peers are then dialed strictly on demand. Live togglable.',
    "exploratory_tunnels": 'Exploratory pool size: how many replacement tunnels of each direction to keep. Live togglable.',
    "exploratory_out_hops": 'Exploratory outbound tunnel length (hops). Live togglable.',
    "exploratory_in_hops": 'Exploratory inbound tunnel length (hops). Live togglable.',
    "client_tunnels": 'Client destination pool size (tunnels per direction). Live togglable.',
    "client_out_hops": 'Client outbound tunnel length (hops). Live togglable.',
    "client_in_hops": 'Client inbound tunnel length (hops). Live togglable.',
    "tunnel_length_variance": 'Override for hop-count randomisation: a build picks hops + U[0, N], so it only ever lengthens a tunnel. Empty = reference defaults per pool (exploratory inbound 1, everything else 0); a number forces that value on every pool and direction. Live togglable.',
    "bandwidth_in_burst_kbps": 'Inbound burst allowance above the base rate for short spikes; clamped up to the base rate. Live togglable.',
    "bandwidth_out_burst_kbps": 'Outbound burst allowance above the base rate for short spikes; clamped up to the base rate. Live togglable.',
    "bandwidth_class": 'Published bandwidth class in the RouterInfo caps: (empty)/auto derives it from the KB/s limits, or pin L/O/P/X explicitly. Floodfills always publish at least O (i2pd). Live togglable.',
};

async function loadSettings() {
    setSettingsStatus('Loading…', '');
    try {
        const resp = await fetch('/api/config');
        const data = await resp.json();
        if (data.error) throw new Error(data.error);
        configSchema = data.schema;
        configMeta = data.meta || {};
        renderSettings(data.config);
        setSettingsStatus('', '');
    } catch (e) {
        setSettingsStatus('Failed to load settings: ' + e.message, 'error');
    }
}

function renderSettings(cfg) {
    const container = document.getElementById('settingsForm');
    container.innerHTML = '';
    const groups = {
        // This comes first because it is the one control an operator reaches for
        // while the router is busy: at DEBUG a live run writes about 156 lines per
        // second, and 78 % of them come from a single module, which is the difference
        // between a responsive router and a sluggish one (audit 2026-11-26,
        // section 4).
        'Logging (applied live)': ['log_filter'],
        'Network listeners (restart required)': [
            'data_dir', 'ntcp2_bind_host', 'ntcp2_bind_port',
            'ssu2_bind_host', 'ssu2_bind_port', 'upnp_enabled'],
        'Router identity & roles': [
            'advertise_direct', 'external_ip', 'external_ip6', 'is_floodfill'],
        'Tunnels (live-tunable)': [
            'max_transit_tunnels',
            'exploratory_tunnels', 'exploratory_out_hops', 'exploratory_in_hops',
            'client_tunnels', 'client_out_hops', 'client_in_hops',
            'tunnel_length_variance'],
        'Session pool (live-tunable)': ['session_max', 'session_dial_cap'],
        'Bandwidth (live-tunable, KBps; 0 = unlimited)': [
            'bandwidth_in_kbps', 'bandwidth_out_kbps',
            'bandwidth_in_burst_kbps', 'bandwidth_out_burst_kbps',
            'bandwidth_class'],
        'Client destination (restart required)': ['destination_enabled', 'pq_ratchet'],
        'Transport PQ hybrid (restart required)': ['ntcp2_pq', 'ntcp2_version', 'ssu2_pq'],
        'Address book & jump services': [
            'addressbook_enabled', 'addressbook_update_hours',
            'addressbook_subscriptions', 'addresshelper_enabled',
            'jump_servers'],
        'Web console (restart required)': [
            'web_console_enabled', 'web_console_bind',
            'web_console_port', 'web_console_password',
            'web_console_tls_cert', 'web_console_tls_key'],
        'Network security & NetDB memory': [
            'blocklist_file', 'sybil_detection_enabled', 'netdb_max_routers', 'netdb_hot_cache_cap'],
        'SSU2 engine (live-tunable)': [
            'ssu2_idle_timeout_secs', 'ssu2_half_open_limit',
            'ssu2_token_max_age_secs'],
        'SSU2 path MTU': ['ssu2_mtu4', 'ssu2_mtu6'],
        'HTTP proxy (restart required)': [
            'http_proxy_enabled', 'http_proxy_bind', 'http_proxy_port', 'http_proxy_outproxy'],
        'SOCKS proxy (restart required)': [
            'socks_proxy_enabled', 'socks_proxy_bind', 'socks_proxy_port', 'socks_proxy_outproxy'],
        'Proxy privacy & user tunnels (restart required)': [
            'proxy_host_isolation', 'proxy_max_isolated_identities', 'tunnels_file'],
        'Client bridges (restart required; off by default)': [
            'sam_enabled', 'sam_bind', 'sam_port',
            'i2cp_enabled', 'i2cp_bind', 'i2cp_port',
            'bob_enabled', 'bob_bind', 'bob_port'],
        'Encrypted lease sets / ELS2 (restart required)': [
            'els2_enabled', 'els2_auth', 'els2_psk', 'els2_client_keys'],
        'Meta lease sets (restart required)': [
            'meta_ls2_enabled', 'meta_ls2_targets'],
    };
    for (const [title, keys] of Object.entries(groups)) {
        const h = document.createElement('h4');
        h.textContent = title;
        container.appendChild(h);
        const grid = document.createElement('div');
        grid.className = 'settings-grid';
        for (const key of keys) {
            if (!(key in cfg)) continue;
            grid.appendChild(renderField(key, cfg[key]));
        }
        container.appendChild(grid);
        if (title === 'Session pool (live-tunable)') {
            const note = document.createElement('div');
            note.id = 'session-transit-hint';
            note.className = 'hint-banner';
            note.style.cssText = 'display:none;margin:6px 0 10px;padding:8px 10px;border-left:3px solid var(--warn,#d97706);background:rgba(217,119,6,0.08);font-size:0.86rem;line-height:1.4;';
            container.appendChild(note);
        }
    }
    const updateSessionTransitHint = () => {
        const note = document.getElementById('session-transit-hint');
        if (!note) return;
        const smEl = document.getElementById('cfg-session_max');
        const mtEl = document.getElementById('cfg-max_transit_tunnels');
        if (!smEl || !mtEl) return;
        const smDef = configMeta && configMeta.session_max && typeof configMeta.session_max.default === 'number'
            ? configMeta.session_max.default : 0;
        const sm = smEl.value === '' ? smDef : Number(smEl.value);
        const mt = Number(mtEl.value);
        if (Number.isFinite(sm) && sm > 0 && Number.isFinite(mt) && mt > sm * 2) {
            note.textContent =
                `Note: max_transit_tunnels (${mt}) is more than 2× session_max (${sm}). ` +
                `Because transit tunnels share unique peer sessions, backpressure will softly throttle new transit builds once active tunnel peers approach session_max (~${Math.round(sm * 0.8)} peers), keeping existing tunnels alive. Raise session_max or set it to 0 if you want the full ${mt}-tunnel ceiling.`;
            note.style.display = 'block';
        } else {
            note.style.display = 'none';
        }
    };
    const smInput = document.getElementById('cfg-session_max');
    const mtInput = document.getElementById('cfg-max_transit_tunnels');
    if (smInput) smInput.addEventListener('input', updateSessionTransitHint);
    if (mtInput) mtInput.addEventListener('input', updateSessionTransitHint);
    updateSessionTransitHint();
}

// Text built from the router's settings metadata (`/api/config` -> `meta`):
// the shipped default, its unit, and the meaning of an empty or zero value.
// The hint strings above carry the prose, while the numbers live in
// i2p_config::defaults and are never copied into this file.
function schemaMetaHint(key) {
    const m = configMeta && configMeta[key];
    if (!m) return '';
    const parts = [];
    if (typeof m.default === 'number') {
        parts.push('Default: ' + m.default + (m.unit ? ' ' + m.unit : '') + '.');
    } else if (m.unit) {
        parts.push('Unit: ' + m.unit + '.');
    }
    if (m.empty_means) parts.push('Empty = ' + m.empty_means + '.');
    if (m.zero_means) parts.push('0 = ' + m.zero_means + '.');
    return parts.join(' ');
}

function renderField(key, value) {
    const wrap = document.createElement('label');
    wrap.className = 'settings-field';
    const span = document.createElement('span');
    span.className = 'settings-label';
    const name = document.createElement('span');
    name.className = 'settings-key';
    name.textContent = key;
    span.appendChild(name);
    const hintText = [fieldHints[key], schemaMetaHint(key)].filter(Boolean).join(' ');
    if (hintText) {
        span.dataset.hint = hintText;
        const badge = document.createElement('span');
        badge.className = 'hint';
        badge.textContent = '?';
        badge.setAttribute('aria-label', hintText);
        span.appendChild(badge);
    }
    const t = (configSchema && configSchema[key]) || 'string';
    const isBool = (t === 'bool' || t === 'opt_bool');
    if (isBool) {
        wrap.classList.add('settings-field-bool');
    } else {
        wrap.appendChild(span);
    }
    let input;
    if (t === 'log_level') {
        // A dropdown rather than a text box, because the presets are the whole point
        // (one click to silence the router while it is busy). A value that matches no
        // preset, such as a hand-written directive list in config.json that follows
        // RUST_LOG syntax like `info,i2p_router::hooks=off`, is kept as an extra
        // option so saving the form cannot silently rewrite it.
        input = document.createElement('select');
        const presets = ['', 'off', 'error', 'warn', 'info', 'debug', 'trace'];
        const labels = {
            '': '(default: RUST_LOG or info)',
            'off': 'off — no logging at all',
            'error': 'error',
            'warn': 'warn',
            'info': 'info (default)',
            'debug': 'debug — ~156 lines/s',
            'trace': 'trace',
        };
        for (const p of presets) {
            const o = document.createElement('option');
            o.value = p;
            o.textContent = labels[p];
            input.appendChild(o);
        }
        const cur = (value === null || value === undefined) ? '' : String(value);
        if (!presets.includes(cur)) {
            const o = document.createElement('option');
            o.value = cur;
            o.textContent = cur;
            input.appendChild(o);
        }
        input.value = cur;
    } else {
        input = document.createElement('input');
        if (isBool) {
            input.type = 'checkbox';
            input.checked = !!value;
        } else {
            input.type = (t === 'string' || t === 'opt_string') ? 'text' : 'number';
            if (t.startsWith('opt_')) input.placeholder = '(default)';
            input.value = (value === null || value === undefined) ? '' : value;
            if (t === 'opt_f64') input.step = 'any';
        }
    }
    input.id = 'cfg-' + key;
    if (hintText) input.title = hintText;
    wrap.appendChild(input);
    if (isBool) wrap.appendChild(span);
    return wrap;
}

function collectSettings() {
    const cfg = {};
    for (const key of Object.keys(configSchema)) {
        const el = document.getElementById('cfg-' + key);
        if (!el) continue;
        const t = configSchema[key];
        if (t === 'bool' || t === 'opt_bool') {
            cfg[key] = el.checked;
        } else if (t === 'log_level') {
            // Empty means "(default)", so null is posted and the field keeps tracking
            // RUST_LOG rather than pinning today's effective level.
            cfg[key] = el.value === '' ? null : el.value;
        } else if (t === 'string') {
            cfg[key] = el.value;
        } else if (t === 'opt_string') {
            cfg[key] = el.value === '' ? null : el.value;
        } else if (t.startsWith('opt_')) {
            cfg[key] = el.value === '' ? null : Number(el.value);
        } else {
            // Numeric widgets (u8, u16, u32, u64, usize, f64) post a JSON number, since
            // posting the raw string once made serde reject the whole config.
            cfg[key] = Number(el.value);
        }
    }
    return cfg;
}

async function saveSettings() {
    setSettingsStatus('Saving…', '');
    try {
        const cfg = collectSettings();
        const data = await postJson('/api/config', cfg);
        if (!data.ok) throw new Error(data.error || 'save failed');
        let msg = 'Saved to config.json.';
        if (data.restart_required && data.restart_required.length) {
            msg += ' Restart required for: ' + data.restart_required.join(', ');
        }
        setSettingsStatus(msg, 'ok');
    } catch (e) {
        setSettingsStatus('Save failed: ' + e.message, 'error');
    }
}

function setSettingsStatus(text, kind) {
    const el = document.getElementById('settingsStatus');
    if (!el) return;
    el.textContent = text;
    el.className = 'settings-status' + (kind ? ' ' + kind : '');
}

// ---------------------------------------------------------------------------
// Address book (names): the hosts the operator keeps, gathered in one
// patient list.
// ---------------------------------------------------------------------------

const AB_PAGE_SIZE = 50;
let abPage = 0;
let abQuery = '';
let abFilterTimer = null;
let abRequestSeq = 0;

// `GET /api/addressbook` is paged and filtered on the server, since a
// hosts.txt holding tens of thousands of names must never turn into tens of
// thousands of <tr> elements, as it did when the client-side filter built the
// whole DOM and then hid rows.
async function loadNames(page, query) {
    if (typeof page === 'number' && isFinite(page)) abPage = Math.max(0, Math.floor(page));
    if (typeof query === 'string') abQuery = query.trim();
    setAbStatus('Loading…', '');
    const params = new URLSearchParams();
    params.set('offset', String(abPage * AB_PAGE_SIZE));
    params.set('limit', String(AB_PAGE_SIZE));
    if (abQuery) params.set('filter', abQuery);
    const seq = ++abRequestSeq;
    try {
        const resp = await fetch('/api/addressbook?' + params.toString());
        const data = await resp.json();
        if (seq !== abRequestSeq) return; // A newer load has already passed this one by.
        if (data.error) throw new Error(data.error);
        const total = Number(data.total_count) || 0;
        const pages = Math.max(1, Math.ceil(total / AB_PAGE_SIZE));
        const current = Math.min(abPage, pages - 1);
        if (current !== abPage) {
            // A removal has left the book smaller than the page we were on.
            return loadNames(current, abQuery);
        }
        const rows = document.getElementById('abRows');
        rows.innerHTML = '';
        for (const e of data.names) {
            const tr = document.createElement('tr');
            const td1 = document.createElement('td');
            td1.textContent = e.name;
            const td2 = document.createElement('td');
            td2.className = 'mono';
            td2.title = e.value;
            td2.textContent = e.value.length > 48 ? e.value.slice(0, 48) + '…' : e.value;
            const td3 = document.createElement('td');
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.textContent = 'Remove';
            btn.className = 'btn-danger-subtle';
            btn.addEventListener('click', () => removeName(e.name));
            td3.appendChild(btn);
            tr.append(td1, td2, td3);
            rows.appendChild(tr);
        }
        if (!data.names.length) {
            rows.innerHTML = abQuery
                ? '<tr><td colspan="3">No names match the filter.</td></tr>'
                : '<tr><td colspan="3">No names yet — add one above or configure subscriptions in Settings.</td></tr>';
        }
        document.getElementById('abCount').textContent =
            '(' + (abQuery ? total + ' of ' + data.count : data.count) + ')';
        document.getElementById('abPageInfo').textContent =
            'Page ' + (current + 1) + ' of ' + pages;
        document.getElementById('abPrevBtn').disabled = current <= 0;
        document.getElementById('abNextBtn').disabled = current >= pages - 1;
        const subs = document.getElementById('abSubs');
        subs.innerHTML = '';
        for (const s of data.subscriptions) {
            const tr = document.createElement('tr');
            const td1 = document.createElement('td');
            td1.textContent = s.url;
            const td2 = document.createElement('td');
            td2.textContent = s.fetched_secs
                ? new Date(s.fetched_secs * 1000).toLocaleString()
                : 'never';
            tr.append(td1, td2);
            subs.appendChild(tr);
        }
        if (!data.subscriptions.length) {
            subs.innerHTML = '<tr><td colspan="2">No subscriptions configured.</td></tr>';
        }
        setAbStatus('', '');
    } catch (e) {
        setAbStatus('Failed to load names: ' + e.message, 'error');
    }
}

async function addName(rawName, rawValue) {
    const name = (rawName || '').trim();
    const value = (rawValue || '').trim();
    if (!name || !value) {
        setAbStatus('Enter both a name and a destination.', 'error');
        return;
    }
    try {
        const data = await postJson('/api/addressbook', { action: 'add', name: name, value: value });
        if (!data.ok) throw new Error(data.error || 'add failed');
        setAbStatus('Added ' + name, 'ok');
        document.getElementById('abName').value = '';
        document.getElementById('abValue').value = '';
        loadNames();
    } catch (e) {
        setAbStatus('Add failed: ' + e.message, 'error');
    }
}

async function removeName(name) {
    if (!confirm('Remove ' + name + ' from the local address book?')) return;
    try {
        const data = await postJson('/api/addressbook', { action: 'remove', name: name });
        if (!data.ok) throw new Error(data.error || 'remove failed');
        setAbStatus('Removed ' + name, 'ok');
        loadNames();
    } catch (e) {
        setAbStatus('Remove failed: ' + e.message, 'error');
    }
}

function setAbStatus(text, kind) {
    const el = document.getElementById('abStatus');
    if (!el) return;
    el.textContent = text;
    el.className = 'settings-status' + (kind ? ' ' + kind : '');
}

async function refreshSubscriptions() {
    setAbStatus('Requesting subscription refresh…', '');
    try {
        const data = await postJson('/api/addressbook', { action: 'refresh' });
        if (!data.ok) throw new Error(data.error || 'refresh failed');
        setAbStatus('Refresh requested — subscriptions update in the background.', 'ok');
    } catch (e) {
        setAbStatus('Refresh failed: ' + e.message, 'error');
    }
}

