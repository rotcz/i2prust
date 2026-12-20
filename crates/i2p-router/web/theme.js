// The saved theme is applied before the first paint, so the page never
// flashes the wrong palette; `script.js` keeps the toggle in step with it.
(function () {
    var theme = null;
    try { theme = localStorage.getItem('i2p-console-theme'); } catch (e) { }
    if (theme !== 'light' && theme !== 'dark') {
        theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches
            ? 'light' : 'dark';
    }
    document.documentElement.dataset.theme = theme;
})();
