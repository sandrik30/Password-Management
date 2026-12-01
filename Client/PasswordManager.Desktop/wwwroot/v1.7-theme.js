(function () {
    const root = document.documentElement;
    const query = window.matchMedia('(prefers-color-scheme: dark)');
    function apply(preference) {
        const theme = preference === 'system' ? (query.matches ? 'dark' : 'light') : preference;
        root.setAttribute('data-theme', theme === 'light' ? 'light' : 'dark');
        root.setAttribute('data-theme-preference', preference);
    }
    window.passwordManagerTheme = {
        set: function (theme) { apply(['light', 'dark', 'system'].includes(theme) ? theme : 'dark'); }
    };
    query.addEventListener('change', function () {
        if (root.getAttribute('data-theme-preference') === 'system') apply('system');
    });
})();
