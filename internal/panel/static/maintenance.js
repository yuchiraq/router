(() => {
    const root = document.documentElement;
    const preview = document.body.dataset.preview === 'true';

    try {
        const theme = localStorage.getItem('router-theme');
        if (theme === 'dark' || theme === 'light') root.dataset.theme = theme;
    } catch (_) {}

    document.getElementById('theme-button').addEventListener('click', () => {
        root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
        try {
            localStorage.setItem('router-theme', root.dataset.theme);
        } catch (_) {}
    });

    const button = document.getElementById('check-service');
    const result = document.getElementById('check-result');
    const link = document.getElementById('return-link');
    const label = document.getElementById('service-label');
    const titleLead = document.getElementById('title-lead');
    const titleAccent = document.getElementById('title-accent');
    const description = document.getElementById('service-description');
    const outageLabel = label.textContent;
    const outageTitle = [titleLead.textContent, titleAccent.textContent];
    const outageDescription = description.textContent;

    link.href = location.pathname + location.search + location.hash;
    let pending = false;

    async function check(manual = false) {
        if (pending || document.hidden) return;
        if (preview) {
            if (manual) result.textContent = 'Предпросмотр: проверка рабочего сайта отключена';
            return;
        }
        pending = true;
        button.disabled = true;
        if (manual) result.textContent = 'Проверяем соединение…';

        try {
            const response = await fetch('/_router/maintenance/status', {
                cache: 'no-store',
                credentials: 'omit',
                signal: AbortSignal.timeout(5000),
                headers: { Accept: 'application/json' },
            });
            if (!response.ok) throw new Error();
            const status = await response.json();
            const available = status.available === true;

            document.body.classList.toggle('is-ready', available);
            link.hidden = !available;
            button.hidden = available;
            label.textContent = available ? 'Сайт снова доступен' : outageLabel;
            titleLead.textContent = available ? 'Можно' : outageTitle[0];
            titleAccent.textContent = available ? 'возвращаться.' : outageTitle[1];
            description.textContent = available ? 'Соединение восстановлено. Можно продолжить работу.' : outageDescription;
            result.textContent = available
                ? 'Откройте сайт, когда будете готовы.'
                : 'Проверено в ' + new Date().toLocaleTimeString('ru-RU');
        } catch (_) {
            result.textContent = 'Не удалось проверить соединение. Повторим автоматически.';
        } finally {
            pending = false;
            button.disabled = false;
        }
    }

    button.addEventListener('click', () => check(true));
    setInterval(() => check(), 15000);
    document.addEventListener('visibilitychange', () => check());
    check();
})();
