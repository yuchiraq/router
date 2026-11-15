(() => {
    const root = document.documentElement;
    const preview = document.body.dataset.preview === 'true';
    const motion = document.getElementById('motion-button');
    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
    const cursor = document.getElementById('signal-cursor');
    const echoes = document.getElementById('signal-echoes');
    const svg = 'http://www.w3.org/2000/svg';
    let pausedByUser;
    let cursorFrame = 0;
    let cursorPosition;

    function hideCursor() {
        cancelAnimationFrame(cursorFrame);
        cursorFrame = 0;
        cursor.setAttribute('visibility', 'hidden');
    }

    function updateMotion() {
        const paused = pausedByUser ?? reducedMotion.matches;
        const inactive = paused || document.hidden;
        root.dataset.motion = inactive ? 'paused' : 'playing';
        if (inactive) {
            hideCursor();
            echoes.replaceChildren();
        }
        const action = paused ? 'Включить движение' : 'Остановить движение';
        motion.title = action;
        motion.setAttribute('aria-pressed', String(paused));
    }

    motion.hidden = false;
    motion.addEventListener('click', () => {
        pausedByUser = !(pausedByUser ?? reducedMotion.matches);
        updateMotion();
    });
    reducedMotion.addEventListener('change', updateMotion);
    updateMotion();

    const isControl = target => target.closest?.('a, button, input, select, textarea, label');

    window.addEventListener('pointermove', event => {
        if (root.dataset.motion !== 'playing' || event.pointerType === 'touch') return;
        if (event.buttons || isControl(event.target)) {
            hideCursor();
            return;
        }
        cursorPosition = [event.clientX, event.clientY];
        if (!cursorFrame) cursorFrame = requestAnimationFrame(() => {
            cursorFrame = 0;
            cursor.setAttribute('transform', `translate(${cursorPosition.join(' ')})`);
            cursor.removeAttribute('visibility');
        });
    }, {passive: true});
    root.addEventListener('pointerleave', hideCursor);
    window.addEventListener('blur', hideCursor);

    window.addEventListener('click', event => {
        if (root.dataset.motion !== 'playing' || !event.detail || isControl(event.target)) return;
        const pulse = document.createElementNS(svg, 'g');
        pulse.setAttribute('transform', `translate(${event.clientX} ${event.clientY})`);
        for (const radius of [22, 14]) {
            const ring = document.createElementNS(svg, 'circle');
            ring.setAttribute('r', radius);
            ring.setAttribute('class', 'signal-echo');
            pulse.append(ring);
        }
        pulse.lastElementChild.addEventListener('animationend', () => pulse.remove(), {once: true});
        if (echoes.childElementCount >= 8) echoes.firstElementChild.remove();
        echoes.append(pulse);
    });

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
    const code = document.getElementById('response-code');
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
            code.textContent = available ? 'ONLINE' : 'HTTP 503';
            link.hidden = !available;
            button.hidden = available;
            label.textContent = available ? 'Сайт снова доступен' : outageLabel;
            titleLead.textContent = available ? 'Сигнал' : outageTitle[0];
            titleAccent.textContent = available ? 'восстановлен' : outageTitle[1];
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
    document.addEventListener('visibilitychange', () => {
        updateMotion();
        check();
    });
    check();
})();
