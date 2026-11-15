(() => {
    const start = document.getElementById('speed-start');
    const stop = document.getElementById('speed-stop');
    const status = document.getElementById('speed-status');
    const stage = document.getElementById('speed-stage');
    const result = document.getElementById('speed-result');
    const cooldown = document.getElementById('speed-cooldown');
    const number = new Intl.NumberFormat('ru-RU', {maximumFractionDigits: 2});
    const stamp = new Intl.DateTimeFormat('ru-RU', {dateStyle: 'short', timeStyle: 'short'});
    const labels = {
        disabled: 'Тест не настроен на сервере.',
        idle: 'Тест может временно занять канал сервера.',
        running: 'Измеряем скорость на сервере…',
        stopping: 'Останавливаем тест…',
        cancelled: 'Тест отменён.',
        done: 'Замер завершён.',
    };
    let pending = false;
    let timer;
    let expired = false;
    let state;

    function render(data) {
        state = data;
        const focused = document.activeElement;
        const active = data.state === 'running' || data.state === 'stopping';
        start.hidden = active;
        stop.hidden = !active;
        start.disabled = pending || data.state === 'disabled' || data.retry_in > 0;
        stop.disabled = pending || data.state === 'stopping';
        stage.dataset.state = data.state;
        status.dataset.state = data.state;
        status.textContent = data.error || labels[data.state] || 'Данные недоступны.';
        cooldown.hidden = !data.retry_in;
        cooldown.textContent = data.retry_in ? `Повтор через ${data.retry_in} с` : '';
        if (data.last) {
            for (const key of ['download', 'upload', 'ping', 'jitter']) {
                document.getElementById('speed-' + key).textContent = number.format(data.last[key]);
            }
            const measuredAt = stamp.format(new Date(data.last.at));
            const label = data.state === 'done' ? measuredAt : `Последний замер: ${measuredAt}`;
            result.textContent = [label, data.last.server].filter(Boolean).join(' · ');
            result.hidden = false;
        } else {
            for (const key of ['download', 'upload', 'ping', 'jitter']) {
                document.getElementById('speed-' + key).textContent = '—';
            }
            result.hidden = true;
        }
        if (focused === start && active && !stop.disabled) stop.focus();
        if (focused === stop && (stop.hidden || stop.disabled)) status.focus();
    }

    async function update(method = 'GET') {
        if (pending || expired || (document.hidden && method === 'GET')) return;
        clearTimeout(timer);
        pending = true;
        if (method !== 'GET') start.disabled = stop.disabled = true;
        let retry = false;
        try {
            const response = await fetch('/stats/speedtest', {
                method, cache: 'no-store', signal: AbortSignal.timeout(8000),
                headers: {'Accept': 'application/json', 'X-Router-Request': '1'},
            });
            if (response.status === 401) {
                expired = true;
                delete stage.dataset.state;
                start.disabled = stop.disabled = true;
                status.textContent = 'Сессия завершена. Войдите снова.';
                return;
            }
            if (!response.ok) throw new Error((await response.text()).trim());
            state = await response.json();
            pending = false;
            render(state);
        } catch (error) {
            retry = true;
            const message = error.name === 'TimeoutError' ? 'Сервер не ответил вовремя.' : window.RouterUI.errorMessage(error);
            if (method === 'GET') status.textContent = message;
            else window.RouterUI.announce(message, true);
        } finally {
            pending = false;
            if (!expired && !document.hidden && state?.state !== 'disabled') {
                const active = ['running', 'stopping'].includes(state?.state);
                timer = setTimeout(update, retry ? 4000 : active ? 1500 : state?.retry_in ? 3000 : 15000);
            }
        }
    }

    start.addEventListener('click', () => update('POST'));
    stop.addEventListener('click', () => update('DELETE'));
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) clearTimeout(timer);
        else update();
    });
    update();
})();
