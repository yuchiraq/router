(() => {
    const login = document.getElementById('passkey-login');
    const section = document.getElementById('passkeys');
    const supported = window.isSecureContext && window.PublicKeyCredential && navigator.credentials;

    function bytes(value) {
        const normal = value.replace(/-/g, '+').replace(/_/g, '/');
        return Uint8Array.from(atob(normal), c => c.charCodeAt(0));
    }

    function encoded(buffer) {
        if (!buffer) return null;
        const binary = Array.from(new Uint8Array(buffer), value => String.fromCharCode(value)).join('');
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function browserOptions(options, create) {
        const parser = create ? PublicKeyCredential.parseCreationOptionsFromJSON : PublicKeyCredential.parseRequestOptionsFromJSON;
        if (typeof parser === 'function') return parser.call(PublicKeyCredential, options);
        const result = {...options, challenge: bytes(options.challenge)};
        if (create) result.user = {...options.user, id: bytes(options.user.id)};
        const list = create ? 'excludeCredentials' : 'allowCredentials';
        if (result[list]) result[list] = result[list].map(entry => ({...entry, id: bytes(entry.id)}));
        return result;
    }

    function credentialJSON(credential, create) {
        if (typeof credential.toJSON === 'function') return credential.toJSON();
        const response = credential.response;
        const data = {clientDataJSON: encoded(response.clientDataJSON)};
        if (create) {
            data.attestationObject = encoded(response.attestationObject);
            data.transports = response.getTransports?.() || [];
        } else {
            data.authenticatorData = encoded(response.authenticatorData);
            data.signature = encoded(response.signature);
            data.userHandle = encoded(response.userHandle);
        }
        return {id: credential.id, rawId: encoded(credential.rawId), type: credential.type,
            authenticatorAttachment: credential.authenticatorAttachment, clientExtensionResults: credential.getClientExtensionResults(), response: data};
    }

    async function api(path, data) {
        const headers = {'Accept': 'application/json'};
        if (data !== undefined) headers['Content-Type'] = 'application/json';
        const response = await fetch(path, {headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            method: data === undefined ? 'GET' : 'POST', body: data === undefined ? undefined : JSON.stringify(data)});
        if (!response.ok) throw new Error(response.status === 404 ? 'Ключ или страница недоступны.' : (await response.text()).trim());
        if (response.status !== 204) return response.json();
    }

    function errorText(error) {
        if (error.name === 'NotAllowedError' || error.name === 'AbortError') return 'Подтверждение отменено или подходящий ключ не найден.';
        if (error.name === 'InvalidStateError') return 'Этот ключ уже добавлен.';
        return window.RouterUI.errorMessage(error);
    }

    if (login) configureLogin();
    if (section) api('/passkeys/status').then(({available}) => {
        if (available) configureAccount();
    }).catch(() => {});

    function configureLogin() {
        const passwordLogin = document.getElementById('login-btn');
        const status = document.getElementById('status');
        if (!supported) {
            status.textContent = 'Откройте панель в браузере с поддержкой ключей доступа.';
            return;
        }
        login.disabled = false;
        login.addEventListener('click', async () => {
            if (passwordLogin?.disabled) return;
            login.disabled = true;
            if (passwordLogin) passwordLogin.disabled = true;
            status.textContent = '';
            try {
                const options = await api('/passkeys/login/begin', {});
                const assertion = await navigator.credentials.get({publicKey: browserOptions(options.publicKey, false)});
                await api('/passkeys/login/finish', credentialJSON(assertion, false));
                location.assign('/');
            } catch (error) {
                status.textContent = errorText(error);
                login.disabled = false;
                if (passwordLogin) passwordLogin.disabled = false;
            }
        });
    }

    function configureAccount() {
        section.hidden = false;
        const list = document.getElementById('passkey-list');
        const status = document.getElementById('passkey-status');
        const form = document.getElementById('passkey-enroll');
        const name = document.getElementById('passkey-name');
        const password = document.getElementById('passkey-password');
        const add = document.getElementById('passkey-add');
        const date = new Intl.DateTimeFormat('ru-RU', {dateStyle: 'medium'});
        form.hidden = !supported;

        async function refresh(message) {
            const keys = await api('/account/passkeys');
            document.getElementById('passkey-reset-note').hidden = !keys.length;
            list.replaceChildren();
            for (const key of keys) {
                const row = document.createElement('li');
                const info = document.createElement('div');
                const label = document.createElement('strong');
                const detail = document.createElement('small');
                label.textContent = key.name;
                detail.textContent = key.used_at ? `Последний вход: ${date.format(new Date(key.used_at))}` : `Добавлен: ${date.format(new Date(key.created_at))}`;
                info.append(label, detail);
                const revoke = document.createElement('button');
                revoke.type = 'button';
                revoke.className = 'btn btn-danger';
                revoke.textContent = 'Удалить';
                revoke.setAttribute('aria-label', `Удалить ключ: ${key.name}`);
                revoke.addEventListener('click', async () => {
                    if (!await window.RouterUI.confirm('Удалить ключ доступа?', key.name, 'Удалить')) return;
                    revoke.disabled = true;
                    try {
                        await api('/account/passkeys/revoke', {id: key.id});
                        await refresh('Ключ удалён.');
                    } catch (error) {
                        status.textContent = errorText(error);
                        revoke.disabled = false;
                    }
                });
                row.append(info, revoke);
                list.append(row);
            }
            status.textContent = message || (keys.length ? '' : 'Ключей пока нет.');
        }

        form.addEventListener('submit', async event => {
            event.preventDefault();
            add.disabled = true;
            status.textContent = '';
            try {
                const options = await api('/account/passkeys/register/begin', {name: name.value.trim(), password: password.value});
                password.value = '';
                const credential = await navigator.credentials.create({publicKey: browserOptions(options.publicKey, true)});
                await api('/account/passkeys/register/finish', credentialJSON(credential, true));
                form.reset();
                await refresh('Ключ добавлен.');
            } catch (error) {
                password.value = '';
                status.textContent = errorText(error);
            } finally {
                add.disabled = false;
            }
        });
        document.addEventListener('router-account-updated', () => refresh().catch(error => { status.textContent = errorText(error); }));
        refresh().catch(error => { status.textContent = errorText(error); });
    }
})();
