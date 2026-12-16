// Read a single BIND text export locally. No DNS, file includes or record generation.
(() => {
    'use strict';
    const maxBytes = 2 * 1024 * 1024;
    const maxRecords = 5000;
    // Number of unsigned 16-bit fields before the target in each RDATA.
    const targetFields = new Map([['NS', 0], ['MX', 1], ['SRV', 3]]);
    const ipv4 = value => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
        value.split('.').every(part => +part <= 255 && String(+part) === part);

    // URL parses IDNA and IPv6 without doing a lookup. Don't let it coerce
    // short, octal or hex addresses, or strip credentials, ports and paths.
    function normalizeHost(value) {
        if (typeof value !== 'string' || value.length > 1024) return '';
        let host = value.trim();
        if (!host || /[\s\p{C}%/?#@\\]/u.test(host)) return '';
        try {
            if (host.includes(':')) {
                if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
                if (!/^[\da-f:.]+$/i.test(host)) return '';
                return new URL('http://[' + host + ']/').hostname.slice(1, -1);
            }
            host = host.replace(/[。．｡]/g, '.').replace(/\.$/, '');
            // Chromium can percent-encode a wildcard passed to URL. Treat
            // the DNS wildcard as a separate label, outside IDNA conversion.
            const wildcard=host.startsWith('*.');
            const base=wildcard ? host.slice(2) : host;
            if (!base || base.includes('*')) return '';
            const normalized = new URL('http://' + base + '/').hostname;
            if (ipv4(normalized)) return !wildcard && normalized === host ? normalized : '';
            const ascii = (wildcard ? '*.' : '') + normalized;
            if (!ascii || ascii.length > 253) return '';
            const labels = ascii.split('.');
            return labels.every((label, index) =>
                (label === '*' && index === 0 && labels.length > 1) ||
                (/^[a-z0-9_-]{1,63}$/.test(label) && !label.startsWith('-') && !label.endsWith('-'))
            ) ? ascii : '';
        } catch {
            return '';
        }
    }

    function fail(line, reason) {
        throw new Error('Строка ' + line + '. ' + reason);
    }

    // Group multiline records, retain leading whitespace for inherited owners,
    // and discard quoted strings (typically TXT) before tokenization.
    function* entries(text) {
        let start = 1, grouped = false, buffer = '';
        let number = 0;
        for (const [, line] of text.matchAll(/([^\r\n]*)(?:\r\n?|\n|$)/g)) {
            number++;
            if (line.length + buffer.length > 65536) fail(start, 'Слишком длинная запись DNS.');
            let quoted = false;
            for (let p = 0; p < line.length; p++) {
                const c = line[p];
                if (c === '\\') {
                    if (++p >= line.length) fail(number, 'Незавершённое экранирование.');
                    if (!quoted) buffer += '\\?';
                } else if (c === '"') {
                    quoted = !quoted;
                    if (quoted) buffer += '"';
                } else if (!quoted) {
                    if (c === ';') break;
                    if (c === '(' || c === ')') {
                        if (grouped === (c === '(')) fail(number, 'Проверьте скобки в записи DNS.');
                        grouped = !grouped;
                        buffer += ' ';
                    } else {
                        buffer += c;
                    }
                }
            }
            if (quoted) fail(number, 'Не закрыты кавычки.');
            if (grouped) {
                buffer += ' ';
                continue;
            }
            if (buffer.trim()) yield {line: start, inherited: /^[ \t]/.test(buffer), fields: buffer.trim().split(/[ \t]+/)};
            buffer = '';
            start = number + 1;
        }
        if (grouped) fail(start, 'Не закрыта скобка в записи DNS.');
    }

    function domain(value, origin, line, allowWildcard = false) {
        if (value === '@' || !value.endsWith('.')) {
            if (origin === null) fail(line, 'Укажите домен зоны для относительных имён или добавьте $ORIGIN.');
            value = value === '@' ? origin : value + (origin === '.' ? '' : '.' + origin);
        }
        const name = normalizeHost(value);
        if (!name || name.includes(':') || ipv4(name) || (!allowWildcard && name.startsWith('*.'))) {
            fail(line, 'Некорректное доменное имя.');
        }
        return name;
    }

    function ttl(value) {
        if (!value || value.length > 32 || !/^(?:\d+[wdhms])*\d+[wdhms]?$/i.test(value)) return false;
        const units = {w: 604800, d: 86400, h: 3600, m: 60, s: 1};
        let total = 0;
        for (const [, n, unit] of value.toLowerCase().matchAll(/(\d+)([wdhms]?)/g)) total += Number(n) * (units[unit] || 1);
        return total <= 2147483647;
    }

    function parse(text, zone = '') {
        if (typeof text !== 'string' || typeof zone !== 'string') throw new Error('Ожидается текстовый экспорт зоны BIND.');
        if (text.length > maxBytes || new TextEncoder().encode(text).length > maxBytes) {
            throw new Error('Размер файла зоны превышает 2 МиБ.');
        }
        if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]/.test(text)) throw new Error('Нужен текстовый файл зоны в UTF-8.');
        let origin = zone.trim() ? domain(zone.trim(), '.', 1) : null;
        // A later $ORIGIN changes relative names but cannot expand the
        // imported zone. A root origin alone provides no ownership boundary.
        let scope = origin;
        const inside = name => scope && (name === scope || name.endsWith('.' + scope));
        let owner, ownerOrigin, ignored = 0, count = 0;
        const records = [], references = [], seen = new Set();
        for (const {line, inherited, fields} of entries(text.replace(/^\uFEFF/, ''))) {
            const directive = fields[0].toUpperCase();
            if (directive.startsWith('$')) {
                if (directive === '$TTL' && fields.length === 2 && ttl(fields[1])) continue;
                if (directive === '$ORIGIN' && fields.length === 2) {
                    origin = fields[1] === '.' ? '.' : domain(fields[1], origin, line);
                    if (!scope && origin !== '.') scope = origin;
                    continue;
                }
                fail(line, 'Допустимы только корректные директивы $ORIGIN и $TTL.');
            }

            let pos = 0;
            if (!inherited) {
                owner = fields[pos++];
                ownerOrigin = origin;
            }
            if (!owner) fail(line, 'Укажите имя первой записи без отступа.');
            const hasTTL = ttl(fields[pos]);
            if (hasTTL) pos++;
            if (fields[pos]?.toUpperCase() === 'IN') pos++;
            if (!hasTTL && ttl(fields[pos])) pos++;
            const type = fields[pos++]?.toUpperCase();
            if (!type || pos >= fields.length || !/^[A-Z][A-Z0-9-]*$/.test(type) || ['IN', 'CH', 'HS'].includes(type)) {
                fail(line, 'Проверьте имя, TTL, тип и значение записи.');
            }
            const service = targetFields.has(type);
            if (!service && !['A', 'AAAA', 'CNAME'].includes(type)) {
                ignored++;
                continue;
            }
            if (++count > maxRecords) throw new Error('В файле больше 5 000 записей A, AAAA, CNAME, MX, NS и SRV. Разделите зону.');
            if (service) {
                if (!scope) { ignored++; continue; }
                const end = pos + targetFields.get(type);
                if (fields.length !== end + 1 || fields.slice(pos, end).some(n => !/^\d{1,5}$/.test(n) || +n > 65535)) {
                    fail(line, 'Проверьте параметры записи ' + type + '.');
                }
                pos = end;
                // Null MX and unavailable SRV explicitly have no host.
                if (fields[pos] === '.') { ignored++; continue; }
            }
            const name = domain(owner, ownerOrigin, line, true);
            const raw = fields[pos];
            if (pos + 1 !== fields.length) fail(line, 'Укажите одно значение для ' + type + '.');
            let value;
            if (service || type === 'CNAME') {
                value = domain(raw, origin, line, service);
                if (service && (!inside(name) || !inside(value) || value.startsWith('*.'))) {
                    ignored++;
                    continue;
                }
            } else if (type === 'A') {
                if (!ipv4(raw)) fail(line, 'Некорректный адрес IPv4.');
                value = raw;
            } else {
                value = normalizeHost(raw);
                if (raw.startsWith('[') || !value.includes(':')) fail(line, 'Некорректный адрес IPv6.');
            }
            const key = name + ' ' + type + ' ' + value;
            if (seen.has(key)) {
                ignored++;
                continue;
            }
            seen.add(key);
            if (!service) records.push({name, type, value});
            if (service || (type === 'CNAME' && inside(name) && inside(value))) {
                references.push({name:value, type, owner:name});
            }
        }
        if (!records.length && !references.length) throw new Error('Файл не содержит записей A, AAAA, CNAME или внутренних целей MX, NS, SRV.');
        return {records, ignored, references, ...(scope ? {origin:scope} : {})};
    }

    globalThis.RouterZone = Object.freeze({parse, normalizeHost});
})();
