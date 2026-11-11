(() => {
    const canvas = document.getElementById('signal-canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const root = document.documentElement;
    const button = document.getElementById('motion-button');
    const motionPreference = matchMedia('(prefers-reduced-motion: reduce)');
    const tau = Math.PI * 2;
    const points = [];
    let width = 0, height = 0, frame = 0, lastFrame = 0, elapsed = 0;
    let pointColor, highlightColor;
    let tiltX = 0, tiltY = 0, targetX = 0, targetY = 0;
    let paused = motionPreference.matches;

    // Sample a tube around a trefoil knot. Each ring sits in the plane normal to the curve.
    const rings = 180;
    const samples = 24;
    for (let ring = 0; ring < rings; ring++) {
        const t = ring / rings * tau;
        const cos = Math.cos(2 * t), sin = Math.sin(2 * t);
        const radius = .65 + .29 * Math.cos(3 * t);
        const dr = -.87 * Math.sin(3 * t);
        const centerX = radius * cos, centerY = radius * sin, centerZ = .37 * Math.sin(3 * t);
        const dx = dr * cos - 2 * centerY, dy = dr * sin + 2 * centerX, dz = 1.11 * Math.cos(3 * t);
        const planarSpeed = Math.hypot(dx, dy);
        const speed = Math.hypot(planarSpeed, dz);
        const normalX = dy / planarSpeed, normalY = -dx / planarSpeed;
        const binormalX = -normalY * dz / speed, binormalY = normalX * dz / speed;
        const binormalZ = -planarSpeed / speed;
        const thickness = .16 + .036 * Math.cos(3 * t - .6);

        for (let sample = 0; sample < samples; sample++) {
            const angle = (sample + ring % 2 / 2) / samples * tau;
            const u = Math.cos(angle), v = Math.sin(angle);
            const nx = normalX * u + binormalX * v;
            const ny = normalY * u + binormalY * v;
            const nz = binormalZ * v;
            points.push({
                x: centerX + thickness * nx,
                y: centerY + thickness * ny,
                z: centerZ + thickness * nz,
                nx, ny, nz,
            });
        }
    }

    function draw() {
        if (!width || !height) return;
        ctx.clearRect(0, 0, width, height);

        const yaw = -.55 + elapsed * .20 + tiltX;
        const pitch = .58 + Math.sin(elapsed * .27) * .16 + tiltY;
        const roll = -.23;
        const cy = Math.cos(yaw), sy = Math.sin(yaw);
        const cp = Math.cos(pitch), sp = Math.sin(pitch);
        const cr = Math.cos(roll), sr = Math.sin(roll);
        const size = Math.min(width * .38, height * .37);
        const sweep = Math.sin(elapsed * .75 - .8);

        for (const point of points) {
            const x = point.x * cy + point.z * sy;
            const yawDepth = point.z * cy - point.x * sy;
            const y = point.y * cp - yawDepth * sp;
            const z = point.y * sp + yawDepth * cp;
            const screenX = x * cr - y * sr;
            const screenY = x * sr + y * cr;
            const perspective = 3.5 / (3.5 - z);
            const normalZ = point.ny * sp + (point.nz * cy - point.nx * sy) * cp;
            const light = Math.max(0, normalZ);
            const depth = Math.max(0, z + .25);
            const scan = Math.max(0, 1 - Math.abs(screenY - sweep) * 8);
            const dot = Math.max(.95, size * (.0075 + .0035 * light)) * perspective;

            ctx.fillStyle = light + scan * .65 > .78 ? highlightColor : pointColor;
            ctx.globalAlpha = Math.min(1, .17 + .57 * light + .38 * depth + .27 * scan);
            ctx.fillRect(
                width / 2 + screenX * size * perspective - dot / 2,
                height / 2 + screenY * size * perspective - dot / 2,
                dot, dot,
            );
        }

        ctx.globalAlpha = 1;
    }

    function tick(now) {
        if (now - lastFrame >= 32) {
            elapsed += Math.min((now - lastFrame) / 1000, .06);
            lastFrame = now;
            tiltX += (targetX - tiltX) * .065;
            tiltY += (targetY - tiltY) * .065;
            draw();
        }
        frame = requestAnimationFrame(tick);
    }

    function syncMotion() {
        button.setAttribute('aria-pressed', String(paused));
        const label = paused ? 'Продолжить движение' : 'Остановить движение';
        button.title = label;
        button.setAttribute('aria-label', label);
        cancelAnimationFrame(frame);
        if (!paused && !document.hidden) {
            lastFrame = performance.now();
            frame = requestAnimationFrame(tick);
        }
    }

    function updatePalette() {
        const palette = getComputedStyle(root);
        pointColor = palette.getPropertyValue('--point').trim();
        highlightColor = palette.getPropertyValue('--point-light').trim();
        draw();
    }

    function resize() {
        const bounds = canvas.getBoundingClientRect();
        const ratio = Math.min(devicePixelRatio || 1, 2);
        width = bounds.width;
        height = bounds.height;
        canvas.width = Math.round(width * ratio);
        canvas.height = Math.round(height * ratio);
        ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
        draw();
    }

    const surface = canvas.parentElement;
    surface.addEventListener('pointermove', event => {
        if (event.pointerType === 'touch') return;
        const bounds = surface.getBoundingClientRect();
        targetX = ((event.clientX - bounds.left) / width - .5) * .4;
        targetY = ((event.clientY - bounds.top) / height - .5) * -.3;
    }, { passive: true });
    surface.addEventListener('pointerleave', () => { targetX = targetY = 0; });

    button.addEventListener('click', () => {
        paused = !paused;
        syncMotion();
    });
    motionPreference.addEventListener('change', () => {
        paused = motionPreference.matches;
        syncMotion();
    });
    document.addEventListener('visibilitychange', syncMotion);
    new MutationObserver(updatePalette).observe(root, { attributes: true, attributeFilter: ['data-theme'] });
    new ResizeObserver(resize).observe(surface);
    updatePalette();
    resize();
    syncMotion();
    button.hidden = false;
})();
