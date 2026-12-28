(() => {
    const rows=[...document.querySelectorAll('.rule-item')];
    const tabs=[...document.querySelectorAll('[data-filter]')];
    const search=document.getElementById('rule-search');
    let filter='all'; let polling=false; let changes=0;
    document.addEventListener('submit',()=>changes++,true);
    function update() {
        const query=search.value.trim().toLocaleLowerCase(); let visible=0;
        rows.forEach(row=>{
            row.hidden=!(filter==='all'||row.dataset.state===filter)||!row.querySelector('.rule-info').textContent.toLocaleLowerCase().includes(query);
            if(!row.hidden)visible++;
        });
        document.getElementById('rule-search-empty').hidden=visible>0||!rows.length;
        for(const state of ['all','online','paused','pending']){
            const count=state==='all'?rows.length:rows.filter(r=>r.dataset.state===state).length;
            const el=document.getElementById('count-'+state);
            if(el.textContent!==String(count)) {el.textContent=count;if(!matchMedia('(prefers-reduced-motion:reduce)').matches)el.animate([{opacity:.3,transform:'translateY(4px)'},{opacity:1,transform:'translateY(0)'}],{duration:240});}
        }
    }
    tabs.forEach(tab=>{
        tab.addEventListener('click',()=>{
            filter=tab.dataset.filter;
            tabs.forEach(t=>{t.setAttribute('aria-selected',String(t===tab));t.tabIndex=t===tab?0:-1;});
            document.getElementById('routes-panel').setAttribute('aria-labelledby',tab.id);
            update(); window.dispatchEvent(new Event('router-tabs-change'));
        });
        tab.addEventListener('keydown',event=>{
            if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
            event.preventDefault(); const i=tabs.indexOf(tab);
            tabs[event.key==='Home'?0:event.key==='End'?tabs.length-1:(i+(event.key==='ArrowLeft'?-1:1)+tabs.length)%tabs.length].focus();
        });
    });
    search.addEventListener('input',update);
    window.addEventListener('router-routes-change',update);update();
    // Only the project ID is submitted. Paths come from the server-rendered
    // registry and are shown as plain text, including on narrow screens.
    const dialog=document.getElementById('route-project-dialog');
    const binding=dialog.querySelector('form');
    const project=binding.elements.goProject;
    const projectOptions=new Map([...project.options].filter(o=>o.dataset.name).map(o=>[o.value,o.dataset]));
    const error=dialog.querySelector('[data-form-error]');
    const save=binding.querySelector('[type=submit]');
    let editing;
    function projectTitle(button) {
        const {project:id,auto}=button.dataset;
        const name=projectOptions.get(id || auto)?.name;
        const text=id==='-' ? 'Go · Отключено' : id ? 'Go · '+(name || 'Проект недоступен') : 'Go · Авто'+(name ? ' · '+name : '');
        button.lastElementChild.textContent=text;
        button.setAttribute('aria-label','Изменить проект для '+button.closest('.rule-item').dataset.host+'. '+text);
    }
    function describe(select) {
        const note=select.closest('label').querySelector('[data-project-note]');
        const editingRoute=select===project;
        const id=select.value;
        const data=projectOptions.get(id || (editingRoute && editing?.dataset.auto));
        if (select.selectedIndex<0) note.textContent='Сохранённый проект недоступен. Выберите другой вариант.';
        else if (id==='-') note.textContent='Результаты проверки Go не будут связаны с этим маршрутом.';
        else if (data) note.textContent=[!id && data.name, data.source && 'Исходники · '+data.source, data.binary && 'Бинарник · '+data.binary].filter(Boolean).join('\n');
        else if (!projectOptions.size) note.textContent='Нет доступных проектов на сервере.';
        else note.textContent=editingRoute ? 'Для этого адреса проект автоматически не найден.' : 'После добавления Router сопоставит локальный адрес с зарегистрированными проектами.';
        if (editingRoute) save.disabled=select.selectedIndex<0;
    }
    document.querySelectorAll('select[name="goProject"]').forEach(select=>{
        select.addEventListener('change',()=>describe(select));
        if(select!==project)describe(select);
    });
    for (const button of document.querySelectorAll('.route-project')) {
        projectTitle(button);
        button.addEventListener('click',()=>{
            editing=button;
            const host=button.closest('.rule-item').dataset.host;
            binding.elements.host.value=host;
            document.getElementById('project-service').textContent=host;
            project.value=button.dataset.project;
            describe(project);
            error.hidden=true;
            dialog.showModal();
            project.focus();
        });
    }
    dialog.addEventListener('cancel',e=>{if(binding.hasAttribute('aria-busy'))e.preventDefault();});
    binding.addEventListener('submit',async e=>{
        e.preventDefault();
        if (!editing || binding.hasAttribute('aria-busy') || project.selectedIndex<0) return;
        const body=new URLSearchParams(new FormData(binding));
        const controls=dialog.querySelectorAll('button,select');
        binding.setAttribute('aria-busy','true');
        controls.forEach(el=>el.disabled=true);
        error.hidden=true;
        try {
            const response=await fetch(binding.action,{method:'POST',body,credentials:'same-origin',redirect:'error',
                headers:{Accept:'application/json','X-Router-Request':'1'},signal:AbortSignal.timeout(10000)});
            if (response.status===401) throw new Error('Войдите в панель снова.');
            if (!response.ok) throw new Error((await response.text()).trim() || 'Не удалось сохранить привязку.');
            const data=await response.json();
            editing.dataset.project=data.goProject;
            projectTitle(editing);
            dialog.close();
            update();
            window.RouterUI.announce('Привязка проекта сохранена');
        } catch (err) {
            error.textContent=window.RouterUI.errorMessage(err);
            error.hidden=false;
        } finally {
            controls.forEach(el=>el.disabled=false);
            binding.removeAttribute('aria-busy');
        }
    });
    async function poll() {
        if(polling||document.hidden||document.querySelector('form[aria-busy="true"],dialog[open]'))return;
        polling=true; const revision=changes;
        try {
            const response=await fetch('/routes/status',{headers:{Accept:'application/json'},cache:'no-store'});
            if(!response.ok)throw new Error('Не удалось обновить состояние сервисов');
            const data=await response.json();
            if(revision!==changes||document.querySelector('form[aria-busy="true"],dialog[open]'))return;
            const global=document.querySelector('.maintenance-form input');global.checked=global.defaultChecked=data.maintenance;
            rows.forEach(row=>{
                const status=data.rules.find(r=>r.host===row.dataset.host);if(!status)return;
                row.dataset.down=String(status.down);row.dataset.checked=status.checkedAt;
                const toggle=row.querySelector('input[name="maintenance"]');toggle.checked=toggle.defaultChecked=status.maintenance;
                row.querySelector('.route-state').title=status.error||'';
            });
            window.RouterUI.refreshMaintenance();
            document.querySelector('.service-status').classList.remove('status-stale');
        } catch(_) {document.querySelector('.service-status').classList.add('status-stale');}
        finally {polling=false;}
    }
    setInterval(poll,10000);document.addEventListener('visibilitychange',poll);poll();
})();
