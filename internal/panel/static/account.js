
(function(){
 const access=document.getElementById('password-access-enabled');
 const accessPassword=document.getElementById('password-access-confirm');
 const accessSave=document.getElementById('password-access-save');
 const accessStatus=document.getElementById('password-access-status');
 function setStatus(t,e){var el=document.getElementById('status');el.textContent=t||'';el.style.color=e?'var(--accent-red)':'var(--text-secondary)';}
 fetch('/account/data',{credentials:'same-origin',headers:{Accept:'application/json'}}).then(function(r){if(!r.ok) throw new Error('Не удалось загрузить аккаунт'); return r.json();}).then(function(d){document.getElementById('username').value=d.username||'';document.getElementById('account-name').textContent=d.username||'Аккаунт'; ['username','password','save-btn'].forEach(id=>document.getElementById(id).disabled=false);access.checked=d.publicPasswordLogin===true;access.disabled=accessPassword.disabled=accessSave.disabled=false;setStatus('');}).catch(e=>setStatus(window.RouterUI.errorMessage(e),true));
 document.getElementById('password-access-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const enabled=access.checked;
  if(!await window.RouterUI.confirm(enabled?'Разрешить вход по паролю?':'Оставить только ключи доступа?',enabled?'Пароль станет доступен для входа через публичный HTTPS-адрес панели.':'Остальные сеансы панели будут завершены. Локальный вход по паролю сохранится.','Сохранить'))return;
  accessSave.disabled=access.disabled=true;
  accessStatus.textContent='';
  try{
   const response=await fetch('/account/password-access',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({enabled:String(enabled),password:accessPassword.value})});
   if(!response.ok)throw new Error((await response.text()).trim());
   access.checked=(await response.json()).publicPasswordLogin;
   accessStatus.textContent='Настройка сохранена.';
  }catch(e){accessStatus.textContent=window.RouterUI.errorMessage(e);}
  finally{accessPassword.value='';accessSave.disabled=access.disabled=false;}
 });
 document.getElementById('account-form').addEventListener('submit', function(event){
  event.preventDefault();
  document.getElementById('save-btn').disabled=true;
  document.getElementById('save-btn').textContent='Сохранение…';
  var b=new URLSearchParams(); b.set('username',document.getElementById('username').value.trim()); b.set('password',document.getElementById('password').value);
  fetch('/account/config',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:b.toString()})
   .then(function(r){if(!r.ok) throw new Error('Не удалось сохранить аккаунт. Проверьте логин и пароль.'); return r.json();})
   .then(function(){document.getElementById('password').value=''; document.getElementById('account-name').textContent=document.getElementById('username').value; setStatus('Изменения сохранены',false); document.dispatchEvent(new Event('router-account-updated'));})
   .catch(function(e){setStatus(window.RouterUI.errorMessage(e),true)})
   .finally(function(){document.getElementById('save-btn').disabled=false;document.getElementById('save-btn').textContent='Сохранить изменения';});
 });
 document.getElementById('logout-btn').addEventListener('click', function(){
   this.disabled=true;
   fetch('/logout',{method:'POST',credentials:'same-origin'}).then(function(r){if(!r.ok) throw new Error('Не удалось выйти. Повторите попытку.');location.href='/login';}).catch(function(e){setStatus(window.RouterUI.errorMessage(e),true);document.getElementById('logout-btn').disabled=false;});
 });
})();
