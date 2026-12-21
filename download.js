(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const code = $('code'), feedback = $('feedback'), button = $('download');
  const visible = $('reveal'), help = $('help');
  const startMessage = feedback.textContent;
  let busy = false;

  const modes = document.querySelectorAll('.themes button');
  const systemDark = matchMedia('(prefers-color-scheme: dark)');
  let followSystem = true;
  function setMode(mode) {
    const choice = mode === 'dark' || mode === 'light' ? mode : 'auto';
    followSystem = choice === 'auto';
    document.documentElement.dataset.theme = followSystem ? (systemDark.matches ? 'dark' : 'light') : choice;
    modes.forEach(item => item.setAttribute('aria-pressed', String(item.dataset.mode === choice)));
  }
  systemDark.addEventListener('change', () => { if (followSystem) setMode('auto'); });
  try { setMode(localStorage.getItem('download.appearance')); } catch { setMode('auto'); }
  modes.forEach(item => item.addEventListener('click', () => {
    setMode(item.dataset.mode);
    try { localStorage.setItem('download.appearance',item.dataset.mode); } catch {}
  }));

  $('guide').onclick = () => help.showModal();
  $('close').onclick = () => help.close();
  help.addEventListener('click', e => {
    const b = help.getBoundingClientRect();
    if (e.target === help && (e.clientX < b.left || e.clientX > b.right ||
        e.clientY < b.top || e.clientY > b.bottom)) help.close();
  });
  function reveal(value) {
    code.type = value ? 'text' : 'password';
    visible.setAttribute('aria-pressed', String(value));
    visible.setAttribute('aria-label', value ? '隐藏口令' : '显示口令');
  }
  visible.onclick = () => { reveal(code.type === 'password'); code.focus(); };
  function message(text, state = '') {
    feedback.textContent = text;
    feedback.className = state;
  }
  function invalid() {
    code.setAttribute('aria-invalid','true');
    message('口令不正确，请检查大小写和短横线。','error');
    code.focus();
    code.select();
  }
  code.oninput = () => { code.removeAttribute('aria-invalid'); message(startMessage); };
  const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
  async function read(path, limit) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 90000);
    try {
      const res = await fetch(path, {cache:'no-store', credentials:'omit', redirect:'error', signal:controller.signal});
      if (!res.ok || Number(res.headers.get('Content-Length')) > limit) throw Error();
      const bytes = await res.arrayBuffer();
      if (!bytes.byteLength || bytes.byteLength > limit) throw Error();
      return new Uint8Array(bytes);
    } finally { clearTimeout(timer); }
  }
  const open = (box, key, digest) => crypto.subtle.decrypt({
    name:'AES-GCM',iv:box.subarray(0,12),additionalData:digest,tagLength:128
  },key,box.subarray(12));
  async function unwrap(text, salt, box, digest) {
    const pass = await crypto.subtle.importKey('raw',new TextEncoder().encode(text),'PBKDF2',false,['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2',salt,hash:'SHA-256',iterations:600000},
      pass,{name:'AES-GCM',length:256},false,['decrypt']);
    let raw;
    try { raw = await open(box,key,digest); } catch { return null; }
    try { return await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']); }
    finally { new Uint8Array(raw).fill(0); }
  }
  function save(zip) {
    const link = document.createElement('a');
    const blob = URL.createObjectURL(new Blob([zip],{type:'application/zip'}));
    link.href = blob;
    link.download = '小红书发布助手-Mac.zip';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(blob),60000);
  }
  button.disabled = false;
  $('access').onsubmit = async event => {
    event.preventDefault();
    if (busy) return;
    const value = code.value.trim();
    if (!value) { code.setAttribute('aria-invalid','true'); message('请输入分享者提供的下载口令。','error'); code.focus(); return; }
    // Keep the separator for the two-group format. Legacy codes used case folding.
    const legacy = value.replace(/[\s-]/g,'').toUpperCase();
    const text = /^[A-Z0-9]{5}-[A-Z0-9]{5}$/.test(value) ? value :
      (/^[A-Z2-9]{20}$/.test(legacy) ? legacy : '');
    if (!text) { invalid(); return; }
    if (!window.isSecureContext || !window.crypto?.subtle) {
      message('请在 Mac 上用 Safari 或 Chrome 打开 HTTPS 下载页。','error');
      return;
    }
    reveal(false);
    busy = button.disabled = visible.disabled = code.readOnly = true;
    button.setAttribute('aria-busy','true');
    $('label').textContent='正在验证口令…';
    message('正在本机验证口令。');
    try {
      const data = await read('secure/NotePublisher-update.json',65536);
      const release = JSON.parse(new TextDecoder().decode(data));
      const salt = decode(release.access.salt), wrapped = decode(release.access.password), digest = decode(release.sha256);
      if (!Number.isSafeInteger(release.build) || release.build < 28 || salt.length !== 16 ||
          wrapped.length !== 60 || digest.length !== 32 || !/^\d+\.\d+\.\d+$/.test(release.version)) throw Error();
      const key = await unwrap(text,salt,wrapped,digest);
      if (!key) { invalid(); return; }
      $('label').textContent = '正在获取安装包…';
      message('口令正确，正在准备 v' + release.version + '。');
      const sealed = await read('secure/package-' + release.build + '.bin',128*1024*1024);
      $('label').textContent = '正在校验文件…';
      const zip = await open(sealed,key,digest);
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',zip));
      if (!hash.every((b,i) => b === digest[i])) throw Error();
      save(zip);
      code.value = '';
      message('已开始下载。解压后将助手拖入「应用程序」。','done');
    } catch {
      message('未能获取完整安装包，请检查网络后重试。','error');
    } finally {
      busy = button.disabled = visible.disabled = code.readOnly = false;
      button.removeAttribute('aria-busy');
      $('label').textContent='下载 Mac 版';
    }
  };
  window.addEventListener('pagehide', () => { code.value=''; reveal(false); });
})();
