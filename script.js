/*
  Secure client initialization
  - Fetches safe client config from server (/config)
  - Dynamically loads reCAPTCHA script with site key
  - Initializes Firebase client and then wires up app logic
*/

let RECAPTCHA_SITE_KEY = null;
let SHORT_LINK = null;
let SHOPEE_LINK = null;
let ALLOWED_REDIRECT_HOSTS = [];
let RECAPTCHA_WIDGET_ID = null;
let captchaResolve = null;
let captchaReject = null;

async function loadConfig(){
  if (window && window.APP_CONFIG) return window.APP_CONFIG;
  const res = await fetch('/config');
  if(!res.ok) throw new Error('Failed to load config');
  return res.json();
}

function normalizeHosts(list){
  return (list || []).map(h => String(h).trim().toLowerCase()).filter(Boolean);
}

function getAllowedRedirectHosts(){
  const normalized = normalizeHosts(ALLOWED_REDIRECT_HOSTS);
  if (normalized.length) return normalized;
  try{
    if (SHORT_LINK) return [new URL(SHORT_LINK).hostname.toLowerCase()];
  }catch(e){ return []; }
  return [];
}

function sanitizeExternalUrl(url, fallback){
  if (!url) return fallback;
  try{
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return fallback;
    const allowedHosts = getAllowedRedirectHosts();
    if (allowedHosts.length && !allowedHosts.includes(u.hostname.toLowerCase())) return fallback;
    return u.href;
  }catch(e){
    return fallback;
  }
}

function openExternal(url, fallback){
  const safeUrl = sanitizeExternalUrl(url, fallback);
  if (!safeUrl) { showToast('Link chưa được cấu hình', 'error'); return; }
  const win = window.open(safeUrl, '_blank', 'noopener,noreferrer');
  if (win) win.opener = null;
}

function injectRecaptcha(host){
  return new Promise((resolve, reject) => {
    if (window.grecaptcha) return resolve();
    const s = document.createElement('script');
    const lang = (document.documentElement.lang || 'vi').toLowerCase();
    s.src = 'https://' + host + '/recaptcha/api.js?hl=' + encodeURIComponent(lang);
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('Failed to load reCAPTCHA from ' + host));
    document.head.appendChild(s);
  });
}

async function loadRecaptcha(siteKey){
  if (!siteKey) return;
  if (window.grecaptcha) return;
  try{
    await injectRecaptcha('www.google.com');
  }catch(err){
    await injectRecaptcha('www.recaptcha.net');
  }
}

function showToast(message, type='info', timeout=3500){
  const toastWrap = document.getElementById('toast-wrap');
  if (!toastWrap) { alert(message); return; }
  const el = document.createElement('div'); el.className = 'toast '+type;
  el.innerHTML = `<div class="msg">${message}</div>`;
  toastWrap.appendChild(el);
  setTimeout(()=>{ el.style.opacity= '0'; setTimeout(()=>el.remove(),300); }, timeout);
}

async function apiPost(path, body){
  const auth = firebase.auth();
  const user = auth.currentUser;
  if(!user) throw new Error('Chưa đăng nhập');
  const idToken = await user.getIdToken();
  const res = await fetch(path, {
    method: 'POST',
    headers: {'Content-Type':'application/json', Authorization: 'Bearer ' + idToken},
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if(!res.ok) throw new Error(data.message || 'API error');
  return data;
}

function initAuthForms(){
  const auth = firebase.auth();

  const loginBtn = document.getElementById('btn-login');
  if (loginBtn) {
    const emailEl = document.getElementById('email');
    const passEl = document.getElementById('password');
    const params = new URLSearchParams(location.search);
    const redirect = params.get('redirect') || 'index.html';
    loginBtn.addEventListener('click', async () => {
      try{
        await auth.signInWithEmailAndPassword(emailEl.value, passEl.value);
        window.location.href = redirect || 'index.html';
      }catch(err){ showToast(err.message || 'Đăng nhập thất bại', 'error'); }
    });
  }

  const registerBtn = document.getElementById('btn-register');
  if (registerBtn) {
    const emailEl = document.getElementById('email');
    const passEl = document.getElementById('password');
    const params = new URLSearchParams(location.search);
    const redirect = params.get('redirect') || 'index.html';
    registerBtn.addEventListener('click', async () => {
      try{
        await auth.createUserWithEmailAndPassword(emailEl.value, passEl.value);
        showToast('Đăng ký thành công. Vui lòng đăng nhập.', 'success');
        window.location.href = 'login.html?redirect=' + encodeURIComponent(redirect || 'index.html');
      }catch(err){ showToast(err.message || 'Đăng ký thất bại', 'error'); }
    });
  }
}

async function initApp(){
  // Fetch DOM elements
  const authSection = document.getElementById('auth-section');
  const appSection = document.getElementById('app');
  const btnLogout = document.getElementById('btn-logout');
  const displayEmail = document.getElementById('display-email');
  const displayPoints = document.getElementById('display-points');
  const pointsBadge = document.getElementById('points');
  const historyList = document.getElementById('history-list');
  const btnAd = document.getElementById('task-ad');
  const btnShort = document.getElementById('task-short');
  const btnShopee = document.getElementById('task-shopee');
  const btnWithdraw = document.getElementById('btn-withdraw');
  const btnDark = document.getElementById('btn-dark');
  const modalCaptcha = document.getElementById('modal-captcha');
  const modalCancel = document.getElementById('modal-cancel');
  const adProgressEl = document.getElementById('ad-progress');

  const auth = firebase.auth();

  async function refreshProfile(){
    try{
      const user = auth.currentUser; if(!user) return;
      const idToken = await user.getIdToken();
      const res = await fetch('/api/profile', {headers:{Authorization:'Bearer '+idToken}});
      const data = await res.json();
      if(!res.ok) throw new Error(data.message||'Lỗi tải profile');
      if (displayEmail) displayEmail.textContent = user.email;
      if (displayPoints) displayPoints.textContent = data.points || 0;
      if (pointsBadge) pointsBadge.textContent = (data.points || 0) + ' điểm';
      if (historyList) {
        historyList.innerHTML = '';
        (data.history || []).forEach(h => {
          const li = document.createElement('li');
          li.textContent = `[${new Date(h.timestamp).toLocaleString()}] ${h.type} • ${h.points} điểm • ${h.note||''}`;
          historyList.appendChild(li);
        });
      }
    }catch(err){ console.error(err); }
  }

  function showCaptchaModal(){
    return new Promise((resolve, reject)=>{
      if (!modalCaptcha) { reject(new Error('Captcha modal missing')); return; }
      if (!RECAPTCHA_SITE_KEY) { reject(new Error('Chưa cấu hình reCAPTCHA')); return; }
      if (!window.grecaptcha) { reject(new Error('reCAPTCHA chưa sẵn sàng')); return; }
      const container = document.getElementById('recaptcha-container');
      if (!container) { reject(new Error('Captcha container missing')); return; }
      captchaResolve = resolve;
      captchaReject = reject;
      modalCaptcha.classList.remove('hidden');
      const onCancel = ()=>{
        modalCaptcha.classList.add('hidden');
        modalCancel.removeEventListener('click', onCancel);
        if (RECAPTCHA_WIDGET_ID !== null) grecaptcha.reset(RECAPTCHA_WIDGET_ID);
        if (captchaReject) {
          const rej = captchaReject;
          captchaResolve = null;
          captchaReject = null;
          rej(new Error('Cancelled'));
        }
      };
      modalCancel.addEventListener('click', onCancel);
      try{
        if (RECAPTCHA_WIDGET_ID === null) {
          RECAPTCHA_WIDGET_ID = grecaptcha.render(container, {
            sitekey: RECAPTCHA_SITE_KEY,
            theme: document.body.classList.contains('dark') ? 'dark' : 'light',
            callback: (token) => {
              if (captchaResolve) {
                const res = captchaResolve;
                captchaResolve = null;
                captchaReject = null;
                modalCaptcha.classList.add('hidden');
                modalCancel.removeEventListener('click', onCancel);
                res(token);
              }
            },
            'expired-callback': () => {
              showToast('Captcha hết hạn, vui lòng thử lại.', 'error');
              if (RECAPTCHA_WIDGET_ID !== null) grecaptcha.reset(RECAPTCHA_WIDGET_ID);
            }
          });
        } else {
          grecaptcha.reset(RECAPTCHA_WIDGET_ID);
        }
      }catch(err){
        modalCaptcha.classList.add('hidden');
        modalCancel.removeEventListener('click', onCancel);
        reject(err);
      }
    });
  }

  function updateDarkLabel(){
    if (!btnDark) return;
    btnDark.textContent = document.body.classList.contains('dark') ? 'Chế độ sáng' : 'Chế độ tối';
  }

  if (btnLogout) btnLogout.addEventListener('click', async ()=>{ await auth.signOut(); });

  if (btnDark) {
    const saved = localStorage.getItem('dark-mode');
    if (saved === '1') document.body.classList.add('dark');
    updateDarkLabel();
    btnDark.addEventListener('click', ()=>{
      document.body.classList.toggle('dark');
      localStorage.setItem('dark-mode', document.body.classList.contains('dark') ? '1' : '0');
      updateDarkLabel();
    });
  }

  auth.onAuthStateChanged(user => {
    if (user) {
      if (authSection) authSection.classList.add('hidden');
      if (appSection) { appSection.classList.remove('hidden'); refreshProfile(); }
    } else {
      const path = location.pathname.split('/').pop();
      if (!path || (path !== 'login.html' && path !== 'register.html' && path !== 'verify.html')) {
        const target = path || 'index.html';
        window.location.href = 'login.html?redirect=' + encodeURIComponent(target);
      }
    }
  });

  // Task: View Ad
  if (btnAd) {
    btnAd.addEventListener('click', async ()=>{
      try{
        btnAd.disabled = true;
        const duration = 10; let elapsed = 0;
        btnAd.textContent = 'Đang đếm ngược ' + duration + 's...';
        if (adProgressEl) adProgressEl.style.width = '0%';
        const step = 100;
        while (elapsed < duration*1000){ await new Promise(r=>setTimeout(r, step)); elapsed += step;
          const pct = Math.min(100, Math.round((elapsed/(duration*1000))*100));
          if (adProgressEl) adProgressEl.style.width = pct + '%';
          btnAd.textContent = 'Đang đếm ngược ' + Math.ceil((duration*1000 - elapsed)/1000) + 's';
        }
        btnAd.textContent = 'Thực hiện captcha...';
        try{
          const captchaToken = await showCaptchaModal();
          showToast('Đang gửi kết quả...', 'info', 2000);
          const data = await apiPost('/api/complete-task', {taskType:'ad', captchaToken});
          showToast('Hoàn thành: +' + data.gained + ' điểm', 'success');
          refreshProfile();
        }catch(err){ showToast(err.message || 'Lỗi captcha', 'error'); }
        btnAd.disabled = false; btnAd.textContent = 'Bắt đầu'; if (adProgressEl) adProgressEl.style.width = '0%';
      }catch(err){ showToast(err.message||'Lỗi', 'error'); btnAd.disabled=false; btnAd.textContent='Bắt đầu'; }
    });
  }

  // Short link
  if (btnShort) btnShort.addEventListener('click', ()=>{
    const target = sanitizeExternalUrl(SHORT_LINK, null);
    if (!target) return showToast('Link rút gọn chưa được cấu hình', 'error');
    const encoded = encodeURIComponent(target);
    window.open('verify.html?link='+encoded, '_blank', 'noopener');
  });

  // Shopee
  if (btnShopee) btnShopee.addEventListener('click', async ()=>{
    try{
      openExternal(SHOPEE_LINK, null);
      const token = await showCaptchaModal();
      const data = await apiPost('/api/complete-task', {taskType:'shopee', captchaToken: token});
      showToast('Hoàn thành: +' + data.gained + ' điểm', 'success');
      refreshProfile();
    }catch(err){ showToast(err.message || 'Lỗi', 'error'); }
  });

  // Withdraw
  if (btnWithdraw) btnWithdraw.addEventListener('click', async ()=>{
    try{
      const toWithdraw = Number.parseInt(prompt('Nhập số điểm muốn đổi ra VNĐ (ví dụ 100)'), 10);
      if(!Number.isInteger(toWithdraw) || toWithdraw<=0) return;
      const data = await apiPost('/api/withdraw', {points: toWithdraw});
      showToast('Yêu cầu rút thành công. Số tiền: ' + data.vnd + ' VND', 'success');
      refreshProfile();
    }catch(err){ showToast(err.message || 'Lỗi', 'error'); }
  });

  // Verify page flow (verify.html)
  const btnComplete = document.getElementById('btn-complete');
  if (btnComplete) {
    const urlParams = new URLSearchParams(location.search);
    const rawLink = urlParams.get('link');
    const fallback = sanitizeExternalUrl(SHORT_LINK, null);
    const target = sanitizeExternalUrl(rawLink, fallback);
    const secEl = document.getElementById('seconds');
    const status = document.getElementById('status');
    let sec = 3;
    if (secEl) secEl.textContent = sec;
    const countdown = setInterval(() => {
      sec -= 1;
      if (secEl) secEl.textContent = sec;
      if (sec <= 0) {
        clearInterval(countdown);
        openExternal(target, null);
        btnComplete.disabled = false;
      }
    }, 1000);

    btnComplete.addEventListener('click', async () => {
      status && (status.textContent = 'Đang thực hiện captcha...');
      try{
        const token = await showCaptchaModal();
        const user = firebase.auth().currentUser;
        if (!user) throw new Error('Chưa đăng nhập');
        const idToken = await user.getIdToken();
        const res = await fetch('/api/complete-task', {
          method: 'POST',
          headers: {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + idToken},
          body: JSON.stringify({taskType: 'short', captchaToken: token})
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || 'Lỗi');
        status && (status.textContent = 'Hoàn thành! Điểm hiện tại: ' + data.points);
      }catch(err){ status && (status.textContent = 'Lỗi: ' + (err.message || err)); }
    });
  }
}

// Entry: load config, recaptcha, init firebase and app
(async function(){
  try{
    const cfg = await loadConfig();
    RECAPTCHA_SITE_KEY = cfg.recaptchaSiteKey;
    SHORT_LINK = cfg.shortLink || null;
    SHOPEE_LINK = cfg.shopeeLink || null;
    ALLOWED_REDIRECT_HOSTS = normalizeHosts(cfg.allowedRedirectHosts || []);
    await loadRecaptcha(RECAPTCHA_SITE_KEY);
    if (cfg.firebase && cfg.firebase.apiKey) {
      const firebaseConfig = cfg.firebase;
      if (!firebase.apps || !firebase.apps.length) firebase.initializeApp(firebaseConfig);
    }
    initAuthForms();
    await initApp();
  }catch(err){ console.error('Init error', err); }
})();
