/* Prem Misthan Bhandar — order push sender (Cloudflare Worker, free plan).
 *
 * Kaam: har 1 minute (Cron Trigger) Firebase Realtime Database check karta hai:
 *  1) Naya order aaye to pmb/adminTokens ke har admin phone ko push.
 *  2) Order ka status badle (confirmed / preparing / out / delivered /
 *     cancelled) to us customer ko push — token order ke saath
 *     (customerPushToken/customerPushKey) ya pmb/customerTokens se
 *     (phone number match karke, agar customer ne baad mein ON kiya ho).
 *  3) Admin ne promo bheja ho (pmb/promoQueue mein pending) to Notification
 *     ON wale SAB customers ko promo push. Promo khud se auto NAHI jata —
 *     sirf admin ke button dabane par queue mein aata hai.
 * App band ho tab bhi notification phone par aayega.
 *
 * SECRET (Cloudflare Worker Settings > Variables and Secrets mein daalna hai):
 *   FIREBASE_SERVICE_ACCOUNT_JSON  = Firebase service account JSON poora
 *   CRON_SECRET                    = apna banaya hua lamba random password
 *                                    (sirf manual test URL ke liye)
 *   CASHFREE_APP_ID                = Cashfree PG App ID (₹50 advance)
 *   CASHFREE_SECRET_KEY            = Cashfree PG Secret Key
 * Cashfree secret kabhi website/GitHub/chat mein mat daalna — sirf Worker secret.
 * Service account JSON kabhi website/admin.html/GitHub par mat daalna.
 */

const DEFAULTS = {
  FIREBASE_PROJECT_ID: 'abod-prem-misthan',
  FIREBASE_DATABASE_URL: 'https://abod-prem-misthan-default-rtdb.asia-southeast1.firebasedatabase.app',
  ADMIN_URL: 'https://misthanprem.github.io/admin/',
  ADMIN_ICON: 'https://misthanprem.github.io/admin/admin-icon-512.png',
  CUSTOMER_ICON: 'https://misthanprem.github.io/order/play-store-icon-512.png',
  CUSTOMER_URL: 'https://misthanprem.github.io/order/#orders',
  PROMO_URL: 'https://misthanprem.github.io/order/#home'
};

function cfg(env, key) { return env[key] || DEFAULTS[key]; }
// Sirf https image link hi notification mein jayega (galat/khaali = bina photo).
function safeImageUrl(u) {
  const s = String(u || '').trim();
  return /^https:\/\/\S{1,1000}$/.test(s) ? s : '';
}
function b64url(bytes) {
  let s = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlText(text) { return b64url(new TextEncoder().encode(text)); }
function pemToDer(pem) {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '').replace(/\s+/g, '');
  const raw = atob(body);
  const der = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) der[i] = raw.charCodeAt(i);
  return der.buffer;
}

let cachedToken = null; // {value, exp} — isolate garam rahe to reuse
async function googleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp > now + 60) return cachedToken.value;
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON secret missing');
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const header = b64urlText(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64urlText(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  }));
  const key = await crypto.subtle.importKey(
    'pkcs8', pemToDer(sa.private_key),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key,
    new TextEncoder().encode(header + '.' + claim));
  const jwt = header + '.' + claim + '.' + b64url(sig);
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') +
          '&assertion=' + encodeURIComponent(jwt)
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) throw new Error('Google token nahi mila: ' + r.status);
  cachedToken = { value: d.access_token, exp: now + (d.expires_in || 3600) };
  return cachedToken.value;
}

async function db(env, accessToken, method, path, body) {
  const r = await fetch(cfg(env, 'FIREBASE_DATABASE_URL') + path, {
    method,
    headers: {
      Authorization: 'Bearer ' + accessToken,
      'Content-Type': 'application/json'
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!r.ok) throw new Error('Database ' + method + ' ' + path + ' fail: ' + r.status);
  return data;
}

async function sendPush(env, accessToken, token, msg) {
  const audience = msg.audience || 'admin';
  const icon = msg.icon || cfg(env, audience === 'customer' ? 'CUSTOMER_ICON' : 'ADMIN_ICON');
  const tag = msg.tag || 'pmb-order';
  const message = {
    token,
    // data foreground (app khula ho) handler ke liye rakha hai.
    data: {
      title: msg.title,
      body: msg.body,
      url: msg.url,
      orderKey: String(msg.orderKey || ''),
      tag,
      audience,
      requireInteraction: msg.requireInteraction ? 'true' : 'false',
      image: safeImageUrl(msg.image)
    },
    webpush: {
      headers: { Urgency: 'high', TTL: '3600' },
      // iOS Safari/Home-Screen web push ke liye notification payload zaroori hai:
      // sirf data-only message band app par iPhone par nahi dikhta. Is payload
      // ko browser/Firebase SDK khud dikhata hai; SW isiliye duplicate nahi dikhata.
      notification: {
        title: msg.title,
        body: msg.body,
        icon,
        badge: icon,
        tag,
        renotify: true,
        requireInteraction: !!msg.requireInteraction,
        vibrate: audience === 'customer' ? [200, 100, 200] : [400, 150, 400, 150, 600],
        // Badi photo (Android Chrome par dikhti hai; iPhone par na dikhe to
        // title/body/icon waise hi aata hai, notification rukta nahi).
        ...(safeImageUrl(msg.image) ? { image: safeImageUrl(msg.image) } : {}),
        data: { url: msg.url, orderKey: String(msg.orderKey || '') }
      },
      fcm_options: { link: msg.url }
    }
  };
  const r = await fetch(
    'https://fcm.googleapis.com/v1/projects/' + cfg(env, 'FIREBASE_PROJECT_ID') + '/messages:send',
    {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + accessToken,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ message })
    });
  const d = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, error: d && d.error ? d.error.status || d.error.message : '' };
}

const CUSTOMER_STATUS_MSG = {
  confirmed: { title: '✅ Order confirm ho gaya!', line: 'Aapka order confirm ho gaya hai, jaldi taiyaar kar rahe hain 🙏' },
  preparing: { title: '👨‍🍳 Aapka order ban raha hai', line: 'Aapka order ab taiyaar ho raha hai' },
  out:       { title: '🛵 Order delivery par nikal gaya', line: 'Aapka order delivery ke liye nikal chuka hai, taiyaar rahein!' },
  delivered: { title: '✔ Order deliver ho gaya', line: 'Dhanyawaad! Aapka order deliver ho gaya hai 🙏' },
  cancelled: { title: '✖ Order cancel ho gaya', line: 'Aapka order cancel kar diya gaya hai. Sawaal ho to dukaan par call/WhatsApp karein' }
};

function resolveCustomerToken(order, customerTokensObj) {
  const recs = Object.entries(customerTokensObj || {})
    .filter(([, v]) => v && v.token && v.enabled !== false);
  // 1) Order ke saath link hua token key — sabse taza token wahi milega.
  if (order.customerPushKey) {
    const hit = recs.find(([k]) => k === order.customerPushKey);
    if (hit) return { key: hit[0], token: hit[1].token };
  }
  // 2) Order mein save token.
  if (order.customerPushToken) return { key: order.customerPushKey || null, token: order.customerPushToken };
  // 3) Customer ne order ke baad Notification ON kiya ho to phone match.
  const phone = String(order.phone || '').replace(/\D/g, '').slice(-10);
  if (phone) {
    const byPhone = recs
      .filter(([, v]) => String(v.phone || '').replace(/\D/g, '').slice(-10) === phone)
      .sort((a, b) => (b[1].updatedAt || 0) - (a[1].updatedAt || 0));
    if (byPhone.length) return { key: byPhone[0][0], token: byPhone[0][1].token };
  }
  return null;
}

function orderAgeMs(order) {
  const c = order && order.createdAt;
  const ts = typeof c === 'number' ? c : Date.parse(c || '');
  return Number.isFinite(ts) ? Date.now() - ts : 0;
}


async function processPromos(env, accessToken, customerTokensObj) {
  let queue = null;
  try {
    queue = await db(env, accessToken, 'GET', '/pmb/promoQueue.json?orderBy=%22%24key%22&limitToLast=20');
  } catch (_) { return { promoSent: 0, promos: 0 }; }
  const entries = Object.entries(queue || {});
  const tokenEntries = Object.entries(customerTokensObj || {})
    .filter(([, v]) => v && v.token && v.enabled !== false);
  let promoSent = 0, promos = 0;
  for (const [key, promo] of entries) {
    if (!promo || !promo.title || !promo.body) continue;
    const age = Date.now() - (+promo.createdAt || 0);
    const stuckSending = promo.status === 'sending' && Date.now() - (+promo.claimedAt || 0) > 10 * 60 * 1000;
    if (promo.status !== 'pending' && !stuckSending) continue;
    if (age > 60 * 60 * 1000) { // 1 ghante se purana promo ab mat bhejo
      await db(env, accessToken, 'PATCH', '/pmb/promoQueue/' + encodeURIComponent(key) + '.json',
        { status: 'expired' }).catch(() => null);
      continue;
    }
    if (!tokenEntries.length) {
      if (age > 10 * 60 * 1000) {
        await db(env, accessToken, 'PATCH', '/pmb/promoQueue/' + encodeURIComponent(key) + '.json',
          { status: 'no_customers', sentAt: Date.now(), sentCount: 0 }).catch(() => null);
      }
      continue; // 10 minute tak intezaar — koi customer ON kare to mil jaye
    }
    // Claim karo taaki do run ek saath double na bhej dein.
    await db(env, accessToken, 'PATCH', '/pmb/promoQueue/' + encodeURIComponent(key) + '.json',
      { status: 'sending', claimedAt: Date.now() }).catch(() => null);
    let ok = 0, failed = 0;
    for (const [tokenKey, rec] of tokenEntries) {
      const res = await sendPush(env, accessToken, rec.token, {
        title: String(promo.title).slice(0, 80),
        body: String(promo.body).slice(0, 180),
        url: cfg(env, 'PROMO_URL'), orderKey: '',
        image: safeImageUrl(promo.image),
        tag: 'pmb-promo-' + key, audience: 'customer', requireInteraction: false
      });
      if (res.ok) { ok++; promoSent++; }
      else {
        failed++;
        if (res.status === 404 || res.error === 'UNREGISTERED' || res.error === 'INVALID_ARGUMENT') {
          await db(env, accessToken, 'DELETE', '/pmb/customerTokens/' + encodeURIComponent(tokenKey) + '.json')
            .catch(() => null);
        }
      }
    }
    promos++;
    await db(env, accessToken, 'PATCH', '/pmb/promoQueue/' + encodeURIComponent(key) + '.json',
      { status: 'sent', sentAt: Date.now(), sentCount: ok, failedCount: failed }).catch(() => null);
  }
  return { promoSent, promos };
}

async function checkOrders(env) {
  const accessToken = await googleAccessToken(env);
  const [orders, tokensObj, customerTokensObj, state] = await Promise.all([
    db(env, accessToken, 'GET', '/pmb/orders.json?orderBy=%22%24key%22&limitToLast=50'),
    db(env, accessToken, 'GET', '/pmb/adminTokens.json'),
    db(env, accessToken, 'GET', '/pmb/customerTokens.json'),
    db(env, accessToken, 'GET', '/pmb/pushState.json')
  ]);
  const orderEntries = Object.entries(orders || {});
  const tokenEntries = Object.entries(tokensObj || {})
    .filter(([, v]) => v && v.token && v.enabled !== false);
  const statusOf = (o) => String((o && o.status) || 'new').toLowerCase();

  // Pehli baar: purane orders par notification ki baarish na ho.
  if (!state || !state.initialized) {
    await db(env, accessToken, 'PUT', '/pmb/pushState.json', {
      initialized: true,
      notified: Object.fromEntries(orderEntries.map(([k]) => [k, true])),
      customerStatus: Object.fromEntries(orderEntries.map(([k, o]) => [k, statusOf(o)])),
      updatedAt: Date.now()
    });
    const pr = await processPromos(env, accessToken, customerTokensObj);
    return { firstRun: true, orders: orderEntries.length, tokens: tokenEntries.length, sent: 0, customerSent: 0, ...pr };
  }

  const notified = state.notified || {};
  // Purana state (customer notification se pehle ka): current status ko
  // "dekha hua" mark karo, is run mein customer ko kuch mat bhejo.
  let customerStatus = state.customerStatus;
  let customerInitRun = false;
  if (!customerStatus || typeof customerStatus !== 'object') {
    customerStatus = Object.fromEntries(orderEntries.map(([k, o]) => [k, statusOf(o)]));
    customerInitRun = true;
  }
  let stateDirty = customerInitRun;

  // --- 1) Admin: naye order ---
  const fresh = orderEntries.filter(([k, o]) =>
    o && !notified[k] && statusOf(o) === 'new');
  let sent = 0;

  for (const [orderKey, order] of fresh) {
    if (orderAgeMs(order) > 30 * 60 * 1000) { notified[orderKey] = true; stateDirty = true; continue; }
    if (!tokenEntries.length) continue;
    let anyOk = false;
    const name = order.customerName || order.name || 'Customer';
    const total = order.total != null ? ' • ₹' + order.total : '';
    for (const [tokenKey, rec] of tokenEntries) {
      const res = await sendPush(env, accessToken, rec.token, {
        title: '🔔 Naya Order! Prem Misthan Bhandar',
        body: name + ' ka order aaya hai' + total + ' — admin kholo',
        url: cfg(env, 'ADMIN_URL'), orderKey,
        tag: 'pmb-order-' + orderKey, audience: 'admin', requireInteraction: true
      });
      if (res.ok) { anyOk = true; sent++; }
      else if (res.status === 404 || res.error === 'UNREGISTERED' || res.error === 'INVALID_ARGUMENT') {
        await db(env, accessToken, 'DELETE', '/pmb/adminTokens/' + encodeURIComponent(tokenKey) + '.json')
          .catch(() => null);
      }
    }
    if (anyOk) { notified[orderKey] = true; stateDirty = true; }
  }

  // --- 2) Customer: status badla to push ---
  let customerSent = 0;
  if (!customerInitRun) {
    for (const [orderKey, order] of orderEntries) {
      if (!order) continue;
      const st = statusOf(order);
      if (customerStatus[orderKey] === st) continue;
      if (!CUSTOMER_STATUS_MSG[st]) { // new / pending_payment — sirf yaad rakho
        customerStatus[orderKey] = st; stateDirty = true; continue;
      }
      // Bahut purana order (30 din+) — ab push ka fayda nahi.
      if (orderAgeMs(order) > 30 * 24 * 60 * 60 * 1000) {
        customerStatus[orderKey] = st; stateDirty = true; continue;
      }
      const target = resolveCustomerToken(order, customerTokensObj);
      if (!target) continue; // token nahi hai — customer ON kare to agle minute try hoga (7 din tak)
      if (orderAgeMs(order) > 7 * 24 * 60 * 60 * 1000 && !order.customerPushToken) {
        customerStatus[orderKey] = st; stateDirty = true; continue;
      }
      const m = CUSTOMER_STATUS_MSG[st];
      const oid = order.id ? 'Order ' + order.id + ' • ' : '';
      const total = order.total != null ? '₹' + order.total + ' • ' : '';
      const res = await sendPush(env, accessToken, target.token, {
        title: m.title,
        body: oid + total + m.line,
        url: cfg(env, 'CUSTOMER_URL'), orderKey,
        tag: 'pmb-status-' + orderKey, audience: 'customer', requireInteraction: false
      });
      if (res.ok) {
        customerSent++;
        customerStatus[orderKey] = st; stateDirty = true;
      } else if (res.status === 404 || res.error === 'UNREGISTERED' || res.error === 'INVALID_ARGUMENT') {
        if (target.key) {
          await db(env, accessToken, 'DELETE', '/pmb/customerTokens/' + encodeURIComponent(target.key) + '.json')
            .catch(() => null);
        }
        customerStatus[orderKey] = st; stateDirty = true; // band token par baar-baar try nahi
      }
      // Baaki error (server/network) par mark nahi — agle minute dobara try.
    }
  }

  if (stateDirty) {
    const prune = (obj) => Object.fromEntries(Object.entries(obj).slice(-200));
    await db(env, accessToken, 'PUT', '/pmb/pushState.json', {
      initialized: true,
      notified: prune(notified),
      customerStatus: prune(customerStatus),
      updatedAt: Date.now()
    });
  }
  const pr = await processPromos(env, accessToken, customerTokensObj);
  return { orders: orderEntries.length, fresh: fresh.length, tokens: tokenEntries.length, sent, customerSent, ...pr };
}


/* ================= Cashfree ₹50 advance (auto-confirm) =================
 * POST /cashfree/create-order  -> Cashfree order banao, payment_session_id do
 * POST /cashfree/webhook       -> signature verify, paid par Firebase update
 * GET  /cashfree/status?order_id= -> Cashfree se status check karke confirm
 * Amount hamesha server par fixed ₹50 hai — client jo bheje, ignore.
 */
const CF_API = 'https://api.cashfree.com/pg';
const CF_ALLOWED_ORIGIN = 'https://misthanprem.github.io';
const CF_ADVANCE_AMOUNT = 50;

function cfCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  if (origin !== CF_ALLOWED_ORIGIN) return null;
  return {
    'Access-Control-Allow-Origin': CF_ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Vary': 'Origin'
  };
}
function cfJson(request, data, status) {
  const cors = cfCorsHeaders(request) || {};
  return Response.json(data, { status: status || 200, headers: cors });
}
function cfHeaders(env) {
  return {
    'Content-Type': 'application/json',
    'x-client-id': env.CASHFREE_APP_ID,
    'x-client-secret': env.CASHFREE_SECRET_KEY,
    'x-api-version': '2023-08-01'
  };
}
function cfSecretsReady(env) {
  return !!(env.CASHFREE_APP_ID && env.CASHFREE_SECRET_KEY);
}

// Paid payment ko Firebase order se jodo. Order abhi save na hua ho (webhook
// pehle aa gaya) to pmb/cashfreePayments mein record rakh do, taaki baad mein
// order save hote hi advancePaid ke saath mile / admin mila sake.
async function markAdvancePaid(env, cashfreeOrderId, paymentId) {
  const accessToken = await googleAccessToken(env);
  const orders = await db(env, accessToken, 'GET',
    '/pmb/orders.json?orderBy=%22%24key%22&limitToLast=100');
  const hit = Object.entries(orders || {})
    .find(([, o]) => o && o.cashfreeOrderId === cashfreeOrderId);
  const patch = {
    advancePaid: true,
    advanceMethod: 'cashfree',
    cashfreeOrderId,
    paymentId: paymentId != null ? String(paymentId) : null,
    advancePaidAt: Date.now()
  };
  if (hit) {
    await db(env, accessToken, 'PATCH',
      '/pmb/orders/' + encodeURIComponent(hit[0]) + '.json', patch);
    return { matched: true, orderKey: hit[0] };
  }
  await db(env, accessToken, 'PUT',
    '/pmb/cashfreePayments/' + encodeURIComponent(cashfreeOrderId) + '.json', patch);
  return { matched: false, orderKey: null };
}

async function cfCreateOrder(request, env) {
  if (!cfCorsHeaders(request)) return cfJson(request, { error: 'Origin allowed nahi hai' }, 403);
  if (!cfSecretsReady(env)) return cfJson(request, { error: 'Cashfree secrets Worker mein nahi hain' }, 503);
  let body = {};
  try { body = await request.json(); } catch (_) {}
  const name = String(body.name || '').trim().slice(0, 60);
  const phone = String(body.phone || '').replace(/\D/g, '').slice(-10);
  if (!name) return cfJson(request, { error: 'Naam chahiye' }, 400);
  if (!/^[6-9]\d{9}$/.test(phone)) return cfJson(request, { error: 'Sahi 10 digit mobile number chahiye' }, 400);
  const orderId = 'PMB' + Date.now().toString(36).toUpperCase() +
    Math.random().toString(36).slice(2, 8).toUpperCase();
  const workerOrigin = new URL(request.url).origin;
  const payload = {
    order_id: orderId,
    order_amount: CF_ADVANCE_AMOUNT,
    order_currency: 'INR',
    customer_details: {
      customer_id: 'cust_' + phone,
      customer_name: name,
      customer_phone: phone
    },
    order_meta: {
      return_url: 'https://misthanprem.github.io/order/#checkout',
      notify_url: workerOrigin + '/cashfree/webhook'
    },
    order_note: 'Prem Misthan order advance ₹50'
  };
  const r = await fetch(CF_API + '/orders', {
    method: 'POST', headers: cfHeaders(env), body: JSON.stringify(payload)
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.payment_session_id) {
    return cfJson(request, { error: 'Cashfree order nahi bana', detail: d.message || r.status }, 502);
  }
  return cfJson(request, {
    order_id: d.order_id || orderId,
    payment_session_id: d.payment_session_id,
    amount: CF_ADVANCE_AMOUNT
  });
}

async function cfStatus(request, env, url) {
  if (!cfCorsHeaders(request)) return cfJson(request, { error: 'Origin allowed nahi hai' }, 403);
  if (!cfSecretsReady(env)) return cfJson(request, { error: 'Cashfree secrets Worker mein nahi hain' }, 503);
  const orderId = String(url.searchParams.get('order_id') || '').trim();
  if (!/^[A-Za-z0-9_-]{3,50}$/.test(orderId)) return cfJson(request, { error: 'order_id galat hai' }, 400);
  const r = await fetch(CF_API + '/orders/' + encodeURIComponent(orderId), {
    headers: cfHeaders(env)
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return cfJson(request, { error: 'Cashfree status nahi mila', detail: d.message || r.status }, 502);
  const paid = String(d.order_status || '').toUpperCase() === 'PAID' &&
    Number(d.order_amount) === CF_ADVANCE_AMOUNT;
  let paymentId = null;
  if (paid) {
    try {
      const pr = await fetch(CF_API + '/orders/' + encodeURIComponent(orderId) + '/payments', {
        headers: cfHeaders(env)
      });
      const payments = await pr.json().catch(() => []);
      const ok = Array.isArray(payments) &&
        payments.find((x) => String(x.payment_status || '').toUpperCase() === 'SUCCESS');
      if (ok) paymentId = ok.cf_payment_id;
    } catch (_) {}
    // Firebase update fail ho jaye to bhi customer ko paid batao — webhook
    // dobara try karega aur order save par advancePaid waise bhi jayega.
    await markAdvancePaid(env, orderId, paymentId).catch(() => null);
  }
  return cfJson(request, {
    order_id: orderId,
    order_status: d.order_status || '',
    paid,
    payment_id: paymentId
  });
}

async function cfWebhook(request, env) {
  if (!cfSecretsReady(env)) return new Response('Cashfree secrets missing', { status: 503 });
  const raw = await request.text();
  const timestamp = request.headers.get('x-webhook-timestamp') || '';
  const signature = request.headers.get('x-webhook-signature') || '';
  if (!timestamp || !signature) return new Response('Signature missing', { status: 401 });
  const key = await crypto.subtle.importKey('raw',
    new TextEncoder().encode(env.CASHFREE_SECRET_KEY),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key,
    new TextEncoder().encode(timestamp + raw));
  const expected = btoa(String.fromCharCode(...new Uint8Array(mac)));
  if (expected !== signature) return new Response('Signature galat hai', { status: 401 });
  let body = {};
  try { body = JSON.parse(raw); } catch (_) { return new Response('Body galat hai', { status: 400 }); }
  const data = body.data || {};
  const order = data.order || {};
  const payment = data.payment || {};
  const isSuccess = String(body.type || '').includes('PAYMENT_SUCCESS') ||
    String(payment.payment_status || '').toUpperCase() === 'SUCCESS';
  if (!isSuccess) return Response.json({ ok: true, ignored: true });
  if (Number(order.order_amount) !== CF_ADVANCE_AMOUNT) {
    return Response.json({ ok: true, ignored: 'amount mismatch' });
  }
  const orderId = String(order.order_id || '');
  if (!orderId) return new Response('order_id missing', { status: 400 });
  try {
    const res = await markAdvancePaid(env, orderId, payment.cf_payment_id);
    return Response.json({ ok: true, ...res });
  } catch (e) {
    // 500 doge to Cashfree webhook dobara bhejega.
    return Response.json({ error: String(e && e.message || e) }, { status: 500 });
  }
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(checkOrders(env).catch((e) => console.error(String(e && e.message || e))));
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/cashfree/')) {
      if (request.method === 'OPTIONS') {
        const cors = cfCorsHeaders(request);
        return cors ? new Response(null, { status: 204, headers: cors })
                    : new Response('Origin allowed nahi hai', { status: 403 });
      }
      try {
        if (url.pathname === '/cashfree/create-order' && request.method === 'POST') return await cfCreateOrder(request, env);
        if (url.pathname === '/cashfree/webhook' && request.method === 'POST') return await cfWebhook(request, env);
        if (url.pathname === '/cashfree/status' && request.method === 'GET') return await cfStatus(request, env, url);
      } catch (e) {
        return cfJson(request, { error: String(e && e.message || e) }, 500);
      }
      return cfJson(request, { error: 'Cashfree endpoint nahi mila' }, 404);
    }
    if (url.pathname === '/health') return new Response('OK — Prem Misthan push worker chal raha hai');
    if (url.pathname === '/check') {
      if (!env.CRON_SECRET || request.headers.get('x-cron-secret') !== env.CRON_SECRET) {
        return new Response('Secret galat hai', { status: 403 });
      }
      try {
        const result = await checkOrders(env);
        return Response.json(result);
      } catch (e) {
        return Response.json({ error: String(e && e.message || e) }, { status: 500 });
      }
    }
    return new Response('Prem Misthan push worker. /health dekho.', { status: 404 });
  }
};
