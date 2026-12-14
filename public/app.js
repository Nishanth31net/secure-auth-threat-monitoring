const $ = id => document.getElementById(id);
async function api(url, body) {
  const options = body === undefined ? {} : {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
  };
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) throw new Error(data.message || 'Request failed.');
  return data;
}
function message(text) { $('message').textContent = text; }
function formData() { return {username: $('username').value, password: $('password').value}; }
async function refreshDashboard() {
  const data = await api('/api/dashboard');
  const count = event => data.counts.find(x => x.event === event)?.total || 0;
  $('success').textContent = count('SUCCESS_LOGIN');
  $('failed').textContent = count('FAILED_LOGIN');
  $('alert-count').textContent = data.alerts.length;
  $('alerts').replaceChildren();
  for (const item of data.alerts.length ? data.alerts.map(x => `${x.username}: ${x.failures} failed login events`) : ['No active alerts.']) {
    const li = document.createElement('li'); li.textContent = item; $('alerts').append(li);
  }
  $('logs').replaceChildren();
  for (const item of data.logs) {
    const row = document.createElement('tr');
    for (const value of [new Date(item.created_at).toLocaleString(), item.username, item.event]) {
      const td = document.createElement('td'); td.textContent = value; row.append(td);
    }
    $('logs').append(row);
  }
}
async function syncSession() {
  const {user} = await api('/api/me');
  $('auth').hidden = !!user;
  $('account').hidden = !user;
  $('dashboard').hidden = user?.role !== 'admin';
  $('logs').replaceChildren(); $('alerts').replaceChildren();
  if (user) {
    $('welcome').textContent = `Welcome, ${user.username}`;
    $('account-note').textContent = user.role === 'admin' ? 'Administrator access enabled.' : 'You are signed in as a regular user.';
    if (user.role === 'admin') await refreshDashboard();
  }
}
async function authenticate(action) {
  try {
    const data = await api(`/api/${action}`, formData());
    message(data.message);
    await syncSession();
  } catch (err) { message(err.message); }
  finally { $('password').value = ''; }
}
$('auth-form').addEventListener('submit', e => { e.preventDefault(); authenticate('login'); });
$('register').addEventListener('click', () => { if ($('auth-form').reportValidity()) authenticate('register'); });
$('logout').addEventListener('click', async () => {
  try { const data = await api('/api/logout', {}); await syncSession(); message(data.message); } catch (err) { message(err.message); }
});
$('refresh').addEventListener('click', () => refreshDashboard().catch(err => message(err.message)));
syncSession().catch(err => message(err.message));
