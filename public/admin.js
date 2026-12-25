const token = localStorage.getItem('token');
const storedUser = JSON.parse(localStorage.getItem('user') || 'null');
const messageEl = document.getElementById('message');
const usersTbody = document.getElementById('users-tbody');
const logsTbody = document.getElementById('logs-tbody');

// Quick UX check (REAL security still happens on the server via requireAuth + requireAdmin!)
if (!token || token === 'undefined') {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location.href = '/';
}

if (storedUser?.name) {
  document.getElementById('admin-name').textContent = `Hi, ${storedUser.name}`;
}

function showMessage(text, type) {
  messageEl.textContent = text;
  messageEl.className = `message ${type}`;
}

// Helper: safely create a <td> using textContent (prevents XSS!)
function createCell(text) {
  const td = document.createElement('td');
  td.textContent = text;
  return td;
}

function createBadgeCell(text, badgeClass) {
  const td = document.createElement('td');
  const span = document.createElement('span');
  span.className = `badge ${badgeClass}`;
  span.textContent = text;
  td.appendChild(span);
  return td;
}

function renderUsers(users) {
  usersTbody.textContent = '';

  for (const user of users) {
    const tr = document.createElement('tr');
    tr.appendChild(createCell(user.id));
    tr.appendChild(createCell(user.name));
    tr.appendChild(createCell(user.email));
    tr.appendChild(createBadgeCell(user.role, user.role === 'admin' ? 'admin' : ''));
    tr.appendChild(createBadgeCell(user.is_active ? 'active' : 'inactive', user.is_active ? 'ok' : 'bad'));
    tr.appendChild(createCell(user.created_at));
    usersTbody.appendChild(tr);
  }
}

function renderLogs(logs) {
  logsTbody.textContent = '';

  for (const log of logs) {
    const tr = document.createElement('tr');
    tr.appendChild(createCell(log.id));
    tr.appendChild(createCell(log.user_id ?? '—'));
    tr.appendChild(createCell(log.email_attempted));
    tr.appendChild(createBadgeCell(log.status, log.status === 'success' ? 'ok' : 'bad'));
    tr.appendChild(createCell(log.created_at));
    logsTbody.appendChild(tr);
  }
}

async function loadDashboard() {
  const headers = { Authorization: `Bearer ${token}` };

  try {
    // Promise.all fetches BOTH endpoints at the same time (faster!)
    const [usersRes, logsRes] = await Promise.all([
      fetch('/admin/users', { headers }),
      fetch('/admin/logs', { headers }),
    ]);

    if (usersRes.status === 401 || logsRes.status === 401) {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      window.location.href = '/';
      return;
    }

    if (usersRes.status === 403 || logsRes.status === 403) {
      showMessage('Admin access only.', 'error');
      return;
    }

    if (!usersRes.ok || !logsRes.ok) {
      showMessage('Failed to load dashboard data.', 'error');
      return;
    }

    const usersData = await usersRes.json();
    const logsData = await logsRes.json();

    renderUsers(usersData.users);
    renderLogs(logsData.logs);
  } catch (err) {
    showMessage('Could not reach the server.', 'error');
  }
}

document.getElementById('logout-btn').addEventListener('click', () => {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  window.location.href = '/';
});

loadDashboard();