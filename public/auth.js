const messageEl = document.getElementById('message');
const signupForm = document.getElementById('signup-form');
const loginForm = document.getElementById('login-form');

function showMessage(text, type) {
  messageEl.textContent = text; // textContent prevents XSS (never innerHTML with user data!)
  messageEl.className = `message ${type}`;
}

// Handle Sign Up
signupForm.addEventListener('submit', async (e) => {
  e.preventDefault(); // stop the browser from refreshing the page!

  const name = document.getElementById('signup-name').value;
  const email = document.getElementById('signup-email').value;
  const password = document.getElementById('signup-password').value;

  try {
    const res = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, email, password }),
    });

    const data = await res.json();

    if (!res.ok) {
      return showMessage(data.error, 'error');
    }

    showMessage('Account created! Now you can log in.', 'success');
    signupForm.reset();
  } catch (err) {
    showMessage('Could not reach the server.', 'error');
  }
});

// Handle Log In
loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();

  const email = document.getElementById('login-email').value;
  const password = document.getElementById('login-password').value;

  try {
    const res = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });

    const data = await res.json();

    if (!res.ok) {
      return showMessage(data.error, 'error');
    }

    if (!data.token) {
      return showMessage('Login failed: no token received from server.', 'error');
    }

    // Save token & user info so admin.html can send the JWT on requests
    localStorage.setItem('token', data.token);
    localStorage.setItem('user', JSON.stringify(data.user));

    if (data.user.role === 'admin') {
      window.location.href = '/admin.html';
    } else {
      showMessage(`Welcome, ${data.user.name}! (Standard user account)`, 'success');
    }
  } catch (err) {
    showMessage('Could not reach the server.', 'error');
  }
});