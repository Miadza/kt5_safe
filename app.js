const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');

const app = express();
const PORT = 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const initialUsers = [
  {
    id: 1,
    username: 'admin',
    password: 'secret123',
    email: 'admin@test.com',
    role: 'admin',
    internalId: 'INT-ADMIN-001',
  },
  {
    id: 2,
    username: 'user1',
    password: 'qwerty',
    email: 'user1@test.com',
    role: 'user',
    internalId: 'INT-USER-002',
  },
  {
    id: 3,
    username: 'maria',
    password: 'hello2024',
    email: 'maria@test.com',
    role: 'user',
    internalId: 'INT-USER-003',
  },
];

let users = [];
let accessLogs = [];

async function resetData() {
  users = [];
  for (const user of initialUsers) {
    users.push({
      ...user,
      passwordHash: await bcrypt.hash(user.password, 8),
    });
  }
  accessLogs = [];
}

function logEvent(type, details) {
  accessLogs.unshift({
    time: new Date().toLocaleString('ru-RU'),
    type,
    details,
  });
  accessLogs = accessLogs.slice(0, 20);
}

function checkAdmin(req, res, next) {
  if (req.query.token !== 'admin_token') {
    logEvent('ACCESS_DENIED', `Попытка изменения без admin_token. URL: ${req.originalUrl}`);
    return res.status(403).json({ error: 'Forbidden: admin token required' });
  }
  next();
}

function filterSafeUser(user) {
  return {
    username: user.username,
    email: user.email,
    role: user.role,
  };
}

function getAllowedSecureUpdates(body) {
  const allowedUpdates = ['email', 'password'];
  const updates = Object.keys(body);
  const isValid = updates.every((field) => allowedUpdates.includes(field));
  return { allowedUpdates, updates, isValid };
}

app.get('/', (req, res) => {
  res.render('home');
});

app.get('/vulnerable', (req, res) => {
  res.render('vulnerable', {
    users,
    logs: accessLogs,
    samplePayload: '{"role":"admin"}',
  });
});

app.get('/secure', (req, res) => {
  res.render('secure', {
    safeUsers: users.map(filterSafeUser),
    logs: accessLogs,
  });
});

app.post('/reset', async (req, res) => {
  await resetData();
  res.redirect('back');
});

// ---------- Vulnerable API ----------
// 1) Disclosure of sensitive fields
app.get('/api/vulnerable/users', (req, res) => {
  res.json(users);
});

// 2) No auth check + mass assignment
app.put('/api/vulnerable/users/:id', (req, res) => {
  const userId = Number(req.params.id);
  const user = users.find((u) => u.id === userId);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  Object.assign(user, req.body);
  logEvent('VULNERABLE_UPDATE', `Изменён пользователь ${user.username}. Поля: ${Object.keys(req.body).join(', ') || 'нет'}`);
  res.json(user);
});

// ---------- Secure API ----------
// 1) Response filtering
app.get('/api/secure/users', (req, res) => {
  const safeUsers = users.map(filterSafeUser);
  res.json(safeUsers);
});

// 2) Auth check + field whitelist + hashing
app.put('/api/secure/users/:id', checkAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  const user = users.find((u) => u.id === userId);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const { updates, isValid } = getAllowedSecureUpdates(req.body);

  if (!isValid) {
    logEvent('INVALID_UPDATE', `Отклонённый запрос для userId=${userId}. Поля: ${updates.join(', ')}`);
    return res.status(400).json({
      error: 'Invalid updates',
      allowedFields: ['email', 'password'],
    });
  }

  if (typeof req.body.email === 'string') {
    const email = req.body.email.trim();
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }
    user.email = email;
  }

  if (typeof req.body.password === 'string') {
    const password = req.body.password.trim();
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }
    user.passwordHash = await bcrypt.hash(password, 8);
    user.password = '[PROTECTED]';
  }

  logEvent('SECURE_UPDATE', `Безопасно изменён пользователь ${user.username}. Поля: ${updates.join(', ') || 'нет'}`);
  res.json({
    message: 'User updated securely',
    user: filterSafeUser(user),
  });
});

// Front helpers for browser testing
app.post('/demo/vulnerable/update/:id', (req, res) => {
  req.params.id = req.params.id;
  const userId = Number(req.params.id);
  const user = users.find((u) => u.id === userId);

  if (!user) {
    return res.status(404).render('result', {
      title: 'Ошибка',
      backUrl: '/vulnerable',
      payload: req.body,
      result: { error: 'User not found' },
    });
  }

  Object.assign(user, req.body);
  logEvent('VULNERABLE_UPDATE', `Через фронт изменён пользователь ${user.username}. Поля: ${Object.keys(req.body).join(', ') || 'нет'}`);

  res.render('result', {
    title: 'Уязвимое обновление выполнено',
    backUrl: '/vulnerable',
    payload: req.body,
    result: user,
  });
});

app.post('/demo/secure/update/:id', async (req, res) => {
  const userId = Number(req.params.id);
  const user = users.find((u) => u.id === userId);
  const token = req.body.token;

  if (token !== 'admin_token') {
    logEvent('ACCESS_DENIED', `Через фронт отклонён запрос без admin_token для userId=${userId}`);
    return res.status(403).render('result', {
      title: 'Доступ запрещён',
      backUrl: '/secure',
      payload: req.body,
      result: { error: 'Forbidden: admin token required' },
    });
  }

  if (!user) {
    return res.status(404).render('result', {
      title: 'Ошибка',
      backUrl: '/secure',
      payload: req.body,
      result: { error: 'User not found' },
    });
  }

  const cleanBody = {};
  if (req.body.email) cleanBody.email = req.body.email;
  if (req.body.password) cleanBody.password = req.body.password;
  if (req.body.role) cleanBody.role = req.body.role;
  if (req.body.internalId) cleanBody.internalId = req.body.internalId;

  const { updates, isValid } = getAllowedSecureUpdates(cleanBody);

  if (!isValid) {
    logEvent('INVALID_UPDATE', `Через фронт отклонён запрос для userId=${userId}. Поля: ${updates.join(', ')}`);
    return res.status(400).render('result', {
      title: 'Недопустимое обновление',
      backUrl: '/secure',
      payload: cleanBody,
      result: { error: 'Invalid updates', allowedFields: ['email', 'password'] },
    });
  }

  if (cleanBody.email) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(cleanBody.email.trim())) {
      return res.status(400).render('result', {
        title: 'Ошибка валидации',
        backUrl: '/secure',
        payload: cleanBody,
        result: { error: 'Invalid email format' },
      });
    }
    user.email = cleanBody.email.trim();
  }

  if (cleanBody.password) {
    const password = cleanBody.password.trim();
    if (password.length < 6) {
      return res.status(400).render('result', {
        title: 'Ошибка валидации',
        backUrl: '/secure',
        payload: cleanBody,
        result: { error: 'Password must be at least 6 characters' },
      });
    }
    user.passwordHash = await bcrypt.hash(password, 8);
    user.password = '[PROTECTED]';
  }

  logEvent('SECURE_UPDATE', `Через фронт безопасно изменён пользователь ${user.username}. Поля: ${updates.join(', ') || 'нет'}`);

  res.render('result', {
    title: 'Безопасное обновление выполнено',
    backUrl: '/secure',
    payload: cleanBody,
    result: filterSafeUser(user),
  });
});

resetData().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
});
