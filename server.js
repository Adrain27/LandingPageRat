const express = require('express');
const session = require('express-session');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Middleware ──────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
    secret: 'landing-page-rat-secret-key',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 1000 * 60 * 60 * 24 } // 24 hours
}));

// ── Ensure directories exist ───────────────────────────────
const uploadsDir = path.join(__dirname, 'uploads');
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

// ── Safe JSON helpers (anti-corruption) ────────────────────

// Safe read: try main file → if corrupt, try .bak → fallback to default
function safeReadJSON(filename, defaultValue) {
    const file = path.join(dataDir, filename);
    const bakFile = file + '.bak';

    // Try main file
    try {
        if (fs.existsSync(file)) {
            const data = fs.readFileSync(file, 'utf8');
            return JSON.parse(data);
        }
    } catch (err) {
        console.error(`⚠ Corrupted ${filename}, trying backup...`);
    }

    // Try backup file
    try {
        if (fs.existsSync(bakFile)) {
            const data = fs.readFileSync(bakFile, 'utf8');
            const parsed = JSON.parse(data);
            // Restore main file from backup
            fs.writeFileSync(file, JSON.stringify(parsed, null, 2));
            console.log(`✅ Restored ${filename} from backup`);
            return parsed;
        }
    } catch (err) {
        console.error(`⚠ Backup also corrupted for ${filename}`);
    }

    // Return default
    return typeof defaultValue === 'function' ? defaultValue() : defaultValue;
}

// Safe write: backup current → write to temp → rename (atomic)
function safeWriteJSON(filename, data) {
    const file = path.join(dataDir, filename);
    const bakFile = file + '.bak';
    const tmpFile = file + '.tmp';

    // Backup current file
    try {
        if (fs.existsSync(file)) {
            fs.copyFileSync(file, bakFile);
        }
    } catch (err) {
        console.error(`⚠ Failed to backup ${filename}:`, err.message);
    }

    // Write to temp file first, then rename (atomic on most OS)
    const content = JSON.stringify(data, null, 2);
    fs.writeFileSync(tmpFile, content);
    fs.renameSync(tmpFile, file);
}

// ── Data accessors ─────────────────────────────────────────
function getAdmins() {
    return safeReadJSON('admins.json', []);
}

function getApkStore() {
    return safeReadJSON('apk-store.json', { activeId: null, customName: null, apks: [] });
}

function saveApkStore(store) {
    safeWriteJSON('apk-store.json', store);
}

function getDownloads() {
    return safeReadJSON('downloads.json', []);
}

function saveDownloads(logs) {
    safeWriteJSON('downloads.json', logs);
}

// ── Multer config ──────────────────────────────────────────
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
        // Save with unique ID to keep all APKs
        const id = crypto.randomBytes(8).toString('hex');
        const ext = path.extname(file.originalname);
        cb(null, id + ext);
    }
});

const upload = multer({
    storage,
    fileFilter: (req, file, cb) => {
        if (path.extname(file.originalname).toLowerCase() === '.apk') {
            cb(null, true);
        } else {
            cb(new Error('Only .apk files are allowed'));
        }
    },
    limits: { fileSize: 200 * 1024 * 1024 } // 200MB max
});

// ── Auth middleware ────────────────────────────────────────
function requireAuth(req, res, next) {
    if (req.session && req.session.admin) return next();
    if (req.headers.accept && req.headers.accept.includes('application/json')) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    res.redirect('/admin/login');
}

// ── ROUTES ─────────────────────────────────────────────────

// Landing page
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// ── Auth routes ────────────────────────────────────────────
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const admins = getAdmins();
    const admin = admins.find(a => a.username === username && a.password === password);

    if (admin) {
        req.session.admin = { username: admin.username };
        res.json({ success: true });
    } else {
        res.status(401).json({ error: 'Invalid credentials' });
    }
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

app.get('/api/session', (req, res) => {
    if (req.session && req.session.admin) {
        res.json({ loggedIn: true, username: req.session.admin.username });
    } else {
        res.json({ loggedIn: false });
    }
});

// ── APK routes ─────────────────────────────────────────────

// Upload APK (admin only) — adds to store and sets as active
app.post('/api/upload-apk', requireAuth, (req, res) => {
    upload.single('apk')(req, res, (err) => {
        if (err) {
            return res.status(400).json({ error: err.message });
        }
        if (!req.file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }

        const store = getApkStore();

        const apkEntry = {
            id: path.basename(req.file.filename, path.extname(req.file.filename)),
            filename: req.file.filename,
            originalName: req.file.originalname,
            size: req.file.size,
            uploadedAt: new Date().toISOString()
        };

        store.apks.push(apkEntry);
        store.activeId = apkEntry.id; // auto-select as active

        // Use custom name from form data if provided
        if (req.body.customName) {
            store.customName = req.body.customName;
        }

        saveApkStore(store);
        res.json({ success: true, apk: apkEntry });
    });
});

// Get full APK store (all APKs + which is active)
app.get('/api/apk-info', (req, res) => {
    const store = getApkStore();
    res.json(store);
});

// Set active APK (admin only)
app.post('/api/set-active-apk', requireAuth, (req, res) => {
    const { id } = req.body;
    const store = getApkStore();
    const apk = store.apks.find(a => a.id === id);
    if (!apk) return res.status(404).json({ error: 'APK not found' });

    store.activeId = id;
    saveApkStore(store);
    res.json({ success: true, activeId: id });
});

// Set custom APK name (admin only)
app.post('/api/set-apk-name', requireAuth, (req, res) => {
    const { customName } = req.body;
    if (!customName || !customName.trim()) {
        return res.status(400).json({ error: 'Name is required' });
    }
    const store = getApkStore();
    store.customName = customName.trim();
    saveApkStore(store);
    res.json({ success: true, customName: store.customName });
});

// Delete a specific APK (admin only)
app.delete('/api/delete-apk/:id', requireAuth, (req, res) => {
    const store = getApkStore();
    const idx = store.apks.findIndex(a => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'APK not found' });

    // Delete file from disk
    const apk = store.apks[idx];
    const filePath = path.join(uploadsDir, apk.filename);
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);

    // Remove from array
    store.apks.splice(idx, 1);

    // If we deleted the active one, set active to the latest remaining
    if (store.activeId === req.params.id) {
        store.activeId = store.apks.length > 0 ? store.apks[store.apks.length - 1].id : null;
    }

    saveApkStore(store);
    res.json({ success: true, activeId: store.activeId });
});

// Public download route — serves the active APK
app.get('/download-apk', (req, res) => {
    const store = getApkStore();
    if (!store.activeId || store.apks.length === 0) {
        return res.status(404).send('No APK available for download');
    }

    const apk = store.apks.find(a => a.id === store.activeId);
    if (!apk) return res.status(404).send('Active APK not found');

    const filePath = path.join(uploadsDir, apk.filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).send('APK file not found');
    }

    // Log the download
    const logs = getDownloads();
    logs.push({
        ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress,
        userAgent: req.headers['user-agent'] || 'Unknown',
        timestamp: new Date().toISOString()
    });
    saveDownloads(logs);

    // Use custom name if set, otherwise original name
    const downloadName = store.customName ? store.customName + '.apk' : (apk.originalName || 'app.apk');
    res.download(filePath, downloadName);
});

// Get download logs (admin only)
app.get('/api/downloads', requireAuth, (req, res) => {
    const logs = getDownloads();
    res.json({ total: logs.length, downloads: logs.reverse() });
});

// Clear download logs (admin only)
app.delete('/api/clear-downloads', requireAuth, (req, res) => {
    saveDownloads([]);
    res.json({ success: true });
});

// ── Admin pages ────────────────────────────────────────────
app.get('/admin', (req, res) => res.redirect('/admin/login'));

app.get('/admin/login', (req, res) => {
    if (req.session && req.session.admin) return res.redirect('/admin/dashboard');
    res.sendFile(path.join(__dirname, 'admin', 'login.html'));
});

app.get('/admin/dashboard', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'admin', 'dashboard.html'));
});

// ── Start server ───────────────────────────────────────────
app.listen(PORT, () => {
    console.log(`\n  🚀 Server running at http://localhost:${PORT}`);
    console.log(`  📱 Landing page:    http://localhost:${PORT}/`);
    console.log(`  🔐 Admin panel:     http://localhost:${PORT}/admin`);
    console.log(`  ⬇  Download APK:    http://localhost:${PORT}/download-apk\n`);
});
