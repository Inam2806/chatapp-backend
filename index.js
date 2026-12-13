import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { Server } from 'socket.io';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { resolve, dirname, basename } from 'node:path';
import { existsSync } from 'node:fs';
import User from './models/User.js';
import UserCode from './models/UserCode.js';
import Room from './models/Room.js';
import Message from './models/Message.js';
import Session from './models/Session.js';
import Audit from './models/Audit.js';
import { connectDB } from './db.js';
import { clean, emailOf, validEmail, phoneOf, validPassword, hashCode, newCode, normalCode, invitationRecipient, invitationMatch, usernameOf } from './validation.js';

const app = express(), server = createServer(app);

const PORT = Number(process.env.PORT || 4000);

const HOST = process.env.HOST || '0.0.0.0';

const SECRET = process.env.JWT_SECRET;

if (!SECRET || SECRET.length < 32 || SECRET.startsWith('REPLACE_'))
    throw new Error('Set a strong JWT_SECRET in backend/.env');

const COOKIE = 'chatapp_token', MAX_AGE = 7 * 86400000;

// Deployment configuration: Netlify frontend and Render backend.
const APP_ORIGIN = (process.env.APP_ORIGIN || '').trim().replace(/\/+$/, '');

const SECURE_COOKIE = process.env.SECURE_COOKIE === 'true';

const cookieOptions = {
    httpOnly: true,
    sameSite: SECURE_COOKIE && APP_ORIGIN ? 'none' : 'lax',
    secure: SECURE_COOKIE,
    path: '/'
};

const allowedOrigin = (origin, host) => !origin || origin === APP_ORIGIN || origin === `http://${host}` || origin === `https://${host}`;

const io = new Server(server, {
    cors: { origin: APP_ORIGIN || false, credentials: true, methods: ['GET', 'POST'] },
    allowRequest: (req, cb) => cb(null, allowedOrigin(req.headers.origin, req.headers.host))
});

app.disable('x-powered-by');

// Render terminates HTTPS at its reverse proxy.
if (process.env.RENDER === 'true')
    app.set('trust proxy', 1);

// Handle credentialed CORS and preflight before authentication, including file uploads.
app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    res.vary('Origin');
    if (origin && origin === APP_ORIGIN) {
        res.set('Access-Control-Allow-Origin', origin);
        res.set('Access-Control-Allow-Credentials', 'true');
        res.set('Access-Control-Allow-Methods', 'GET, HEAD, POST, PATCH, DELETE, OPTIONS');
        res.set('Access-Control-Allow-Headers', 'Content-Type, X-File-Name');
    }
    if (req.method === 'OPTIONS') {
        if (!allowedOrigin(origin, req.headers.host))
            return res.sendStatus(403);
        return res.sendStatus(204);
    }
    next();
});

app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            'default-src': ["'self'"],
            'style-src': ["'self'", "'unsafe-inline'"],
            'img-src': ["'self'", 'data:', 'blob:'],
            'media-src': ["'self'", 'blob:'],
            'connect-src': ["'self'"],
            'upgrade-insecure-requests': null
        }
    }
}));

app.use(cookieParser());

const jsonBody = express.json({ limit: '64kb' });

app.use((req, res, next) => req.method === 'POST' && (/^\/api\/rooms\/[^/]+\/upload\/?$/i.test(req.path) || /^\/api\/me\/avatar\/?$/i.test(req.path)) ? next() : jsonBody(req, res, next));

app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !allowedOrigin(req.headers.origin, req.headers.host))
        return res.status(403).json({ error: 'Origin not allowed' });
    next();
});

const authLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many attempts. Try again later.' }
});

const online = new Map();

const id = x => String(x?._id || x);

const fail = (status, message) => {
    throw Object.assign(new Error(message), { status });
};

const safe = (res, e) => {
    if (e.code === 11000)
        return res.status(409).json({ error: 'Email, mobile number, username or record already exists' });
    if (e.name === 'CastError' || e.name === 'ValidationError')
        return res.status(400).json({ error: 'Invalid input' });
    if (!e.status)
        console.error(e.name, e.code || '');
    return res.status(e.status || 500).json({ error: e.status ? e.message : 'Internal server error' });
};

// All protected routes use the same async wrapper; auth routes retain explicit app.post style.
const route = fn => async (req, res) => {
    try {
        await fn(req, res);
    }
    catch (e) {
        safe(res, e);
    }
};

function publicUser(u) {
    return {
        id: id(u),
        name: u.name,
        username: u.username || null,
        bio: u.bio || '',
        avatar: u.avatar_version ? `/api/users/${id(u)}/avatar?v=${u.avatar_version}` : null,
        online: online.has(id(u))
    };
}

const ownUser = u => ({
    ...publicUser(u),
    email: u.email || null,
    phone: u.phone || null,
    role: u.role,
    status: u.status || 'active',
    blockedUsers: (u.blockedUsers || []).map(id)
});

async function getAuth(token) {
    try {
        const p = jwt.verify(token, SECRET, { algorithms: ['HS256'], issuer: 'chatapp', audience: 'chatapp-web' });
        const session = await Session.findOne({ jti: p.jti, userId: p.sub, expiresAt: { $gt: new Date() } });
        if (!session)
            return null;
        const user = await User.findById(p.sub);
        return user && user.status !== 'blocked' ? { user, jti: p.jti, exp: p.exp } : null;
    }
    catch (e) {
        if (e.name === 'JsonWebTokenError' || e.name === 'TokenExpiredError' || e.name === 'NotBeforeError' || e.name === 'CastError')
            return null;
        throw e;
    }
}

async function authenticate(req, res, next) {
    try {
        const auth = await getAuth(req.cookies[COOKIE]);
        if (!auth)
            return res.status(401).json({ error: 'Sign in to continue' });
        req.user = auth.user;
        req.jti = auth.jti;
        next();
    }
    catch (e) {
        safe(res, e);
    }
}

function adminOnly(req, res, next) {
    if (req.user.role !== 'admin')
        return res.status(403).json({ error: 'Administrator permission required' });
    next();
}

async function issueToken(res, user, req) {
    const jti = randomUUID();
    await Session.create({
        jti,
        userId: user._id,
        expiresAt: new Date(Date.now() + MAX_AGE),
        device: clean(req.headers['user-agent'], 180)
    });
    const token = jwt.sign({ role: user.role }, SECRET, {
        algorithm: 'HS256',
        subject: id(user),
        jwtid: jti,
        issuer: 'chatapp',
        audience: 'chatapp-web',
        expiresIn: '7d'
    });
    res.cookie(COOKIE, token, { ...cookieOptions, maxAge: MAX_AGE });
}

const changed = () => io.emit('change');
 // Metadata-only invalidation; actual content is permission-checked by REST.
function roomChanged(room) {
    for (const m of room.members)
        io.to('user:' + id(m.userId)).emit('change');
}

async function member(roomId, userId) {
    const r = await Room.findOne({ _id: roomId, 'members.userId': userId });
    if (!r)
        fail(403, 'Join this conversation first');
    return r;
}

const roleOf = (room, user) => room.members.find(m => id(m.userId) === id(user))?.role;

async function directAllowed(room, user) {
    if (room.kind !== 'direct')
        return;
    const peer = room.members.find(m => id(m.userId) !== id(user))?.userId;
    if (!peer || !await User.exists({ _id: peer, status: { $ne: 'blocked' }, blockedUsers: { $ne: user._id } }) || (user.blockedUsers || []).some(x => id(x) === id(peer)))
        fail(403, 'Direct messaging is unavailable for this conversation');
}

async function revokeSessions(userId, keep) {
    const filter = { userId, ...(keep ? { jti: { $ne: keep } } : {}) };
    const sessions = await Session.find(filter).select('jti');
    await Session.deleteMany(filter);
    for (const s of sessions)
        io.in('session:' + s.jti).disconnectSockets(true);
}

const audit = (actor, action, target) => Audit.create({ actor, action, target: String(target) });

function roomAdmin(room, user) {
    if (!['owner', 'admin'].includes(roleOf(room, user)))
        fail(403, 'Room administrator permission required');
}

app.get('/api/health', (req, res) => res.json({ ok: mongoose.connection.readyState === 1 }));

app.use('/api/auth/Register', authLimit);

app.use('/api/auth/Login', authLimit);

// A user code is consumed and the user inserted in one MongoDB transaction.
app.post('/api/auth/Register', async (req, res) => {
    try {
        const { name: rawName, email: rawEmail, phone: rawPhone, password, userCode } = req.body || {};
        const name = clean(rawName, 60), contacts = invitationRecipient(rawEmail, rawPhone), code = normalCode(userCode);
        if (name.length < 2 || !contacts || !validPassword(password) || !code)
            fail(400, 'Enter name, at least one valid email or mobile number, password (8–72 bytes) and user code');
        const { email, phone } = contacts;
        const passwordHash = await bcrypt.hash(password, 12), userId = new mongoose.Types.ObjectId();
        const session = await mongoose.startSession();
        let user;
        try {
            await session.withTransaction(async () => {
                const now = new Date();
                const invitation = await UserCode.findOneAndUpdate({
                    codeHash: hashCode(code),
                    usedBy: null,
                    revoked: false,
                    expiresAt: { $gt: now },
                    ...invitationMatch(email, phone)
                }, { $set: { usedBy: userId, usedAt: now } }, { new: true, session });
                if (!invitation)
                    fail(400, 'Invalid, expired, used, revoked or not assigned to your email/mobile number');
                [user] = await User.create([{
                        _id: userId,
                        name,
                        ...contacts,
                        password: passwordHash,
                        role: 'user'
                    }], { session });
            });
        }
        finally {
            await session.endSession();
        }
        await issueToken(res, user, req);
        changed();
        return res.status(201).json(ownUser(user));
    }
    catch (e) {
        return safe(res, e);
    }
});

app.post('/api/auth/Login', async (req, res) => {
    try {
        const { identifier, email, phone, password } = req.body || {};
        const login = clean(identifier || email || phone, 254);
        if (!login || typeof password !== 'string' || Buffer.byteLength(password) > 72)
            fail(400, 'Enter your email or mobile number and password');
        const isEmail = login.includes('@'), contact = isEmail ? emailOf(login) : phoneOf(login);
        if (isEmail ? !validEmail(contact) : !contact)
            fail(400, 'Enter a valid email address or mobile number');
        const query = isEmail ? { email: contact } : { phone: contact };
        const user = await User.findOne(query).select('+password');
        if (!user || !await bcrypt.compare(password, user.password))
            fail(401, 'Incorrect email/mobile or password');
        if (user.status === 'blocked')
            fail(403, 'Account deactivated. Contact your administrator.');
        if (req.body?.adminPortal === true && user.role !== 'admin')
            fail(403, 'Administrator permission required');
        await issueToken(res, user, req);
        return res.json(ownUser(user));
    }
    catch (e) {
        return safe(res, e);
    }
});

app.use('/api', authenticate);

app.post('/api/logout', route(async (req, res) => {
    await Session.deleteOne({ jti: req.jti });
    io.in('session:' + req.jti).disconnectSockets(true);
    res.clearCookie(COOKIE, cookieOptions).json({ ok: true });
}));

app.get('/api/me', (req, res) => res.json(ownUser(req.user)));

// Contact linking adds a missing login identifier only; never overwrite/remove
// an existing identifier, and require the current account password.
app.patch('/api/me', (req, res, next) => ('email' in (req.body || {}) || 'phone' in (req.body || {})) ? authLimit(req, res, next) : next(), route(async (req, res) => {
    const { name: rawName, bio, email, phone, currentPassword, username } = req.body || {};
    const name = clean(rawName, 60);
    if (name.length < 2)
        fail(400, 'Name is too short');
    const update = { name, bio: clean(bio, 240) }, filter = { _id: req.user._id };
    if (username !== undefined) {
        const value = usernameOf(username);
        if (!value)
            fail(400, 'Username must contain 3–24 letters, numbers or underscores');
        update.username = value;
    }
    if (email !== undefined || phone !== undefined) {
        const contacts = invitationRecipient(email, phone);
        if (!contacts)
            fail(400, 'Enter a valid new email or mobile number');
        for (const [field, value] of Object.entries(contacts)) {
            if (req.user[field])
                fail(409, 'This contact is already linked. Changing or removing it is not supported.');
            filter[field] = { $in: [null, ''] }; // also matches absent fields; guards concurrent linking
            update[field] = value;
        }
        const account = await User.findById(req.user._id).select('+password');
        if (!account || typeof currentPassword !== 'string' || Buffer.byteLength(currentPassword, 'utf8') > 72 || !await bcrypt.compare(currentPassword, account.password))
            fail(401, 'Enter your correct current password to add a login contact');
    }
    const u = await User.findOneAndUpdate(filter, { $set: update }, { new: true, runValidators: true });
    if (!u)
        fail(409, 'Profile changed. Reopen your profile and try again.');
    changed();
    res.json(ownUser(u));
}));

app.post('/api/me/password', authLimit, route(async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    if (!validPassword(newPassword) || typeof currentPassword !== 'string' || Buffer.byteLength(currentPassword) > 72)
        fail(400, 'Enter current password and a new password (8–72 bytes)');
    const account = await User.findById(req.user._id).select('+password');
    if (!account || !await bcrypt.compare(currentPassword, account.password))
        fail(401, 'Incorrect current password');
    if (await bcrypt.compare(newPassword, account.password))
        fail(400, 'Choose a different password');
    const result = await User.updateOne({ _id: account._id, password: account.password }, { $set: { password: await bcrypt.hash(newPassword, 12) } });
    if (!result.modifiedCount)
        fail(409, 'Password changed. Please sign in again.');
    await revokeSessions(account._id, req.jti);
    res.json({ ok: true });
}));

app.get('/api/me/sessions', route(async (req, res) => {
    const list = await Session.find({ userId: req.user._id, expiresAt: { $gt: new Date() } }).sort({ createdAt: -1 }).limit(100);
    res.json(list.map(s => ({
        id: id(s),
        device: s.device || 'Unknown device',
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
        current: s.jti === req.jti
    })));
}));

app.delete('/api/me/sessions/:id', route(async (req, res) => {
    const session = await Session.findOneAndDelete({ _id: req.params.id, userId: req.user._id, jti: { $ne: req.jti } });
    if (!session)
        fail(404, 'Other session not found');
    io.in('session:' + session.jti).disconnectSockets(true);
    res.json({ ok: true });
}));

app.post('/api/me/block/:id', route(async (req, res) => {
    const peer = req.params.id;
    if (peer === id(req.user) || !mongoose.isValidObjectId(peer) || !await User.exists({ _id: peer }))
        fail(400, 'Unknown user');
    await User.updateOne({ _id: req.user._id }, { $addToSet: { blockedUsers: peer } });
    changed();
    res.json({ ok: true });
}));

app.delete('/api/me/block/:id', route(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id))
        fail(400, 'Unknown user');
    await User.updateOne({ _id: req.user._id }, { $pull: { blockedUsers: req.params.id } });
    changed();
    res.json({ ok: true });
}));

app.get('/api/users', route(async (req, res) => {
    const users = await User.find({ _id: { $ne: req.user._id }, status: { $ne: 'blocked' } }).sort({ name: 1 }).limit(500);
    res.json(users.map(publicUser));
}));

// Platform admin: create, list and revoke one-use registration codes.
app.get('/api/admin/codes', adminOnly, route(async (req, res) => {
    const codes = await UserCode.find().select('-codeHash').populate('usedBy', 'name email phone').sort({ createdAt: -1 }).limit(500).lean();
    res.json(codes.map(c => ({
        ...c,
        id: id(c),
        status: c.usedBy ? 'Used' : c.revoked ? 'Revoked' : c.expiresAt <= new Date() ? 'Expired' : !c.email && !c.phone ? 'Unassigned' : 'Available'
    })));
}));

app.post('/api/admin/codes', adminOnly, async (req, res) => {
    try {
        const { label, email, phone, days: rawDays } = req.body || {};
        const recipient = invitationRecipient(email, phone), days = Number(rawDays ?? 7);
        if (!recipient)
            fail(400, 'Assign the code to a valid email address or mobile number (or both)');
        if (!Number.isInteger(days) || days < 1 || days > 30)
            fail(400, 'Choose an expiry of 1–30 days');
        const contacts = Object.entries(recipient).map(([field, value]) => ({ [field]: value }));
        if (await User.exists({ $or: contacts }))
            fail(409, 'This email or mobile number is already registered. Ask the user to sign in.');
        const code = newCode();
        const c = await UserCode.create({
            codeHash: hashCode(code),
            label: clean(label, 100),
            ...recipient,
            maxUses: 1,
            createdBy: req.user._id,
            expiresAt: new Date(Date.now() + days * 86400000)
        });
        await audit(req.user._id, 'code.created', id(c));
        return res.status(201).json({
            id: id(c),
            code,
            ...recipient,
            expiresAt: c.expiresAt,
            maxUses: 1
        });
    }
    catch (e) {
        return safe(res, e);
    }
});

app.patch('/api/admin/codes/:id/revoke', adminOnly, route(async (req, res) => {
    const c = await UserCode.findOneAndUpdate({ _id: req.params.id, usedBy: null, revoked: false }, { $set: { revoked: true } });
    if (!c)
        fail(409, 'Code already used, revoked or not found');
    await audit(req.user._id, 'code.revoked', id(c));
    res.json({ ok: true });
}));

app.get('/api/admin/users', adminOnly, route(async (req, res) => {
    const users = await User.find().sort({ createdAt: -1 }).limit(500);
    res.json(users.map(u => {
        const { blockedUsers, ...profile } = ownUser(u);
        return { ...profile, createdAt: u.createdAt };
    }));
}));

app.get('/api/admin/stats', adminOnly, route(async (req, res) => {
    const now = new Date();
    const [users, blocked, issued, used, available] = await Promise.all([
        User.countDocuments({}),
        User.countDocuments({ status: 'blocked' }),
        UserCode.countDocuments({}),
        UserCode.countDocuments({ usedBy: { $ne: null } }),
        UserCode.countDocuments({
            usedBy: null,
            revoked: false,
            expiresAt: { $gt: now },
            $or: [{ email: { $type: 'string', $ne: '' } }, { phone: { $type: 'string', $ne: '' } }]
        })
    ]);
    res.json({
        users,
        blocked,
        active: users - blocked,
        issued,
        used,
        available
    });
}));

app.get('/api/admin/activity', adminOnly, route(async (req, res) => {
    const logs = await Audit.find().sort({ createdAt: -1 }).limit(100).populate('actor', 'name');
    res.json(logs.map(a => ({
        id: id(a),
        actor: a.actor?.name || 'Unknown admin',
        action: a.action,
        target: a.target,
        createdAt: a.createdAt
    })));
}));

app.patch('/api/admin/users/:id/status', adminOnly, route(async (req, res) => {
    const { status } = req.body || {};
    if (!['active', 'blocked'].includes(status))
        fail(400, 'Invalid status');
    const u = await User.findOneAndUpdate({ _id: req.params.id, role: 'user' }, { $set: { status } }, { new: true });
    if (!u)
        fail(404, 'Customer not found; administrators cannot be deactivated here');
    if (status === 'blocked')
        await revokeSessions(u._id);
    await audit(req.user._id, 'user.' + status, id(u));
    changed();
    res.json(ownUser(u));
}));

app.get('/api/rooms', route(async (req, res) => {
    const rooms = await Room.find({ 'members.userId': req.user._id }).populate('members.userId', 'name').lean();
    const list = await Promise.all(rooms.map(async (r) => {
        const last = await Message.findOne({ room_id: r._id }).sort({ created: -1, _id: -1 }).select('text created file_name').lean();
        const reader = r.members.find(m => id(m.userId) === id(req.user));
        const unread = await Message.countDocuments({
            room_id: r._id,
            user_id: { $ne: req.user._id },
            $or: [{ created: { $gt: reader?.lastReadAt || 0 } }, ...(reader?.lastReadId ? [{ created: reader.lastReadAt, _id: { $gt: reader.lastReadId } }] : [])]
        });
        const peer = r.kind === 'direct' ? r.members.find(m => id(m.userId) !== id(req.user))?.userId : null;
        return {
            id: id(r),
            name: peer?.name || r.name,
            description: r.description,
            kind: r.kind,
            role: roleOf(r, req.user),
            memberCount: r.members.length,
            peer: peer ? id(peer) : null,
            created: r.created,
            unread,
            lastAt: last?.created,
            lastMessage: last?.text || (last?.file_name ? 'Attachment' : '')
        };
    }));
    res.json(list.sort((a, b) => (b.lastAt || b.created) - (a.lastAt || a.created)));
}));

app.get('/api/discover', route(async (req, res) => {
    const rooms = await Room.find({ kind: 'group', 'members.userId': { $ne: req.user._id } }).sort({ created: -1 }).limit(100).lean();
    res.json(rooms.map(r => ({
        id: id(r),
        name: r.name,
        description: r.description,
        memberCount: r.members.length
    })));
}));

app.post('/api/rooms', route(async (req, res) => {
    const name = clean(req.body?.name, 60);
    if (name.length < 2)
        fail(400, 'Room name is too short');
    const r = await Room.create({
        name,
        description: clean(req.body?.description, 300),
        kind: 'group',
        owner: req.user._id,
        members: [{ userId: req.user._id, role: 'owner' }]
    });
    changed();
    res.status(201).json({ id: id(r) });
}));

app.post('/api/direct', route(async (req, res) => {
    const peer = req.body?.userId;
    if (typeof peer !== 'string' || peer === id(req.user) || !mongoose.isValidObjectId(peer) || !await User.exists({ _id: peer, status: { $ne: 'blocked' }, blockedUsers: { $ne: req.user._id } }) || (req.user.blockedUsers || []).some(x => id(x) === peer))
        fail(400, 'Direct messaging is unavailable for this user');
    const directKey = [id(req.user), peer].sort().join(':');
    let r;
    try {
        r = await Room.findOneAndUpdate({ directKey }, {
            $setOnInsert: {
                name: 'Direct message',
                kind: 'direct',
                owner: req.user._id,
                members: [{ userId: req.user._id, role: 'member' }, { userId: peer, role: 'member' }],
                created: Date.now()
            }
        }, { upsert: true, new: true, setDefaultsOnInsert: true });
    }
    catch (e) {
        if (e.code !== 11000)
            throw e;
        r = await Room.findOne({ directKey });
    }
    roomChanged(r);
    res.json({ id: id(r) });
}));

app.post('/api/rooms/:id/join', route(async (req, res) => {
    const r = await Room.findOne({ _id: req.params.id, kind: 'group' });
    if (!r)
        fail(404, 'Group not found');
    await Room.updateOne({ _id: r._id, 'members.userId': { $ne: req.user._id } }, { $push: { members: { userId: req.user._id, role: 'member' } } });
    changed();
    res.json({ id: id(r) });
}));

app.patch('/api/rooms/:id', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    roomAdmin(r, req.user);
    const name = clean(req.body?.name, 60);
    if (r.kind !== 'group' || name.length < 2)
        fail(400, 'Invalid group name');
    await Room.updateOne({ _id: r._id }, { $set: { name, description: clean(req.body?.description, 300) } });
    changed();
    res.json({ ok: true });
}));

app.get('/api/rooms/:id/members', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    await r.populate('members.userId', 'name username bio avatar_version');
    res.json(r.members.filter(m => m.userId).map(m => ({ ...publicUser(m.userId), role: m.role })));
}));

app.patch('/api/rooms/:id/members', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    roomAdmin(r, req.user);
    const { userId, role } = req.body || {}, target = r.members.find(m => id(m.userId) === userId);
    if (r.kind !== 'group' || !target || target.role === 'owner' || userId === id(req.user) || !['member', 'admin'].includes(role))
        fail(403, 'Cannot change this role');
    await Room.updateOne({ _id: r._id, 'members.userId': userId }, { $set: { 'members.$.role': role } });
    roomChanged(r);
    res.json({ ok: true });
}));

app.post('/api/rooms/:id/leave', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    if (r.kind !== 'group' || roleOf(r, req.user) === 'owner')
        fail(400, 'Only non-owner group members can leave');
    await Room.updateOne({ _id: r._id }, { $pull: { members: { userId: req.user._id } } });
    changed();
    res.json({ ok: true });
}));

app.post('/api/rooms/:id/typing', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    await directAllowed(r, req.user);
    for (const m of r.members)
        if (id(m.userId) !== id(req.user))
            io.to('user:' + id(m.userId)).emit('typing', { room: id(r), name: req.user.name });
    res.json({ ok: true });
}));

app.get('/api/rooms/:id/messages', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    const before = Number(req.query.before || Date.now() + 1);
    if (!Number.isFinite(before))
        fail(400, 'Invalid cursor');
    const cursor = [{ created: { $lt: before } }];
    if (typeof req.query.beforeId === 'string' && mongoose.isValidObjectId(req.query.beforeId))
        cursor.push({ created: before, _id: { $lt: req.query.beforeId } });
    const rows = await Message.find({ room_id: r._id, $or: cursor }).sort({ created: -1, _id: -1 }).limit(100).populate('user_id', 'name avatar_version').lean();
    const peer = r.kind === 'direct' ? r.members.find(m => id(m.userId) !== id(req.user)) : null;
    res.json(rows.reverse().map(m => ({
        id: id(m),
        room_id: id(r),
        user_id: id(m.user_id),
        name: m.user_id?.name || 'Deleted user',
        avatar_version: m.user_id?.avatar_version,
        text: m.text,
        created: m.created,
        read: !!(peer && ((peer.lastReadAt || 0) > m.created || (peer.lastReadAt === m.created && peer.lastReadId && id(peer.lastReadId) >= id(m)))),
        file_name: m.file_name,
        file_type: m.file_type,
        file_size: m.file_size,
        likeCount: (m.likes || []).length,
        liked: (m.likes || []).some(x => id(x) === id(req.user))
    })));
}));

app.post('/api/rooms/:id/read', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id), messageId = req.body?.messageId;
    if (!mongoose.isValidObjectId(messageId))
        fail(400, 'Invalid message');
    const m = await Message.findOne({ _id: messageId, room_id: r._id }).select('created');
    if (!m)
        fail(404, 'Message not found');
    const result = await Room.updateOne({
        _id: r._id,
        members: {
            $elemMatch: {
                userId: req.user._id,
                $or: [
                    { lastReadAt: { $exists: false } },
                    { lastReadAt: { $lt: m.created } },
                    { lastReadAt: m.created, lastReadId: { $exists: false } },
                    { lastReadAt: m.created, lastReadId: { $lt: m._id } }
                ]
            }
        }
    }, { $set: { 'members.$.lastReadAt': m.created, 'members.$.lastReadId': m._id } });
    if (result.modifiedCount)
        roomChanged(r);
    res.json({ ok: true });
}));

app.post('/api/rooms/:id/messages', route(async (req, res) => {
    const r = await member(req.params.id, req.user._id), text = clean(req.body?.text, 4000);
    await directAllowed(r, req.user);
    if (!text)
        fail(400, 'Message cannot be empty');
    const m = await Message.create({ room_id: r._id, user_id: req.user._id, text });
    roomChanged(r);
    res.status(201).json({ id: id(m) });
}));

// Store attachment bytes in MongoDB (12 MB limit keeps documents under MongoDB's 16 MB maximum).
const rawFile = express.raw({ type: () => true, limit: '12mb' });

const permitted = new Set([
    'image/png',
    'image/jpeg',
    'image/gif',
    'image/webp',
    'audio/webm',
    'audio/ogg',
    'audio/mp4',
    'audio/mpeg',
    'audio/wav',
    'application/pdf',
    'text/plain',
    'application/zip',
    'video/mp4'
]);

app.post('/api/rooms/:id/upload', rawFile, route(async (req, res) => {
    const r = await member(req.params.id, req.user._id);
    await directAllowed(r, req.user);
    if (!Buffer.isBuffer(req.body) || !req.body.length)
        fail(400, 'Empty attachment');
    let type = (req.headers['content-type'] || '').split(';')[0].toLowerCase();
    if (!permitted.has(type))
        type = 'application/octet-stream';
    let name;
    try {
        name = clean(basename(decodeURIComponent(String(req.headers['x-file-name'] || 'attachment'))), 160) || 'attachment';
    }
    catch {
        fail(400, 'Invalid file name');
    }
    const m = await Message.create({
        room_id: r._id,
        user_id: req.user._id,
        file_name: name,
        file_type: type,
        file_size: req.body.length,
        file_data: req.body
    });
    roomChanged(r);
    res.status(201).json({ id: id(m) });
}));

app.post('/api/messages/:id/like', route(async (req, res) => {
    const m = await Message.findById(req.params.id);
    if (!m)
        fail(404, 'Message not found');
    const r = await member(m.room_id, req.user._id);
    await directAllowed(r, req.user);
    const u = req.user._id;
    await Message.updateOne({ _id: m._id }, [{
            $set: { likes: { $cond: [{ $in: [u, '$likes'] }, { $setDifference: ['$likes', [u]] }, { $concatArrays: ['$likes', [u]] }] } }
        }]);
    roomChanged(r);
    res.json({ ok: true });
}));

app.delete('/api/messages/:id', route(async (req, res) => {
    const m = await Message.findById(req.params.id);
    if (!m)
        fail(404, 'Message not found');
    const r = await member(m.room_id, req.user._id);
    if (id(m.user_id) !== id(req.user))
        roomAdmin(r, req.user);
    await Message.deleteOne({ _id: m._id });
    roomChanged(r);
    res.json({ ok: true });
}));

function sendBytes(res, data, type, name) {
    const inline = /^(image\/(png|jpeg|gif|webp)|audio\/(webm|ogg|mp4|mpeg|wav)|video\/mp4)$/.test(type);
    res.set({
        'Cross-Origin-Resource-Policy': 'cross-origin',
        'Content-Type': inline ? type : 'application/octet-stream',
        'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(name)}`,
        'Content-Security-Policy': "default-src 'none'; sandbox"
    });
    res.send(data);
}

app.get('/api/messages/:id/file', route(async (req, res) => {
    const m = await Message.findById(req.params.id).select('+file_data');
    if (!m?.file_data)
        fail(404, 'Attachment not found');
    await member(m.room_id, req.user._id);
    sendBytes(res, m.file_data, m.file_type, m.file_name);
}));

app.post('/api/me/avatar', express.raw({ type: () => true, limit: '2mb' }), route(async (req, res) => {
    const b = req.body, type = (req.headers['content-type'] || '').split(';')[0];
    if (!Buffer.isBuffer(b) || !((type === 'image/png' && b.subarray(0, 8).equals(Buffer.from([
        137,
        80,
        78,
        71,
        13,
        10,
        26,
        10
    ]))) || (type === 'image/jpeg' && b[0] === 255 && b[1] === 216 && b[2] === 255) || (type === 'image/webp' && b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP')))
        fail(400, 'Choose PNG, JPEG or WebP');
    const u = await User.findByIdAndUpdate(req.user._id, { $set: { avatar_type: type, avatar_version: Date.now(), avatar_data: b } }, { new: true });
    changed();
    res.json(ownUser(u));
}));

app.get('/api/users/:id/avatar', route(async (req, res) => {
    const u = await User.findById(req.params.id).select('+avatar_data');
    if (!u?.avatar_data)
        fail(404, 'Avatar not found');
    sendBytes(res, u.avatar_data, u.avatar_type, 'avatar');
}));

io.use(async (socket, next) => {
    try {
        const cookie = cookieParser.JSONCookies(Object.fromEntries((socket.handshake.headers.cookie || '').split(';').map(v => v.trim().split(/=(.*)/s).slice(0, 2)).filter(v => v.length === 2)));
        const a = await getAuth(cookie[COOKIE]);
        if (!a)
            return next(new Error('Sign in to continue'));
        socket.data.auth = a;
        next();
    }
    catch {
        next(new Error('Authentication failed'));
    }
});

io.on('connection', socket => {
    const { user, jti, exp } = socket.data.auth, uid = id(user);
    socket.join('user:' + uid);
    socket.join('session:' + jti);
    online.set(uid, (online.get(uid) || 0) + 1);
    changed();
    const timer = setTimeout(() => socket.disconnect(true), Math.max(0, exp * 1000 - Date.now()));
    socket.on('disconnect', () => {
        clearTimeout(timer);
        const n = (online.get(uid) || 1) - 1;
        if (n)
            online.set(uid, n);
        else
            online.delete(uid);
        changed();
    });
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Endpoint not found' }));

const dist = resolve(dirname(fileURLToPath(import.meta.url)), '../frontend/dist');

if (existsSync(dist)) {
    app.use(express.static(dist));
    app.get('*', (req, res) => res.sendFile(resolve(dist, 'index.html')));
} else {
    // Backend-only deployment (Render): show status at the root URL.
    app.get('/', (req, res) => {
        const ready = mongoose.connection.readyState === 1;

        res.set('Cache-Control', 'no-store');
        res.status(ready ? 200 : 503).json({
            message: 'ChatVibe Backend is running',
            status: ready ? 'success' : 'unavailable',
            version: '3.3.0',
            database: ready ? 'connected' : 'disconnected',
            frontend: APP_ORIGIN || null,
            health: '/api/health'
        });
    });
}

app.use((err, req, res, next) => {
    if (res.headersSent)
        return next(err);
    safe(res, err);
});

try {
    await connectDB();
    server.listen(PORT, HOST, () => console.log(`ChatApp backend listening on ${HOST}:${PORT}`));
}
catch (e) {
    console.error('MongoDB startup failed:', e.name, e.code || '', e.codeName || '', e.message?.startsWith('Contact index migration') ? e.message : '');
    process.exitCode = 1;
    await mongoose.disconnect();
}
