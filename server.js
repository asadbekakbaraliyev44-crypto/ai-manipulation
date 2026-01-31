require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const helmet = require("helmet");
const bcrypt = require("bcrypt");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const multer = require("multer");
const db = require("./db");

const app = express();

if (String(process.env.TRUST_PROXY || "0") === "1") app.set("trust proxy", 1);

app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser(process.env.SESSION_SECRET));

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(express.static(path.join(__dirname, "public")));
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

app.use(
  session({
    store: new SQLiteStore({ db: "sessions.sqlite", dir: __dirname }),
    secret: process.env.SESSION_SECRET || "change_me",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 8 },
  })
);

const SITE_NAME = process.env.SITE_NAME || "Trading Academy";

// ---------- Upload setup ----------
const uploadsDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir);

const maxMB = Number(process.env.UPLOAD_MAX_MB || 200);

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      const name = crypto.randomBytes(18).toString("hex") + ext;
      cb(null, name);
    },
  }),
  limits: { fileSize: maxMB * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = [
      // video
      "video/mp4", "video/webm",
      // pdf
      "application/pdf",
      // word
      "application/msword",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ].includes(file.mimetype);
    if (!ok) return cb(new Error("Noto‘g‘ri format. Faqat MP4/WEBM/PDF/DOC/DOCX."));
    cb(null, true);
  },
});

// ---------- Helpers ----------
function getClientIp(req) {
  let ip = req.ip || "";
  if (ip.startsWith("::ffff:")) ip = ip.replace("::ffff:", "");
  return ip;
}
function newDeviceId() { return crypto.randomBytes(24).toString("hex"); }
function setDeviceCookie(res, deviceId) {
  res.cookie("device_id", deviceId, {
    signed: true,
    httpOnly: true,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 365,
    // secure: true // HTTPS bo‘lsa yoqing
  });
}
function getDeviceCookie(req) { return req.signedCookies?.device_id || null; }

function tashkentDayKey(date = new Date()) {
  const utc = date.getTime() + date.getTimezoneOffset() * 60 * 1000;
  const t = new Date(utc + 5 * 60 * 60 * 1000);
  const y = t.getUTCFullYear();
  const m = String(t.getUTCMonth() + 1).padStart(2, "0");
  const d = String(t.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function dailyLimitForPlan(planName) {
  if (planName === "pro_500") return 3;
  return 1; // basic_300
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect("/login");

  const userId = req.session.user.id;
  const ip = getClientIp(req);
  const deviceCookie = getDeviceCookie(req);

  db.get("SELECT is_locked, allowed_ip, device_id FROM users WHERE id=?", [userId], (err, u) => {
    if (err || !u) return res.redirect("/login");

    if (u.is_locked === 1) {
      return res.status(403).render("support", {
        SITE_NAME,
        user: req.session.user,
        ok: null,
        err: "Akkount bloklangan. Supportga yozing, admin ochadi."
      });
    }

    // 1 device
    if (!deviceCookie || !u.device_id || deviceCookie !== u.device_id) {
      db.run(
        "UPDATE users SET is_locked=1, lock_reason=?, locked_at=datetime('now') WHERE id=?",
        ["multi-device detected", userId],
        () => res.status(403).render("support", {
          SITE_NAME,
          user: req.session.user,
          ok: null,
          err: "2-qurilma aniqlandi (yoki cookie o‘chgandir). Akkount bloklandi. Supportga yozing."
        })
      );
      return;
    }

    // 1 ip
    if (u.allowed_ip && u.allowed_ip !== ip) {
      db.run(
        "UPDATE users SET is_locked=1, lock_reason=?, locked_at=datetime('now') WHERE id=?",
        ["ip mismatch", userId],
        () => res.status(403).render("support", {
          SITE_NAME,
          user: req.session.user,
          ok: null,
          err: "IP o‘zgardi. Akkount bloklandi. Supportga yozing, admin ochadi."
        })
      );
      return;
    }

    next();
  });
}

function requireActiveSubscription(req, res, next) {
  const userId = req.session.user.id;
  db.get("SELECT plan_name, subscription_until FROM users WHERE id=?", [userId], (err, u) => {
    if (err || !u) return res.redirect("/login");
    if (!u.plan_name || !u.subscription_until) return res.status(403).send("Obuna yo‘q. Bot orqali to‘lov qiling.");

    const until = new Date(u.subscription_until).getTime();
    if (!until || Date.now() > until) return res.status(403).send("Obuna tugagan. Bot orqali yangilang.");

    req.user_plan = u.plan_name;
    req.sub_until = u.subscription_until;
    next();
  });
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  if (req.session.user.role !== "admin") return res.status(403).send("Forbidden");
  next();
}

function ensureAdmin() {
  db.get("SELECT id FROM users WHERE role='admin' LIMIT 1", async (err, row) => {
    if (err) return console.error(err);
    if (row) return;

    const hash = await bcrypt.hash("admin123", 12);
    db.run(
      "INSERT INTO users(username,password_hash,role,plan_name,subscription_until) VALUES(?,?,?,?,?)",
      ["admin", hash, "admin", "pro_500", new Date(Date.now() + 365*24*60*60*1000).toISOString()],
      () => console.log("✅ Default admin: admin / admin123 (keyin o‘zgartiring)")
    );
  });
}
ensureAdmin();

function detectKind(mime) {
  if (mime.startsWith("video/")) return "video";
  if (mime === "application/pdf") return "pdf";
  return "doc";
}

// ---------- Routes ----------
app.get("/", (req, res) => req.session.user ? res.redirect("/dashboard") : res.redirect("/login"));

app.get("/login", (req, res) => res.render("login", { SITE_NAME, error: null }));

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const ip = getClientIp(req);
  const deviceCookie = getDeviceCookie(req);

  db.get("SELECT * FROM users WHERE username=?", [username], async (err, user) => {
    if (err) return res.render("login", { SITE_NAME, error: "Server error" });
    if (!user) return res.render("login", { SITE_NAME, error: "Login yoki parol noto‘g‘ri" });
    if (user.is_locked === 1) return res.render("login", { SITE_NAME, error: "Akkount bloklangan. Supportga yozing." });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.render("login", { SITE_NAME, error: "Login yoki parol noto‘g‘ri" });

    // device bind
    if (!user.device_id) {
      const did = deviceCookie || newDeviceId();
      db.run("UPDATE users SET device_id=? WHERE id=?", [did, user.id]);
      if (!deviceCookie) setDeviceCookie(res, did);
    } else {
      if (!deviceCookie || deviceCookie !== user.device_id) {
        db.run(
          "UPDATE users SET is_locked=1, lock_reason=?, locked_at=datetime('now') WHERE id=?",
          ["multi-device detected", user.id]
        );
        return res.render("login", { SITE_NAME, error: "2-qurilma aniqlandi. Akkount bloklandi. Supportga yozing." });
      }
    }

    // ip bind
    if (!user.allowed_ip) {
      db.run("UPDATE users SET allowed_ip=? WHERE id=?", [ip, user.id]);
    } else if (user.allowed_ip !== ip) {
      db.run(
        "UPDATE users SET is_locked=1, lock_reason=?, locked_at=datetime('now') WHERE id=?",
        ["ip mismatch", user.id]
      );
      return res.render("login", { SITE_NAME, error: "IP mos kelmadi. Akkount bloklandi. Supportga yozing." });
    }

    req.session.user = { id: user.id, username: user.username, role: user.role };
    res.redirect("/dashboard");
  });
});

app.post("/logout", (req, res) => req.session.destroy(() => res.redirect("/login")));

app.get("/dashboard", requireAuth, requireActiveSubscription, (req, res) => {
  const userId = req.session.user.id;
  const dayKey = tashkentDayKey(new Date());

  db.run("INSERT OR IGNORE INTO progress(user_id, max_unlocked_order) VALUES(?,1)", [userId]);

  db.get("SELECT max_unlocked_order FROM progress WHERE user_id=?", [userId], (e1, prog) => {
    const maxUnlocked = prog?.max_unlocked_order || 1;

    db.get("SELECT views_count FROM daily_views WHERE user_id=? AND day_key=?", [userId, dayKey], (e2, dv) => {
      const used = dv?.views_count || 0;
      const limit = dailyLimitForPlan(req.user_plan);

      db.all("SELECT id, lesson_order, title, created_at FROM lessons ORDER BY lesson_order ASC", (e3, lessons) => {
        lessons = lessons || [];
        res.render("dashboard", {
          SITE_NAME,
          user: req.session.user,
          plan: req.user_plan,
          sub_until: req.sub_until,
          used,
          limit,
          maxUnlocked,
          lessons
        });
      });
    });
  });
});

app.get("/lesson/:id", requireAuth, requireActiveSubscription, (req, res) => {
  const userId = req.session.user.id;
  const lessonId = Number(req.params.id);
  const dayKey = tashkentDayKey(new Date());
  const limit = dailyLimitForPlan(req.user_plan);

  db.run("INSERT OR IGNORE INTO progress(user_id, max_unlocked_order) VALUES(?,1)", [userId]);

  db.get("SELECT * FROM lessons WHERE id=?", [lessonId], (e0, lesson) => {
    if (e0 || !lesson) return res.status(404).send("Dars topilmadi");

    db.get("SELECT max_unlocked_order FROM progress WHERE user_id=?", [userId], (e1, prog) => {
      const maxUnlocked = prog?.max_unlocked_order || 1;
      if (lesson.lesson_order > maxUnlocked) return res.status(403).send("Keyingi dars yopiq: oldingi topshiriqlar topshirilmagan.");

      db.get("SELECT views_count FROM daily_views WHERE user_id=? AND day_key=?", [userId, dayKey], (e2, dv) => {
        const used = dv?.views_count || 0;
        if (used >= limit) return res.status(429).send(`Bugungi limit tugadi: ${limit} ta dars/kun.`);

        // count opening a lesson as a view
        if (!dv) db.run("INSERT INTO daily_views(user_id, day_key, views_count) VALUES(?,?,1)", [userId, dayKey]);
        else db.run("UPDATE daily_views SET views_count=views_count+1 WHERE user_id=? AND day_key=?", [userId, dayKey]);

        db.all("SELECT * FROM lesson_assets WHERE lesson_id=? ORDER BY id DESC", [lessonId], (ea, assets) => {
          assets = assets || [];

          db.all("SELECT * FROM assignments WHERE lesson_id=? ORDER BY id ASC", [lessonId], (e3, assigns) => {
            assigns = assigns || [];
            if (!assigns.length) {
              return res.render("lesson", {
                SITE_NAME,
                user: req.session.user,
                lesson,
                assets,
                assignments: [],
                submittedMap: {},
                allSubmitted: true,
              });
            }

            const ids = assigns.map(a => a.id);
            const placeholders = ids.map(() => "?").join(",");
            db.all(
              `SELECT assignment_id, status, answer_text FROM submissions WHERE user_id=? AND assignment_id IN (${placeholders})`,
              [userId, ...ids],
              (e4, subs) => {
                subs = subs || [];
                const submittedMap = {};
                subs.forEach(s => submittedMap[s.assignment_id] = s);

                const submittedCount = assigns.filter(a => submittedMap[a.id]).length;
                const allSubmitted = submittedCount === assigns.length;

                res.render("lesson", {
                  SITE_NAME,
                  user: req.session.user,
                  lesson,
                  assets,
                  assignments: assigns,
                  submittedMap,
                  allSubmitted
                });
              }
            );
          });
        });
      });
    });
  });
});

app.post("/assignment/:id/submit", requireAuth, requireActiveSubscription, (req, res) => {
  const userId = req.session.user.id;
  const assignmentId = Number(req.params.id);
  const answer = String(req.body.answer_text || "").slice(0, 5000);

  db.get(
    "SELECT a.id, a.lesson_id, l.lesson_order FROM assignments a JOIN lessons l ON l.id=a.lesson_id WHERE a.id=?",
    [assignmentId],
    (e0, row) => {
      if (e0 || !row) return res.status(404).send("Topshiriq topilmadi");

      db.run(
        `INSERT INTO submissions(user_id, assignment_id, answer_text, status)
         VALUES(?,?,?, 'submitted')
         ON CONFLICT(user_id, assignment_id) DO UPDATE SET answer_text=excluded.answer_text, status='submitted'`,
        [userId, assignmentId, answer],
        () => {
          db.get("SELECT COUNT(*) AS cnt FROM assignments WHERE lesson_id=?", [row.lesson_id], (e1, c1) => {
            const total = c1?.cnt || 0;

            db.get(
              `SELECT COUNT(*) AS cnt FROM submissions s
               JOIN assignments a ON a.id=s.assignment_id
               WHERE s.user_id=? AND a.lesson_id=?`,
              [userId, row.lesson_id],
              (e2, c2) => {
                const done = c2?.cnt || 0;

                if (total > 0 && done >= total) {
                  db.run("INSERT OR IGNORE INTO progress(user_id, max_unlocked_order) VALUES(?,1)", [userId]);
                  db.get("SELECT max_unlocked_order FROM progress WHERE user_id=?", [userId], (e3, prog) => {
                    const currentMax = prog?.max_unlocked_order || 1;
                    const nextOrder = row.lesson_order + 1;
                    const newMax = Math.max(currentMax, nextOrder);
                    db.run("UPDATE progress SET max_unlocked_order=? WHERE user_id=?", [newMax, userId], () => {
                      res.redirect(`/lesson/${row.lesson_id}`);
                    });
                  });
                } else {
                  res.redirect(`/lesson/${row.lesson_id}`);
                }
              }
            );
          });
        }
      );
    }
  );
});

// Support
app.get("/support", requireAuth, (req, res) =>
  res.render("support", { SITE_NAME, user: req.session.user, ok: null, err: null })
);

app.post("/support", requireAuth, (req, res) => {
  const note = String(req.body.note || "").slice(0, 500);
  db.run(
    "UPDATE users SET unlock_note=?, unlock_requested_at=datetime('now') WHERE id=?",
    [note, req.session.user.id],
    (err) => {
      if (err) return res.render("support", { SITE_NAME, user: req.session.user, ok: null, err: "Xatolik" });
      res.render("support", { SITE_NAME, user: req.session.user, ok: "So‘rov yuborildi. Admin ko‘rib chiqadi.", err: null });
    }
  );
});

// Admin
app.get("/admin", requireAuth, requireAdmin, (req, res) => {
  db.all(
    `SELECT id, username, role, plan_name, subscription_until, allowed_ip, device_id, is_locked, lock_reason, locked_at,
            unlock_note, unlock_requested_at, created_at
     FROM users ORDER BY id DESC`,
    (e1, users) => {
      users = users || [];
      db.all("SELECT * FROM lessons ORDER BY lesson_order ASC", (e2, lessons) => {
        lessons = lessons || [];
        res.render("admin", { SITE_NAME, user: req.session.user, users, lessons });
      });
    }
  );
});

app.post("/admin/add-lesson", requireAuth, requireAdmin, (req, res) => {
  const order = Number(req.body.lesson_order);
  const title = String(req.body.title || "").trim();
  const content = String(req.body.content || "").trim();
  if (!order || !title || !content) return res.redirect("/admin");
  db.run("INSERT INTO lessons(lesson_order,title,content) VALUES(?,?,?)", [order, title, content], () => res.redirect("/admin"));
});

app.post("/admin/add-assignment", requireAuth, requireAdmin, (req, res) => {
  const lessonId = Number(req.body.lesson_id);
  const title = String(req.body.title || "").trim();
  const prompt = String(req.body.prompt || "").trim();
  if (!lessonId || !title || !prompt) return res.redirect("/admin");
  db.run("INSERT INTO assignments(lesson_id,title,prompt) VALUES(?,?,?)", [lessonId, title, prompt], () => res.redirect("/admin"));
});

// Upload asset to a lesson
app.post("/admin/upload-asset", requireAuth, requireAdmin, upload.single("file"), (req, res) => {
  const lessonId = Number(req.body.lesson_id);
  if (!lessonId || !req.file) return res.redirect("/admin");

  const kind = detectKind(req.file.mimetype);
  db.run(
    `INSERT INTO lesson_assets(lesson_id, kind, original_name, stored_name, mime, size_bytes)
     VALUES(?,?,?,?,?,?)`,
    [lessonId, kind, req.file.originalname, req.file.filename, req.file.mimetype, req.file.size],
    () => res.redirect(`/lesson/${lessonId}`)
  );
});

// Unlock user (reset device/ip optional)
app.post("/admin/unlock-user", requireAuth, requireAdmin, (req, res) => {
  const userId = Number(req.body.user_id);
  const resetDevice = req.body.reset_device === "1";
  const resetIp = req.body.reset_ip === "1";

  const sets = ["is_locked=0", "lock_reason=NULL", "locked_at=NULL", "unlock_note=NULL", "unlock_requested_at=NULL"];
  if (resetDevice) sets.push("device_id=NULL");
  if (resetIp) sets.push("allowed_ip=NULL");

  db.run(`UPDATE users SET ${sets.join(", ")} WHERE id=?`, [userId], () => res.redirect("/admin"));
});

// Set/extend subscription
app.post("/admin/set-subscription", requireAuth, requireAdmin, (req, res) => {
  const userId = Number(req.body.user_id);
  const plan = String(req.body.plan_name);
  const days = Number(req.body.days || 30);

  db.get("SELECT subscription_until FROM users WHERE id=?", [userId], (e, u) => {
    const now = Date.now();
    const cur = u?.subscription_until ? new Date(u.subscription_until).getTime() : 0;
    const base = cur && cur > now ? cur : now;
    const until = new Date(base + days * 24 * 60 * 60 * 1000).toISOString();
    db.run("UPDATE users SET plan_name=?, subscription_until=? WHERE id=?", [plan, until, userId], () => res.redirect("/admin"));
  });
});

// Friendly errors for uploads
app.use((err, req, res, next) => {
  if (err?.message?.includes("Noto‘g‘ri format")) return res.status(400).send(err.message);
  if (err?.code === "LIMIT_FILE_SIZE") return res.status(400).send(`Fayl katta. Max: ${maxMB}MB`);
  next(err);
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`✅ ${SITE_NAME}: http://localhost:${port}`));
