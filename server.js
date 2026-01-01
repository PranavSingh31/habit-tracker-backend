// server.js
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const dotenv = require("dotenv");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

// =======================
//  DB CONNECTION (Supabase)
// =======================
const pool = new Pool({
    connectionString:
        process.env.DATABASE_URL ||
        "postgresql://postgres:YOUR_PASSWORD@db.mgsipjenjhswmxqqroqj.supabase.co:5432/postgres",
    ssl: { rejectUnauthorized: false }
});

// =======================
//  ENCRYPTION HELPERS
//  (AES-256-GCM on habit names)
// =======================
function getKey() {
    const keyStr = process.env.ENCRYPTION_KEY;
    if (!keyStr) {
        throw new Error("ENCRYPTION_KEY is not set in .env");
    }
    const buf = Buffer.from(keyStr);
    if (buf.length !== 32) {
        throw new Error("ENCRYPTION_KEY must be 32 bytes (32 ASCII chars)");
    }
    return buf;
}

function encrypt(text) {
    const key = getKey();
    const iv = crypto.randomBytes(12); // GCM recommended IV size
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const encrypted = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    // store iv + tag + ciphertext (base64)
    return Buffer.concat([iv, tag, encrypted]).toString("base64");
}

function decrypt(enc) {
    const key = getKey();
    const data = Buffer.from(enc, "base64");

    const iv = data.subarray(0, 12);
    const tag = data.subarray(12, 28);
    const encrypted = data.subarray(28);

    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);

    const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final()
    ]);

    return decrypted.toString("utf8");
}

// =======================
//  JWT AUTH MIDDLEWARE
// =======================
function auth(req, res, next) {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Not authorized" });
    }

    const token = header.split(" ")[1];

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        // decoded: { id, username, iat, exp }
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: "Invalid or expired token" });
    }
}

// =======================
//  HEALTH CHECK
// =======================
app.get("/", (req, res) => {
    res.send("Habit Tracker API is running");
});

// =======================
//  REGISTER (username + password)
// =======================
app.post("/register", async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res
                .status(400)
                .json({ error: "Username and password are required" });
        }

        const hash = await bcrypt.hash(password, 10);

        const { rows } = await pool.query(
            `
      INSERT INTO users(username, password_hash)
      VALUES($1,$2)
      RETURNING id, username;
      `,
            [username, hash]
        );

        res.json(rows[0]);
    } catch (err) {
        console.error("REGISTER error:", err);
        res.status(500).json({ error: "Username may already exist or DB error" });
    }
});

// =======================
//  LOGIN (returns JWT)
// =======================
app.post("/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        const { rows } = await pool.query(
            "SELECT * FROM users WHERE username=$1",
            [username]
        );

        if (!rows.length) {
            return res.status(401).json({ error: "Invalid username or password" });
        }

        const user = rows[0];

        const ok = await bcrypt.compare(password, user.password_hash);
        if (!ok) {
            return res.status(401).json({ error: "Invalid username or password" });
        }

        const token = jwt.sign(
            { id: user.id, username: user.username },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES_IN || "7d" }
        );

        res.json({
            user: { id: user.id, username: user.username },
            token
        });
    } catch (err) {
        console.error("LOGIN error:", err);
        res.status(500).json({ error: "Login error" });
    }
});

// =======================
//  GET HABITS (for logged-in user)
//  habit.name is decrypted before sending
// =======================
app.get("/habits", auth, async (req, res) => {
    try {
        const { rows } = await pool.query(
            "SELECT * FROM habits WHERE user_id=$1 ORDER BY id",
            [req.user.id]
        );

        rows.forEach((r) => {
            try {
                r.name = decrypt(r.name);
            } catch (e) {
                r.name = "(unreadable)";
            }
        });

        res.json(rows);
    } catch (err) {
        console.error("GET /habits error:", err);
        res.status(500).json({ error: "Error fetching habits" });
    }
});

// =======================
//  CREATE HABIT
//  habit.name stored encrypted
// =======================
app.post("/habits", auth, async (req, res) => {
    try {
        const { name } = req.body;

        const encName = encrypt(name);

        const { rows } = await pool.query(
            `
      INSERT INTO habits(user_id, name)
      VALUES($1,$2)
      RETURNING *;
      `,
            [req.user.id, encName]
        );

        // send decrypted name to frontend
        rows[0].name = name;

        res.json(rows[0]);
    } catch (err) {
        console.error("POST /habits error:", err);
        res.status(500).json({ error: "Error creating habit" });
    }
});

// =======================
//  RENAME HABIT
//  new name encrypted before saving
// =======================
app.put("/habits/:id", auth, async (req, res) => {
    try {
        const habitId = req.params.id;
        const { name } = req.body;

        const encName = encrypt(name);

        const { rows } = await pool.query(
            "UPDATE habits SET name=$1 WHERE id=$2 AND user_id=$3 RETURNING *",
            [encName, habitId, req.user.id]
        );

        if (!rows.length) {
            return res.status(404).json({ error: "Habit not found" });
        }

        rows[0].name = name;

        res.json(rows[0]);
    } catch (err) {
        console.error("PUT /habits/:id error:", err);
        res.status(500).json({ error: "Error renaming habit" });
    }
});

// =======================
//  DELETE HABIT (+ logs)
// =======================
app.delete("/habits/:id", auth, async (req, res) => {
    const habitId = req.params.id;

    try {
        // optional: ensure habit belongs to user
        await pool.query(
            "DELETE FROM habit_logs WHERE habit_id=$1 AND user_id=$2",
            [habitId, req.user.id]
        );
        await pool.query(
            "DELETE FROM habits WHERE id=$1 AND user_id=$2",
            [habitId, req.user.id]
        );

        res.json({ ok: true });
    } catch (err) {
        console.error("DELETE /habits/:id error:", err);
        res.status(500).json({ error: "Error deleting habit" });
    }
});

// =======================
//  GET LOGS FOR MONTH
// =======================
app.get("/logs", auth, async (req, res) => {
    try {
        const { month } = req.query; // "YYYY-MM"

        const { rows } = await pool.query(
            `
      SELECT * FROM habit_logs
      WHERE user_id=$1
        AND to_char(date,'YYYY-MM') = $2
      ORDER BY date;
      `,
            [req.user.id, month]
        );

        res.json(rows);
    } catch (err) {
        console.error("GET /logs error:", err);
        res.status(500).json({ error: "Error fetching logs" });
    }
});

// =======================
//  TOGGLE / SAVE LOG
// =======================
app.post("/logs", auth, async (req, res) => {
    try {
        const { habit_id, date, done } = req.body;

        await pool.query(
            `
      INSERT INTO habit_logs(habit_id, user_id, date, done)
      VALUES($1,$2,$3,$4)
      ON CONFLICT(habit_id, date)
      DO UPDATE SET done=$4;
      `,
            [habit_id, req.user.id, date, done]
        );

        res.json({ ok: true });
    } catch (err) {
        console.error("POST /logs error:", err);
        res.status(500).json({ error: "Error saving log" });
    }
});

// =======================
//  START SERVER
// =======================
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
    console.log("Habit Tracker API running on port", PORT);
});
