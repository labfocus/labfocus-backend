import express from "express";
import mysql from "mysql2";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import cors from "cors";

dotenv.config();
const app = express();
app.use(express.json());
app.use(cors());

// Connect to MySQL using DATABASE_URL
const db = mysql.createConnection(process.env.DATABASE_URL);

db.connect((err) => {
  if (err) {
    console.error("Error connecting to MySQL:", err);
  } else {
    console.log("Connected to MySQL using DATABASE_URL!");
  }
});

// ========================
// STUDENT ROUTES
// ========================

// Student Signup
app.post("/signup", async (req, res) => {
  const { username, email, password, gender, gradeSection } = req.body;

  db.query("SELECT * FROM students WHERE email = ?", [email], async (err, result) => {
    if (err) return res.json({ error: "Database error" });
    if (result.length > 0) return res.json({ error: "Email already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      "INSERT INTO students (username,email,password,gender,gradeSection) VALUES (?,?,?,?,?)",
      [username, email, hashedPassword, gender, gradeSection],
      (err, result) => {
        if (err) return res.json({ error: "Database error" });
        res.json({ success: true });
      }
    );
  });
});

// Student Login
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM students WHERE email = ?", [email], async (err, result) => {
    if (err) return res.json({ error: "Database error" });
    if (result.length === 0) return res.json({ error: "Email not found" });

    const user = result[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.json({ error: "Incorrect password" });

    res.json({ success: true, userId: user.id });
  });
});

// ========================
// ADMIN ROUTES
// ========================

// Admin Signup (requires secret key)
app.post("/admin-signup", async (req, res) => {
  const { username, email, password, gender, secretKey } = req.body;

  if (secretKey !== process.env.ADMIN_SECRET) {
    return res.status(403).json({ error: "Unauthorized" });
  }

  db.query("SELECT * FROM admins WHERE email = ?", [email], async (err, result) => {
    if (err) return res.json({ error: "Database error" });
    if (result.length > 0) return res.json({ error: "Email already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      "INSERT INTO admins (username,email,password,gender) VALUES (?,?,?,?)",
      [username, email, hashedPassword, gender],
      (err, result) => {
        if (err) return res.json({ error: "Database error" });
        res.json({ success: true });
      }
    );
  });
});

// Admin Login
app.post("/admin-login", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM admins WHERE email = ?", [email], async (err, result) => {
    if (err) return res.json({ error: "Database error" });
    if (result.length === 0) return res.json({ error: "Email not found" });

    const admin = result[0];
    const match = await bcrypt.compare(password, admin.password);
    if (!match) return res.json({ error: "Incorrect password" });

    res.json({ success: true, adminId: admin.id });
  });
});

// ========================
// DASHBOARD ROUTES (ADMIN)
// ========================

// Get all students ordered by points (for leaderboard/dashboard)
app.get("/students", (req, res) => {
  db.query("SELECT * FROM students ORDER BY points DESC", (err, result) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(result);
  });
});

// Add points to a student
app.post("/students/:id/points", (req, res) => {
  const { points } = req.body;
  const { id } = req.params;

  db.query("UPDATE students SET points = points + ? WHERE id = ?", [points, id], (err) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json({ success: true });
  });
});

// ========================
// START SERVER
// ========================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log("Server is alive!");
  console.log("Database is connected! Yey!");
});
