const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { createClient } = require("@libsql/client");

const app = express();

app.use(cors());
app.use(express.json());

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

// Initialize database
async function initializeDatabase() {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS users (
      user_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_login TEXT NOT NULL DEFAULT '',
      user_pass TEXT NOT NULL DEFAULT '',
      fname TEXT NOT NULL,
      lname TEXT NOT NULL,
      gender TEXT NOT NULL,
      user_level INTEGER NOT NULL DEFAULT 0,
      branch_cd TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL DEFAULT '',
      registered TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      user_activation_key TEXT NOT NULL DEFAULT '',
      isActive INTEGER NOT NULL DEFAULT 1
    )
  `);

  await db.execute(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_login
    ON users(user_login)
  `);

  await db.execute(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email
    ON users(email)
  `);
}

// Health check
app.get("/", async (req, res) => {
  try {
    await db.execute("SELECT 1");

    res.json({
      success: true,
      message: "Turso backend is running"
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Database connection failed",
      error: error.message
    });
  }
});

// Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const {
      user_login,
      user_pass,
      fname,
      lname,
      gender,
      user_level = 0,
      branch_cd = "",
      email
    } = req.body;

    if (
      !user_login ||
      !user_pass ||
      !fname ||
      !lname ||
      !gender ||
      !email
    ) {
      return res.status(400).json({
        success: false,
        message: "Required fields are missing"
      });
    }

    const existingUser = await db.execute({
      sql: `
        SELECT user_id
        FROM users
        WHERE user_login = ? OR email = ?
      `,
      args: [user_login, email]
    });

    if (existingUser.rows.length > 0) {
      return res.status(409).json({
        success: false,
        message: "Username or email already exists"
      });
    }

    const hashedPassword = await bcrypt.hash(user_pass, 10);

    const result = await db.execute({
      sql: `
        INSERT INTO users (
          user_login,
          user_pass,
          fname,
          lname,
          gender,
          user_level,
          branch_cd,
          email
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `,
      args: [
        user_login,
        hashedPassword,
        fname,
        lname,
        gender,
        user_level,
        branch_cd,
        email
      ]
    });

    res.status(201).json({
      success: true,
      message: "User registered successfully",
      user_id: Number(result.lastInsertRowid)
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Registration failed",
      error: error.message
    });
  }
});

// Login
app.post("/api/auth/login", async (req, res) => {
  try {
    const { user_login, user_pass } = req.body;

    if (!user_login || !user_pass) {
      return res.status(400).json({
        success: false,
        message: "Username and password are required"
      });
    }

    const result = await db.execute({
      sql: `
        SELECT *
        FROM users
        WHERE user_login = ?
        AND isActive = 1
      `,
      args: [user_login]
    });

    if (result.rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password"
      });
    }

    const user = result.rows[0];

    const passwordMatch = await bcrypt.compare(
      user_pass,
      user.user_pass
    );

    if (!passwordMatch) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password"
      });
    }

    const token = jwt.sign(
      {
        user_id: Number(user.user_id),
        user_login: user.user_login,
        user_level: Number(user.user_level)
      },
      process.env.JWT_SECRET,
      {
        expiresIn: "7d"
      }
    );

    delete user.user_pass;

    res.json({
      success: true,
      message: "Login successful",
      token,
      user
    });

  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Login failed",
      error: error.message
    });
  }
});

// Authentication middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({
      success: false,
      message: "Authorization token required"
    });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(
      token,
      process.env.JWT_SECRET
    );

    req.user = decoded;
    next();

  } catch (error) {
    return res.status(403).json({
      success: false,
      message: "Invalid or expired token"
    });
  }
}

// Get all users
app.get("/api/users", authenticateToken, async (req, res) => {
  try {
    const result = await db.execute(`
      SELECT
        user_id,
        user_login,
        fname,
        lname,
        gender,
        user_level,
        branch_cd,
        email,
        registered,
        user_activation_key,
        isActive
      FROM users
      ORDER BY user_id DESC
    `);

    res.json({
      success: true,
      users: result.rows
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Failed to retrieve users",
      error: error.message
    });
  }
});

// Get user by ID
app.get("/api/users/:id", authenticateToken, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `
        SELECT
          user_id,
          user_login,
          fname,
          lname,
          gender,
          user_level,
          branch_cd,
          email,
          registered,
          user_activation_key,
          isActive
        FROM users
        WHERE user_id = ?
      `,
      args: [req.params.id]
    });

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    res.json({
      success: true,
      user: result.rows[0]
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Failed to retrieve user",
      error: error.message
    });
  }
});

// Update user
app.patch("/api/users/:id", authenticateToken, async (req, res) => {
  try {
    const {
      fname,
      lname,
      gender,
      user_level,
      branch_cd,
      email
    } = req.body;

    const result = await db.execute({
      sql: `
        UPDATE users
        SET
          fname = ?,
          lname = ?,
          gender = ?,
          user_level = ?,
          branch_cd = ?,
          email = ?
        WHERE user_id = ?
      `,
      args: [
        fname,
        lname,
        gender,
        user_level,
        branch_cd,
        email,
        req.params.id
      ]
    });

    if (result.rowsAffected === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    res.json({
      success: true,
      message: "User updated successfully"
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Failed to update user",
      error: error.message
    });
  }
});

// Deactivate user
app.delete("/api/users/:id", authenticateToken, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `
        UPDATE users
        SET isActive = 0
        WHERE user_id = ?
      `,
      args: [req.params.id]
    });

    if (result.rowsAffected === 0) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    res.json({
      success: true,
      message: "User deactivated successfully"
    });

  } catch (error) {
    res.status(500).json({
      success: false,
      message: "Failed to deactivate user",
      error: error.message
    });
  }
});

// Initialize database, then start server
initializeDatabase()
  .then(() => {
    console.log("Database initialized");
  })
  .catch((error) => {
    console.error("Database initialization failed:", error);
  });

module.exports = app;
