-- CGPAHub database tables (Cloudflare D1)
-- Paste this once into D1 > your database > Console, then press Execute.

CREATE TABLE IF NOT EXISTS students (
  roll         TEXT PRIMARY KEY,   -- register number, e.g. 21CS104
  name         TEXT NOT NULL,
  pin_salt     TEXT NOT NULL,      -- random text used when scrambling the PIN
  pin_hash     TEXT NOT NULL,      -- the scrambled PIN (the real PIN is never stored)
  fails        INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at   TEXT NOT NULL,
  last_login   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS results (
  roll       TEXT NOT NULL,
  semester   INTEGER NOT NULL,     -- 1 to 8
  data       TEXT NOT NULL,        -- the grades picked, saved as text
  gpa        REAL,                 -- semester GPA
  prev_cgpa  REAL,                 -- CGPA the student typed for the earlier semesters
  new_cgpa   REAL,                 -- CGPA till this semester
  credits    REAL,                 -- credits graded
  updated_at TEXT NOT NULL,
  PRIMARY KEY (roll, semester)
);
