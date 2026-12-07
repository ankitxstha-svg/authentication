# Secrets – Authentication App

A full-stack login and registration app. Users sign up with email and password (or Google / Facebook), stay logged in with a session, and can view and update their own private "secret".

**Live demo:** https://authentication-11m0.onrender.com (free hosting: the first visit can take up to a minute to wake up)

<!-- Add screenshots: create a /screenshots folder, then uncomment
![Login page](screenshots/login.png)
![Secrets page](screenshots/secrets.png)
-->

## Features
- Register and log in with email and password
- Passwords hashed with **bcrypt** (never stored as plain text)
- **Sessions** with `express-session` and Passport, so users stay logged in
- Optional **Google** and **Facebook** login (OAuth 2.0); the buttons only show when keys are configured
- Protected `/secrets` page: logged-out users are redirected to login
- Users can only update their **own** secret: the user ID comes from the session, not from the form
- Config and secrets kept in environment variables (`.env`), not in the code

## Tech stack
Node.js · Express · EJS · Passport.js (local, Google, Facebook) · bcrypt · express-session · PostgreSQL (`pg`) · Bootstrap

## How it works
1. **Register:** the password is hashed with bcrypt and saved in the `users` table, then the user is logged in.
2. **Login:** Passport's local strategy finds the user by email and compares the password with the stored hash.
3. **Session:** Passport stores the user in the session cookie, so `req.isAuthenticated()` protects private routes.
4. **Google/Facebook:** after the provider signs the user in, the app finds them by email or creates a new user.

## Run it locally
Requirements: Node.js 18+ and PostgreSQL.

```bash
git clone https://github.com/ankitxstha-svg/authentication.git
cd authentication
npm install

# 1. Create the database and table
createdb -U postgres auth_demo
psql -U postgres -d auth_demo -f schema.sql

# 2. Create your .env file and fill in your values
cp .env.example .env

# 3. Start the app
npm start
```
Open http://localhost:3000

## Deploy (free)
1. **Database:** create a project on [Neon](https://neon.tech), run `schema.sql` in its SQL Editor and copy the connection string.
2. **App:** on [Render](https://render.com) create a *Web Service* from this repo.
   - Build command: `npm install`  ·  Start command: `npm start`
   - Environment variables: `DATABASE_URL`, `SESSION_SECRET`, `NODE_ENV=production`, `BASE_URL=https://<your-app>.onrender.com`
3. (Optional) Google login: add `https://<your-app>.onrender.com/auth/google/callback` as an authorised redirect URI in Google Cloud Console, then add `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` on Render.

## What I'd add next
- Store sessions in PostgreSQL (`connect-pg-simple`) so logins survive a server restart
- Password rules and clearer error messages on the login page
- Automated tests with Jest and Supertest
