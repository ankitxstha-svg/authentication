import express from "express";
import bodyParser from "body-parser";
import {query} from "./db/db.js"
import bcrypt from 'bcrypt';
import session from "express-session";
import passport from "passport";
import { Strategy as LocalStrategy } from "passport-local";
import { Strategy as FacebookStrategy } from 'passport-facebook';
import { Strategy as GoogleStrategy } from 'passport-google-oauth20';
import dotenv from "dotenv";

dotenv.config({ quiet: true });

const app = express();
const port = process.env.PORT || 3000;
const saltRounds = 10;
const baseUrl = process.env.BASE_URL || `http://localhost:${port}`;
const isProduction = process.env.NODE_ENV === "production";

// Social login is optional: it is only turned on when its keys are in .env
const googleEnabled = Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
const facebookEnabled = Boolean(process.env.FB_APP_ID && process.env.FB_APP_SECRET);

if (!process.env.SESSION_SECRET) {
  console.warn("SESSION_SECRET is not set in .env - using a temporary development secret");
}

// needed so secure cookies work behind a hosting proxy (e.g. Render)
app.set("trust proxy", 1);

app.set("view engine", "ejs");

app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

// make the social login flags available to every view
app.use((req, res, next) => {
  res.locals.googleEnabled = googleEnabled;
  res.locals.facebookEnabled = facebookEnabled;
  next();
});


//creating session
app.use(
  session({
  secret: process.env.SESSION_SECRET || "dev-only-secret-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 *60,
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax"
  }
}))

app.use(passport.initialize());
//read and write to session
app.use(passport.session());

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/logout", (req, res)=>{
  req.logout((error) => {
    if(error) console.log(error)
      res.redirect("/");
  })
})

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.post("/register", async (req, res) => {
  const username = req.body.username;
  const password = req.body.password;
  const secret = req.body.secret;

  try {
    const response = await query("SELECT * FROM users where username = ($1);", [username]);

    if(response.rowCount > 0){
      res.send("Email already exists. <a href='/login'>Log in instead</a>");
    }else{
        const hash = await bcrypt.hash(password, saltRounds);
        const response = await query("INSERT INTO users (username, password, secrets) VALUES ($1, $2, $3) RETURNING *;",[username, hash, secret]);
        const user = response.rows[0];

        req.login(user, (err) => {
          if (err) {
            console.error("error logging in after register: ", err);
            return res.redirect("/login");
          }
          res.redirect("/secrets");
        });
      }
  
  } catch (error) {
    console.error("error creating user: ", error);
    res.status(500).send("internal server error");
  }
});

// if a social login is not configured, send the user back to the login page
function requireProvider(enabled) {
  return (req, res, next) => (enabled ? next() : res.redirect("/login"));
}

app.get('/auth/facebook', requireProvider(facebookEnabled), passport.authenticate('facebook', {scope: ['email']}));

app.get("/auth/google", requireProvider(googleEnabled), passport.authenticate('google', {scope: ['profile','email']}));

app.get('/auth/facebook/callback', requireProvider(facebookEnabled), passport.authenticate("facebook", {
  successRedirect: "/secrets",
  failureRedirect: "/login"
}));

app.get('/auth/google/callback', requireProvider(googleEnabled), passport.authenticate("google", {
  successRedirect: "/secrets",
  failureRedirect: "/login"
}));

app.post("/login", passport.authenticate('local', {
    successRedirect: '/secrets',
    failureRedirect: '/login'
}));

passport.use(new LocalStrategy(async function verify(username, password, cb){
  
  try {
    const response = await query("select * from users where username = ($1);", [username]);

    if(response.rowCount > 0){
      const checkPassword = response.rows[0].password;
      const user = response.rows[0];

      bcrypt.compare(password, checkPassword, (err, result) => {
        if(err){
          return cb(err);
        }else{
          if(result){
            return cb(null, user);
          }else{
            return cb(null, false);
          }
        }
      })
    }else{
      // unknown email: fail the login normally instead of throwing an error
      return cb(null, false);
    }

  } catch (error) {
    return cb(error); 
  }
}));

if (facebookEnabled) passport.use("facebook",new FacebookStrategy({

  clientID: process.env.FB_APP_ID ,
  clientSecret: process.env.FB_APP_SECRET ,
  callbackURL: `${baseUrl}/auth/facebook/callback`,
  profileFields: ['id','email']

} ,async (accessToken, refreshToken, profile, cb) => {

  try {
    let result = await query("SELECT * FROM users WHERE username = $1;",[profile.emails[0].value]);

    //user exists
    if (result.rowCount > 0){
      return cb (null, result.rows[0]);
    }
    else{

      const newUser = await query("INSERT INTO users (facebook_id, username) VALUES ($1, $2) RETURNING *", [profile.id, profile.emails[0].value]);

      return cb(null, newUser.rows[0]);
    }
  } catch (error) {
    return cb(error)
  }

} ));

if (googleEnabled) passport.use("google",new GoogleStrategy({

  clientID: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL: `${baseUrl}/auth/google/callback`},

  async(accessToken, refreshToken, profile, cb)=>{
    try {
      let result = await query("SELECT * FROM users WHERE username = $1;",[profile.emails[0].value]);

      if(result.rowCount > 0){
        return cb(null, result.rows[0]);
      }else{
        const newUser = await query("INSERT into users (google_id,username) VALUES ($1,$2) RETURNING *;", [profile.id, profile.emails[0].value] );
        return cb(null, newUser.rows[0]);
      }
    } catch (error) {
      return cb(error);
    }

  }

));

app.get("/secrets", (req, res)=>{
  if(req.isAuthenticated()){
    res.render("secrets.ejs", {
      secret: req.user.secrets,
      username: req.user.username
    });
  }else{
    res.redirect("/login");
  }
});

app.post("/updateSecret", async (req, res)=>{
  // only a logged-in user can update, and only their own secret
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  try {
    const secrets = req.body.secret;
    const id = req.user.id; // taken from the session, not the form, so users can't edit someone else's secret

    if(!secrets || secrets.trim() === ""){
      return res.status(400).json({error: "Secret cannot be empty"});
    }

    const result = await query("UPDATE users SET secrets = $1 where id = $2;", [secrets, id]);
    
    const updatedUser = await query("SELECT * from users WHERE id = $1;", [id]);

    req.login(updatedUser.rows[0], (err) => {
      if(err) console.log(err);
      else res.redirect("/secrets");
    })

  } catch (error) {
    console.log(error);
    res.status(500).json({error: "internal server error"});
  }
});

passport.serializeUser((user, cb) => {
  cb(null, user);
});
passport.deserializeUser((user, cb) => {
  cb(null, user);
});

app.listen(port, () => {
  console.log(`Server running on ${baseUrl}`);
});
