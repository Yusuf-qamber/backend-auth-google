const express = require('express');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const bcrypt = require('bcrypt');

const router = express.Router();
const User = require('../models/user');

const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const saltRounds = 12;

router.post('/sign-up', async (req, res) => {
  try {
    const { username, password } = req.body;

    const existingUser = await User.findOne({ username });

    if (existingUser) {
      return res.status(409).json({ err: 'Username or Password is invalid' });
    }

    const hashedPassword = bcrypt.hashSync(password, saltRounds);
    const newUser = await User.create({ username, hashedPassword });

    const payload = {
      username: newUser.username,
      _id: newUser._id,
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET);

    res.status(201).json({ token });
  } catch (err) {
    res.status(400).json({ err: 'Invalid, Please try again.' });
  }
});

router.post('/sign-in', async (req, res, next) => {
  try {
    const user = await User.findOne({ username: req.body.username });
    if (!user) {
      return res.status(401).json({ err: 'Invalid credentials.' });
    }

    // Check if the password is correct using bcrypt
    const isPasswordCorrect = bcrypt.compareSync(req.body.password, user.hashedPassword);
    // If the password is incorrect, return a 401 status code with a message
    if (!isPasswordCorrect) {
      return res.status(401).json({ err: 'Invalid credentials.' });
    }

    const payload = {
      username: user.username,
      _id: user._id,
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET);

    res.status(201).json({ token });
  } catch (err) {
    res.status(500).json({ err: err.message });
  }
});

router.post('/google', async (req, res) => {
  try {
    const { token } = req.body;

    // Verify token with Google
    const ticket = await client.verifyIdToken({
      idToken: token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();

    // Find or create user
    let user = await User.findOne({ googleId: payload.sub });

    if (!user) {
      user = await User.create({
        username: payload.email,
        googleId: payload.sub,
      });
    }

    // Create our own JWT
    const jwtPayload = {
      username: user.username,
      _id: user._id,
    };

    const jwtToken = jwt.sign(jwtPayload, process.env.JWT_SECRET);

    res.status(200).json({ token: jwtToken });
  } catch (err) {
    console.error(err);
    res.status(400).json({ err: 'Google login failed' });
  }
});


module.exports = router;
