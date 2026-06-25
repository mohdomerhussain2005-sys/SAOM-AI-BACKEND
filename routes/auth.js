const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const User = require("../models/User");

const router = express.Router();
const Otp = require("../models/Otp");
const sendOTPEmail = require("../services/emailService");
const { OAuth2Client } = require("google-auth-library");
const client = new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID
);
const {
    authLimiter,
    otpLimiter,
    forgotPasswordLimiter
} = require("../middleware/rateLimiter");
/**
 * REGISTER USER
 */
router.post("/register", authLimiter, async (req, res) => {
    try {
        const {
            full_name,
            organization,
            email,
            password
        } = req.body;
        // Name Validation
if (!/^[A-Za-z ]{3,50}$/.test(full_name)) {
    return res.status(400).json({
        success: false,
        message: "Invalid full name"
    });
}

// Organization Validation
if (!/^[A-Za-z0-9 .,&-]{2,100}$/.test(organization)) {
    return res.status(400).json({
        success: false,
        message: "Invalid organization"
    });
}

// Email Validation
if (
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
) {
    return res.status(400).json({
        success: false,
        message: "Invalid email format"
    });
}

// Password Validation
if (
    !/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(password)
) {
    return res.status(400).json({
        success: false,
        message:
            "Password must contain uppercase, lowercase, number and be at least 8 characters"
    });
}

        const existingUser = await User.findOne({ email });

        if (existingUser) {
            return res.status(400).json({
                success: false,
                message: "User already exists"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const user = await User.create({
            full_name,
            organization,
            email,
            hashed_password: hashedPassword
        });

        res.status(201).json({
            success: true,
            message: "User registered successfully",
            userId: user._id
        });

    } catch (error) {

        console.error(error);

        res.status(500).json({
            success: false,
            message: "Registration failed"
        });
    }
});

router.post("/send-otp", otpLimiter, async (req, res) => {
    try {

        const { email } = req.body;

        if (!email) {
            return res.status(400).json({
                success: false,
                message: "Email is required"
            });
        }

        const otp = Math.floor(
            100000 + Math.random() * 900000
        ).toString();

        await Otp.deleteMany({ email });

        await Otp.create({
            email,
            otp,
            expires_at: new Date(
                Date.now() + 10 * 60 * 1000
            )
        });

        await sendOTPEmail(email, otp);

        return res.status(200).json({
            success: true,
            message: "OTP sent successfully"
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Failed to send OTP"
        });
    }
});
router.post("/verify-otp", async (req, res) => {
    try {

        const { email, otp } = req.body;

        const otpRecord = await Otp.findOne({ email });

        if (!otpRecord) {
            return res.status(404).json({
                success: false,
                message: "OTP not found"
            });
        }

        if (otpRecord.otp !== otp) {
            return res.status(400).json({
                success: false,
                message: "Invalid OTP"
            });
        }

        if (new Date() > otpRecord.expires_at) {
            return res.status(400).json({
                success: false,
                message: "OTP expired"
            });
        }

        await User.updateOne(
    { email },
    { verified: true }
);
        await Otp.deleteOne({ _id: otpRecord._id });

        return res.status(200).json({
            success: true,
            message: "OTP verified successfully"
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Verification failed"
        });
    }
});
router.post("/login", authLimiter, async (req, res) => {
    try {

        const { email, password } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(400).json({
                success: false,
                message: "User not found"
            });
        }

        const isMatch = await bcrypt.compare(
            password,
            user.hashed_password
        );

        if (!isMatch) {
            return res.status(400).json({
                success: false,
                message: "Invalid password"
            });
        }

        if (!user.verified) {
            return res.status(403).json({
                success: false,
                message: "Please verify your email first"
            });
        }

        const token = jwt.sign(
            {
                userId: user._id,
                email: user.email,
                clearance: user.clearance_level
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "7d"
            }
        );

        return res.status(200).json({
            success: true,
            message: "Login successful",
            token,
            user: {
                id: user._id,
                full_name: user.full_name,
                email: user.email,
                clearance_level: user.clearance_level
            }
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Login failed"
        });
    }
});
router.post("/google", async (req, res) => {
    try {

        const { token } = req.body;

        const ticket = await client.verifyIdToken({
            idToken: token,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const payload = ticket.getPayload();

        const {
            email,
            name
        } = payload;

        let user = await User.findOne({ email });

        if (!user) {

            user = await User.create({
                full_name: name,
                organization: "Google User",
                email,
                hashed_password: "GOOGLE_AUTH_USER",
                verified: true
            });
        }

        const jwtToken = jwt.sign(
            {
                id: user._id,
                email: user.email,
                clearance_level: user.clearance_level
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "7d"
            }
        );

        return res.status(200).json({
            success: true,
            token: jwtToken,
            user
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Google authentication failed"
        });
    }
});
router.post("/change-password", async (req, res) => {
    try {

        const {
            email,
            oldPassword,
            newPassword
        } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const isMatch = await bcrypt.compare(
            oldPassword,
            user.hashed_password
        );

        if (!isMatch) {
            return res.status(400).json({
                success: false,
                message: "Old password incorrect"
            });
        }

        const hashedPassword = await bcrypt.hash(
            newPassword,
            10
        );

        user.hashed_password = hashedPassword;

        await user.save();

        return res.status(200).json({
            success: true,
            message: "Password changed successfully"
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Password change failed"
        });
    }
});
router.post("/forgot-password", forgotPasswordLimiter, async (req, res) => {
    try {

        const { email } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const otp = Math.floor(
            100000 + Math.random() * 900000
        ).toString();

        await Otp.deleteMany({ email });

        await Otp.create({
            email,
            otp,
            expires_at: new Date(
                Date.now() + 10 * 60 * 1000
            )
        });

        await sendOTPEmail(email, otp);

        return res.status(200).json({
            success: true,
            message: "Password reset OTP sent"
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Failed to send reset OTP"
        });
    }
});
router.post("/reset-password", async (req, res) => {
    try {

        const {
            email,
            otp,
            newPassword
        } = req.body;

        const otpRecord = await Otp.findOne({ email });

        if (!otpRecord) {
            return res.status(404).json({
                success: false,
                message: "OTP not found"
            });
        }

        if (otpRecord.otp !== otp) {
            return res.status(400).json({
                success: false,
                message: "Invalid OTP"
            });
        }

        if (new Date() > otpRecord.expires_at) {
            return res.status(400).json({
                success: false,
                message: "OTP expired"
            });
        }

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const hashedPassword = await bcrypt.hash(
            newPassword,
            10
        );

        user.hashed_password = hashedPassword;

        await user.save();

        await Otp.deleteOne({
            _id: otpRecord._id
        });

        return res.status(200).json({
            success: true,
            message: "Password reset successful"
        });

    } catch (error) {

        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Password reset failed"
        });
    }
});
module.exports = router;
