const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { OAuth2Client } = require("google-auth-library");

const User = require("../models/User");
const Otp = require("../models/Otp");
const sendOTPEmail = require("../services/emailService");

const {
    authLimiter,
    otpLimiter,
    forgotPasswordLimiter
} = require("../middleware/rateLimiter");

const router = express.Router();

/*
============================================================
GOOGLE CONFIGURATION
============================================================
*/

const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;

const googleClient = new OAuth2Client(
    GOOGLE_CLIENT_ID
);


/*
============================================================
REGISTER USER
============================================================
*/

router.post("/register", authLimiter, async (req, res) => {
    try {
        const {
            full_name,
            organization,
            email,
            password
        } = req.body;

        if (!/^[A-Za-z ]{3,50}$/.test(full_name)) {
            return res.status(400).json({
                success: false,
                message: "Invalid full name"
            });
        }

        if (!/^[A-Za-z0-9 .,&-]{2,100}$/.test(organization)) {
            return res.status(400).json({
                success: false,
                message: "Invalid organization"
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({
                success: false,
                message: "Invalid email format"
            });
        }

        if (!/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(password)) {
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

        return res.status(201).json({
            success: true,
            message: "User registered successfully",
            userId: user._id
        });

    } catch (error) {
        console.error(error);

        return res.status(500).json({
            success: false,
            message: "Registration failed"
        });
    }
});


/*
============================================================
SEND OTP
============================================================
*/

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


/*
============================================================
VERIFY OTP
============================================================
*/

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

        await Otp.deleteOne({
            _id: otpRecord._id
        });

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


/*
============================================================
LOGIN
============================================================
*/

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


/*
============================================================
GOOGLE SIGN-IN — ID TOKEN
============================================================
*/

router.post("/google", async (req, res) => {
    try {
        const { token } = req.body;

        if (!token) {
            return res.status(400).json({
                success: false,
                message: "Google token is required"
            });
        }

        if (!GOOGLE_CLIENT_ID) {
            return res.status(500).json({
                success: false,
                message: "Google authentication is not configured"
            });
        }

        const ticket = await googleClient.verifyIdToken({
            idToken: token,
            audience: GOOGLE_CLIENT_ID
        });

        const payload = ticket.getPayload();

        const {
            email,
            name
        } = payload;

        if (!email) {
            return res.status(400).json({
                success: false,
                message:
                    "Google account email was not provided"
            });
        }

        let user = await User.findOne({ email });

        if (!user) {
            user = await User.create({
                full_name: name || "Google User",
                organization: "Google User",
                email,
                hashed_password: "GOOGLE_AUTH_USER",
                verified: true
            });
        } else if (!user.verified) {
            user.verified = true;
            await user.save();
        }

        const jwtToken = jwt.sign(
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
            message: "Google authentication successful",
            token: jwtToken,
            user: {
                id: user._id,
                full_name: user.full_name,
                email: user.email,
                clearance_level: user.clearance_level
            }
        });

    } catch (error) {
        console.error(
            "Google ID Token Error:",
            error
        );

        return res.status(401).json({
            success: false,
            message: "Google authentication failed"
        });
    }
});


/*
============================================================
GOOGLE AUTHENTICATION — ACCESS TOKEN
============================================================
*/

router.post(
    "/google-access-token",
    async (req, res) => {
        try {
            const { accessToken } = req.body;

            if (!accessToken) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Google access token is required"
                });
            }

            /*
            ------------------------------------------------
            Get Google user information
            ------------------------------------------------
            */

            const googleResponse =
                await fetch(
                    "https://openidconnect.googleapis.com/v1/userinfo",
                    {
                        headers: {
                            Authorization:
                                `Bearer ${accessToken}`
                        }
                    }
                );

            if (!googleResponse.ok) {
                return res.status(401).json({
                    success: false,
                    message:
                        "Invalid Google authentication"
                });
            }

            const googleUser =
                await googleResponse.json();

            const {
                email,
                name
            } = googleUser;

            if (!email) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Google account email was not provided"
                });
            }

            /*
            ------------------------------------------------
            Find or create SAOM-AI user
            ------------------------------------------------
            */

            let user =
                await User.findOne({ email });

            if (!user) {
                user = await User.create({
                    full_name:
                        name || "Google User",

                    organization:
                        "Google User",

                    email,

                    hashed_password:
                        "GOOGLE_AUTH_USER",

                    verified: true
                });
            } else if (!user.verified) {
                user.verified = true;
                await user.save();
            }

            /*
            ------------------------------------------------
            Generate SAOM-AI JWT
            ------------------------------------------------
            */

            const jwtToken =
                jwt.sign(
                    {
                        userId: user._id,
                        email: user.email,
                        clearance:
                            user.clearance_level
                    },
                    process.env.JWT_SECRET,
                    {
                        expiresIn: "7d"
                    }
                );

            return res.status(200).json({
                success: true,
                message:
                    "Google authentication successful",

                token: jwtToken,

                user: {
                    id: user._id,
                    full_name:
                        user.full_name,
                    email: user.email,
                    clearance_level:
                        user.clearance_level
                }
            });

        } catch (error) {
            console.error(
                "Google Access Token Error:",
                error
            );

            return res.status(500).json({
                success: false,
                message:
                    "Google authentication failed"
            });
        }
    }
);


/*
============================================================
CHANGE PASSWORD
============================================================
*/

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

        const hashedPassword =
            await bcrypt.hash(
                newPassword,
                10
            );

        user.hashed_password =
            hashedPassword;

        await user.save();

        return res.status(200).json({
            success: true,
            message:
                "Password changed successfully"
        });

    } catch (error) {
        console.error(error);

        return res.status(500).json({
            success: false,
            message:
                "Password change failed"
        });
    }
});


/*
============================================================
FORGOT PASSWORD
============================================================
*/

router.post(
    "/forgot-password",
    forgotPasswordLimiter,
    async (req, res) => {
        try {
            const { email } = req.body;

            const user =
                await User.findOne({ email });

            if (!user) {
                return res.status(404).json({
                    success: false,
                    message:
                        "User not found"
                });
            }

            const otp =
                Math.floor(
                    100000 +
                    Math.random() * 900000
                ).toString();

            await Otp.deleteMany({
                email
            });

            await Otp.create({
                email,
                otp,
                expires_at:
                    new Date(
                        Date.now() +
                        10 * 60 * 1000
                    )
            });

            await sendOTPEmail(
                email,
                otp
            );

            return res.status(200).json({
                success: true,
                message:
                    "Password reset OTP sent"
            });

        } catch (error) {
            console.error(error);

            return res.status(500).json({
                success: false,
                message:
                    "Failed to send reset OTP"
            });
        }
    }
);


/*
============================================================
RESET PASSWORD
============================================================
*/

router.post(
    "/reset-password",
    async (req, res) => {
        try {
            const {
                email,
                otp,
                newPassword
            } = req.body;

            const otpRecord =
                await Otp.findOne({
                    email
                });

            if (!otpRecord) {
                return res.status(404).json({
                    success: false,
                    message:
                        "OTP not found"
                });
            }

            if (otpRecord.otp !== otp) {
                return res.status(400).json({
                    success: false,
                    message:
                        "Invalid OTP"
                });
            }

            if (
                new Date() >
                otpRecord.expires_at
            ) {
                return res.status(400).json({
                    success: false,
                    message:
                        "OTP expired"
                });
            }

            const user =
                await User.findOne({
                    email
                });

            if (!user) {
                return res.status(404).json({
                    success: false,
                    message:
                        "User not found"
                });
            }

            const hashedPassword =
                await bcrypt.hash(
                    newPassword,
                    10
                );

            user.hashed_password =
                hashedPassword;

            await user.save();

            await Otp.deleteOne({
                _id: otpRecord._id
            });

            return res.status(200).json({
                success: true,
                message:
                    "Password reset successful"
            });

        } catch (error) {
            console.error(error);

            return res.status(500).json({
                success: false,
                message:
                    "Password reset failed"
            });
        }
    }
);


/*
============================================================
EXPORT
============================================================
*/

module.exports = router;