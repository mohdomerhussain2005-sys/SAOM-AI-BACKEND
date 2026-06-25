const rateLimit = require("express-rate-limit");

/**
 * Login Rate Limiter
 */
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes

    max: 5,

    standardHeaders: true,

    legacyHeaders: false,

    message: {
        success: false,
        message:
            "Too many login attempts. Please try again after 15 minutes."
    }
});

/**
 * OTP Rate Limiter
 */
const otpLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,

    max: 3,

    standardHeaders: true,

    legacyHeaders: false,

    message: {
        success: false,
        message:
            "Too many OTP requests. Please wait 10 minutes."
    }
});

/**
 * Forgot Password Rate Limiter
 */
const forgotPasswordLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,

    max: 3,

    standardHeaders: true,

    legacyHeaders: false,

    message: {
        success: false,
        message:
            "Too many password reset requests. Try again later."
    }
});

module.exports = {
    authLimiter,
    otpLimiter,
    forgotPasswordLimiter
};