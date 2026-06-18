const nodemailer = require("nodemailer");
console.log("EMAIL_USER:", process.env.EMAIL_USER);
console.log("EMAIL_PASS exists:", !!process.env.EMAIL_PASS);

const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

const sendOTPEmail = async (email, otp) => {
    try {

        const mailOptions = {
            from: process.env.EMAIL_USER,
            to: email,
            subject: "SAOM-AI Email Verification",
            html: `
                <h2>SAOM-AI Verification Code</h2>
                <p>Your OTP is:</p>
                <h1>${otp}</h1>
                <p>This code expires in 10 minutes.</p>
            `
        };

        const info = await transporter.sendMail(mailOptions);

        console.log("Email sent:", info.response);

        return info;

    } catch (error) {

        console.error("Email Error:", error);
        throw error;
    }
};

module.exports = sendOTPEmail;