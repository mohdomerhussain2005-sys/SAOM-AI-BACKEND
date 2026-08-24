/*****************************************************************
 * SAOM-AI
 * server.js
 *
 * Main entry point of the backend application.
 *
 * Responsibilities:
 * 1. Load environment variables
 * 2. Connect MongoDB Atlas
 * 3. Initialize Express
 * 4. Enable CORS
 * 5. Enable JSON body parsing
 * 6. Create HTTP Server
 * 7. Initialize Socket.io
 * 8. Register API routes
 * 9. Start server
 *****************************************************************/


/*****************************************************************
 * IMPORT REQUIRED PACKAGES
 *****************************************************************/

// Express framework
const express = require("express");

// CORS middleware
const cors = require("cors");

// Load environment variables from .env
require("dotenv").config();

// Native Node HTTP server
const http = require("http");

// Socket.io
const { Server } = require("socket.io");

// MongoDB connection function
const connectDB = require("./config/db");
const { connectRedis } = require("./config/redis");
// Threat Engine Routes
const threatRoutes = require("./routes/threats");


/*****************************************************************
 * CREATE EXPRESS APPLICATION
 *****************************************************************/

const app = express();


/*****************************************************************
 * CREATE HTTP SERVER
 *
 * Socket.io requires access to the raw HTTP server.
 *****************************************************************/

const server = http.createServer(app);


/*****************************************************************
 * INITIALIZE SOCKET.IO
 *
 * Frontend runs on localhost:3000
 * Allow connection from React application.
 *****************************************************************/

const io = new Server(server, {
    cors: {
        origin: "http://localhost:3000",
        methods: ["GET", "POST", "PUT", "DELETE"]
    }
});


/*****************************************************************
 * MAKE SOCKET AVAILABLE GLOBALLY
 *
 * Later files can access:
 *
 * req.app.get("io")
 *
 * and emit:
 *
 * io.emit("new_alert", alert)
 *****************************************************************/

app.set("io", io);


/*****************************************************************
 * CONNECT TO MONGODB
 *****************************************************************/

connectDB();
connectRedis();

/*****************************************************************
 * MIDDLEWARES
 *****************************************************************/


/**
 * Enable CORS
 *
 * Allows React frontend
 * to communicate with backend.
 */
app.use(
    cors({
        origin: "http://localhost:3000",
        credentials: true
    })
);


/**
 * Parse incoming JSON
 *
 * Example:
 * {
 *   "email":"test@test.com"
 * }
 */
app.use(express.json());


/**
 * Parse URL encoded data
 *
 * Useful for forms.
 */
app.use(express.urlencoded({ extended: true }));


/*****************************************************************
 * HEALTH CHECK ROUTE
 *
 * Quick way to verify backend is running.
 *****************************************************************/

app.get("/", (req, res) => {
    res.status(200).json({
        success: true,
        message: "SAOM-AI Backend Running"
    });
});


/*****************************************************************
 * API ROUTES
 *****************************************************************/

app.use("/api/auth", require("./routes/auth"));

app.use("/api/alerts", require("./routes/alerts"));

app.use("/api/stats", require("./routes/stats"));

app.use("/api/timeline", require("./routes/timeline"));

app.use("/api/geo-threats", require("./routes/geo"));

app.use("/api/report", require("./routes/report"));

app.use("/api/graph", require("./routes/graph"));

app.use("/api/threats", threatRoutes);

app.use("/api/scanner", require("./routes/scanner"));

app.use("/api/assets", require("./routes/assets"));

app.use("/api/redis", require("./routes/redisTest"));

app.use("/api/audit", require("./routes/audit"));

app.use(
    "/api/investigation",
    require("./routes/investigation")
);

/*****************************************************************
 * SOCKET.IO EVENTS
 *
 * Triggered whenever frontend connects.
 *****************************************************************/

io.on("connection", (socket) => {

    console.log(`Client Connected: ${socket.id}`);

    /**
     * Disconnect Event
     */
    socket.on("disconnect", () => {
        console.log(`Client Disconnected: ${socket.id}`);
    });

});


/*****************************************************************
 * GLOBAL ERROR HANDLER
 *
 * Prevents backend crash from unexpected errors.
 *****************************************************************/

app.use((err, req, res, next) => {

    console.error("Server Error:", err);

    res.status(500).json({
        success: false,
        message: "Internal Server Error"
    });

});


/*****************************************************************
 * START SERVER
 *****************************************************************/

const PORT = process.env.PORT || 5000;

server.listen(PORT, () => {

    console.log("====================================");
    console.log(`SAOM-AI Backend Running`);
    console.log(`Port: ${PORT}`);
    console.log("====================================");

});


/*****************************************************************
 * EXPORTS
 *
 * Allows future files to access io if needed.
 *****************************************************************/

module.exports = { app, io };
