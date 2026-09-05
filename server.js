/*****************************************************************
 * SAOM-AI
 * server.js
 *
 * Main entry point of the backend application.
 *
 * Responsibilities:
 * 1. Load environment variables
 * 2. Connect MongoDB Atlas
 * 3. Connect Redis
 * 4. Initialize Express
 * 5. Enable CORS
 * 6. Enable JSON body parsing
 * 7. Create HTTP Server
 * 8. Initialize Socket.io
 * 9. Register API routes
 * 10. Register JARVIS / Chatbot
 * 11. Start server
 *****************************************************************/


/*****************************************************************
 * IMPORT REQUIRED PACKAGES
 *****************************************************************/

// Express framework
const express = require("express");

// CORS middleware
const cors = require("cors");

// Load environment variables
require("dotenv").config();

// Native Node HTTP server
const http = require("http");

// Socket.io
const { Server } = require("socket.io");

// MongoDB connection
const connectDB = require("./config/db");

// Redis connection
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
 * Frontend:
 * http://localhost:3000
 *****************************************************************/

const io = new Server(server, {

    cors: {

        origin: "http://localhost:3000",

        methods: [
            "GET",
            "POST",
            "PUT",
            "DELETE"
        ]
    }

});


/*****************************************************************
 * MAKE SOCKET AVAILABLE GLOBALLY
 *****************************************************************/

app.set("io", io);


/*****************************************************************
 * CONNECT TO DATABASES
 *****************************************************************/

connectDB();

connectRedis();


/*****************************************************************
 * MIDDLEWARES
 *****************************************************************/


/**
 * Enable CORS
 */
app.use(
    cors({

        origin: "http://localhost:5173",

        credentials: true

    })
);


/**
 * Parse JSON request bodies
 */
app.use(
    express.json()
);


/**
 * Parse URL encoded data
 */
app.use(
    express.urlencoded({
        extended: true
    })
);


/*****************************************************************
 * HEALTH CHECK ROUTE
 *****************************************************************/

app.get("/", (req, res) => {

    res.status(200).json({

        success: true,

        message:
            "SAOM-AI Backend Running"

    });

});


/*****************************************************************
 * API ROUTES
 *****************************************************************/


/* Authentication */
app.use(
    "/api/auth",
    require("./routes/auth")
);


/* Alerts */
app.use(
    "/api/alerts",
    require("./routes/alerts")
);


/* Statistics */
app.use(
    "/api/stats",
    require("./routes/stats")
);


/* Timeline */
app.use(
    "/api/timeline",
    require("./routes/timeline")
);


/* Geo Threat Intelligence */
app.use(
    "/api/geo-threats",
    require("./routes/geo")
);


/* Reports */
app.use(
    "/api/report",
    require("./routes/report")
);


/* Attack Graph */
app.use(
    "/api/graph",
    require("./routes/graph")
);


/* Threat Engine */
app.use(
    "/api/threats",
    threatRoutes
);


/* Scanner */
app.use(
    "/api/scanner",
    require("./routes/scanner")
);


/* Assets */
app.use(
    "/api/assets",
    require("./routes/assets")
);


/* Redis Test */
app.use(
    "/api/redis",
    require("./routes/redisTest")
);


/* Audit */
app.use(
    "/api/audit",
    require("./routes/audit")
);

/* SOAR */
app.use(
    "/api/soar",
    require("./routes/soar")
);

/* Investigation */
app.use(
    "/api/investigation",
    require("./routes/investigation")
);


/*****************************************************************
 * JARVIS / AI CYBERSECURITY CONSULTANT
 *
 * Handles:
 *
 * POST /api/chatbot
 *
 * Examples:
 *
 * "What is the current risk?"
 *
 * "What happened on August 25, 2026?"
 *
 * "Which asset was attacked?"
 *
 * "Explain the attack chain."
 *
 * "What audits were created?"
 *****************************************************************/

app.use(
    "/api/chatbot",
    require("./routes/chatbot")
);


/*****************************************************************
 * SOCKET.IO EVENTS
 *****************************************************************/

io.on("connection", (socket) => {

    console.log(
        `Client Connected: ${socket.id}`
    );


    /**
     * Disconnect Event
     */

    socket.on("disconnect", () => {

        console.log(
            `Client Disconnected: ${socket.id}`
        );

    });

});


/*****************************************************************
 * GLOBAL ERROR HANDLER
 *****************************************************************/

app.use(
    (err, req, res, next) => {

        console.error(
            "Server Error:",
            err
        );


        res.status(500).json({

            success: false,

            message:
                "Internal Server Error"

        });

    }
);


/*****************************************************************
 * START SERVER
 *****************************************************************/

const PORT =
    process.env.PORT || 5000;


server.listen(
    PORT,
    () => {

        console.log(
            "===================================="
        );

        console.log(
            "SAOM-AI Backend Running"
        );

        console.log(
            `Port: ${PORT}`
        );

        console.log(
            `Chatbot: http://localhost:${PORT}/api/chatbot`
        );

        console.log(
            "===================================="
        );

    }
);


/*****************************************************************
 * EXPORTS
 *****************************************************************/

module.exports = {
    app,
    io
};