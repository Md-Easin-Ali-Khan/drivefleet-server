
// Imports
const cors = require('cors');
const express = require('express');
const dotenv = require('dotenv');
const { MongoClient, ServerApiVersion } = require('mongodb');

// Environment Configuration
dotenv.config();

// App Configuration
const app = express();

app.use(cors({
    origin: "http://localhost:3000",
    credentials: true
}));

const PORT = process.env.PORT || 5000;
const uri = process.env.MONGODB_URI;

// MongoDB Client
const client = new MongoClient(uri, {
    serverApi: {
        version: ServerApiVersion.v1,
        strict: true,
        deprecationErrors: true,
    }
});

// MongoDB Connection
async function run() {
    try {
        await client.connect();

        await client.db("admin").command({ ping: 1 });

        console.log("Successfully connected to MongoDB!");

        // Database and Collection
        const database = client.db("drivefleet");
        const carsCollection = database.collection("cars");

        // Root Route
        app.get('/', (req, res) => {
            res.send("Server is running fine!");
        });

        // Get All Cars
        app.get('/cars', async (req, res) => {
            try {
                const cars = await carsCollection.find().toArray();

                res.send(cars);
            } catch (error) {
                console.error(error);
                res.status(500).send({
                    message: "Failed to fetch cars",
                });
            }
        });

        // Start Server
        app.listen(PORT, () => {
            console.log(`Server is running on port ${PORT}`);
        });

    } catch (error) {
        console.error("Server startup failed:", error);
    }
}

// Initialize Server
run();

// Export MongoDB Client
module.exports = client;
