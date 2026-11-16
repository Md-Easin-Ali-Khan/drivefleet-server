// Imports
const express = require('express');
const dotenv = require('dotenv');
const { MongoClient, ServerApiVersion } = require('mongodb');

// Environment Configuration
dotenv.config();

// App Configuration
const app = express();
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

        console.log("Pinged your deployment. You successfully connected to MongoDB!");

        // Root Route
        app.get('/', (req, res) => {
            res.send("Server is running fine!");
        });

        // Start Server
        app.listen(PORT, () => {
            console.log(`Server is running on port ${PORT}`);
        });

        const database = client.db("drivefleet");
        const carsCollection = database.collection("cars");
        // Get All Cars
        app.get('/cars', async (req, res) => {
            try {
                const cars = await carsCollection.find().toArray();

                res.send(cars);
            } catch (error) {
                res.status(500).send({
                    message: "Failed to fetch cars",
                });
            }
        });

    } catch (error) {
        console.dir(error);
    }
}

// Initialize Server
run();

// Export MongoDB Client
module.exports = client;