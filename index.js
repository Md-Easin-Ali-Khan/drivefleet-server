// Imports
const cors = require('cors');
const express = require('express');
const dotenv = require('dotenv');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

// Environment Configuration
dotenv.config();

// App Configuration
const app = express();

app.use(express.json());
app.use(cookieParser());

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


const verifyToken = (req, res, next) => {
    const token = req.cookies.token;

    // Check if token exists
    if (!token) {
        return res.status(401).send({
            message: "Unauthorized access"
        });
    }

    // Verify JWT
    jwt.verify(token, process.env.JWT_SECRET, (error, decoded) => {
        if (error) {
            return res.status(401).send({
                message: "Invalid or expired token"
            });
        }

        req.user = decoded;

        next();
    });
};


// MongoDB Connection
async function run() {
    try {
        await client.connect();

        await client.db("admin").command({ ping: 1 });

        console.log("Successfully connected to MongoDB!");

        // Database and Collection
        const database = client.db("drivefleet");
        const carsCollection = database.collection("cars");
        const usersCollection = database.collection("users");
        const bookingsCollection = database.collection("bookings");

        // Root Route
        app.get('/', (req, res) => {
            res.send("Server is running fine!");
        });

        // Protected Test Route
        app.get('/protected', verifyToken, (req, res) => {
            res.send({
                message: "You have accessed a protected route",
                user: req.user
            });
        });

        // User Registration
        app.post('/register', async (req, res) => {
            try {
                const { name, email, photoURL, password } = req.body;

                // Validate required fields
                if (!name || !email || !password) {
                    return res.status(400).send({
                        message: "Please provide all required fields"
                    });
                }

                // Password validation
                const validPassword =
                    /[A-Z]/.test(password) &&
                    /[a-z]/.test(password) &&
                    password.length >= 6;

                if (!validPassword) {
                    return res.status(400).send({
                        message: "Password must contain uppercase, lowercase and at least 6 characters"
                    });
                }

                // Check existing user
                const normalizedEmail = email.trim().toLowerCase();

                const existingUser = await usersCollection.findOne({
                    email: normalizedEmail
                });

                if (existingUser) {
                    return res.status(409).send({
                        message: "Email is already registered"
                    });
                }

                // Hash password
                const hashedPassword = await bcrypt.hash(password, 10);

                const newUser = {
                    name: name.trim(),
                    email: normalizedEmail,
                    photoURL: photoURL || "",
                    password: hashedPassword,
                    createdAt: new Date()
                };

                await usersCollection.insertOne(newUser);

                res.status(201).send({
                    message: "Registration successful"
                });

            } catch (error) {
                console.error(error);

                res.status(500).send({
                    message: "Registration failed"
                });
            }
        });

        // User Login
        app.post('/login', async (req, res) => {
            try {
                const { email, password } = req.body;

                // Validate required fields
                if (!email || !password) {
                    return res.status(400).send({
                        message: "Email and password are required"
                    });
                }

                // Find user
                const normalizedEmail = email.trim().toLowerCase();

                const user = await usersCollection.findOne({
                    email: normalizedEmail
                });

                if (!user) {
                    return res.status(401).send({
                        message: "Invalid email or password"
                    });
                }

                // Compare password
                const isPasswordValid = await bcrypt.compare(
                    password,
                    user.password
                );

                if (!isPasswordValid) {
                    return res.status(401).send({
                        message: "Invalid email or password"
                    });
                }

                // Generate JWT
                const token = jwt.sign(
                    { email: user.email },
                    process.env.JWT_SECRET,
                    { expiresIn: "1d" }
                );

                // Store JWT in HTTPOnly cookie
                res.cookie("token", token, {
                    httpOnly: true,
                    secure: process.env.NODE_ENV === "production",
                    sameSite: "lax",
                    maxAge: 24 * 60 * 60 * 1000
                });

                res.status(200).send({
                    message: "Login successful",
                    user: {
                        name: user.name,
                        email: user.email,
                        photoURL: user.photoURL
                    }
                });

            } catch (error) {
                console.error(error);

                res.status(500).send({
                    message: "Login failed"
                });
            }
        });

        app.post('/logout', (req, res) => {
            res.clearCookie("token", {
                httpOnly: true,
                secure: process.env.NODE_ENV === "production",
                sameSite: "lax",
            });

            res.send({
                message: "Logout successful"
            });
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


        app.post('/cars', verifyToken, async (req, res) => {
            try {
                const {
                    name,
                    brand,
                    category,
                    pricePerDay,
                    image,
                    seatCapacity,
                    location,
                    description,
                    availability
                } = req.body;

                // Validate required fields
                if (
                    !name ||
                    !brand ||
                    !category ||
                    !pricePerDay ||
                    !image ||
                    !seatCapacity ||
                    !location ||
                    !description
                ) {
                    return res.status(400).send({
                        message: "Please provide all required car information"
                    });
                }

                const carData = {
                    name,
                    brand,
                    category,
                    pricePerDay: Number(pricePerDay),
                    image,
                    seatCapacity: Number(seatCapacity),
                    location,
                    description,
                    availability: Boolean(availability),
                    ownerEmail: req.user.email,
                    booking_count: 0,
                    createdAt: new Date()
                };

                const result = await carsCollection.insertOne(carData);

                res.status(201).send({
                    message: "Car added successfully",
                    insertedId: result.insertedId
                });

            } catch (error) {
                console.error("Add car error:", error);

                res.status(500).send({
                    message: "Failed to add car"
                });
            }
        });


        // Get Single Car by ID
        app.get('/cars/:id', async (req, res) => {
            try {
                const id = req.params.id;

                const car = await carsCollection.findOne({
                    _id: new ObjectId(id)
                });

                if (!car) {
                    return res.status(404).send({
                        message: "Car not found"
                    });
                }

                res.send(car);

            } catch (error) {
                console.error(error);
                res.status(500).send({
                    message: "Failed to fetch car details"
                });
            }
        });

        app.post('/bookings', verifyToken, async (req, res) => {
            try {
                const booking = {
                    ...req.body,
                    userEmail: req.user.email,
                    createdAt: new Date()
                };

                const result = await bookingsCollection.insertOne(booking);

                await carsCollection.updateOne(
                    { _id: new ObjectId(booking.carId) },
                    { $inc: { booking_count: 1 } }
                );

                res.status(201).send({
                    message: "Booking created successfully",
                    bookingId: result.insertedId
                });
            } catch (error) {
                res.status(500).send({
                    message: "Failed to create booking"
                });
            }
        });

        app.get('/my-bookings', verifyToken, async (req, res) => {
            try {
                const email = req.user.email;

                const bookings = await bookingsCollection
                    .find({ userEmail: email })
                    .toArray();

                res.send(bookings);
            } catch (error) {
                res.status(500).send({
                    message: "Failed to fetch bookings"
                });
            }
        });

        app.delete('/bookings/:id', verifyToken, async (req, res) => {
            try {
                const id = req.params.id;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid booking ID"
                    });
                }

                const booking = await bookingsCollection.findOne({
                    _id: new ObjectId(id),
                    userEmail: req.user.email
                });

                if (!booking) {
                    return res.status(404).send({
                        message: "Booking not found"
                    });
                }

                await bookingsCollection.deleteOne({
                    _id: new ObjectId(id),
                    userEmail: req.user.email
                });

                await carsCollection.updateOne(
                    { _id: new ObjectId(booking.carId) },
                    { $inc: { booking_count: -1 } }
                );

                res.send({
                    message: "Booking cancelled successfully"
                });

            } catch (error) {
                res.status(500).send({
                    message: "Failed to cancel booking"
                });
            }
        });

        app.get('/me', verifyToken, (req, res) => {
            res.send({
                email: req.user.email
            });
        });

        // Get Logged-in User Profile
        app.get('/profile', verifyToken, async (req, res) => {
            try {
                const user = await usersCollection.findOne(
                    { email: req.user.email },
                    {
                        projection: {
                            password: 0
                        }
                    }
                );

                if (!user) {
                    return res.status(404).send({
                        message: "User not found"
                    });
                }

                res.send(user);

            } catch (error) {
                console.error("Get profile error:", error);

                res.status(500).send({
                    message: "Failed to fetch profile"
                });
            }
        });

        // Update Logged-in User Profile
        app.patch('/profile', verifyToken, async (req, res) => {
            try {
                const { name, photoURL } = req.body;

                if (!name || !name.trim()) {
                    return res.status(400).send({
                        message: "Name is required"
                    });
                }

                if (typeof photoURL !== "string") {
                    return res.status(400).send({
                        message: "Invalid profile photo URL"
                    });
                }

                const updatedProfile = {
                    name: name.trim(),
                    photoURL: photoURL.trim(),
                    updatedAt: new Date()
                };

                const result = await usersCollection.updateOne(
                    { email: req.user.email },
                    { $set: updatedProfile }
                );

                if (result.matchedCount === 0) {
                    return res.status(404).send({
                        message: "User not found"
                    });
                }

                res.send({
                    message: "Profile updated successfully",
                    profile: {
                        name: updatedProfile.name,
                        email: req.user.email,
                        photoURL: updatedProfile.photoURL
                    }
                });

            } catch (error) {
                console.error("Update profile error:", error);

                res.status(500).send({
                    message: "Failed to update profile"
                });
            }
        });


        // Get cars added by the logged-in user
        app.get('/my-cars', verifyToken, async (req, res) => {
            try {
                const email = req.user.email;

                const myCars = await carsCollection
                    .find({ ownerEmail: email })
                    .toArray();

                res.send(myCars);
            } catch (error) {
                console.error("Get my cars error:", error);
                res.status(500).send({
                    message: "Failed to fetch your cars"
                });
            }
        });


        app.put('/cars/:id', verifyToken, async (req, res) => {
            try {
                const { id } = req.params;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid car ID"
                    });
                }

                const {
                    name,
                    brand,
                    category,
                    pricePerDay,
                    image,
                    seatCapacity,
                    location,
                    description,
                    availability
                } = req.body;

                const updatedCar = {
                    name,
                    brand,
                    category,
                    pricePerDay: Number(pricePerDay),
                    image,
                    seatCapacity: Number(seatCapacity),
                    location,
                    description,
                    availability: availability === true
                };

                const result = await carsCollection.updateOne(
                    {
                        _id: new ObjectId(id),
                        ownerEmail: req.user.email
                    },
                    {
                        $set: updatedCar
                    }
                );

                if (result.matchedCount === 0) {
                    return res.status(404).send({
                        message: "Car not found or you are not the owner"
                    });
                }

                res.send({
                    message: "Car updated successfully"
                });
            } catch (error) {
                console.error("Update car error:", error);

                res.status(500).send({
                    message: "Failed to update car"
                });
            }
        });

        app.delete('/cars/:id', verifyToken, async (req, res) => {
            try {
                const { id } = req.params;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid car ID"
                    });
                }

                const result = await carsCollection.deleteOne({
                    _id: new ObjectId(id),
                    ownerEmail: req.user.email
                });

                if (result.deletedCount === 0) {
                    return res.status(404).send({
                        message: "Car not found or you are not the owner"
                    });
                }

                res.send({
                    message: "Car deleted successfully"
                });
            } catch (error) {
                console.error("Delete car error:", error);

                res.status(500).send({
                    message: "Failed to delete car"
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
