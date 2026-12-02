
// Imports
const { initializeApp, cert } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const serviceAccount = require("./serviceAccountKey.json");

const cors = require("cors");
const express = require("express");
const dotenv = require("dotenv");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

// Environment Configuration
dotenv.config();

// Firebase Admin Initialization
const firebaseApp = initializeApp({
    credential: cert(serviceAccount),
});

const adminAuth = getAuth(firebaseApp);

// App Configuration
const app = express();

app.use(express.json());
app.use(cookieParser());

app.use(cors({
    origin: "http://localhost:3000",
    credentials: true,
}));

const PORT = process.env.PORT || 5000;
const uri = process.env.MONGODB_URI;

// MongoDB Client
const client = new MongoClient(uri, {
    serverApi: {
        version: ServerApiVersion.v1,
        strict: true,
        deprecationErrors: true,
    },
});

// JWT Verification Middleware
const verifyToken = (req, res, next) => {
    const token = req.cookies.token;

    if (!token) {
        return res.status(401).send({
            message: "Unauthorized access",
        });
    }

    jwt.verify(token, process.env.JWT_SECRET, (error, decoded) => {
        if (error) {
            return res.status(401).send({
                message: "Invalid or expired token",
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

        // Database and Collections
        const database = client.db("drivefleet");
        const carsCollection = database.collection("cars");
        const usersCollection = database.collection("users");
        const bookingsCollection = database.collection("bookings");

        // Root Route
        app.get("/", (req, res) => {
            res.send("Server is running fine!");
        });

        // Protected Test Route
        app.get("/protected", verifyToken, (req, res) => {
            res.send({
                message: "You have accessed a protected route",
                user: req.user,
            });
        });

        // User Registration
        app.post("/register", async (req, res) => {
            try {
                const { name, email, photoURL, password } = req.body;

                if (
                    typeof name !== "string" ||
                    !name.trim() ||
                    typeof email !== "string" ||
                    !email.trim() ||
                    typeof password !== "string"
                ) {
                    return res.status(400).send({
                        message: "Please provide all required fields",
                    });
                }

                // Password validation
                const validPassword =
                    /[A-Z]/.test(password) &&
                    /[a-z]/.test(password) &&
                    password.length >= 6;

                if (!validPassword) {
                    return res.status(400).send({
                        message:
                            "Password must contain uppercase, lowercase and at least 6 characters",
                    });
                }

                const normalizedEmail = email.trim().toLowerCase();

                // Check existing user
                const existingUser = await usersCollection.findOne({
                    email: normalizedEmail,
                });

                if (existingUser) {
                    return res.status(409).send({
                        message: "Email is already registered",
                    });
                }

                // Hash password
                const hashedPassword = await bcrypt.hash(password, 10);

                const newUser = {
                    name: name.trim(),
                    email: normalizedEmail,
                    photoURL: photoURL || "",
                    password: hashedPassword,
                    createdAt: new Date(),
                };

                await usersCollection.insertOne(newUser);

                res.status(201).send({
                    message: "Registration successful",
                });
            } catch (error) {
                console.error("Registration error:", error);

                res.status(500).send({
                    message: "Registration failed",
                });
            }
        });

        // User Login
        app.post("/login", async (req, res) => {
            try {
                const { email, password } = req.body;

                if (!email || !password) {
                    return res.status(400).send({
                        message: "Email and password are required",
                    });
                }

                const normalizedEmail = email.trim().toLowerCase();

                // Find user
                const user = await usersCollection.findOne({
                    email: normalizedEmail,
                });

                if (!user) {
                    return res.status(401).send({
                        message: "Invalid email or password",
                    });
                }

                // Google accounts do not have a password
                if (!user.password) {
                    return res.status(401).send({
                        message:
                            "This account uses Google sign-in. Please continue with Google.",
                    });
                }

                // Compare password
                const isPasswordValid = await bcrypt.compare(
                    password,
                    user.password
                );

                if (!isPasswordValid) {
                    return res.status(401).send({
                        message: "Invalid email or password",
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
                    maxAge: 24 * 60 * 60 * 1000,
                });

                res.status(200).send({
                    message: "Login successful",
                    user: {
                        name: user.name,
                        email: user.email,
                        photoURL: user.photoURL || "",
                    },
                });
            } catch (error) {
                console.error("Login error:", error);

                res.status(500).send({
                    message: "Login failed",
                });
            }
        });

        // Google Login / Registration
        app.post("/google-login", async (req, res) => {
            try {
                const { idToken } = req.body;

                if (!idToken) {
                    return res.status(400).send({
                        message: "Google ID token is required",
                    });
                }

                // Verify Firebase ID token
                let decodedToken;

                try {
                    decodedToken = await adminAuth.verifyIdToken(idToken);
                } catch (error) {
                    return res.status(401).send({
                        message: "Invalid Google authentication token",
                    });
                }

                // Verify Google provider and email
                if (
                    decodedToken.firebase?.sign_in_provider !== "google.com" ||
                    !decodedToken.email ||
                    !decodedToken.email_verified
                ) {
                    return res.status(401).send({
                        message: "Google account verification failed",
                    });
                }

                const email = decodedToken.email.trim().toLowerCase();

                // Check whether user already exists
                let user = await usersCollection.findOne({ email });

                // Create account if it does not exist
                if (!user) {
                    user = {
                        name: decodedToken.name || "DriveFleet User",
                        email,
                        photoURL: decodedToken.picture || "",
                        authProvider: "google",
                        firebaseUid: decodedToken.uid,
                        createdAt: new Date(),
                    };

                    await usersCollection.insertOne(user);
                }

                // Generate existing DriveFleet JWT
                const token = jwt.sign(
                    { email: user.email },
                    process.env.JWT_SECRET,
                    { expiresIn: "1d" }
                );

                // Set HTTPOnly cookie
                res.cookie("token", token, {
                    httpOnly: true,
                    secure: process.env.NODE_ENV === "production",
                    sameSite: "lax",
                    maxAge: 24 * 60 * 60 * 1000,
                });

                res.status(200).send({
                    message: "Google login successful",
                    user: {
                        name: user.name,
                        email: user.email,
                        photoURL: user.photoURL || "",
                    },
                });
            } catch (error) {
                console.error("Google login error:", error);

                res.status(500).send({
                    message: "Google login failed",
                });
            }
        });

        // Logout
        app.post("/logout", (req, res) => {
            res.clearCookie("token", {
                httpOnly: true,
                secure: process.env.NODE_ENV === "production",
                sameSite: "lax",
            });

            res.send({
                message: "Logout successful",
            });
        });

        // Get All Cars
        app.get("/cars", async (req, res) => {
            try {
                const cars = await carsCollection.find().toArray();
                res.send(cars);
            } catch (error) {
                console.error("Get cars error:", error);

                res.status(500).send({
                    message: "Failed to fetch cars",
                });
            }
        });

        // Add a Car
        app.post("/cars", verifyToken, async (req, res) => {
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
                    availability,
                } = req.body;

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
                        message: "Please provide all required car information",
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
                    createdAt: new Date(),
                };

                const result = await carsCollection.insertOne(carData);

                res.status(201).send({
                    message: "Car added successfully",
                    insertedId: result.insertedId,
                });
            } catch (error) {
                console.error("Add car error:", error);

                res.status(500).send({
                    message: "Failed to add car",
                });
            }
        });

        // Get Single Car by ID
        app.get("/cars/:id", async (req, res) => {
            try {
                const id = req.params.id;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid car ID",
                    });
                }

                const car = await carsCollection.findOne({
                    _id: new ObjectId(id),
                });

                if (!car) {
                    return res.status(404).send({
                        message: "Car not found",
                    });
                }

                res.send(car);
            } catch (error) {
                console.error("Get car details error:", error);

                res.status(500).send({
                    message: "Failed to fetch car details",
                });
            }
        });

        // Create Booking
        app.post("/bookings", verifyToken, async (req, res) => {
            try {
                const booking = {
                    ...req.body,
                    userEmail: req.user.email,
                    createdAt: new Date(),
                };

                const result = await bookingsCollection.insertOne(booking);

                await carsCollection.updateOne(
                    { _id: new ObjectId(booking.carId) },
                    { $inc: { booking_count: 1 } }
                );

                res.status(201).send({
                    message: "Booking created successfully",
                    bookingId: result.insertedId,
                });
            } catch (error) {
                console.error("Create booking error:", error);

                res.status(500).send({
                    message: "Failed to create booking",
                });
            }
        });

        // Get My Bookings
        app.get("/my-bookings", verifyToken, async (req, res) => {
            try {
                const bookings = await bookingsCollection
                    .find({ userEmail: req.user.email })
                    .toArray();

                res.send(bookings);
            } catch (error) {
                console.error("Get bookings error:", error);

                res.status(500).send({
                    message: "Failed to fetch bookings",
                });
            }
        });

        // Cancel Booking
        app.delete("/bookings/:id", verifyToken, async (req, res) => {
            try {
                const id = req.params.id;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid booking ID",
                    });
                }

                const booking = await bookingsCollection.findOne({
                    _id: new ObjectId(id),
                    userEmail: req.user.email,
                });

                if (!booking) {
                    return res.status(404).send({
                        message: "Booking not found",
                    });
                }

                await bookingsCollection.deleteOne({
                    _id: new ObjectId(id),
                    userEmail: req.user.email,
                });

                await carsCollection.updateOne(
                    { _id: new ObjectId(booking.carId) },
                    { $inc: { booking_count: -1 } }
                );

                res.send({
                    message: "Booking cancelled successfully",
                });
            } catch (error) {
                console.error("Cancel booking error:", error);

                res.status(500).send({
                    message: "Failed to cancel booking",
                });
            }
        });

        // Get Logged-in User Email
        app.get("/me", verifyToken, (req, res) => {
            res.send({
                email: req.user.email,
            });
        });

        // Get Logged-in User Profile
        app.get("/profile", verifyToken, async (req, res) => {
            try {
                const user = await usersCollection.findOne(
                    { email: req.user.email },
                    {
                        projection: {
                            password: 0,
                        },
                    }
                );

                if (!user) {
                    return res.status(404).send({
                        message: "User not found",
                    });
                }

                res.send(user);
            } catch (error) {
                console.error("Get profile error:", error);

                res.status(500).send({
                    message: "Failed to fetch profile",
                });
            }
        });

        // Update Logged-in User Profile
        app.patch("/profile", verifyToken, async (req, res) => {
            try {
                const { name, photoURL } = req.body;

                if (typeof name !== "string" || !name.trim()) {
                    return res.status(400).send({
                        message: "Name is required",
                    });
                }

                if (typeof photoURL !== "string") {
                    return res.status(400).send({
                        message: "Invalid profile photo URL",
                    });
                }

                const updatedProfile = {
                    name: name.trim(),
                    photoURL: photoURL.trim(),
                    updatedAt: new Date(),
                };

                const result = await usersCollection.updateOne(
                    { email: req.user.email },
                    { $set: updatedProfile }
                );

                if (result.matchedCount === 0) {
                    return res.status(404).send({
                        message: "User not found",
                    });
                }

                res.send({
                    message: "Profile updated successfully",
                    profile: {
                        name: updatedProfile.name,
                        email: req.user.email,
                        photoURL: updatedProfile.photoURL,
                    },
                });
            } catch (error) {
                console.error("Update profile error:", error);

                res.status(500).send({
                    message: "Failed to update profile",
                });
            }
        });

        // Get Cars Added by Logged-in User
        app.get("/my-cars", verifyToken, async (req, res) => {
            try {
                const myCars = await carsCollection
                    .find({ ownerEmail: req.user.email })
                    .toArray();

                res.send(myCars);
            } catch (error) {
                console.error("Get my cars error:", error);

                res.status(500).send({
                    message: "Failed to fetch your cars",
                });
            }
        });

        // Update Car
        app.put("/cars/:id", verifyToken, async (req, res) => {
            try {
                const { id } = req.params;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid car ID",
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
                    availability,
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
                    availability: availability === true,
                };

                const result = await carsCollection.updateOne(
                    {
                        _id: new ObjectId(id),
                        ownerEmail: req.user.email,
                    },
                    {
                        $set: updatedCar,
                    }
                );

                if (result.matchedCount === 0) {
                    return res.status(404).send({
                        message: "Car not found or you are not the owner",
                    });
                }

                res.send({
                    message: "Car updated successfully",
                });
            } catch (error) {
                console.error("Update car error:", error);

                res.status(500).send({
                    message: "Failed to update car",
                });
            }
        });

        // Delete Car
        app.delete("/cars/:id", verifyToken, async (req, res) => {
            try {
                const { id } = req.params;

                if (!ObjectId.isValid(id)) {
                    return res.status(400).send({
                        message: "Invalid car ID",
                    });
                }

                const result = await carsCollection.deleteOne({
                    _id: new ObjectId(id),
                    ownerEmail: req.user.email,
                });

                if (result.deletedCount === 0) {
                    return res.status(404).send({
                        message: "Car not found or you are not the owner",
                    });
                }

                res.send({
                    message: "Car deleted successfully",
                });
            } catch (error) {
                console.error("Delete car error:", error);

                res.status(500).send({
                    message: "Failed to delete car",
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
