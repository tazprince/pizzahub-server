import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import dotenv from "dotenv";
import { createRemoteJWKSet, jwtVerify } from "jose";

dotenv.config();

const app = express();

const PORT = process.env.PORT || 8000;

app.use(
  cors({
    origin: process.env.CLIENT_URL,
    credentials: true,
  }),
);

app.use(express.json());

const client = new MongoClient(process.env.MONGODB_URI);

let db;
let JWKS;

export async function connectToMongoDB() {
  try {
    await client.connect();

    db = client.db("pizzahub");

    console.log("MongoDB Connected Successfully!");

    return db;
  } catch (error) {
    console.error("MongoDB Connection Failed:", error);
    process.exit(1);
  }
}

// JWT Verification Middleware
const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).send({
        message: "Unauthorized access",
      });
    }

    const token = authHeader.split(" ")[1];

    if (!JWKS) {
      JWKS = createRemoteJWKSet(
        new URL("/api/auth/jwks", process.env.AUTH_BASE_URL),
      );
    }

    const { payload } = await jwtVerify(token, JWKS, {
      issuer: process.env.AUTH_BASE_URL,
      audience: process.env.AUTH_BASE_URL,
    });

    // Find User by MongoDB ObjectId
    const userId = payload.sub;

    if (!userId || !ObjectId.isValid(userId)) {
      return res.status(401).send({
        message: "Invalid User ID",
      });
    }

    const user = await db.collection("user").findOne({
      _id: new ObjectId(userId),
    });

    if (!user) {
      return res.status(401).send({
        message: "User not found",
      });
    }

    if (user.isBlocked) {
      return res.status(403).send({
        message: "Your account has been blocked",
      });
    }

    req.user = user;

    next();
  } catch (error) {
    console.error("JWT Verification Error:", error.message);

    return res.status(401).send({
      message: "Invalid or expired token",
    });
  }
};

// Role Verification Middleware
const verifyRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).send({
        message: "Forbidden: You do not have permission",
      });
    }

    next();
  };
};

// Public Route
app.get("/", (req, res) => {
  res.send("PizzaHub Server is Running!");
});

// Protected Profile Route (test)
app.get("/api/profile", verifyToken, (req, res) => {
  res.send({
    message: "Profile loaded successfully",
    user: {
      id: req.user._id.toString(),
      name: req.user.name,
      email: req.user.email,
      role: req.user.role,
    },
  });
});

// Admin Only
app.get("/api/admin/check", verifyToken, verifyRole("admin"), (req, res) => {
  res.send({ message: "Welcome Admin!" });
});

// Vendor Only
app.get("/api/vendor/check", verifyToken, verifyRole("vendor"), (req, res) => {
  res.send({ message: "Welcome Vendor!" });
});

// Customer Only
app.get(
  "/api/customer/check",
  verifyToken,
  verifyRole("customer"),
  (req, res) => {
    res.send({ message: "Welcome Customer!" });
  },
);


/* ================================
   MENU ITEMS APIs
================================ */

// CREATE MENU ITEM - Vendor Only
app.post("/api/menu", verifyToken, verifyRole("vendor"), async (req, res) => {
  try {
    const {
      itemName,
      category,
      description,
      price,
      location,
      images,
    } = req.body;

    // Required field validation
    if (
      !itemName ||
      !category ||
      !description ||
      !price ||
      !location ||
      !Array.isArray(images) ||
      images.length === 0
    ) {
      return res.status(400).send({
        message: "All required fields must be provided",
      });
    }

    if (
      typeof itemName !== "string" ||
      typeof category !== "string" ||
      typeof description !== "string" ||
      typeof location !== "string" ||
      !Number.isFinite(Number(price)) ||
      Number(price) <= 0 ||
      !images.every((image) => typeof image === "string" && image.trim())
    ) {
      return res.status(400).send({
        message: "Invalid menu item data",
      });
    }

    const newItem = {
      vendorId: req.user._id.toString(),
      itemName: itemName.trim(),
      category: category.trim(),
      description: description.trim(),
      price: Number(price),
      location: location.trim(),
      images,
      status: "pending",
      isAvailable: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await db.collection("menuItems").insertOne(newItem);

    res.status(201).send({
      message: "Menu item submitted successfully. Waiting for admin approval.",
      insertedId: result.insertedId,
    });
  } catch (error) {
    console.error("Create Menu Item Error:", error);

    res.status(500).send({
      message: "Failed to create menu item",
    });
  }
});

// GET PUBLIC MENU ITEMS
// Search, category, location and price sorting
app.get("/api/menu", async (req, res) => {
  try {
    const {
      search,
      category,
      location,
      sort,
    } = req.query;

    const query = {
      status: "approved",
      isAvailable: true,
    };

    if (search) {
      query.itemName = {
        $regex: String(search).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
        $options: "i",
      };
    }

    if (category) {
      query.category = String(category);
    }

    if (location) {
      query.location = {
        $regex: String(location).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
        $options: "i",
      };
    }

    let sortOption = { createdAt: -1 };

    if (sort === "price-asc") {
      sortOption = { price: 1 };
    } else if (sort === "price-desc") {
      sortOption = { price: -1 };
    }

    const items = await db
      .collection("menuItems")
      .find(query)
      .sort(sortOption)
      .toArray();

    res.send({
      message: "Menu items loaded successfully",
      total: items.length,
      items,
    });
  } catch (error) {
    console.error("Get Menu Error:", error);

    res.status(500).send({
      message: "Failed to load menu items",
    });
  }
});

// GET SINGLE MENU ITEM - Logged-in users only
app.get("/api/menu/:id", verifyToken, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        message: "Invalid menu item ID",
      });
    }

    const item = await db.collection("menuItems").findOne({
      _id: new ObjectId(id),
      status: "approved",
      isAvailable: true,
    });

    if (!item) {
      return res.status(404).send({
        message: "Menu item not found or unavailable",
      });
    }

    res.send({
      message: "Menu item loaded successfully",
      item,
    });
  } catch (error) {
    console.error("Get Menu Item Error:", error);

    res.status(500).send({
      message: "Failed to load menu item",
    });
  }
});

// GET VENDOR'S OWN MENU ITEMS
app.get(
  "/api/vendor/menu",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const items = await db
        .collection("menuItems")
        .find({
          vendorId: req.user._id.toString(),
        })
        .sort({ createdAt: -1 })
        .toArray();

      res.send({
        message: "Your menu items loaded successfully",
        total: items.length,
        items,
      });
    } catch (error) {
      console.error("Vendor Menu Error:", error);

      res.status(500).send({
        message: "Failed to load your menu items",
      });
    }
  }
);



const startServer = async () => {
  await connectToMongoDB();

  app.listen(PORT, () => {
    console.log(`PizzaHub Server running on port ${PORT}`);
  });
};

startServer();
