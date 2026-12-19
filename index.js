import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import dotenv from "dotenv";
import multer from "multer";
import Stripe from "stripe";
import { createRemoteJWKSet, jwtVerify } from "jose";

dotenv.config();
if (!process.env.STRIPE_SECRET_KEY) {
  throw new Error("STRIPE_SECRET_KEY is missing from .env");
}
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const app = express();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024,
  },
  fileFilter: (req, file, cb) => {
    if (!file.mimetype.startsWith("image/")) {
      return cb(new Error("Only image files are allowed"));
    }

    cb(null, true);
  },
});

const PORT = process.env.PORT || 8000;

const allowedOrigins = [
  "http://localhost:3000",
  "https://pizzahub-client-roan.vercel.app",
  process.env.CLIENT_URL,
].filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (
        !origin ||
        allowedOrigins.includes(origin) ||
        origin.endsWith(".vercel.app")
      ) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
  }),
);

app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  }),
);

app.use(async (req, res, next) => {
  try {
    const database = await connectToMongoDB();

    console.log("DATABASE CONNECTED:", !!database);
    console.log("DB VARIABLE:", !!db);

    next();
  } catch (error) {
    console.error("Database middleware error:", error);

    res.status(503).send({
      message: "Database connection unavailable",
    });
  }
});

let client;
let db;
let connectionPromise;
let JWKS;

export async function connectToMongoDB() {
  if (db) return db;

  if (!connectionPromise) {
    connectionPromise = (async () => {
      if (!process.env.MONGODB_URI) {
        throw new Error("MONGODB_URI is missing");
      }

      if (!client) {
        client = new MongoClient(process.env.MONGODB_URI);
      }

      await client.connect();

      db = client.db("pizzahub");

      await db.collection("transactions").createIndex(
        { stripeSessionId: 1 },
        { unique: true }
      );

      console.log("MongoDB Connected Successfully!");

      return db;
    })().catch((error) => {
      connectionPromise = null;
      client = null;

      console.error("MongoDB Connection Failed:", error);

      throw error;
    });
  }

  return connectionPromise;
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
    const { itemName, category, description, price, location, images } =
      req.body;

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

// Get Approved and Available Menu Items
app.get("/api/menu", async (req, res) => {
  try {
    const { search, category, location, sort } = req.query;

    const filter = {
      status: "approved",
      isAvailable: true,
    };

    if (search) {
      filter.itemName = {
        $regex: search,
        $options: "i",
      };
    }

    if (category) {
      filter.category = category;
    }

    if (location) {
      filter.location = {
        $regex: location,
        $options: "i",
      };
    }

    let sortOption = {};

    if (sort === "price-asc") {
      sortOption = { price: 1 };
    } else if (sort === "price-desc") {
      sortOption = { price: -1 };
    } else {
      sortOption = { createdAt: -1 };
    }

    const items = await db
      .collection("menuItems")
      .aggregate([
        {
          $match: filter,
        },
        {
          $addFields: {
            vendorObjectId: {
              $convert: {
                input: "$vendorId",
                to: "objectId",
                onError: null,
                onNull: null,
              },
            },
          },
        },
        {
          $lookup: {
            from: "user",
            localField: "vendorObjectId",
            foreignField: "_id",
            as: "vendor",
          },
        },
        {
          $unwind: {
            path: "$vendor",
            preserveNullAndEmptyArrays: true,
          },
        },
        {
          $set: {
            vendor: {
              name: "$vendor.name",
              image: "$vendor.image",
              businessName: "$vendor.businessName",
              subscriptionPlan: "$vendor.subscriptionPlan",
            },
          },
        },
        {
          $unset: "vendorObjectId",
        },
        {
          $sort: sortOption,
        },
      ])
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
  },
);

/* ================================
   UPDATE MENU ITEM - Vendor Only
================================ */

app.patch(
  "/api/menu/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid menu item ID",
        });
      }

      const { itemName, category, description, price, location, images } =
        req.body;

      const updateData = {};

      if (itemName !== undefined) {
        if (typeof itemName !== "string" || !itemName.trim()) {
          return res.status(400).send({ message: "Invalid item name" });
        }
        updateData.itemName = itemName.trim();
      }

      if (category !== undefined) {
        if (typeof category !== "string" || !category.trim()) {
          return res.status(400).send({ message: "Invalid category" });
        }
        updateData.category = category.trim();
      }

      if (description !== undefined) {
        if (typeof description !== "string" || !description.trim()) {
          return res.status(400).send({ message: "Invalid description" });
        }
        updateData.description = description.trim();
      }

      if (price !== undefined) {
        if (!Number.isFinite(Number(price)) || Number(price) <= 0) {
          return res.status(400).send({ message: "Invalid price" });
        }
        updateData.price = Number(price);
      }

      if (location !== undefined) {
        if (typeof location !== "string" || !location.trim()) {
          return res.status(400).send({ message: "Invalid location" });
        }
        updateData.location = location.trim();
      }

      if (images !== undefined) {
        if (
          !Array.isArray(images) ||
          images.length === 0 ||
          !images.every((image) => typeof image === "string" && image.trim())
        ) {
          return res.status(400).send({ message: "Invalid images" });
        }
        updateData.images = images;
      }

      if (Object.keys(updateData).length === 0) {
        return res.status(400).send({
          message: "No valid fields provided for update",
        });
      }

      // Vendor can update only their own item
      const result = await db.collection("menuItems").updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user._id.toString(),
        },
        {
          $set: {
            ...updateData,
            status: "pending",
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        return res.status(404).send({
          message: "Menu item not found or you do not own this item",
        });
      }

      res.send({
        message: "Menu item updated. Waiting for admin approval again.",
      });
    } catch (error) {
      console.error("Update Menu Item Error:", error);

      res.status(500).send({
        message: "Failed to update menu item",
      });
    }
  },
);

/* ================================
   DELETE MENU ITEM - Vendor Only
================================ */

app.delete(
  "/api/menu/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid menu item ID",
        });
      }

      const result = await db.collection("menuItems").deleteOne({
        _id: new ObjectId(id),
        vendorId: req.user._id.toString(),
      });

      if (result.deletedCount === 0) {
        return res.status(404).send({
          message: "Menu item not found or you do not own this item",
        });
      }

      res.send({
        message: "Menu item deleted successfully",
      });
    } catch (error) {
      console.error("Delete Menu Item Error:", error);

      res.status(500).send({
        message: "Failed to delete menu item",
      });
    }
  },
);

/* ================================
   UPDATE ITEM AVAILABILITY - Vendor Only
================================ */

app.patch(
  "/api/menu/:id/availability",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { isAvailable } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid menu item ID",
        });
      }

      if (typeof isAvailable !== "boolean") {
        return res.status(400).send({
          message: "isAvailable must be true or false",
        });
      }

      const item = await db.collection("menuItems").findOne({
        _id: new ObjectId(id),
        vendorId: req.user._id.toString(),
      });

      if (!item) {
        return res.status(404).send({
          message: "Menu item not found or you do not own this item",
        });
      }

      // Only approved items can be made available
      if (isAvailable && item.status !== "approved") {
        return res.status(400).send({
          message: "Only approved items can be made available",
        });
      }

      // Free plan can have maximum 3 active approved items
      if (
        isAvailable &&
        item.status === "approved" &&
        req.user.subscriptionPlan !== "premium" &&
        !item.isAvailable
      ) {
        const activeCount = await db.collection("menuItems").countDocuments({
          vendorId: req.user._id.toString(),
          status: "approved",
          isAvailable: true,
        });

        if (activeCount >= 3) {
          return res.status(403).send({
            message:
              "Free plan allows only 3 active menu items. Upgrade to Premium for unlimited items",
          });
        }
      }

      await db.collection("menuItems").updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user._id.toString(),
        },
        {
          $set: {
            isAvailable,
            updatedAt: new Date(),
          },
        },
      );

      res.send({
        message: `Menu item ${
          isAvailable ? "activated" : "deactivated"
        } successfully`,
      });
    } catch (error) {
      console.error("Availability Update Error:", error);

      res.status(500).send({
        message: "Failed to update item availability",
      });
    }
  },
);

/* ================================
   VENDOR DASHBOARD STATISTICS
================================ */

app.get(
  "/api/vendor/dashboard-stats",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const vendorId = req.user._id.toString();

      // Check whether Premium subscription is currently active
      const isPremium =
        req.user.subscriptionPlan === "premium" &&
        (!req.user.subscriptionExpiresAt ||
          new Date(req.user.subscriptionExpiresAt) > new Date());

      const [
        totalMenuItems,
        activeMenuItems,
        pendingMenuItems,
        pendingOrders,
        acceptedOrders,
        rejectedOrders,
        cancelledOrders,
      ] = await Promise.all([
        db.collection("menuItems").countDocuments({ vendorId }),

        db.collection("menuItems").countDocuments({
          vendorId,
          status: "approved",
          isAvailable: true,
        }),

        db.collection("menuItems").countDocuments({
          vendorId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "accepted",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "rejected",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "cancelled",
        }),
      ]);

      res.send({
        message: "Vendor dashboard statistics loaded successfully",
        stats: {
          totalMenuItems,
          activeMenuItems,
          pendingMenuItems,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          cancelledOrders,
          subscriptionPlan: isPremium ? "premium" : "free",
        },
        orderChart: [
          { status: "Pending", count: pendingOrders },
          { status: "Accepted", count: acceptedOrders },
          { status: "Rejected", count: rejectedOrders },
          { status: "Cancelled", count: cancelledOrders },
        ],
      });
    } catch (error) {
      console.error("Vendor Dashboard Stats Error:", error);

      res.status(500).send({
        message: "Failed to load vendor dashboard statistics",
      });
    }
  },
);

/* ================================
   CUSTOMER DASHBOARD STATISTICS
================================ */

app.get(
  "/api/customer/dashboard-stats",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const customerId = req.user._id.toString();

      const [
        totalOrders,
        pendingOrders,
        acceptedOrders,
        rejectedOrders,
        cancelledOrders,
      ] = await Promise.all([
        db.collection("orders").countDocuments({ customerId }),

        db.collection("orders").countDocuments({
          customerId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "accepted",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "rejected",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "cancelled",
        }),
      ]);

      res.send({
        message: "Customer dashboard statistics loaded successfully",
        stats: {
          totalOrders,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          cancelledOrders,
        },
        orderChart: [
          { status: "Pending", count: pendingOrders },
          { status: "Accepted", count: acceptedOrders },
          { status: "Rejected", count: rejectedOrders },
          { status: "Cancelled", count: cancelledOrders },
        ],
      });
    } catch (error) {
      console.error("Customer Dashboard Stats Error:", error);

      res.status(500).send({
        message: "Failed to load customer dashboard statistics",
      });
    }
  },
);

// Admin: Get Menu Items for Review
app.get(
  "/api/admin/menu",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const status = req.query.status || "pending";

      if (!["pending", "approved", "rejected"].includes(status)) {
        return res.status(400).send({
          message: "Invalid menu status",
        });
      }

      const items = await db
        .collection("menuItems")
        .find({ status })
        .sort({ createdAt: -1 })
        .toArray();

      res.send({
        message: "Menu items loaded successfully",
        total: items.length,
        items,
      });
    } catch (error) {
      res.status(500).send({
        message: "Failed to load menu items",
      });
    }
  },
);

/* ================================
   ORDER APIs
================================ */

// 1. CREATE ORDER - Customer Only
app.post(
  "/api/orders",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { menuItemId, deliveryDate, deliveryAddress, customerMessage } =
        req.body;

      if (
        !menuItemId ||
        !deliveryDate ||
        typeof deliveryAddress !== "string" ||
        !deliveryAddress.trim()
      ) {
        return res.status(400).send({
          message: "Menu item, delivery date and address are required",
        });
      }

      if (!ObjectId.isValid(menuItemId)) {
        return res.status(400).send({
          message: "Invalid menu item ID",
        });
      }

      const parsedDate = new Date(deliveryDate);

      if (Number.isNaN(parsedDate.getTime()) || parsedDate <= new Date()) {
        return res.status(400).send({
          message: "Please select a valid future delivery date",
        });
      }

      const menuItem = await db.collection("menuItems").findOne({
        _id: new ObjectId(menuItemId),
        status: "approved",
        isAvailable: true,
      });

      if (!menuItem) {
        return res.status(404).send({
          message: "Menu item not found or unavailable",
        });
      }

      const customerId = req.user._id.toString();

      const existingOrder = await db.collection("orders").findOne({
        customerId,
        menuItemId: menuItem._id.toString(),
        deliveryDate: parsedDate,
        status: { $in: ["pending", "accepted"] },
      });

      if (existingOrder) {
        return res.status(409).send({
          message: "You already have an active order for this item and date",
        });
      }

      const newOrder = {
        customerId,
        customerInfo: {
          name: req.user.name,
          email: req.user.email,
        },
        vendorId: menuItem.vendorId,
        menuItemId: menuItem._id.toString(),
        itemInfo: {
          itemName: menuItem.itemName,
          image: menuItem.images?.[0] || "",
          price: menuItem.price,
        },
        deliveryDate: parsedDate,
        deliveryAddress: deliveryAddress.trim(),
        customerMessage: customerMessage?.trim() || "",
        status: "pending",
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await db.collection("orders").insertOne(newOrder);

      res.status(201).send({
        message: "Order placed successfully",
        orderId: result.insertedId,
      });
    } catch (error) {
      console.error("Create Order Error:", error);
      res.status(500).send({
        message: "Failed to place order",
      });
    }
  },
);

// 2. GET CUSTOMER'S OWN ORDERS
app.get(
  "/api/customer/orders",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const orders = await db
        .collection("orders")
        .aggregate([
          {
            $match: {
              customerId: req.user._id.toString(),
            },
          },
          {
            $addFields: {
              vendorObjectId: {
                $convert: {
                  input: "$vendorId",
                  to: "objectId",
                  onError: null,
                  onNull: null,
                },
              },
            },
          },
          {
            $lookup: {
              from: "user",
              localField: "vendorObjectId",
              foreignField: "_id",
              as: "vendor",
            },
          },
          {
            $unwind: {
              path: "$vendor",
              preserveNullAndEmptyArrays: true,
            },
          },
          {
            $set: {
              vendor: {
                name: "$vendor.name",
                image: "$vendor.image",
                businessName: "$vendor.businessName",
              },
            },
          },
          {
            $unset: "vendorObjectId",
          },
          {
            $sort: { createdAt: -1 },
          },
        ])
        .toArray();

      res.send({
        message: "Your orders loaded successfully",
        total: orders.length,
        orders,
      });
    } catch (error) {
      console.error("Customer Orders Error:", error);
      res.status(500).send({
        message: "Failed to load your orders",
      });
    }
  },
);

// 3. GET VENDOR'S CUSTOMER ORDERS
app.get(
  "/api/vendor/orders",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const orders = await db
        .collection("orders")
        .find({
          vendorId: req.user._id.toString(),
        })
        .sort({ createdAt: -1 })
        .toArray();

      res.send({
        message: "Customer orders loaded successfully",
        total: orders.length,
        orders,
      });
    } catch (error) {
      console.error("Vendor Orders Error:", error);
      res.status(500).send({
        message: "Failed to load customer orders",
      });
    }
  },
);

// 4. ACCEPT OR REJECT ORDER - Vendor Only
app.patch(
  "/api/vendor/orders/:id/status",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid order ID",
        });
      }

      if (!["accepted", "rejected"].includes(status)) {
        return res.status(400).send({
          message: "Status must be accepted or rejected",
        });
      }

      const result = await db.collection("orders").updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user._id.toString(),
          status: "pending",
        },
        {
          $set: {
            status,
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        return res.status(404).send({
          message: "Pending order not found or you do not own this order",
        });
      }

      res.send({
        message: `Order ${status} successfully`,
      });
    } catch (error) {
      console.error("Order Status Update Error:", error);
      res.status(500).send({
        message: "Failed to update order status",
      });
    }
  },
);

// 5. CANCEL ORDER - Customer Only
app.patch(
  "/api/orders/:id/cancel",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid order ID",
        });
      }

      const result = await db.collection("orders").updateOne(
        {
          _id: new ObjectId(id),
          customerId: req.user._id.toString(),
          status: "pending",
        },
        {
          $set: {
            status: "cancelled",
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        return res.status(404).send({
          message: "Pending order not found or you cannot cancel this order",
        });
      }

      res.send({
        message: "Order cancelled successfully",
      });
    } catch (error) {
      console.error("Cancel Order Error:", error);
      res.status(500).send({
        message: "Failed to cancel order",
      });
    }
  },
);

/* ================================
   VENDOR DASHBOARD STATISTICS
================================ */

app.get(
  "/api/vendor/dashboard-stats",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const vendorId = req.user._id.toString();

      const [
        totalMenuItems,
        activeMenuItems,
        pendingMenuItems,
        pendingOrders,
        acceptedOrders,
        rejectedOrders,
      ] = await Promise.all([
        db.collection("menuItems").countDocuments({ vendorId }),

        db.collection("menuItems").countDocuments({
          vendorId,
          status: "approved",
          isAvailable: true,
        }),

        db.collection("menuItems").countDocuments({
          vendorId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "accepted",
        }),

        db.collection("orders").countDocuments({
          vendorId,
          status: "rejected",
        }),
      ]);

      res.send({
        message: "Vendor dashboard statistics loaded successfully",
        stats: {
          totalMenuItems,
          activeMenuItems,
          pendingMenuItems,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          subscriptionPlan: req.user.subscriptionPlan || "free",
        },
      });
    } catch (error) {
      console.error("Vendor Dashboard Stats Error:", error);

      res.status(500).send({
        message: "Failed to load vendor dashboard statistics",
      });
    }
  },
);

/* ================================
   CUSTOMER DASHBOARD STATISTICS
================================ */

app.get(
  "/api/customer/dashboard-stats",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const customerId = req.user._id.toString();

      const [
        totalOrders,
        pendingOrders,
        acceptedOrders,
        rejectedOrders,
        cancelledOrders,
      ] = await Promise.all([
        db.collection("orders").countDocuments({ customerId }),

        db.collection("orders").countDocuments({
          customerId,
          status: "pending",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "accepted",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "rejected",
        }),

        db.collection("orders").countDocuments({
          customerId,
          status: "cancelled",
        }),
      ]);

      res.send({
        message: "Customer dashboard statistics loaded successfully",
        stats: {
          totalOrders,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          cancelledOrders,
        },
      });
    } catch (error) {
      console.error("Customer Dashboard Stats Error:", error);

      res.status(500).send({
        message: "Failed to load customer dashboard statistics",
      });
    }
  },
);

// Admin: Get All Users
app.get(
  "/api/admin/users",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const users = await db
        .collection("user")
        .find(
          {},
          {
            projection: {
              name: 1,
              email: 1,
              image: 1,
              role: 1,
              isBlocked: 1,
              businessName: 1,
              subscriptionPlan: 1,
              createdAt: 1,
            },
          },
        )
        .sort({ createdAt: -1 })
        .toArray();

      res.send({
        success: true,
        total: users.length,
        users,
      });
    } catch (error) {
      console.error("Admin users error:", error);
      res.status(500).send({
        message: "Failed to load users",
      });
    }
  },
);

// Admin: Block or Unblock User
app.patch(
  "/api/admin/users/:id/status",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { isBlocked } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid user ID",
        });
      }

      if (typeof isBlocked !== "boolean") {
        return res.status(400).send({
          message: "isBlocked must be true or false",
        });
      }

      const usersCollection = db.collection("user");
      const targetUser = await usersCollection.findOne({
        _id: new ObjectId(id),
      });

      if (!targetUser) {
        return res.status(404).send({
          message: "User not found",
        });
      }

      if (targetUser._id.toString() === req.user._id.toString()) {
        return res.status(403).send({
          message: "You cannot block yourself",
        });
      }

      if (targetUser.role === "admin") {
        return res.status(403).send({
          message: "You cannot block another admin",
        });
      }

      await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        {
          $set: {
            isBlocked,
            updatedAt: new Date(),
          },
        },
      );

      res.send({
        success: true,
        message: isBlocked
          ? "User blocked successfully"
          : "User unblocked successfully",
      });
    } catch (error) {
      console.error("User status update error:", error);
      res.status(500).send({
        message: "Failed to update user status",
      });
    }
  },
);

// Admin: Dashboard Statistics
app.get(
  "/api/admin/dashboard-stats",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const usersCollection = db.collection("user");
      const menuCollection = db.collection("menuItems");
      const ordersCollection = db.collection("orders");

      const [
        totalUsers,
        totalVendors,
        totalCustomers,
        blockedUsers,
        totalMenuItems,
        pendingMenuItems,
        approvedMenuItems,
        rejectedMenuItems,
        totalOrders,
        pendingOrders,
        acceptedOrders,
        rejectedOrders,
        cancelledOrders,
      ] = await Promise.all([
        usersCollection.countDocuments(),
        usersCollection.countDocuments({ role: "vendor" }),
        usersCollection.countDocuments({ role: "customer" }),
        usersCollection.countDocuments({ isBlocked: true }),

        menuCollection.countDocuments(),
        menuCollection.countDocuments({ status: "pending" }),
        menuCollection.countDocuments({ status: "approved" }),
        menuCollection.countDocuments({ status: "rejected" }),

        ordersCollection.countDocuments(),
        ordersCollection.countDocuments({ status: "pending" }),
        ordersCollection.countDocuments({ status: "accepted" }),
        ordersCollection.countDocuments({ status: "rejected" }),
        ordersCollection.countDocuments({ status: "cancelled" }),
      ]);

      res.send({
        success: true,
        stats: {
          totalUsers,
          totalVendors,
          totalCustomers,
          blockedUsers,
          totalMenuItems,
          pendingMenuItems,
          approvedMenuItems,
          rejectedMenuItems,
          totalOrders,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
          cancelledOrders,
        },
      });
    } catch (error) {
      console.error("Admin dashboard stats error:", error);

      res.status(500).send({
        message: "Failed to load admin dashboard statistics",
      });
    }
  },
);

// Admin: Approve or Reject Menu Item
app.patch(
  "/api/admin/menu/:id/status",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          message: "Invalid menu item ID",
        });
      }

      if (!["approved", "rejected"].includes(status)) {
        return res.status(400).send({
          message: "Status must be approved or rejected",
        });
      }

      const menuItem = await db.collection("menuItems").findOne({
        _id: new ObjectId(id),
      });

      if (!menuItem) {
        return res.status(404).send({
          message: "Menu item not found",
        });
      }

      if (menuItem.status !== "pending") {
        return res.status(400).send({
          message: "Only pending items can be reviewed",
        });
      }

      // Free plan: maximum 3 active approved items
      //over 3 items need to
      if (status === "approved") {
        const vendor = await db.collection("user").findOne({
          _id: new ObjectId(menuItem.vendorId),
        });

        if (!vendor) {
          return res.status(404).send({
            message: "Vendor not found",
          });
        }

        const isPremium = vendor.subscriptionPlan === "premium";

        if (!isPremium) {
          const activeItems = await db.collection("menuItems").countDocuments({
            vendorId: menuItem.vendorId,
            status: "approved",
            isAvailable: true,
          });

          if (activeItems >= 3) {
            return res.status(403).send({
              message:
                "Free plan allows only 3 active menu items. Vendor needs Premium.",
            });
          }
        }
      }

      const result = await db.collection("menuItems").updateOne(
        {
          _id: new ObjectId(id),
          status: "pending",
        },
        {
          $set: {
            status,
            updatedAt: new Date(),
          },
        },
      );

      if (result.modifiedCount === 0) {
        return res.status(400).send({
          message: "Menu item could not be updated",
        });
      }

      res.send({
        message: `Menu item ${status} successfully`,
      });
    } catch (error) {
      console.error("Admin Menu Review Error:", error);

      res.status(500).send({
        message: "Failed to review menu item",
      });
    }
  },
);

// Update Own Profile
//profile check
app.patch("/api/profile", verifyToken, async (req, res) => {
  try {
    const { name, image, businessName } = req.body;

    if (!name || typeof name !== "string" || name.trim().length < 2) {
      return res.status(400).send({
        message: "Name must contain at least 2 characters",
      });
    }

    if (image && typeof image !== "string") {
      return res.status(400).send({
        message: "Invalid profile image",
      });
    }

    const updateData = {
      name: name.trim(),
      updatedAt: new Date(),
    };

    if (image !== undefined) {
      updateData.image = image.trim();
    }

    if (req.user.role === "vendor" && businessName !== undefined) {
      if (typeof businessName !== "string" || businessName.trim().length < 2) {
        return res.status(400).send({
          message: "Business name must contain at least 2 characters",
        });
      }

      updateData.businessName = businessName.trim();
    }

    await db
      .collection("user")
      .updateOne({ _id: req.user._id }, { $set: updateData });

    const updatedUser = await db.collection("user").findOne(
      { _id: req.user._id },
      {
        projection: {
          name: 1,
          email: 1,
          image: 1,
          role: 1,
          businessName: 1,
          subscriptionPlan: 1,
        },
      },
    );

    res.send({
      success: true,
      message: "Profile updated successfully",
      user: updatedUser,
    });
  } catch (error) {
    console.error("Profile update error:", error);
    res.status(500).send({
      message: "Failed to update profile",
    });
  }
});

// Vendor: Upload Image to ImgBB
app.post(
  "/api/upload-image",
  verifyToken,
  verifyRole("vendor"),
  upload.single("image"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).send({
          message: "Please select an image",
        });
      }

      if (!process.env.IMGBB_API_KEY) {
        return res.status(500).send({
          message: "Image upload service is not configured",
        });
      }

      // Upload image directly to ImgBB
      const imageFormData = new FormData();
      imageFormData.append("image", selectedImage);

      const uploadRes = await fetch(
        `https://api.imgbb.com/1/upload?key=${process.env.NEXT_PUBLIC_IMGBB_API_KEY}`,
        {
          method: "POST",
          body: imageFormData,
        },
      );

      const uploadData = await uploadRes.json();

      if (!uploadRes.ok || !uploadData.success) {
        throw new Error(uploadData.error?.message || "Image upload failed");
      }

      const imageUrl = uploadData.data.display_url;

      res.send({
        success: true,
        message: "Image uploaded successfully",
        imageUrl: result.data.display_url,
      });
    } catch (error) {
      console.error("ImgBB upload error:", error);

      res.status(500).send({
        message: "Failed to upload image",
      });
    }
  },
);

/* ================================
   STRIPE CHECKOUT SESSION
================================ */
//session check

app.post(
  "/api/vendor/create-checkout-session",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      // Check Stripe configuration
      if (!process.env.STRIPE_PRICE_ID || !process.env.CLIENT_URL) {
        return res.status(500).send({
          success: false,
          message: "Stripe configuration is missing",
        });
      }

      // Check vendor email
      if (!req.user.email) {
        return res.status(400).send({
          success: false,
          message: "Vendor email is missing",
        });
      }

      // Prevent existing Premium vendors from purchasing again
      if (req.user.subscriptionPlan === "premium") {
        return res.status(400).send({
          success: false,
          message: "You already have a Premium subscription",
        });
      }

      const frontendUrl = process.env.CLIENT_URL.replace(/\/$/, "");

      // Create Stripe Checkout Session
      const checkoutSession = await stripe.checkout.sessions.create({
        mode: "payment",

        allowed_payment_method_types: ["card"],

        line_items: [
          {
            price: process.env.STRIPE_PRICE_ID,
            quantity: 1,
          },
        ],

        customer_email: req.user.email,

        metadata: {
          userId: req.user._id.toString(),
          userEmail: req.user.email,
          plan: "premium",
        },

        success_url: `${frontendUrl}/success?session_id={CHECKOUT_SESSION_ID}`,

        cancel_url: `${frontendUrl}/dashboard/vendor/subscription?canceled=true`,
      });

      return res.send({
        success: true,
        url: checkoutSession.url,
      });
    } catch (error) {
      console.error("Stripe Checkout Error:", error);

      return res.status(500).send({
        success: false,
        message: "Unable to create Stripe Checkout Session",
      });
    }
  },
);

/* ================================
   STRIPE PAYMENT VERIFICATION
================================ */

//verification added

app.post(
  "/api/vendor/verify-payment",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { session_id } = req.body;

      if (!session_id || typeof session_id !== "string") {
        return res.status(400).send({
          success: false,
          message: "Stripe Session ID is required",
        });
      }

      if (!process.env.STRIPE_SECRET_KEY || !process.env.STRIPE_PRICE_ID) {
        return res.status(500).send({
          success: false,
          message: "Stripe configuration is missing",
        });
      }

      // 1. Retrieve Checkout Session from Stripe
      const stripeResponse = await fetch(
        `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(session_id)}`,
        {
          headers: {
            Authorization: `Basic ${Buffer.from(
              `${process.env.STRIPE_SECRET_KEY}:`,
            ).toString("base64")}`,
          },
        },
      );

      const session = await stripeResponse.json();

      if (!stripeResponse.ok) {
        console.error("Stripe Session Error:", session);

        return res.status(400).send({
          success: false,
          message: "Unable to verify Stripe payment",
        });
      }

      // 2. Verify payment status
      if (
        session.status !== "complete" ||
        session.payment_status !== "paid" ||
        session.mode !== "payment"
      ) {
        return res.status(400).send({
          success: false,
          message: "Payment is not completed",
        });
      }

      // 3. Verify that this payment belongs to the logged-in vendor
      const vendorId = req.user._id.toString();

      if (session.metadata?.userId !== vendorId) {
        return res.status(403).send({
          success: false,
          message: "Payment does not belong to this vendor",
        });
      }

      const customerEmail =
        session.customer_details?.email || session.customer_email;

      if (
        !customerEmail ||
        customerEmail.toLowerCase() !== req.user.email.toLowerCase()
      ) {
        return res.status(403).send({
          success: false,
          message: "Customer email verification failed",
        });
      }

      // 4. Verify the actual purchased Price ID
      const lineItemsResponse = await fetch(
        `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(session_id)}/line_items`,
        {
          headers: {
            Authorization: `Basic ${Buffer.from(
              `${process.env.STRIPE_SECRET_KEY}:`,
            ).toString("base64")}`,
          },
        },
      );

      const lineItemsData = await lineItemsResponse.json();

      if (
        !lineItemsResponse.ok ||
        !lineItemsData.data?.some(
          (item) => item.price?.id === process.env.STRIPE_PRICE_ID,
        )
      ) {
        return res.status(400).send({
          success: false,
          message: "Invalid Premium product payment",
        });
      }

      // 5. Save transaction (duplicate-safe)
      await db.collection("transactions").updateOne(
        { stripeSessionId: session.id },
        {
          $setOnInsert: {
            vendorId: vendorId,
            plan: "premium",
            amount: session.amount_total / 100,
            currency: session.currency,
            stripeSessionId: session.id,
            stripeSubscriptionId: session.subscription || null,
            status: "completed",
            createdAt: new Date(),

            // Additional information
            paymentIntentId: session.payment_intent,
            customerEmail,
            productName: "PizzaHub Premium Lifetime",
          },
        },
        { upsert: true },
      );

      // 6. Activate Premium Lifetime only after verification
      await db.collection("user").updateOne(
        { _id: req.user._id },
        {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt: null,
            premiumActivatedAt: new Date(),
          },
        },
      );

      return res.send({
        success: true,
        message: "Premium Lifetime activated successfully",
        subscriptionPlan: "premium",
        subscriptionExpiresAt: null,
      });
    } catch (error) {
      console.error("Payment Verification Error:", error);

      return res.status(500).send({
        success: false,
        message: "Payment verification failed",
      });
    }
  },
);

// Stripe Webhook
app.post("/api/stripe-webhook", async (req, res) => {
  const signature = req.headers["stripe-signature"];

  let event;

  // 1. Verify Stripe signature
  try {
    if (!req.rawBody || !signature) {
      return res.status(400).send("Missing webhook body or signature");
    }

    event = stripe.webhooks.constructEvent(
      req.rawBody,
      signature,
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch (error) {
    console.error("Webhook Signature Error:", error.message);
    return res.status(400).send(`Webhook Error: ${error.message}`);
  }

  try {
    // 2. Handle successful Checkout
    if (event.type === "checkout.session.completed") {
      const session = event.data.object;

      if (
        session.payment_status !== "paid" ||
        session.mode !== "payment" ||
        session.metadata?.plan !== "premium"
      ) {
        return res.send({ received: true });
      }

      const userId = session.metadata.userId;

      const customerEmail =
        session.customer_details?.email || session.customer_email;

      if (!userId || !customerEmail) {
        return res.status(400).send("Missing customer information");
      }

      // 3. Verify purchased Price ID
      const lineItems = await stripe.checkout.sessions.listLineItems(
        session.id,
        { limit: 10 },
      );

      const validProduct = lineItems.data.some(
        (item) => item.price?.id === process.env.STRIPE_PRICE_ID,
      );

      if (!validProduct) {
        return res.status(400).send("Invalid Premium product");
      }

      // 4. Find the correct vendor
      const vendor = await db.collection("user").findOne({
        email: customerEmail,
      });

      if (
        !vendor ||
        vendor._id.toString() !== userId ||
        vendor.email.toLowerCase() !== customerEmail.toLowerCase()
      ) {
        return res.status(400).send("Vendor verification failed");
      }

      // 5. Save transaction (duplicate-safe)
      await db.collection("transactions").updateOne(
        { stripeSessionId: session.id },
        {
          $setOnInsert: {
            stripeSessionId: session.id,
            paymentIntentId: session.payment_intent,
            userId,
            customerEmail,
            amountTotal: session.amount_total,
            currency: session.currency,
            paymentStatus: session.payment_status,
            productName: "PizzaHub Premium Lifetime",
            createdAt: new Date(),
          },
        },
        { upsert: true },
      );

      // 6. Activate Premium Lifetime
      await db.collection("user").updateOne(
        { _id: vendor._id },
        {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt: null,
            premiumActivatedAt: new Date(),
          },
        },
      );

      console.log("Premium activated through Stripe Webhook:", userId);
    }

    return res.send({ received: true });
  } catch (error) {
    console.error("Stripe Webhook Processing Error:", error);

    return res.status(500).send("Webhook processing failed");
  }
});

// Local development only
if (process.env.NODE_ENV !== "production") {
  app.listen(PORT, () => {
    console.log(`PizzaHub Server running on port ${PORT}`);
  });
}

// Vercel serverless export
export default app;
