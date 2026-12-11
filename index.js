import express from "express";
import { MongoClient } from 'mongodb';
import cors from 'cors'
import "dotenv/config";

const app = express();

const PORT = process.env.PORT || 8000;


const client = new MongoClient(process.env.MONGODB_URI);
export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

app.use(cors())
app.use(express.json())

connectToMongoDB();

app.get("/", (req, res) => {
  res.send("Hello World from PH..");
});

app.listen(PORT, () => {
  console.log(`Example app listening on port ${PORT}`);
});
