import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
dotenv.config();
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const app = express();
const port = process.env.PORT || "3000";

//middleware-----------
app.use(express.json());
app.use(cors());

//!database ----------------
const client = new MongoClient(process.env.DATABASE);

async function run() {
  try {
    await client.connect();
    const db = client.db("backend_session");
    const userCollection = db.collection("users");

    //! verifyToken------------------------------
    const verifyToken = (req, res, next) => {
      /* find token--------------------------------- */
      const token = req.headers.authorization;
      if (!token) {
        return res.status(400).json({ message: "You aren't authorized!!" });
      }
      /* token verify---------------------------------- */
      jwt.verify(token, "hello", (err, decode) => {
        if (err) {
          res.status(400).json({
            message: "Failed to fetch profile data!!",
            err,
          });
        }
        req.user = decode;
        req.email = decode.email;
        next();
      });
    };

    
    //! create/register user---------------
    app.post("/user", async (req, res) => {
      const { name, email, password } = req.body;
      /* check email */
      const exisitingUser = await userCollection.findOne({ email });
      if (exisitingUser) {
        return res.status(409).json({ message: "email is already exisiting!" });
      }
      /* password-hashing */
      const hashPassword = await bcrypt.hash(password, 10);

      /* user create */
      const result = await userCollection.insertOne({
        name,
        email,
        password: hashPassword,
      });
      res
        .status(201)
        .json({ success: true, message: "user created successfully", result });
    });

    //! login user------------------------------- */
    app.post("/login", async (req, res) => {
      try {
        const { email, password } = req.body;
        //console.log(email, password);
        const user = await userCollection.findOne({ email });

        //* hash-password ---> compaire----------------
        const isMatchPassword = await bcrypt.compare(password, user.password);
        if (!isMatchPassword) {
          return res.status(409).json({ message: "password incorrent!!" });
        }
        //console.log(isMatchPassword);

        //* jwt- user sign-in token provided------------- */
        //! accessToken--------------------
        const asscessToken = jwt.sign(
          { email: user.email, _id: user._id },
          "hello",
          {
            expiresIn: "1h",
          }
        );
        //console.log(token);

        //! refresh token (long time)
        const refreshToken = jwt.sign(
          { email: user.email, _id: user._id },
          "refresh",
          { expiresIn: "7d" }
        );

        return res.status(200).json({
          message: "Logged in successfully",
          asscessToken,
          refreshToken,
        });
      } catch (error) {
        res.status(400).json({ message: "login is failed!" });
      }
    });

    //! get me profile data--token-verify-access to all data--------------------- */
    app.get("/me", verifyToken, async (req, res) => {
      try {
        const user = req.user;
        const data = await userCollection.findOne({
          _id: new ObjectId(user._id),
        });

        return res.status(200).json(data);
      } catch (err) {
        res.status(400).json({
          message: "Failed to fetch profile data!!",
          err,
        });
      }
    });

    /* app.get("/me", async (req, res) => {
      try {
        //*postman --> headers->key(Authorization)+value(login(token))
        //*console.log(req.headers);
        //*console.log(req.headers.Authorization);

      } catch (err) {
        res.status(400).json({
          message: "Failed to fetch profile data!!",
          err,
        });
      }
    }); */

    //* database/add/disconnect----------------------------------------- */
    console.log("🔐 Database is connented");
  } catch (err) {
    res.status(400).json({ message: "Failed to create user!", err });
  }
}
run().catch(console.dir);

app.get("/register", async (req, res) => {
  res.send("register");
});

app.listen(port, () => {
  console.log(`✅ Server is running ${port}`);
});
