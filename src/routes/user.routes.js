import { Router } from "express";
import { User } from "../models/User.js";
import { ApiError } from "../utils/ApiError.js";
import { ApiResponse } from "../utils/ApiResponse.js";
import { verifyJWT } from "../middlewares/auth.middleware.js";

const router = Router()

// Register user
router.route("/register").post(async (req, res) => {
    try {
        const { username, email, password } = req.body;

        if ([username, email, password].some((field) => field?.trim() === "")) {
            throw new ApiError(400, "All fields are required");
        }

        const existedUser = await User.findOne({
            $or: [{ username }, { email }]
        });

        if (existedUser) {
            throw new ApiError(409, "User with email or username already exists");
        }

        const user = await User.create({
            username,
            email,
            password
        });

        const createdUser = await User.findById(user._id).select("-password -refreshToken");

        if (!createdUser) {
            throw new ApiError(500, "Something went wrong while registering the user");
        }

        const accessToken = createdUser.generateAccessToken();
        const refreshToken = createdUser.generateRefreshToken();

        createdUser.refreshToken = refreshToken;
        await createdUser.save({ validateBeforeSave: false });

        const options = {
            httpOnly: true,
            secure: true
        };

        return res
            .status(201)
            .cookie("accessToken", accessToken, options)
            .cookie("refreshToken", refreshToken, options)
            .json(
                new ApiResponse(
                    200,
                    {
                        user: createdUser,
                        accessToken,
                        refreshToken
                    },
                    "User registered Successfully"
                )
            );
    } catch (error) {
        res.status(error.statusCode || 500).json({
            success: false,
            message: error.message || "Internal Server Error"
        });
    }
});

// Get user by ID
router.route("/:id").get(verifyJWT, async (req, res) => {
    try {
        const user = await User.findById(req.params.id).select("-password -refreshToken");

        if (!user) {
            throw new ApiError(404, "User not found");
        }

        return res
            .status(200)
            .json(new ApiResponse(200, user, "User fetched successfully"));
    } catch (error) {
        res.status(error.statusCode || 500).json({
            success: false,
            message: error.message || "Internal Server Error"
        });
    }
});

// Update user
router.route("/:id").put(verifyJWT, async (req, res) => {
    try {
        const { username, email } = req.body;

        const user = await User.findById(req.params.id);

        if (!user) {
            throw new ApiError(404, "User not found");
        }

        if (req.user._id.toString() !== user._id.toString()) {
            throw new ApiError(403, "You can only update your own account");
        }

        user.username = username || user.username;
        user.email = email || user.email;

        await user.save();

        const updatedUser = await User.findById(user._id).select("-password -refreshToken");

        return res
            .status(200)
            .json(new ApiResponse(200, updatedUser, "User updated successfully"));
    } catch (error) {
        res.status(error.statusCode || 500).json({
            success: false,
            message: error.message || "Internal Server Error"
        });
    }
});

// Delete user
router.route("/:id").delete(verifyJWT, async (req, res) => {
    try {
        const user = await User.findById(req.params.id);

        if (!user) {
            throw new ApiError(404, "User not found");
        }

        if (req.user._id.toString() !== user._id.toString()) {
            throw new ApiError(403, "You can only delete your own account");
        }

        await User.findByIdAndDelete(req.params.id);

        return res
            .status(200)
            .json(new ApiResponse(200, {}, "User deleted successfully"));
    } catch (error) {
        res.status(error.statusCode || 500).json({
            success: false,
            message: error.message || "Internal Server Error"
        });
    }
});

export default router;
