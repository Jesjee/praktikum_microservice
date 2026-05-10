<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Tymon\JWTAuth\Facades\JWTAuth;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $request->validate([
            'name'     => 'required',
            'email'    => 'required|email|unique:users',
            'password' => 'required|min:6',
            'role'     => 'nullable|in:buyer,seller,admin',
        ]);

        $user = User::create([
            'name'     => $request->name,
            'email'    => $request->email,
            'password' => bcrypt($request->password),
            'role'     => $request->role ?? 'buyer',
        ]);

        $token = JWTAuth::fromUser($user);

        return response()->json(['token' => $token, 'user' => $user], 201);
    }

    public function login(Request $request)
    {
        $creds = $request->only('email', 'password');

        if (!$token = auth('api')->attempt($creds)) {
            return response()->json(['error' => 'Email atau password salah'], 401);
        }

        return response()->json(['token' => $token, 'user' => auth('api')->user()]);
    }

    public function logout()
    {
        auth('api')->logout();
        return response()->json(['message' => 'Logout berhasil']);
    }

    public function me()
    {
        return response()->json(['user' => auth('api')->user()]);
    }

    public function verify()
    {
        return response()->json(['user' => auth('api')->user()]);
    }
}