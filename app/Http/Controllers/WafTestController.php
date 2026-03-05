<?php

namespace App\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class WafTestController extends Controller
{
    /**
     * Simple ping - should never be blocked.
     */
    public function ping(): JsonResponse
    {
        return response()->json([
            'status' => 'ok',
            'timestamp' => now()->toIso8601String(),
        ]);
    }

    /**
     * Return all request headers plus Cloudflare-specific ones.
     */
    public function headers(Request $request): JsonResponse
    {
        $cfHeaders = collect($request->headers->all())
            ->filter(fn ($v, $k) => str_starts_with($k, 'cf-') || str_starts_with($k, 'x-forwarded'))
            ->toArray();

        return response()->json([
            'cf_headers' => $cfHeaders,
            'all_headers' => $request->headers->all(),
            'ip' => $request->ip(),
        ]);
    }

    /**
     * Accepts query strings that resemble SQL injection.
     * e.g. /api/waf-test/sqli?id=1 OR 1=1--
     */
    public function sqli(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'query' => $request->query->all(),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }

    /**
     * Accepts input that resembles XSS payloads.
     * e.g. /api/waf-test/xss?q=<script>alert(1)</script>
     */
    public function xss(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'query' => $request->query->all(),
            'body' => $request->post(),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }

    /**
     * Accepts a path parameter that resembles directory traversal.
     * e.g. /api/waf-test/traversal?file=../../etc/passwd
     */
    public function traversal(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'file_param' => $request->query('file'),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }

    /**
     * Accepts POST bodies - useful for testing body inspection rules.
     */
    public function body(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'content_type' => $request->header('Content-Type'),
            'body_size' => strlen($request->getContent()),
            'body_preview' => mb_substr($request->getContent(), 0, 500),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }

    /**
     * Echoes back the User-Agent - useful for testing bot management rules.
     */
    public function userAgent(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'user_agent' => $request->userAgent(),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }

    /**
     * Fake login endpoint - useful for testing credential-stuffing / brute-force rules.
     */
    public function login(Request $request): JsonResponse
    {
        return response()->json([
            'received' => true,
            'username' => $request->input('username'),
            'has_password' => $request->filled('password'),
            'note' => 'If you see this, the request was NOT blocked by WAF.',
        ]);
    }
}
