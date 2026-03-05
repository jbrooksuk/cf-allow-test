<?php

use App\Http\Controllers\WafTestController;
use Illuminate\Support\Facades\Route;

Route::prefix('waf-test')->group(function () {
    // Simple health check - should always pass through
    Route::get('/ping', [WafTestController::class, 'ping']);

    // Returns request headers and CF-specific metadata
    Route::get('/headers', [WafTestController::class, 'headers']);

    // Accepts query params that look like SQL injection
    Route::get('/sqli', [WafTestController::class, 'sqli']);

    // Accepts query params / body that look like XSS
    Route::match(['get', 'post'], '/xss', [WafTestController::class, 'xss']);

    // Accepts a path traversal-style parameter
    Route::get('/traversal', [WafTestController::class, 'traversal']);

    // POST with a large or unusual body
    Route::post('/body', [WafTestController::class, 'body']);

    // Endpoint that echoes back a custom User-Agent (bot detection rules)
    Route::get('/ua', [WafTestController::class, 'userAgent']);

    // Simulates a fake login form submission (credential-stuffing rules)
    Route::post('/login', [WafTestController::class, 'login']);
});
