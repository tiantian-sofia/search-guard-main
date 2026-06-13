/*
 * Copyright 2015-2022 floragunn GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package com.floragunn.searchguard.authc.limiting;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.elasticsearch.common.settings.Settings;
import org.junit.Test;

import com.floragunn.searchguard.user.AuthCredentials;

/**
 * Verifies the user-name based failure counting and lockout that backs the per-user-name authentication lockout:
 * a user name is blocked after {@code allowed_tries} failed attempts, the block is independent per user name, and it
 * expires again after {@code block_expiry_seconds}.
 */
public class UserNameBasedRateLimiterLockoutTest {

    private static final byte[] PASSWORD = new byte[] { '1', '2', '3' };

    private static AuthCredentials credentials(String userName) {
        return AuthCredentials.forUser(userName).password(PASSWORD).build();
    }

    @Test
    public void userIsBlockedAfterAllowedTries() throws Exception {
        Settings settings = Settings.builder().put("allowed_tries", 3).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        AuthCredentials user = credentials("brute_force_target");

        assertFalse(rateLimiter.isBlocked("brute_force_target"));
        rateLimiter.onAuthFailure(null, user, null);
        assertFalse(rateLimiter.isBlocked("brute_force_target"));
        rateLimiter.onAuthFailure(null, user, null);
        assertFalse(rateLimiter.isBlocked("brute_force_target"));
        rateLimiter.onAuthFailure(null, user, null);
        assertTrue("User name must be blocked after allowed_tries failures", rateLimiter.isBlocked("brute_force_target"));
    }

    @Test
    public void differentUserNamesAreCountedIndependently() throws Exception {
        Settings settings = Settings.builder().put("allowed_tries", 3).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        AuthCredentials userA = credentials("user_a");
        AuthCredentials userB = credentials("user_b");

        // Exhaust the allowance for user_a only.
        rateLimiter.onAuthFailure(null, userA, null);
        rateLimiter.onAuthFailure(null, userA, null);
        rateLimiter.onAuthFailure(null, userA, null);

        // A single failure for user_b must not be affected by user_a being blocked.
        rateLimiter.onAuthFailure(null, userB, null);

        assertTrue("user_a must be blocked", rateLimiter.isBlocked("user_a"));
        assertFalse("user_b must not be blocked because its own counter is below the threshold", rateLimiter.isBlocked("user_b"));
    }

    @Test
    public void blockExpiresAfterBlockExpirySeconds() throws Exception {
        Settings settings = Settings.builder().put("allowed_tries", 1).put("block_expiry_seconds", 1).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        rateLimiter.onAuthFailure(null, credentials("temporary"), null);
        assertTrue("User name must be blocked right after exceeding allowed_tries", rateLimiter.isBlocked("temporary"));

        // block_expiry_seconds is 1s; wait comfortably past it and verify the block has been lifted.
        Thread.sleep(1500);

        assertFalse("Block must expire after block_expiry_seconds", rateLimiter.isBlocked("temporary"));
    }
}
