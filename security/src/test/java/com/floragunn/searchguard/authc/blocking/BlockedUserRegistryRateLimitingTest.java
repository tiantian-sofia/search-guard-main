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

package com.floragunn.searchguard.authc.blocking;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.elasticsearch.common.settings.Settings;
import org.junit.Test;
import org.mockito.Mockito;

import com.floragunn.searchguard.authc.limiting.UserNameBasedRateLimiter;
import com.floragunn.searchguard.configuration.ConfigurationRepository;
import com.floragunn.searchguard.user.AuthCredentials;

/**
 * Verifies that a user name blocked by the dynamic {@link UserNameBasedRateLimiter} becomes visible to
 * {@link BlockedUserRegistry#isUserBlocked(String)}, which is the gate that rejects subsequent requests. This is the wiring that
 * connects per-user-name failure counting to the actual request rejection, complementing the statically configured user blocks.
 */
public class BlockedUserRegistryRateLimitingTest {

    private static final byte[] PASSWORD = new byte[] { '1', '2', '3' };

    private static AuthCredentials credentials(String userName) {
        return AuthCredentials.forUser(userName).password(PASSWORD).build();
    }

    private static BlockedUserRegistry newRegistry() {
        // The registry only uses the ConfigurationRepository to subscribe for static block config; a mock leaves the config based
        // block list empty so the test isolates the dynamic, rate-limiting based blocking.
        return new BlockedUserRegistry(Mockito.mock(ConfigurationRepository.class));
    }

    @Test
    public void rateLimiterBlockBecomesVisibleToIsUserBlocked() throws Exception {
        BlockedUserRegistry registry = newRegistry();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(Settings.builder().put("allowed_tries", 3).build(), null);
        registry.registerUserNameRateLimiter(rateLimiter, rateLimiter);

        AuthCredentials target = credentials("brute_force_target");

        assertFalse(registry.isUserBlocked("brute_force_target"));

        rateLimiter.onAuthFailure(null, target, null);
        rateLimiter.onAuthFailure(null, target, null);
        assertFalse("Still below the threshold after two failures", registry.isUserBlocked("brute_force_target"));

        rateLimiter.onAuthFailure(null, target, null);
        assertTrue("After allowed_tries failures the user name must be reported as blocked", registry.isUserBlocked("brute_force_target"));
    }

    @Test
    public void unrelatedUserNameIsNotBlocked() throws Exception {
        BlockedUserRegistry registry = newRegistry();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(Settings.builder().put("allowed_tries", 3).build(), null);
        registry.registerUserNameRateLimiter(rateLimiter, rateLimiter);

        AuthCredentials target = credentials("blocked_user");
        rateLimiter.onAuthFailure(null, target, null);
        rateLimiter.onAuthFailure(null, target, null);
        rateLimiter.onAuthFailure(null, target, null);

        assertTrue(registry.isUserBlocked("blocked_user"));
        assertFalse("Blocking one user name must not block another", registry.isUserBlocked("other_user"));
    }

    @Test
    public void nullUserNameIsNeverBlocked() throws Exception {
        BlockedUserRegistry registry = newRegistry();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(Settings.builder().put("allowed_tries", 1).build(), null);
        registry.registerUserNameRateLimiter(rateLimiter, rateLimiter);

        assertFalse(registry.isUserBlocked(null));
    }

    @Test
    public void registeredRateLimiterIsExposedAsAuthFailureListener() throws Exception {
        BlockedUserRegistry registry = newRegistry();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(Settings.builder().put("allowed_tries", 3).build(), null);
        registry.registerUserNameRateLimiter(rateLimiter, rateLimiter);

        assertTrue("The rate limiter must be handed to the authentication processors as an AuthFailureListener",
                registry.getUserNameAuthFailureListeners().contains(rateLimiter));
    }
}
