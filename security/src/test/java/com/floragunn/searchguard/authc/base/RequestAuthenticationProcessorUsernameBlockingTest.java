/*
 * Copyright 2024 floragunn GmbH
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

package com.floragunn.searchguard.authc.base;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;

import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.rest.RestRequest;
import org.junit.Test;

import com.floragunn.searchguard.auditlog.AuditLog;
import com.floragunn.searchguard.authc.AuthFailureListener;
import com.floragunn.searchguard.authc.AuthenticationDomain;
import com.floragunn.searchguard.authc.RequestMetaData;
import com.floragunn.searchguard.authc.blocking.BlockedUserRegistry;
import com.floragunn.searchguard.authc.limiting.UserNameBasedRateLimiter;
import com.floragunn.searchguard.authc.rest.HttpAuthenticationFrontend;
import com.floragunn.searchguard.user.AuthCredentials;

public class RequestAuthenticationProcessorUsernameBlockingTest {

    private static final AuthCredentials USER_A_CREDENTIALS = AuthCredentials.forUser("userA").password(new byte[]{'p', 'a', 's', 's'}).build();
    private static final AuthCredentials USER_B_CREDENTIALS = AuthCredentials.forUser("userB").password(new byte[]{'p', 'a', 's', 's'}).build();

    /**
     * Concrete test subclass that exposes protected methods for direct testing.
     */
    private static class TestProcessor extends RequestAuthenticationProcessor<HttpAuthenticationFrontend> {

        TestProcessor(RequestMetaData<RestRequest> request,
                BlockedUserRegistry blockedUserRegistry,
                java.util.List<AuthFailureListener> ipListeners,
                java.util.List<AuthFailureListener> usernameListeners) {
            super(request, Collections.emptyList(), null, null, null, null,
                    mock(AuditLog.class), blockedUserRegistry, ipListeners, usernameListeners,
                    Collections.emptyList(), false);
        }

        @Override
        protected AuthDomainState handleCurrentAuthenticationDomain(
                AuthenticationDomain<HttpAuthenticationFrontend> domain,
                java.util.function.Consumer<AuthcResult> onResult,
                java.util.function.Consumer<Exception> onFailure) {
            return AuthDomainState.SKIP;
        }

        /** Expose isUserBlocked for direct testing */
        public boolean testIsUserBlocked(String userName) {
            return isUserBlocked("test", userName);
        }

        /** Expose notifyUsernameAuthFailureListeners for direct testing */
        public void testNotifyUsernameAuthFailureListeners(AuthCredentials ac) {
            notifyUsernameAuthFailureListeners(ac);
        }

        /** Expose notifyIpAuthFailureListeners for direct testing */
        public void testNotifyIpAuthFailureListeners(AuthCredentials ac) {
            notifyIpAuthFailureListeners(ac);
        }
    }

    @SuppressWarnings("unchecked")
    private RequestMetaData<RestRequest> createMockRequest() {
        RequestMetaData<RestRequest> request = mock(RequestMetaData.class);
        when(request.getRequest()).thenReturn(null);
        return request;
    }

    @Test
    public void test_user_blocked_after_max_failures() {
        Settings settings = Settings.builder().put("allowed_tries", 3).put("block_expiry_seconds", 600).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);
        when(blockedUserRegistry.isUserBlocked("userA")).thenReturn(false);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.singletonList(rateLimiter));

        // Before any failures: not blocked
        assertFalse("User should not be blocked before any failures", processor.testIsUserBlocked("userA"));

        // Simulate 2 failures (below threshold of 3)
        processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        assertFalse("User should not be blocked after 1 failure", processor.testIsUserBlocked("userA"));

        processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        assertFalse("User should not be blocked after 2 failures", processor.testIsUserBlocked("userA"));

        // 3rd failure should trigger the block
        processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        assertTrue("User should be blocked after 3 failures (allowed_tries=3)", processor.testIsUserBlocked("userA"));
    }

    @Test
    public void test_different_users_independent() {
        Settings settings = Settings.builder().put("allowed_tries", 3).put("block_expiry_seconds", 600).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);
        when(blockedUserRegistry.isUserBlocked("userA")).thenReturn(false);
        when(blockedUserRegistry.isUserBlocked("userB")).thenReturn(false);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.singletonList(rateLimiter));

        // Fail userA 3 times -> blocked
        for (int i = 0; i < 3; i++) {
            processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        }
        assertTrue("userA should be blocked after 3 failures", processor.testIsUserBlocked("userA"));

        // userB should NOT be blocked (has 0 failures)
        assertFalse("userB should not be blocked when userA is blocked", processor.testIsUserBlocked("userB"));

        // Fail userB twice -> still not blocked (threshold is 3)
        processor.testNotifyUsernameAuthFailureListeners(USER_B_CREDENTIALS);
        processor.testNotifyUsernameAuthFailureListeners(USER_B_CREDENTIALS);
        assertFalse("userB should not be blocked after only 2 failures", processor.testIsUserBlocked("userB"));
    }

    @Test
    public void test_block_expiry_unlocks() {
        // Use a very short block expiry (1 second) for testing
        Settings settings = Settings.builder()
                .put("allowed_tries", 3)
                .put("block_expiry_seconds", 1)
                .build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);
        when(blockedUserRegistry.isUserBlocked("userA")).thenReturn(false);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.singletonList(rateLimiter));

        // Trigger 3 failures -> blocked
        for (int i = 0; i < 3; i++) {
            processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        }
        assertTrue("User should be blocked immediately after threshold", processor.testIsUserBlocked("userA"));

        // Wait for block to expire
        try {
            Thread.sleep(1500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        assertFalse("User should be unblocked after block_expiry_seconds has elapsed", processor.testIsUserBlocked("userA"));
    }

    @Test
    public void test_static_blocked_user_registry_still_works() {
        Settings settings = Settings.builder().put("allowed_tries", 10).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);

        // Simulate static block (admin-configured) for userA
        when(blockedUserRegistry.isUserBlocked("userA")).thenReturn(true);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.singletonList(rateLimiter));

        // Even with 0 rate-limit failures, the static block should take effect
        assertTrue("Statically blocked user should be blocked regardless of rate limiter",
                processor.testIsUserBlocked("userA"));
    }

    @Test
    public void test_ip_listener_notified_independently() {
        Settings settings = Settings.builder().put("allowed_tries", 3).build();
        UserNameBasedRateLimiter usernameRateLimiter = new UserNameBasedRateLimiter(settings, null);

        // Use an AtomicBoolean to track if the IP listener was called
        AtomicBoolean ipListenerCalled = new AtomicBoolean(false);
        AuthFailureListener ipListener = (remoteAddress, authCredentials, req) -> ipListenerCalled.set(true);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.singletonList(ipListener),
                Collections.singletonList(usernameRateLimiter));

        // Trigger username failure notification - should NOT call IP listener
        processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        assertFalse("IP listener should not be called by username failure notification", ipListenerCalled.get());

        // Trigger IP failure notification - should call IP listener
        processor.testNotifyIpAuthFailureListeners(USER_A_CREDENTIALS);
        assertTrue("IP listener should be called by IP failure notification", ipListenerCalled.get());
    }

    @Test
    public void test_null_credentials_handled_safely() {
        Settings settings = Settings.builder().put("allowed_tries", 3).build();
        UserNameBasedRateLimiter rateLimiter = new UserNameBasedRateLimiter(settings, null);

        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);

        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.singletonList(rateLimiter));

        // Null credentials should not throw; no user should be blocked
        processor.testNotifyUsernameAuthFailureListeners(null);
        assertFalse("No user should be blocked from null credentials", processor.testIsUserBlocked("userA"));

        // Null username in AuthCredentials should also be safe
        assertFalse("Null username should not be blocked", processor.testIsUserBlocked(null));
    }

    @Test
    public void test_no_username_listeners_configured() {
        RequestMetaData<RestRequest> request = createMockRequest();
        BlockedUserRegistry blockedUserRegistry = mock(BlockedUserRegistry.class);
        when(blockedUserRegistry.isUserBlocked("userA")).thenReturn(false);

        // Empty username listeners list - should not throw, should not block
        TestProcessor processor = new TestProcessor(request, blockedUserRegistry,
                Collections.emptyList(),
                Collections.emptyList());

        processor.testNotifyUsernameAuthFailureListeners(USER_A_CREDENTIALS);
        assertFalse("User should not be blocked when no username listeners are configured",
                processor.testIsUserBlocked("userA"));
    }
}
