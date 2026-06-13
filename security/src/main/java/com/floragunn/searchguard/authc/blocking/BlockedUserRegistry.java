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

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.elasticsearch.core.Tuple;

import com.floragunn.searchguard.authc.AuthFailureListener;
import com.floragunn.searchguard.configuration.CType;
import com.floragunn.searchguard.configuration.ConfigMap;
import com.floragunn.searchguard.configuration.ConfigurationChangeListener;
import com.floragunn.searchguard.configuration.ConfigurationRepository;
import com.floragunn.searchguard.configuration.SgDynamicConfiguration;

public class BlockedUserRegistry {
    protected static final Logger log = LogManager.getLogger(BlockedIpRegistry.class);

    private volatile ClientBlockRegistry<String> blockedUsers;

    private final List<ClientBlockRegistry<String>> dynamicUserBlockRegistries = new CopyOnWriteArrayList<>();
    private final List<AuthFailureListener> userNameAuthFailureListeners = new CopyOnWriteArrayList<>();

    public BlockedUserRegistry(ConfigurationRepository configurationRepository) {
        configurationRepository.subscribeOnChange(new ConfigurationChangeListener() {

            @Override
            public void onChange(ConfigMap configMap) {
                SgDynamicConfiguration<Blocks> blocks = configMap.get(CType.BLOCKS);

                if (blocks != null) {
                    blockedUsers = reloadBlockedUsers(blocks);
                    
                    if (log.isDebugEnabled()) {
                        log.debug("Updated confiuration: " + blocks + "\nBlockedUsers: " + blockedUsers);
                    }
                } 
            }
        });
    }
    

    public boolean isUserBlocked(String userName) {
        if (userName == null) {
            return false;
        }

        if (blockedUsers != null && blockedUsers.isBlocked(userName)) {
            return true;
        }
        
        for (ClientBlockRegistry<String> clientBlockRegistry : dynamicUserBlockRegistries) {
            if (clientBlockRegistry.isBlocked(userName)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Registers a dynamic, rate-limiting based block source for user names (e.g. {@code UserNameBasedRateLimiter}).
     *
     * The same instance is typically passed as both arguments: as an {@link AuthFailureListener} it counts failures and blocks the
     * user name once the configured threshold is exceeded, and as a {@link ClientBlockRegistry} it makes those in-memory blocks
     * visible to {@link #isUserBlocked(String)}. This dynamic blocking works independently of the statically configured user blocks.
     */
    public void registerUserNameRateLimiter(AuthFailureListener authFailureListener, ClientBlockRegistry<String> blockRegistry) {
        this.userNameAuthFailureListeners.add(authFailureListener);
        this.dynamicUserBlockRegistries.add(blockRegistry);
    }

    public List<AuthFailureListener> getUserNameAuthFailureListeners() {
        return userNameAuthFailureListeners;
    }
    
    

    private ClientBlockRegistry<String> reloadBlockedUsers(SgDynamicConfiguration<Blocks> blocks) {
        Tuple<Set<String>, Set<String>> b = readBlocks(blocks, Blocks.Type.name);
        return new WildcardVerdictBasedBlockRegistry(b.v1(), b.v2());
    }

    private Tuple<Set<String>, Set<String>> readBlocks(SgDynamicConfiguration<Blocks> blocks, Blocks.Type type) {
        Set<String> allows = new HashSet<>();
        Set<String> disallows = new HashSet<>();

        List<Blocks> blocksV7s = blocks.getCEntries().values().stream().filter(b -> b.getType() == type).collect(Collectors.toList());

        for (Blocks blocksV7 : blocksV7s) {
            if (blocksV7.getVerdict() == null) {
                log.error("No verdict type found in blocks");
                continue;
            }
            if (blocksV7.getVerdict() == Blocks.Verdict.disallow) {
                disallows.addAll(blocksV7.getValue());
            } else if (blocksV7.getVerdict() == Blocks.Verdict.allow) {
                allows.addAll(blocksV7.getValue());
            } else {
                log.error("Found unknown verdict type: " + blocksV7.getVerdict());
            }
        }
        return new Tuple<>(allows, disallows);
    }
}
