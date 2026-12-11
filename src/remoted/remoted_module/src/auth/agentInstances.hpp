/*
 * Wazuh auth middleware (framework-agnostic)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>

namespace remoted::auth
{

    /// Length of the window in which the returns of one agent id are counted.
    inline constexpr std::int64_t kInstanceWindowSec = 300;

    /// Returns inside one window that mean more than one running agent. A stopped agent can still
    /// have a request on the wire when its successor's first one arrives, which is one return.
    inline constexpr std::uint32_t kInstanceReturnLimit = 3;

    /**
     * @brief The agent instances (the token's `iid`) recently seen for one agent id.
     *
     * An agent that restarts brings an instance never seen before, and the previous one does not
     * come back. Two running agents that sign with one key alternate, so an instance that is not
     * the latest one keeps returning.
     */
    struct AgentInstances
    {
        std::array<std::uint64_t, 4> recent {}; ///< Most recent first; 0 is an empty slot.
        std::int64_t windowStartSec {0};
        std::uint32_t returns {0};
    };

    /**
     * @brief Records the instance of one verified request.
     *
     * @param instance The token's `iid`; 0 (a token without it) is ignored.
     * @param nowSec   Wall-clock seconds; a clock that steps back restarts the window.
     * @return true when this request is the kInstanceReturnLimit-th return of an earlier instance
     *         inside kInstanceWindowSec. The count restarts after that.
     */
    inline bool recordInstance(AgentInstances& entry, std::uint64_t instance, std::int64_t nowSec) noexcept
    {
        auto& recent = entry.recent;
        if (instance == 0 || instance == recent.front())
        {
            return false;
        }

        auto it = std::find(recent.begin() + 1, recent.end(), instance);
        const bool returned = it != recent.end();
        if (!returned)
        {
            it = recent.end() - 1;
        }
        std::rotate(recent.begin(), it, it + 1);
        recent.front() = instance;

        if (!returned)
        {
            return false;
        }
        if (nowSec < entry.windowStartSec || nowSec - entry.windowStartSec > kInstanceWindowSec)
        {
            entry.windowStartSec = nowSec;
            entry.returns = 0;
        }
        if (++entry.returns < kInstanceReturnLimit)
        {
            return false;
        }
        entry.returns = 0;
        entry.windowStartSec = nowSec;
        return true;
    }

} // namespace remoted::auth
