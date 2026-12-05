--[[
    badge analyzer v7 — ronin, wider hidden-badge discovery
    scans scripts + instance values + attributes + module returns
    no universe filter on auto-discover — keeps everything, tags origin
    v20.15: hidden-start recon (interaction inventory + start detector)
    v20.16.2: passive watcher broadened (tools, outfit, death, chat, clock) + timeline/recipe
    v20.17: ANALYZER_VERSION single stamp, timestamped forensics, zombie tier,
            hidden-badge sweeper (inventory + scripts + neighbor ids)
    v20.17.1: noise filters for scenic invisible volumes + workspace remotes
    v20.17.2: wall-clock budgets (World Zero hang), safe module require, HTTP timeout
    v20.17.3: quest inference engine (QIE) integrated + hot-path guards
    v20.18: cold solution synthesis (StaticTrace + WorldScan + BadgeRelevance)
    v20.18.1: formatting crash trap + output/render caps (DTI/World Zero)
    v20.18.2: cached workspace snapshot; removed yielding badge/place lookups from report
    v20.18.3: safe require in quest-definition scan (report freeze at formatting)
    v20.18.4: generic-token filter; PPart filter; anomaly token/score gate
    v20.18.5: QuestGraph + DormantContent, budgeted and compound-name filtered
    v20.18.6: LogScraper/DeepGC/Oracle; ServerProber gated behind explicit opt-in
    v20.18.7: WorldHintScanner (map codes/hints) + goto syntax fix + budgets
--]]

local HttpService      = game:GetService("HttpService")
local Players          = game:GetService("Players")
local RunService       = game:GetService("RunService")
local TweenService     = game:GetService("TweenService")
local UserInputService = game:GetService("UserInputService")
local TeleportService  = game:GetService("TeleportService")
local CollectionService = game:GetService("CollectionService")
local CoreGui          = game:GetService("CoreGui")

local LocalPlayer = Players.LocalPlayer
local UniverseId  = game.GameId
local PlaceId     = game.PlaceId

-- single source of truth for every forensic stamp (diag dumps, winner diffs,
-- passive snapshots). bump this, not individual literals.
local ANALYZER_VERSION = "v20.18.7"

-- v20.18.4: generic badge words must not drive matching. "event" alone matched
-- 60 BreakEvent/DarknessPart props and 10 remotes on the RB Battles badge.
local SCAN_STOP_TOKENS = {
    event = true, events = true, hidden = true, secret = true, secrets = true,
    quest = true, quests = true, find = true, found = true, during = true,
    season = true, badge = true, badges = true, some = true, have = true,
    does = true, called = true, talk = true, year = true, anniversary = true,
}

-- v20.18.3: require() can yield forever (top-level WaitForChild / loops). never
-- call it bare on the report path; run it in a thread and abandon it on timeout.
local function safeRequire(module, timeout)
    if not module then return nil end
    local done, ok, ret = false, false, nil
    task.spawn(function()
        local o, r = pcall(require, module)
        ok, ret = o, r
        done = true
    end)
    local waited = 0
    timeout = timeout or 1.2
    while not done and waited < timeout do
        task.wait(0.1)
        waited = waited + 0.1
    end
    if done and ok then return ret end
    return nil
end

-- v20.18.2: one workspace snapshot per analysis. DTI/World Zero have enough
-- instances that 15+ full GetDescendants() walks were the formatting stall.
local _wsCache, _wsCacheAt, _wsCachePlace = nil, 0, nil
local function workspaceDescendants()
    local t = os.clock()
    if _wsCache and _wsCachePlace == PlaceId and (t - _wsCacheAt) < 10 then
        return _wsCache
    end
    local ok, list = pcall(function() return workspace:GetDescendants() end)
    _wsCache = (ok and list) or {}
    _wsCacheAt = t
    _wsCachePlace = PlaceId
    return _wsCache
end

-- executor globals + forward declarations (also silences unknown-global diagnostics)
local syn = nil
pcall(function() syn = getfenv(0).syn end)
local NetCorr  -- assigned in the net-correlator section below
local PassiveWatcher  -- assigned in the passive-watcher section below (v20.16)
local QIE  -- quest inference engine (v20.17)
local safeSource  -- defined later; forward declaration for QIE.staticDecodeScripts

local http_req = request or http_request or (syn and syn.request) or (http and http.request)
-- v20.17.2: a single stalled HTTP call could freeze the whole analysis. apply a
-- default timeout to every request (executors honour Timeout; others ignore it).
if http_req then
    local _httpBase = http_req
    http_req = function(opts)
        if type(opts) == "table" and opts.Timeout == nil then
            local o = {}
            for k, v in pairs(opts) do o[k] = v end
            o.Timeout = 8
            opts = o
        end
        return _httpBase(opts)
    end
end
local writefile = writefile or function() end
local readfile = readfile or function() return nil end
local isfile = isfile or function() return false end
local listfiles = listfiles or function() return {} end
local makefolder = makefolder or function() end
local isfolder = isfolder or function() return false end
local delfile = delfile or function() end
local decompile = decompile or function() return nil end
local getgc = getgc or function() return {} end
local getloadedmodules = getloadedmodules or function() return {} end
local getconstants = getconstants or (debug and debug.getconstants) or function() return {} end
local getupvalues = getupvalues or (debug and debug.getupvalues) or function() return {} end
local hookmetamethod = hookmetamethod
local hookfunction = hookfunction
local getnamecallmethod = getnamecallmethod or function() return "" end
local newcclosure = newcclosure or function(f) return f end
local getscriptbytecode = getscriptbytecode or function() return "" end
local fireproximityprompt = fireproximityprompt or function(p) if p and p.Triggered then p.Triggered:Fire(game:GetService("Players").LocalPlayer) end end
local fireclickdetector = fireclickdetector or function(cd) if cd and cd.MouseClick then cd.MouseClick:Fire(game:GetService("Players").LocalPlayer) end end

if not isfolder("BadgeAnalyzer") then makefolder("BadgeAnalyzer") end
if not isfolder("BadgeAnalyzer/reports") then makefolder("BadgeAnalyzer/reports") end
if not isfolder("BadgeAnalyzer/graph_cache") then makefolder("BadgeAnalyzer/graph_cache") end
if not isfolder("BadgeAnalyzer/corpus") then makefolder("BadgeAnalyzer/corpus") end
if not isfolder("BadgeAnalyzer/transit") then makefolder("BadgeAnalyzer/transit") end
if not isfolder("BadgeAnalyzer/shared") then makefolder("BadgeAnalyzer/shared") end
if not isfolder("BadgeAnalyzer/diag") then makefolder("BadgeAnalyzer/diag") end
if not isfolder("BadgeAnalyzer/blackbox") then makefolder("BadgeAnalyzer/blackbox") end
if not isfolder("BadgeAnalyzer/walkthroughs") then makefolder("BadgeAnalyzer/walkthroughs") end
if not isfolder("BadgeAnalyzer/solutions") then makefolder("BadgeAnalyzer/solutions") end

-- v18: SUB-PLACE AUTO-HANDOFF — persists NetCorr log across teleports
local TRANSIT_FILE = "BadgeAnalyzer/transit/netcorr_in_flight.json"
local function transitSave(logSnapshot, watchedBadges, fromPlaceId, toPlaceId)
    local payload = {
        fromPlaceId = fromPlaceId,
        toPlaceId = toPlaceId,
        savedAt = os.time(),
        log = logSnapshot or {},
        watchedBadges = watchedBadges or {},
    }
    local ok, json = pcall(function() return game:GetService("HttpService"):JSONEncode(payload) end)
    if ok and json then pcall(writefile, TRANSIT_FILE, json) end
end
local function transitLoad(currentPlaceId)
    if not isfile(TRANSIT_FILE) then return nil end
    local data = readfile(TRANSIT_FILE)
    if not data then return nil end
    local ok, payload = pcall(function() return game:GetService("HttpService"):JSONDecode(data) end)
    if not ok or not payload then return nil end
    -- only resume if we're in the expected destination AND transit is recent (< 5 min old)
    if payload.toPlaceId and payload.toPlaceId ~= currentPlaceId then return nil end
    if payload.savedAt and (os.time() - payload.savedAt) > 300 then return nil end
    pcall(delfile, TRANSIT_FILE)  -- consume on load
    return payload
end

-- ============================================================================
-- v16.1: HANDSHAKE CORPUS — persist badge-pop handshakes + n-gram sequences
-- to disk so they survive across sessions. Deep Analyze loads these before
-- running to surface a "known handshake" at the top of the report.
-- ============================================================================
local function corpusPath(badgeId)
    return string.format("BadgeAnalyzer/corpus/badge_%d.json", badgeId)
end

-- ============================================================================
-- v20.1: DIAGNOSTIC SINK — silent observability for offline upgrade analysis
-- auto-writes every Deep Analyze + every badge pop. no UI changes except
-- a one-line path hint in the detail output. these files are for C.C. to
-- read offline and spot upgrade opportunities (missed candidates, bad
-- scoring, slow phases, phantom surfaces).
-- ============================================================================
local Diag = {
    current = nil,     -- active snapshot being built during Deep Analyze
    timings = {},      -- phase → ms map
    rejects = {},      -- {literal, reason, score?, charset_missing?}
}

local function diagStart(badgeId)
    Diag.current = {
        version = ANALYZER_VERSION,
        badgeId = badgeId,
        timestamp = os.time(),
        placeId = game.PlaceId,
        placeName = tostring(game.Name or "?"):sub(1, 60),
        timings = {},
        rejects = {},
        surfaces = {},
        candidates = {},
        notes = {},
    }
    Diag.timings = {}
    Diag.rejects = {}
end


local function diagReject(literal, reason, extra)
    if not Diag.current then return end
    local e = { literal = tostring(literal):sub(1, 60), reason = reason }
    if extra then for k, v in pairs(extra) do e[k] = v end end
    table.insert(Diag.current.rejects, e)
    if #Diag.current.rejects > 500 then
        -- rotate: drop oldest 100 to keep file bounded
        for i = 1, 100 do table.remove(Diag.current.rejects, 1) end
    end
end

local function diagNote(txt)
    if not Diag.current then return end
    table.insert(Diag.current.notes, tostring(txt):sub(1, 200))
end

local function diagFlush()
    if not Diag.current then return nil end
    local path = string.format("BadgeAnalyzer/diag/dump_%d_%d.json",
        Diag.current.timestamp, Diag.current.badgeId)
    local ok, json = pcall(function()
        return game:GetService("HttpService"):JSONEncode(Diag.current)
    end)
    if ok and json then
        pcall(writefile, path, json)
        return path
    end
    return nil
end

-- winner diff: when a badge pops, correlate winning handshake against the
-- last diagnostic snapshot to see if it was in the candidate list and where
local function diagWinner(badgeId, handshake, lastCandidates)
    local winner = {
        version = ANALYZER_VERSION,
        badgeId = badgeId,
        timestamp = os.time(),
        placeId = game.PlaceId,
        handshake = handshake or {},
        candidates_at_pop = lastCandidates or {},
    }
    -- check if any candidate literal matches any arg in the handshake
    if handshake then
        for _, h in ipairs(handshake) do
            local argStr = tostring(h.args or "")
            for _, c in ipairs(lastCandidates or {}) do
                local lit = tostring(c.literal or "")
                if #lit >= 3 and argStr:find(lit, 1, true) then
                    winner.matched_candidate = {
                        literal = lit,
                        rank = c.rank,
                        score = c.score,
                        surface_kind = c.surface_kind,
                    }
                    break
                end
            end
            if winner.matched_candidate then break end
        end
    end
    if not winner.matched_candidate then
        winner.miss_reason = "no_candidate_literal_in_winner_args"
    end
    local path = string.format("BadgeAnalyzer/diag/winner_%d_%d.json",
        winner.timestamp, winner.badgeId)
    local ok, json = pcall(function()
        return game:GetService("HttpService"):JSONEncode(winner)
    end)
    if ok and json then
        pcall(writefile, path, json)
        return path
    end
    return nil
end

local function corpusSave(badgeId, placeId, placeName, remotes, sequence, nGrams, states, touches)
    -- v20.6 FIX #21: append to history for cross-session causality analysis
    local history = {}
    local ok_r, existingData = pcall(readfile, corpusPath(badgeId))
    if ok_r and existingData then
        local ok_d, existing = pcall(function()
            return game:GetService("HttpService"):JSONDecode(existingData)
        end)
        if ok_d and existing and existing.history then
            history = existing.history
        elseif ok_d and existing and existing.remotes then
            -- migrate legacy single-entry corpus to history format
            table.insert(history, {
                timestamp = existing.timestamp,
                placeId = existing.placeId,
                placeName = existing.placeName,
                remotes = existing.remotes,
                sequence = existing.sequence,
                ngrams = existing.ngrams,
            })
        end
    end
    -- append new entry
    table.insert(history, {
        timestamp = os.time(),
        placeId = placeId,
        placeName = placeName,
        remotes = remotes or {},
        sequence = sequence or {},
        ngrams = nGrams or {},
        states = states or {},
        touches = touches or {},
    })
    -- cap history at last 10 sessions
    while #history > 10 do table.remove(history, 1) end

    local payload = {
        badgeId = badgeId,
        placeId = placeId,
        placeName = placeName,
        timestamp = os.time(),
        -- legacy fields for backward compat (latest session)
        remotes = remotes or {},
        sequence = sequence or {},
        ngrams = nGrams or {},
        states = states or {},
        touches = touches or {},
        -- v20.6: full history for causality analysis
        history = history,
    }
    local ok, json = pcall(function() return game:GetService("HttpService"):JSONEncode(payload) end)
    if ok and json then
        pcall(writefile, corpusPath(badgeId), json)
        pcall(writefile,
            string.format("BadgeAnalyzer/shared/export_badge_%d.json", badgeId),
            json)
    end
end

-- v20.6 FIX #21: extract causal chain from multi-session corpus
-- analyzes which remotes ALWAYS fire before badge-pop vs SOMETIMES vs noise
local function extractCausalChain(corpusEntry)
    if not corpusEntry or not corpusEntry.history or #corpusEntry.history < 2 then
        return nil  -- need at least 2 sessions to learn patterns
    end
    local sessions = corpusEntry.history
    local sessionCount = #sessions

    -- count how many sessions each (method, remote) pair appears in
    local remotePresence = {}  -- key = "method|remote" → count
    local remoteArgsVariety = {}  -- key → set of arg strings

    for _, session in ipairs(sessions) do
        local seenInSession = {}
        for _, r in ipairs(session.remotes or {}) do
            local key = (r.method or "?") .. "|" .. tostring(r.remote or "?")
            if not seenInSession[key] then
                seenInSession[key] = true
                remotePresence[key] = (remotePresence[key] or 0) + 1
            end
            remoteArgsVariety[key] = remoteArgsVariety[key] or {}
            local argStr = tostring(r.args or "")
            local argSetHas = false
            for _, a in ipairs(remoteArgsVariety[key]) do
                if a == argStr then argSetHas = true; break end
            end
            if not argSetHas and #remoteArgsVariety[key] < 5 then
                table.insert(remoteArgsVariety[key], argStr)
            end
        end
    end

    -- classify each remote by frequency
    local required, conditional, noise = {}, {}, {}
    for key, count in pairs(remotePresence) do
        local method, remote = key:match("^([^|]+)|(.+)$")
        local freq = count / sessionCount
        local entry = {
            method = method, remote = remote,
            sessions = count, totalSessions = sessionCount,
            frequency = freq,
            uniqueArgs = remoteArgsVariety[key] or {},
        }
        if freq >= 0.95 then table.insert(required, entry)
        elseif freq >= 0.3 then table.insert(conditional, entry)
        else table.insert(noise, entry) end
    end
    table.sort(required, function(a, b) return a.frequency > b.frequency end)
    table.sort(conditional, function(a, b) return a.frequency > b.frequency end)

    -- ordering consistency: for each pair of REQUIRED remotes, check if order consistent
    local orderPairs = {}
    if #required >= 2 then
        for _, session in ipairs(sessions) do
            local firstSeen = {}
            for i, r in ipairs(session.remotes or {}) do
                local key = (r.method or "?") .. "|" .. tostring(r.remote or "?")
                if not firstSeen[key] then firstSeen[key] = i end
            end
            for _, a in ipairs(required) do
                for _, b in ipairs(required) do
                    if a ~= b then
                        local keyA = a.method .. "|" .. a.remote
                        local keyB = b.method .. "|" .. b.remote
                        if firstSeen[keyA] and firstSeen[keyB] and firstSeen[keyA] < firstSeen[keyB] then
                            local pk = keyA .. "→" .. keyB
                            orderPairs[pk] = (orderPairs[pk] or 0) + 1
                        end
                    end
                end
            end
        end
    end

    -- v20.12: state + touch presence across winning sessions (dynamic layer)
    local statePresence = {}
    local touchPresence = {}
    for _, session in ipairs(sessions) do
        local seenState = {}
        for _, st in ipairs(session.states or {}) do
            local skey = tostring(st.reason or st.prop or "?")
            if not seenState[skey] then
                seenState[skey] = true
                statePresence[skey] = (statePresence[skey] or 0) + 1
            end
        end
        local seenTouch = {}
        for _, tc in ipairs(session.touches or {}) do
            local tkey = tostring(tc.path or tc.reason or "?")
            if not seenTouch[tkey] then
                seenTouch[tkey] = true
                touchPresence[tkey] = (touchPresence[tkey] or 0) + 1
            end
        end
    end
    local stateEvents, touchEvents = {}, {}
    for skey, count in pairs(statePresence) do
        table.insert(stateEvents, { reason = skey, sessions = count, frequency = count / sessionCount })
    end
    table.sort(stateEvents, function(a, b) return a.frequency > b.frequency end)
    for tkey, count in pairs(touchPresence) do
        table.insert(touchEvents, { path = tkey, sessions = count, frequency = count / sessionCount })
    end
    table.sort(touchEvents, function(a, b) return a.frequency > b.frequency end)

    return {
        sessionCount = sessionCount,
        required = required,
        conditional = conditional,
        noise = noise,
        orderPairs = orderPairs,
        stateEvents = stateEvents,
        touchEvents = touchEvents,
    }
end

-- v18: on-startup import — any shareable corpus someone dropped into shared/
-- gets auto-merged into the live corpus (keeps the fresher timestamp).
local corpusLoad  -- forward declaration (defined below)
local function corpusImportShared()
    local imported, skipped = 0, 0
    local ok, files = pcall(listfiles, "BadgeAnalyzer/shared")
    if not ok or not files then return 0, 0 end
    for _, fpath in ipairs(files) do
        local base = fpath:match("([^/\\]+)$") or fpath
        if base:find("^import_") and base:sub(-5) == ".json" then
            local data = readfile(fpath)
            if data then
                local ok2, payload = pcall(function()
                    return game:GetService("HttpService"):JSONDecode(data)
                end)
                if ok2 and payload and payload.badgeId then
                    local existing = corpusLoad(payload.badgeId)
                    if not existing or (payload.timestamp or 0) > (existing.timestamp or 0) then
                        pcall(writefile, corpusPath(payload.badgeId), data)
                        imported = imported + 1
                    else
                        skipped = skipped + 1
                    end
                    -- consume the import file so it doesn't re-run next session
                    pcall(delfile, fpath)
                end
            end
        end
    end
    return imported, skipped
end
function corpusLoad(badgeId)
    local p = corpusPath(badgeId)
    if not isfile(p) then return nil end
    local data = readfile(p)
    if not data then return nil end
    local ok, payload = pcall(function() return game:GetService("HttpService"):JSONDecode(data) end)
    if ok then return payload end
    return nil
end

-- auto-run on load (after corpusLoad is defined)
local _importedAtStart, _skippedAtStart = corpusImportShared()


-- ============================================================================
-- v13: CROSS-PLACE QUEST GRAPH PERSISTENCE
-- Deep Analyze saves its per-place graph to BadgeAnalyzer/graph_cache/.
-- Subsequent scans on the same badge from different sub-places LOAD prior
-- scans and MERGE them into one combined graph. workflow:
--   1. Deep Analyze in place A → saves graph for (badgeId, placeA)
--   2. teleport to place B via in-game portal
--   3. Deep Analyze again → loads graph A, merges with graph B, surfaces union
-- ============================================================================
local HttpService = game:GetService("HttpService")

local function gcCachePath(badgeId, placeId)
    return string.format("BadgeAnalyzer/graph_cache/badge_%d_place_%d.json", badgeId, placeId)
end

local function gcSaveGraph(badgeId, placeId, placeName, scripts, keywords, stats, remotes)
    local scriptList = {}
    for p in pairs(scripts or {}) do scriptList[#scriptList+1] = p end
    local kwList = {}
    for k in pairs(keywords or {}) do kwList[#kwList+1] = k end
    -- v20.9.9 FIX #2: carry remote-hits forward across places so a
    -- subplace scan sees the hub's claim remotes.
    local remoteList = {}
    if remotes then
        if type(remotes) == "table" and remotes[1] then
            for _, r in ipairs(remotes) do
                local rp = (type(r) == "string") and r or (r.path or r.name)
                if rp then remoteList[#remoteList+1] = rp end
            end
        else
            for k in pairs(remotes) do remoteList[#remoteList+1] = k end
        end
    end
    local payload = {
        badgeId = badgeId,
        placeId = placeId,
        placeName = placeName,
        scripts = scriptList,
        keywords = kwList,
        remotes = remoteList,
        passes = (stats and stats.passes) or 0,
        timestamp = os.time(),
    }
    local ok, json = pcall(function() return HttpService:JSONEncode(payload) end)
    if ok and json then
        pcall(writefile, gcCachePath(badgeId, placeId), json)
    end
end

local function gcLoadAllForBadge(badgeId, excludePlaceId)
    -- v20.9.9 FIX #2: merge remote-hits across places
    local merged = { scripts = {}, keywords = {}, remotes = {}, places = {} }
    local ok, files = pcall(listfiles, "BadgeAnalyzer/graph_cache")
    if not ok or not files then return merged end
    local prefix = string.format("badge_%d_place_", badgeId)
    for _, fpath in ipairs(files) do
        local base = fpath:match("([^/\\]+)$") or fpath
        if base:find(prefix, 1, true) and base:sub(-5) == ".json" then
            local plId = tonumber(base:match("place_(%d+)%.json$"))
            if plId and plId ~= excludePlaceId then
                local data = readfile(fpath)
                if data then
                    local ok2, payload = pcall(function() return HttpService:JSONDecode(data) end)
                    if ok2 and payload then
                        for _, s in ipairs(payload.scripts or {}) do
                            merged.scripts[s] = true
                        end
                        for _, k in ipairs(payload.keywords or {}) do
                            merged.keywords[k] = true
                        end
                        for _, r in ipairs(payload.remotes or {}) do
                            merged.remotes[r] = (merged.remotes[r] or 0) + 1
                            -- also tag the source place for display
                            merged.remotes[r .. "@__src"] = payload.placeName
                                or ("place " .. tostring(payload.placeId))
                        end
                        table.insert(merged.places, {
                            placeId = payload.placeId,
                            placeName = payload.placeName,
                            scriptCount = #(payload.scripts or {}),
                            kwCount = #(payload.keywords or {}),
                            remoteCount = #(payload.remotes or {}),
                            age = os.time() - (payload.timestamp or 0),
                        })
                    end
                end
            end
        end
    end
    -- v20.9.9 FIX #2: also load the separate *_remotes.json cache
    -- (written by runAnalysis after remote scan completes)
    local rPrefix = string.format("badge_%d_place_", badgeId)
    for _, fpath in ipairs(files) do
        local base = fpath:match("([^/\\]+)$") or fpath
        if base:find(rPrefix, 1, true) and base:sub(-13) == "_remotes.json" then
            local plId = tonumber(base:match("place_(%d+)_remotes%.json$"))
            if plId and plId ~= excludePlaceId then
                local data = readfile(fpath)
                if data then
                    local ok2, payload = pcall(function() return HttpService:JSONDecode(data) end)
                    if ok2 and payload then
                        for _, r in ipairs(payload.remotes or {}) do
                            merged.remotes[r] = (merged.remotes[r] or 0) + 1
                            merged.remotes[r .. "@__src"] = payload.placeName
                                or ("place " .. tostring(payload.placeId))
                        end
                    end
                end
            end
        end
    end
    return merged
end


-- default caps (replaced by auto-scaler at scan-time based on detected game size)
local MAX_SCRIPTS       = 2000
local MAX_GC_OBJS       = 50000
local MAX_WS_DESC       = 20000
local MAX_HITS          = 60
local GC_CHUNK          = 2000
local DECOMPILE_TIMEOUT = 0.75
local BYTECODE_SIZE_CAP = 500000
local PROGRESS_EVERY    = 20

-- auto-scaler · estimates game size + adjusts caps for coverage vs speed
-- tier small  (<500 ws, <500 scripts)    → defaults
-- tier medium (500-5k ws, 500-2k)        → 2× caps
-- tier large  (5k-30k ws, 2k-8k)         → 3× caps
-- tier massive(>30k ws, >8k)             → 5× caps  (warn: 20-45 sec scan)
local lastScaleReport = nil
local function autoScaleCaps()
    -- quick-count: cap probe at 15k so this stays fast
    local wsCount = 0
    local scCount = 0

    for _, _ in ipairs(workspaceDescendants()) do
        wsCount = wsCount + 1
        if wsCount >= 50000 then break end
    end

    local function countScriptsIn(container)
        if not container then return end
        for _, inst in ipairs(container:GetDescendants()) do
            if inst:IsA("Script") or inst:IsA("LocalScript") or inst:IsA("ModuleScript") then
                scCount = scCount + 1
            end
            if scCount >= 20000 then return end
        end
    end
    countScriptsIn(game:GetService("ReplicatedStorage"))
    countScriptsIn(game:GetService("ReplicatedFirst"))
    countScriptsIn(game:GetService("StarterPlayer"))
    countScriptsIn(game:GetService("StarterGui"))
    countScriptsIn(game:GetService("StarterPack"))

    local tier
    local mult
    if wsCount < 500 and scCount < 500 then
        tier, mult = "small (default)", 1.0
    elseif wsCount < 5000 and scCount < 2000 then
        tier, mult = "medium", 2.0
    elseif wsCount < 30000 and scCount < 8000 then
        tier, mult = "large", 3.0
    else
        tier, mult = "massive", 5.0
    end

    MAX_SCRIPTS       = math.floor(2000 * mult)
    MAX_GC_OBJS       = math.floor(50000 * mult)
    MAX_WS_DESC       = math.floor(20000 * mult)
    MAX_HITS          = math.floor(60 * math.min(mult, 2.0))
    GC_CHUNK          = math.floor(2000 * math.min(mult, 2.0))
    BYTECODE_SIZE_CAP = math.floor(500000 * math.min(mult, 2.0))

    lastScaleReport = string.format(
        "game-size: %s · ws=%d · scripts=%d (sample) · caps ×%.1f\n   MAX_SCRIPTS=%d · MAX_WS_DESC=%d · MAX_GC_OBJS=%d · MAX_HITS=%d",
        tier, wsCount, scCount, mult,
        MAX_SCRIPTS, MAX_WS_DESC, MAX_GC_OBJS, MAX_HITS)
    return tier, mult
end

local heartbeat = RunService.Heartbeat
local function yield() heartbeat:Wait() end

-- ============================================================================
-- v20.16: PASSIVE WATCHER — signals that aren't remote fires.
-- Fills the gap for server-side quest conditions: sit-for-time, time-of-day
-- gates, silently-granted inventory keys, UI-narrated state changes, dwell
-- triggers, attribute diffs. Everything funnels into NetCorr.flagStateAnchor
-- so the existing badge-pop correlation picks these up automatically. Also
-- keeps a ring buffer of context snapshots so a badge pop can dump
-- "where/when/what-state" even when no remote fired in the window.
-- ============================================================================
PassiveWatcher = {}
PassiveWatcher.active = false
PassiveWatcher.conns = {}
PassiveWatcher.ring = {}
PassiveWatcher.MAX_RING = 240
PassiveWatcher.seatLog = {}
PassiveWatcher.currentSeat = nil
PassiveWatcher.currentSeatStart = nil
PassiveWatcher.backpackAdds = {}
PassiveWatcher.uiTextChanges = {}
PassiveWatcher.regionDwell = {}
PassiveWatcher._regionNotified = {}
PassiveWatcher._chatSeen = {}
PassiveWatcher._chatSeenN = 0
PassiveWatcher.MAX_EVENTS = 400

local function _pwPush(list, entry)
    table.insert(list, entry)
    if #list > PassiveWatcher.MAX_EVENTS then table.remove(list, 1) end
end

local function _pwHrpPos()
    local c = LocalPlayer and LocalPlayer.Character
    local hrp = c and c:FindFirstChild("HumanoidRootPart")
    return hrp and hrp.Position or nil
end

local function _pwHumState()
    local c = LocalPlayer and LocalPlayer.Character
    local h = c and c:FindFirstChildOfClass("Humanoid")
    if not h then return nil end
    local ok, s = pcall(function() return h:GetState().Name end)
    return ok and s or nil
end

local function _pwEquipped()
    local c = LocalPlayer and LocalPlayer.Character
    if not c then return nil end
    local tool = c:FindFirstChildOfClass("Tool")
    return tool and tool.Name or nil
end

local function _pwOutfit()
    local c = LocalPlayer and LocalPlayer.Character
    if not c then return nil end
    local shirt = c:FindFirstChildOfClass("Shirt")
    local pants = c:FindFirstChildOfClass("Pants")
    local tshirt = c:FindFirstChildOfClass("ShirtGraphic")
    local accNames = {}
    for _, d in ipairs(c:GetChildren()) do
        if d:IsA("Accessory") then
            table.insert(accNames, d.Name)
            if #accNames >= 6 then break end
        end
    end
    return {
        shirt = shirt and shirt.Name or nil,
        pants = pants and pants.Name or nil,
        tshirt = tshirt and tshirt.Name or nil,
        accessories = accNames,
    }
end

local function _pwCameraMode()
    local cam = workspace.CurrentCamera
    if not cam then return nil end
    local ok, fov = pcall(function() return cam.FieldOfView end)
    return { fov = ok and fov or nil, type = tostring(cam.CameraType) }
end

local function _pwSnapshot()
    local Lighting = game:GetService("Lighting")
    local pos = _pwHrpPos()
    return {
        clock = os.clock(),
        t = os.date("%H:%M:%S"),
        epoch = os.time(),
        clockTime = Lighting.ClockTime,
        humState = _pwHumState(),
        seated = PassiveWatcher.currentSeat,
        seatDwell = PassiveWatcher.currentSeatStart and (os.clock() - PassiveWatcher.currentSeatStart) or 0,
        pos = pos and { x = pos.X, y = pos.Y, z = pos.Z } or nil,
        equipped = _pwEquipped(),
        outfit = _pwOutfit(),
        camera = _pwCameraMode(),
    }
end

function PassiveWatcher.snapshotNow() return _pwSnapshot() end
function PassiveWatcher.getEquipped() return _pwEquipped() end
function PassiveWatcher.getOutfit() return _pwOutfit() end

-- server-intent string scan: leaks server-only mechanics via names in shared modules.
-- v20.16.1: broadened from "sit+time" to every secret-quest shape seen in the wild —
-- codes/ciphers, sequence puzzles, pedestals, outfits/loadouts, roles, scavenger
-- hunts, cutscenes, paradox chasers, resets, donations, round gates, invisible
-- reveal, memory/order games, NPC chains, portals, boss phases, server-wide
-- counters, vehicles, credits, fragments.
local SERVER_INTENT_PATTERNS = {
    -- time/schedule gates
    "SeatTime","ChairTime","SittingQuest","DwellTime","CheckDwell","RegionDwell","StandOn",
    "StayIn","AfkReward","MidnightQuest","TimeGate","ClockGate","NightOnly","DawnOnly",
    "DuskOnly","DayNightQuest","RequireTime","AtMidnight","AtDawn","AtDusk","SleepReward",
    "ScheduledQuest","DailyRotation","HourlyReward","WeeklyReward","TimedReward",
    "AnniversaryCode","DateCode","DateEntry","DateKeypad",
    -- codes / ciphers / keypads
    "KeyPad","Keypad","Passcode","CodeEntry","CodeInput","EnterCode","SubmitCode","Cipher",
    "Decipher","Decode","ValidateCode","CheckCode","CodeCheck","HashCode","HashtagCode",
    "AlphaNumCode","BackwardsCode","CheckCipher","CorrectCode","CodeLock",
    -- sequences / strict order / pattern games
    "StrictOrder","InOrder","StepOrder","OrderCheck","SequenceCheck","SequenceValid",
    "PatternMatch","OrderedSteps","StepSequence","SimonSays","MemoryGame","RepeatPattern",
    "PatternRepeat","CorrectSequence","InExactOrder","AnyOrder",
    -- keys / inventory / silently granted items
    "SecretKey","HiddenKey","GrantKey","AddKey","KeyCount","HasKey","KeyUnlock","SecretDoor",
    "HiddenDoor","GrantInventory","GrantItem","SilentGrant","GiveSecret","AwardItem",
    "DropItem","OnDeathDrop","PickupDropped","HatDrop","PlayerDrop","ElimDrop",
    -- pedestal / altar / placement puzzles
    "Pedestal","Altar","Shrine","Placement","PlaceItem","RequiredItem","RelicPlace",
    "AllPlaced","OrderedPlacement","PlateOrder","ScalePlace","PedestalOrder",
    "LeftPedestal","RightPedestal","CorrectPlacement",
    -- outfit / loadout / avatar gating
    "WearShirt","CheckShirt","HasAccessory","ClassicGear","FullLoadout","LoadoutCheck",
    "RequireOutfit","WearingClassic","AccessoryCheck","OutfitGate","HasShirt","HasPants",
    "AvatarCheck","RequireTShirt","ClassicArmor","ClassicSuit",
    -- role / team / class gating
    "RoleCheck","ClassCheck","RequireRole","OnTeam","TeamCheck","RoleAssign","PartyRole",
    "RequirePolice","RequireAssassin","RequireShielder","RequireHeavy","FourRoles",
    "CoopRole","SquadRaid","RequireSquad","FourPlayer","CoopPuzzle","RequirePlayers",
    -- boss / phase / wave
    "BossPhase","PhaseChange","BossDefeated","BossHP","WaveClear","WaveComplete","AllWaves",
    "FinalPhase","HeartOfBoss","BossReward","MultiPhase","SummonBoss","DefeatBoss",
    -- scavenger / hunt / N-of-M / fragments
    "FoundOf","AllFound","Collected","HiddenCollected","ScavengerHunt","ItemsRemaining",
    "SecretProgress","OfRequired","AllCollected","Fragment","Piece","OfPieces","AllFragments",
    "CollectAll","AllPieces","SecretCount","HiddenCount",
    -- NPC dialogue chain
    "DialogComplete","DialogueComplete","NPCGive","FinishedTalking","AfterDialog",
    "DialogChain","AskNPC","TellNPC","ReturnTo","SpeakTo","HandOver",
    -- cutscene / credits / ending-save
    "CutsceneDone","CreditsRolled","EndingPlayed","AfterCutscene","StayForCredits",
    "WaitForEnd","FullCredits","EndingCutscene","DoNotLeave","BadgeSave",
    -- portals / sub-places / teleport / paradox
    "HiddenPortal","SecretPortal","UnlockPortal","OpenPortal","SecretTeleport",
    "SubPlaceEnter","WarpGate","HiddenWarp","TimeWarp","TimeMachine","PastVersion",
    "PastSelf","Clone","Doppelganger","Paradox","DoNotTouch","PastClone","AvoidClone",
    -- reset / respawn / self-destruct triggers
    "OnReset","AfterReset","OnRespawn","RespawnTrigger","SpawnGift","ResetReward",
    "DieToTrigger","DeathTrigger","RespawnQuest","ResetGift","SelfBomb","BlowSelf",
    -- shoot / kill / damage sequences
    "ShotPattern","OrderedShots","ShootInOrder","HitBombs","HitInSequence","KillMobs",
    "AllMobsCleared","BombSequence","BulletSequence","DestroyInOrder",
    -- camera / zoom / view puzzles
    "CameraZoom","OverheadView","TopDown","ZoomOut","CameraAngle","ViewFromAbove",
    "AerialView","MapView",
    -- checkpoint / spell / letter print
    "CheckpointLetter","PrintLetter","LetterSequence","SpellWord","SpelledOut","LetterPrint",
    "ConsolePrint","TypeWord","F9Print",
    -- clipping / out-of-bounds / expand world
    "OutOfBounds","BeyondMap","ExpandWorld","ChunkGen","InfiniteTerrain","MapBoundary",
    "NoCollision","ClipThrough","PassThrough","GlassClip",
    -- mannequin / rotation / orientation
    "MannequinRotate","FaceOutward","AllFacing","Orientation","RotationCheck","AllRotated",
    -- recipe / blender / craft / potion / color-cycle
    "Recipe","BlenderRecipe","Combine","Ingredient","Potion","Crafting","MixItems","Blend",
    "ColorCycle","CycleColor","Transform","Evolve","GorbCycle",
    -- grading / lever / dial
    "Grade","GradeA","LeverCycle","LeverSequence","CorrectLever","DialSpin","LetterDial",
    -- donation / server-wide / global counter
    "DonationBox","Donate","ServerCount","GlobalCounter","ServerProgress","SharedProgress",
    "TeamContribution","HatDonation","ServerWide","AllPlayers",
    -- round / timer gated
    "RoundActive","RoundStarted","WaitForRound","RoundGate","OnRoundStart","RoundOnly",
    "DuringRound","IntermissionOnly","RoundSave","RoundTimer","AfterRound","MidRound",
    -- vehicle / ride / boat / helicopter
    "RideVehicle","BoatLoop","HelicopterTrack","DriveTo","VehicleGate","OnVehicle",
    "VehicleReq","RequireVehicle","Captain","Driving",
    -- credit / token / entry / party queue
    "EventCredit","RaidCredit","QueueToken","EntryToken","PartyCredit","HoldCredit",
    "GreenCredit","RaidToken","AllHoldCredit",
    -- private server / population gating
    "PrivateOnly","VIPServer","RequirePrivate","SoloOnly","PopulationGate","PopulatedOnly",
    "PublicOnly","LowPlayerOnly",
    -- invisible reveal tools / x-ray / lens
    "HiddenItem","SecretItem","InvisibleItem","RevealItem","MakeVisible","ShowHidden",
    "UnhideItem","MagnifierLens","XRayTool","LensReveal","AlphaReveal","Transparency1",
    -- round / NPC chaser / timed escape
    "Chaser","Pursuer","ChaserTimer","EscapeTimer","CountdownTimer","TenMinTimer",
    -- misc generic quest / badge flags
    "SecretQuest","HiddenQuest","HiddenBadge","SecretBadge","HiddenAchievement","EasterEgg",
    "EasterEggReward","HiddenReward","UGCReward","FragmentReward","HubUGC",
    "AwardSecret","SecretUnlock","MysteryReward",
}

-- UI narration keyword set — quest-ish text shows up in dialog, toasts, prompt
-- hints, journal pages, chat broadcasts. Broad enough to catch almost any
-- secret-quest surface language.
local UI_QUEST_WORDS = {
    -- progress / completion
    "unlock","solved","discover","obtain","found","receiv","grant","award","complet",
    "finish","reveal","activat","awaken","trigger","acquir","earn","collect","claim",
    -- mystery / hidden
    "hidden","secret","mysteri","cryptic","forbidden","ancient","legacy","classic","retro",
    "vintage","forgot","lost","buried","sealed",
    -- narrative / riddle / clue
    "riddle","puzzle","cipher","code","clue","hint","prophe","legend","journal","scroll",
    "inscript","whisper","echo","memory","vision","note from","letter from","diary","page",
    -- objects of power
    " key "," relic","artifact","fragment","shard","token"," orb ","crystal","rune","sigil",
    "essence","heart of","amulet","charm",
    -- locations / containers
    "vault","chamber","shrine","altar","pedestal","podium","sanctum","tomb","crypt",
    "grotto","cavern","bunker","lair","chest","safe","terminal",
    -- time / scheduled
    "midnight","dawn","dusk"," night","morning","hour","daily","weekly","schedule","timed",
    "countdown","deadline","anniversary","specific time",
    -- reward signal
    "badge","trophy","medal","achievement"," reward","prize","bonus",
    -- state change
    "transform","evolve"," phase ","corrupt","purif","blessed","cursed","awoke",
    -- chain / sequence
    " step "," stage "," wave "," round "," sequence "," order ","next step","remaining",
    "in order","right order","exact order","strict order",
    -- warning / paradox
    "beware","warning","danger","caution","paradox","do not","must not","cannot",
    -- NPC interaction
    "speak to","talk to","return to","hand over","deliver to","report to","bring to",
    -- cutscene / ending
    "cutscene","credits","ending","do not leave","stay until","wait for",
    -- scavenger / N-of-M
    " of ","out of","remaining","all found","gathered","all collected","all placed",
    -- outfit / gear
    "wear","equip","loadout","uniform","outfit","classic gear","full set",
}

local function _pwUiLooksQuestish(txt)
    local l = string.lower(txt)
    for _, w in ipairs(UI_QUEST_WORDS) do
        if l:find(w, 1, true) then return true end
    end
    return false
end

-- cache keyed by place: the replicated script set only changes on rejoin, so a
-- second Deep Analyze should not re-decompile every module again.
local _serverIntentCache = {}
local _SERVER_INTENT_MAX_SRC = 250000
local _SERVER_INTENT_MAX_HITS = 120

-- case-insensitive matching: lowercased once per pattern/source instead of
-- relying on exact PascalCase spelling in a minified or renamed module
local _SERVER_INTENT_LOWER = {}
for _, p in ipairs(SERVER_INTENT_PATTERNS) do _SERVER_INTENT_LOWER[p] = p:lower() end

function PassiveWatcher.scanServerIntent()
    local cacheKey = tostring(PlaceId)
    local cached = _serverIntentCache[cacheKey]
    if cached and (os.clock() - cached.t) < 300 then return cached.hits end
    local hits, seen = {}, {}
    local t0 = os.clock()
    -- per-root quotas so one huge ReplicatedStorage cannot starve quest locals
    -- that live in Workspace / StarterPlayer / StarterPack
    local roots = {
        { node = game:GetService("ReplicatedStorage"), quota = 50, name = "ReplicatedStorage" },
        { node = workspace,                          quota = 45, name = "Workspace" },
        { node = game:GetService("ReplicatedFirst"), quota = 8,  name = "ReplicatedFirst" },
        { node = game:GetService("StarterPlayer"),   quota = 8,  name = "StarterPlayer" },
        { node = game:GetService("StarterPack"),     quota = 5,  name = "StarterPack" },
        { node = LocalPlayer:FindFirstChild("PlayerScripts"), quota = 8, name = "PlayerScripts" },
    }
    for _, r in ipairs(roots) do
        if #hits >= _SERVER_INTENT_MAX_HITS or (os.clock() - t0) > 12 then break end
        if r.node then
            local used = 0
            local ok_d, descs = pcall(function() return r.node:GetDescendants() end)
            if ok_d and descs then
                for _, d in ipairs(descs) do
                    if used >= r.quota or (os.clock() - t0) > 12 then
                        break
                    end
                    if #hits >= _SERVER_INTENT_MAX_HITS then break end
                    if d:IsA("ModuleScript") or d:IsA("LocalScript") then
                        used = used + 1
                        local src
                        local ok1, r1 = pcall(function() return decompile(d) end)
                        if ok1 and r1 and #r1 > 2 then src = r1 end
                        if not src then
                            local ok2, r2 = pcall(function() return getscriptbytecode(d) end)
                            if ok2 and r2 then src = r2 end
                        end
                        if src and #src > 0 and #src <= _SERVER_INTENT_MAX_SRC then
                            local low = src:lower()
                            for _, pat in ipairs(SERVER_INTENT_PATTERNS) do
                                local key = d:GetFullName() .. "|" .. pat
                                if not seen[key] and low:find(_SERVER_INTENT_LOWER[pat], 1, true) then
                                    seen[key] = true
                                    table.insert(hits, { where = d:GetFullName(), pattern = pat })
                                end
                            end
                        end
                    end
                end
            end
        end
    end
    _serverIntentCache[cacheKey] = { hits = hits, t = os.clock() }
    return hits
end

function PassiveWatcher.start()
    if PassiveWatcher.active then return 0 end
    local wired = 0

    -- 1. ring-buffer context snapshots every 0.5s
    local snapAccum = 0
    local snapConn = RunService.Heartbeat:Connect(function(dt)
        snapAccum = snapAccum + dt
        if snapAccum >= 0.5 then
            snapAccum = 0
            table.insert(PassiveWatcher.ring, _pwSnapshot())
            if #PassiveWatcher.ring > PassiveWatcher.MAX_RING then
                table.remove(PassiveWatcher.ring, 1)
            end
        end
    end)
    table.insert(PassiveWatcher.conns, snapConn); wired = wired + 1

    -- 2. seated watcher
    local function hookChar(char)
        if not char then return end
        local hum = char:FindFirstChildOfClass("Humanoid")
        if not hum then
            local okW, got = pcall(function() return char:WaitForChild("Humanoid", 5) end)
            hum = okW and got or nil
        end
        if not hum then return end
        local sc = hum.Seated:Connect(function(active, seatPart)
            if active and seatPart then
                local path = seatPart:GetFullName()
                PassiveWatcher.currentSeat = path
                PassiveWatcher.currentSeatStart = os.clock()
                local snap = _pwSnapshot()
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("SEATED_ON",
                        string.format("%s @clockTime=%.2f", path, snap.clockTime or -1))
                end
            elseif PassiveWatcher.currentSeat then
                local path = PassiveWatcher.currentSeat
                local dwell = os.clock() - (PassiveWatcher.currentSeatStart or os.clock())
                local rec = PassiveWatcher.seatLog[path] or { totalDwell = 0, sitCount = 0, maxDwell = 0 }
                rec.totalDwell = rec.totalDwell + dwell
                rec.sitCount = rec.sitCount + 1
                if dwell > rec.maxDwell then rec.maxDwell = dwell end
                rec.lastSitClock = os.clock()
                PassiveWatcher.seatLog[path] = rec
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("SEAT_LEAVE",
                        string.format("%s dwell=%.1fs", path, dwell))
                end
                PassiveWatcher.currentSeat = nil
                PassiveWatcher.currentSeatStart = nil
            end
        end)
        table.insert(PassiveWatcher.conns, sc); wired = wired + 1
    end
    local function hookCharDeferred(char)
        task.spawn(function() pcall(hookChar, char) end)
    end
    if LocalPlayer.Character then hookCharDeferred(LocalPlayer.Character) end
    local cc = LocalPlayer.CharacterAdded:Connect(hookCharDeferred)
    table.insert(PassiveWatcher.conns, cc); wired = wired + 1

    -- 3. backpack / PlayerGui additions (silently-granted items)
    local function hookAdds(container, label)
        if not container then return end
        local ac = container.ChildAdded:Connect(function(child)
            local rec = { name = child.Name, class = child.ClassName,
                where = label, t = os.date("%H:%M:%S"), clock = os.clock() }
            _pwPush(PassiveWatcher.backpackAdds, rec)
            if NetCorr and NetCorr.flagStateAnchor then
                NetCorr.flagStateAnchor("INV_ADD",
                    string.format("%s/%s (%s)", label, child.Name, child.ClassName))
            end
        end)
        table.insert(PassiveWatcher.conns, ac); wired = wired + 1
    end
    hookAdds(LocalPlayer:FindFirstChild("Backpack"), "Backpack")
    hookAdds(LocalPlayer:FindFirstChild("PlayerGui"), "PlayerGui")
    local bac = LocalPlayer.ChildAdded:Connect(function(c)
        if c.Name == "Backpack" or c.Name == "PlayerGui" then hookAdds(c, c.Name) end
    end)
    table.insert(PassiveWatcher.conns, bac); wired = wired + 1

    -- 4. attribute / IntValue / BoolValue changes under Player + leaderstats
    local function hookValueDescendants(root, label)
        if not root then return end
        local function watch(d)
            -- skip heavy character/backpack subtrees: their values churn constantly
            -- (tool ammo, pet stats) and add hundreds of connections for no quest signal
            if d:IsA("BasePart") or d:IsA("Model") or d:IsA("Tool") or d:IsA("Accessory") then return end
            if #PassiveWatcher.conns > 600 then return end
            if d:IsA("IntValue") or d:IsA("StringValue") or d:IsA("BoolValue") or d:IsA("NumberValue") then
                local ok, vc = pcall(function()
                    return d:GetPropertyChangedSignal("Value"):Connect(function()
                        local v = tostring(d.Value):sub(1, 60)
                        if NetCorr and NetCorr.flagStateAnchor then
                            NetCorr.flagStateAnchor("VALUE_CHG",
                                string.format("%s/%s=%s", label, d.Name, v))
                        end
                    end)
                end)
                if ok and vc then table.insert(PassiveWatcher.conns, vc); wired = wired + 1 end
            end
            local ok2, acs = pcall(function()
                return d.AttributeChanged:Connect(function(attr)
                    local v = tostring(d:GetAttribute(attr)):sub(1, 60)
                    if NetCorr and NetCorr.flagStateAnchor then
                        NetCorr.flagStateAnchor("ATTR_CHG",
                            string.format("%s/%s[%s]=%s", label, d.Name, attr, v))
                    end
                end)
            end)
            if ok2 and acs then table.insert(PassiveWatcher.conns, acs); wired = wired + 1 end
        end
        local ok_d, descs = pcall(function() return root:GetDescendants() end)
        if ok_d and descs then for _, d in ipairs(descs) do pcall(watch, d) end end
        local dac = root.DescendantAdded:Connect(function(d) pcall(watch, d) end)
        table.insert(PassiveWatcher.conns, dac); wired = wired + 1
    end
    hookValueDescendants(LocalPlayer, "Player")
    local lf = LocalPlayer:FindFirstChild("leaderstats")
    if lf then hookValueDescendants(lf, "leaderstats") end

    -- 5. UI text mutations in PlayerGui — quest narration surface
    local pg = LocalPlayer:FindFirstChildOfClass("PlayerGui")
    if pg then
        local function hookText(d)
            if d:IsA("TextLabel") or d:IsA("TextButton") then
                local ok, tc = pcall(function()
                    return d:GetPropertyChangedSignal("Text"):Connect(function()
                        local txt = tostring(d.Text):sub(1, 120)
                        if #txt < 2 then return end
                        _pwPush(PassiveWatcher.uiTextChanges, {
                            where = d:GetFullName(), text = txt,
                            clock = os.clock(), t = os.date("%H:%M:%S"),
                        })
                        if _pwUiLooksQuestish(txt) and NetCorr and NetCorr.flagStateAnchor then
                            NetCorr.flagStateAnchor("UI_TEXT", txt)
                        end
                    end)
                end)
                if ok and tc then table.insert(PassiveWatcher.conns, tc); wired = wired + 1 end
            end
        end
        local ok_d, descs = pcall(function() return pg:GetDescendants() end)
        if ok_d and descs then for _, d in ipairs(descs) do pcall(hookText, d) end end
        local pgc = pg.DescendantAdded:Connect(function(d) pcall(hookText, d) end)
        table.insert(PassiveWatcher.conns, pgc); wired = wired + 1
    end

    -- 6. region-dwell polling (1 Hz): cumulative time inside nearby large parts
    -- also watches Lighting.ClockTime jumps: time-gated secrets (midnight/dawn)
    -- otherwise leave no trace, because the clock changes without any remote.
    local Lighting = game:GetService("Lighting")
    PassiveWatcher._lastClockTime = Lighting.ClockTime
    local dwellAccum = 0
    local dwellConn = RunService.Heartbeat:Connect(function(dt)
        dwellAccum = dwellAccum + dt
        if dwellAccum < 1 then return end
        local inc = dwellAccum
        dwellAccum = 0
        local ct = Lighting.ClockTime
        local lastCt = PassiveWatcher._lastClockTime
        if lastCt then
            local d = ct - lastCt
            if d < -12 then d = d + 24 elseif d > 12 then d = d - 24 end
            if math.abs(d) >= 1 then
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("CLOCK_JUMP",
                        string.format("%.2f->%.2f (%+.2f)", lastCt, ct, d))
                end
            end
        end
        PassiveWatcher._lastClockTime = ct
        local c = LocalPlayer.Character
        local hrp = c and c:FindFirstChild("HumanoidRootPart")
        if not hrp then return end
        local ok, parts = pcall(function()
            return workspace:GetPartBoundsInBox(hrp.CFrame, Vector3.new(4,8,4))
        end)
        if not ok or not parts then return end
        for _, p in ipairs(parts) do
            if p:IsA("BasePart") and p.Size.Magnitude > 20 then
                local path = p:GetFullName()
                PassiveWatcher.regionDwell[path] = (PassiveWatcher.regionDwell[path] or 0) + inc
                local tot = PassiveWatcher.regionDwell[path]
                local notified = PassiveWatcher._regionNotified[path] or {}
                for _, threshold in ipairs({15, 30, 60, 120}) do
                    if tot >= threshold and not notified[threshold] then
                        notified[threshold] = true
                        if NetCorr and NetCorr.flagStateAnchor then
                            NetCorr.flagStateAnchor("REGION_DWELL",
                                string.format("%s @%ds", path, threshold))
                        end
                    end
                end
                PassiveWatcher._regionNotified[path] = notified
            end
        end
    end)
    table.insert(PassiveWatcher.conns, dwellConn); wired = wired + 1

    -- 7. death / reset detector — some quests trigger a reward on respawn
    local function hookCharDeath(char)
        if not char then return end
        local hum = char:FindFirstChildOfClass("Humanoid")
        if not hum then
            local okW, got = pcall(function() return char:WaitForChild("Humanoid", 5) end)
            hum = okW and got or nil
        end
        if not hum then return end
        local dc = hum.Died:Connect(function()
            if NetCorr and NetCorr.flagStateAnchor then
                NetCorr.flagStateAnchor("DIED", "humanoid died")
            end
        end)
        table.insert(PassiveWatcher.conns, dc); wired = wired + 1
    end
    local function hookCharDeathDeferred(char)
        task.spawn(function() pcall(hookCharDeath, char) end)
    end
    if LocalPlayer.Character then hookCharDeathDeferred(LocalPlayer.Character) end
    local cra = LocalPlayer.CharacterAdded:Connect(function(char)
        if NetCorr and NetCorr.flagStateAnchor then
            NetCorr.flagStateAnchor("RESPAWN", "character added")
        end
        hookCharDeathDeferred(char)
    end)
    table.insert(PassiveWatcher.conns, cra); wired = wired + 1

    -- 8. tool equip/unequip — many secret quests gate on holding a specific tool
    local function hookToolEquip(char)
        local ec = char.ChildAdded:Connect(function(c)
            if c:IsA("Tool") and NetCorr and NetCorr.flagStateAnchor then
                NetCorr.flagStateAnchor("TOOL_EQUIP", c.Name)
            end
        end)
        local uc = char.ChildRemoved:Connect(function(c)
            if c:IsA("Tool") and NetCorr and NetCorr.flagStateAnchor then
                NetCorr.flagStateAnchor("TOOL_UNEQUIP", c.Name)
            end
        end)
        table.insert(PassiveWatcher.conns, ec); wired = wired + 1
        table.insert(PassiveWatcher.conns, uc); wired = wired + 1
    end
    if LocalPlayer.Character then hookToolEquip(LocalPlayer.Character) end
    local teh = LocalPlayer.CharacterAdded:Connect(hookToolEquip)
    table.insert(PassiveWatcher.conns, teh); wired = wired + 1

    -- 9. chat / system messages — quest narration and NPC broadcasts.
    -- three paths: modern TextChatService, legacy Player.Chatted (per player),
    -- and the legacy chat system's filtered-message RemoteEvent (catches
    -- /SetCore system broadcasts). all pcall-guarded so games using any one
    -- scheme still fire CHAT_MSG anchors.
    local function recordChat(where, txt)
        if not txt then return end
        txt = tostring(txt)
        if #txt < 2 then return end
        txt = txt:sub(1, 160)
        -- dedupe: modern + legacy hooks can both see the same broadcast
        local nowC = os.clock()
        local last = PassiveWatcher._chatSeen[txt]
        if last and (nowC - last) < 2 then return end
        PassiveWatcher._chatSeen[txt] = nowC
        PassiveWatcher._chatSeenN = PassiveWatcher._chatSeenN + 1
        if PassiveWatcher._chatSeenN > 300 then
            PassiveWatcher._chatSeen = {}
            PassiveWatcher._chatSeenN = 0
        end
        _pwPush(PassiveWatcher.uiTextChanges, {
            where = where, text = txt,
            clock = nowC, t = os.date("%H:%M:%S"),
        })
        if _pwUiLooksQuestish(txt) and NetCorr and NetCorr.flagStateAnchor then
            NetCorr.flagStateAnchor("CHAT_MSG", txt)
        end
    end
    -- modern
    pcall(function()
        local TextChatService = game:GetService("TextChatService")
        local mc = TextChatService.MessageReceived:Connect(function(msg)
            local ok, txt = pcall(function() return tostring(msg.Text) end)
            if ok then recordChat("TextChatService", txt) end
        end)
        table.insert(PassiveWatcher.conns, mc); wired = wired + 1
    end)
    -- legacy: every existing + future player's Chatted
    pcall(function()
        local Players = game:GetService("Players")
        local function hookPlayer(p)
            local ok, c = pcall(function()
                return p.Chatted:Connect(function(msg)
                    recordChat("Chatted:" .. p.Name, msg)
                end)
            end)
            if ok and c then table.insert(PassiveWatcher.conns, c); wired = wired + 1 end
        end
        for _, p in ipairs(Players:GetPlayers()) do hookPlayer(p) end
        local pac = Players.PlayerAdded:Connect(hookPlayer)
        table.insert(PassiveWatcher.conns, pac); wired = wired + 1
    end)
    -- legacy: filtered-message RemoteEvent fires for system/NPC messages too
    pcall(function()
        local rs = game:GetService("ReplicatedStorage")
        local chatEvents = rs:FindFirstChild("DefaultChatSystemChatEvents")
        if not chatEvents then return end
        local ev = chatEvents:FindFirstChild("OnMessageDoneFiltering")
        if ev then
            local lc = ev.OnClientEvent:Connect(function(data)
                local txt = type(data) == "table" and (data.Message or data.MessageLength) or tostring(data)
                if type(txt) == "string" then
                    local who = (type(data) == "table" and data.FromSpeaker) or "system"
                    recordChat("LegacyChat:" .. tostring(who), txt)
                end
            end)
            table.insert(PassiveWatcher.conns, lc); wired = wired + 1
        end
        -- also the raw SayMessageRequest echo-back is uncommon; skip.
    end)

    -- 10. outfit / shirt / pants / accessory changes
    local function hookOutfit(char)
        local sc = char.ChildAdded:Connect(function(c)
            if c:IsA("Shirt") or c:IsA("Pants") or c:IsA("ShirtGraphic") or c:IsA("Accessory") then
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("OUTFIT_ADD",
                        string.format("%s=%s", c.ClassName, c.Name))
                end
            end
        end)
        table.insert(PassiveWatcher.conns, sc); wired = wired + 1
    end
    if LocalPlayer.Character then hookOutfit(LocalPlayer.Character) end
    local oah = LocalPlayer.CharacterAdded:Connect(hookOutfit)
    table.insert(PassiveWatcher.conns, oah); wired = wired + 1

    -- 11. team / role switch — role-gated quests show up here
    pcall(function()
        local tc = LocalPlayer:GetPropertyChangedSignal("Team"):Connect(function()
            if NetCorr and NetCorr.flagStateAnchor then
                local tn = LocalPlayer.Team and LocalPlayer.Team.Name or "nil"
                NetCorr.flagStateAnchor("TEAM_CHG", tn)
            end
        end)
        table.insert(PassiveWatcher.conns, tc); wired = wired + 1
    end)

    PassiveWatcher.active = true
    return wired
end

function PassiveWatcher.stop()
    for _, c in ipairs(PassiveWatcher.conns) do pcall(function() c:Disconnect() end) end
    PassiveWatcher.conns = {}
    PassiveWatcher.active = false
end

function PassiveWatcher.badgePopSnapshot(windowSec)
    windowSec = windowSec or 60
    local now = os.clock()
    local Lighting = game:GetService("Lighting")
    local snaps = {}
    for _, s in ipairs(PassiveWatcher.ring) do
        if (now - s.clock) <= windowSec then table.insert(snaps, s) end
    end
    local seatsInWindow = {}
    for path, rec in pairs(PassiveWatcher.seatLog) do
        if rec.lastSitClock and (now - rec.lastSitClock) <= windowSec then
            table.insert(seatsInWindow, {
                path = path, totalDwell = rec.totalDwell,
                sitCount = rec.sitCount, maxDwell = rec.maxDwell,
            })
        end
    end
    local invInWindow = {}
    for _, r in ipairs(PassiveWatcher.backpackAdds) do
        if (now - r.clock) <= windowSec then table.insert(invInWindow, r) end
    end
    local uiInWindow = {}
    for _, r in ipairs(PassiveWatcher.uiTextChanges) do
        if (now - r.clock) <= windowSec then table.insert(uiInWindow, r) end
    end
    local regionsInWindow = {}
    for path, tot in pairs(PassiveWatcher.regionDwell) do
        if tot >= 10 then table.insert(regionsInWindow, { path = path, totalDwell = tot }) end
    end
    table.sort(regionsInWindow, function(a,b) return a.totalDwell > b.totalDwell end)

    -- v20.16.2: unified chronological timeline — every signal normalised to
    -- "T-<seconds before pop>". This is the recipe view: reading top-to-bottom
    -- (oldest first) tells you the step order the server observed. ClockTime and
    -- equipped tool at each event are carried so you can see the environmental
    -- state that made the step work.
    local timeline = {}
    local function sig(kind, detail, c, extra)
        if not c then return end
        local delta = now - c
        if delta < 0 or delta > windowSec then return end
        local entry = {
            kind = kind, detail = detail,
            t = os.date("%H:%M:%S", os.time() - math.floor(delta)),
            deltaFromPop = delta,
        }
        if extra then for k, v in pairs(extra) do entry[k] = v end end
        -- nearest ring-buffer snapshot for environmental context
        local bestDiff, bestSnap = math.huge, nil
        for _, s in ipairs(snaps) do
            local d = math.abs(s.clock - c)
            if d < bestDiff then bestDiff, bestSnap = d, s end
        end
        if bestSnap then
            entry.ctx = {
                clockTime = bestSnap.clockTime,
                humState = bestSnap.humState,
                equipped = bestSnap.equipped,
                pos = bestSnap.pos,
            }
        end
        table.insert(timeline, entry)
    end
    for p, r in pairs(PassiveWatcher.seatLog) do
        sig("SEAT", p, r.lastSitClock, { dwell = r.maxDwell, sits = r.sitCount })
    end
    for _, r in ipairs(invInWindow) do
        sig("INV_ADD", r.where .. "/" .. r.name, r.clock, { class = r.class })
    end
    for _, r in ipairs(uiInWindow) do
        sig("UI_TEXT", r.text, r.clock, { where = r.where })
    end
    for _, r in ipairs(regionsInWindow) do
        if r.totalDwell >= 10 then
            sig("REGION_DWELL", r.path, now - 0.1, { totalDwell = r.totalDwell })
        end
    end
    table.sort(timeline, function(a,b) return a.deltaFromPop > b.deltaFromPop end)

    -- recipe summary — human-readable step order, deduped by (kind + detail)
    local recipe, seen = {}, {}
    for _, e in ipairs(timeline) do
        local key = e.kind .. "|" .. tostring(e.detail):sub(1, 60)
        if not seen[key] then
            seen[key] = true
            local step = string.format("T-%.1fs  %s  %s", e.deltaFromPop, e.kind, tostring(e.detail):sub(1, 80))
            if e.ctx and e.ctx.clockTime then
                step = step .. string.format("   [clock=%.1f, held=%s]",
                    e.ctx.clockTime, e.ctx.equipped or "-")
            end
            table.insert(recipe, step)
        end
    end

    return {
        clockTimeAtPop = Lighting.ClockTime,
        epochAtPop = os.time(),
        currentSeat = PassiveWatcher.currentSeat,
        snapshots = snaps,
        seats = seatsInWindow,
        invAdds = invInWindow,
        uiText = uiInWindow,
        regions = regionsInWindow,
        timeline = timeline,
        recipe = recipe,
    }
end

-- v20.16.2: cross-session recipe intersection. Reads every diag/passive_*
-- dump for the same badgeId. Signals that recur across N winning sessions
-- are far more likely to be the real recipe; one-offs are noise. Returns
-- a ranked list of (kind, detail) with session-hit count.
function PassiveWatcher.crossSessionRecipe(badgeId)
    local matches = {}
    if not listfiles or not readfile then return matches end
    local ok, files = pcall(listfiles, "BadgeAnalyzer/diag")
    if not ok or not files then return matches end
    local idStr = tostring(badgeId)
    local tally = {}  -- "kind|detail" -> { count, kind, detail, examples }
    local sessions = 0
    for _, f in ipairs(files) do
        local name = tostring(f)
        if name:find("passive_", 1, true) and name:find("_" .. idStr .. ".json", 1, true) then
            local ok_r, data = pcall(readfile, f)
            if ok_r and data then
                local ok_d, decoded = pcall(function()
                    return game:GetService("HttpService"):JSONDecode(data)
                end)
                if ok_d and decoded and decoded.passive then
                    sessions = sessions + 1
                    local pw = decoded.passive
                    local seenThis = {}
                    local function tick(kind, detail)
                        if not detail or detail == "" then return end
                        local key = kind .. "|" .. tostring(detail):sub(1, 80)
                        if seenThis[key] then return end
                        seenThis[key] = true
                        local rec = tally[key] or { count = 0, kind = kind, detail = detail }
                        rec.count = rec.count + 1
                        tally[key] = rec
                    end
                    for _, s in ipairs(pw.seats or {}) do tick("SEAT", s.path) end
                    for _, i in ipairs(pw.invAdds or {}) do tick("INV_ADD", (i.where or "") .. "/" .. (i.name or "")) end
                    for _, u in ipairs(pw.uiText or {}) do tick("UI_TEXT", u.text) end
                    for _, r in ipairs(pw.regions or {}) do tick("REGION", r.path) end
                    -- also tally rough ClockTime bucket (half-hour granularity)
                    if pw.clockTimeAtPop then
                        local bucket = math.floor((pw.clockTimeAtPop or 0) * 2) / 2
                        tick("CLOCK_BUCKET", string.format("~%.1f", bucket))
                    end
                    -- equipped tool at pop (from most-recent snapshot)
                    local snaps = pw.snapshots or {}
                    local last = snaps[#snaps]
                    if last and last.equipped then tick("EQUIPPED", last.equipped) end
                    if last and last.outfit and last.outfit.shirt then
                        tick("SHIRT", last.outfit.shirt)
                    end
                end
            end
        end
    end
    for _, rec in pairs(tally) do
        rec.sessions = sessions
        rec.ratio = sessions > 0 and (rec.count / sessions) or 0
        table.insert(matches, rec)
    end
    table.sort(matches, function(a, b)
        if a.count ~= b.count then return a.count > b.count end
        return #tostring(a.detail) < #tostring(b.detail)
    end)
    return matches, sessions
end

-- ============================================================================
-- v20.17: QUEST INFERENCE ENGINE (QIE)
-- Connects NetCorr + PassiveWatcher + Diag into a reasoner. Does not just dump
-- data; it generates hypotheses with confidence, scores temporal causality
-- across sessions, decodes obfuscated remote args, extracts requirements from
-- badge descriptions, writes a flight-recorder black-box on every pop, and
-- synthesises a ghost walkthrough. No new UI; output goes through existing
-- detailText push() in Deep Analyze and to .txt files under BadgeAnalyzer/.
--
-- Submodules:
--   ArgDecoder   — base64 / reverse / char-codes / escapes / concat chains
--   Causal       — temporal event-pair correlator with lag stats
--   Gates        — requirement extractor from badge description + match
--   Hypotheses   — rule-based theory generator with scored confidence
--   BlackBox     — 30s ring + last 5 NetCorr + outfit + hypotheses, on pop
--   Walkthrough  — synthesised step list written to .txt at end of analyze
-- ============================================================================
QIE = {}
QIE.events = {}           -- rolling chronological event buffer
QIE.causal = {}           -- "pred→curr" key → {count, lagSum, lagMin, lagMax, pred, curr}
QIE.decodedArgs = {}      -- {remote=.., method=.., result=..} entries
QIE.MAX_EVENTS = 800
QIE.MAX_CAUSAL = 5000
QIE.CAUSAL_WINDOW = 2.5   -- seconds: a precedes b if a.clock < b.clock and within this
QIE.lastBadgePop = nil

-- ─────────────────── ArgDecoder ───────────────────
local ArgDecoder = {}

local B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local _b64Idx = {}
for i = 1, #B64_ALPHA do _b64Idx[B64_ALPHA:sub(i, i)] = i - 1 end

local function _looksPrintable(s)
    if type(s) ~= "string" or #s == 0 then return false end
    local p = 0
    for i = 1, #s do
        local b = string.byte(s, i)
        if b >= 32 and b <= 126 then p = p + 1
        elseif b == 9 or b == 10 or b == 13 then p = p + 1 end
    end
    return (p / #s) >= 0.85
end

local function _b64Decode(s)
    if type(s) ~= "string" or #s < 4 then return nil end
    s = s:gsub("%s", "")
    if not s:match("^[A-Za-z0-9+/=]+$") then return nil end
    if #s % 4 ~= 0 then return nil end
    local out, bits, cnt = {}, 0, 0
    for i = 1, #s do
        local c = s:sub(i, i)
        if c == "=" then break end
        local v = _b64Idx[c]; if not v then return nil end
        bits = bits * 64 + v
        cnt = cnt + 6
        while cnt >= 8 do
            cnt = cnt - 8
            local byte = math.floor(bits / (2 ^ cnt)) % 256
            table.insert(out, string.char(byte))
        end
    end
    local decoded = table.concat(out)
    if not _looksPrintable(decoded) then return nil end
    return decoded
end

local function _rot13(s)
    return (s:gsub("[%a]", function(c)
        local base = c:match("[a-z]") and 97 or 65
        return string.char(((string.byte(c) - base + 13) % 26) + base)
    end))
end

function ArgDecoder.decodeLive(val)
    local findings = {}
    if type(val) ~= "string" or #val < 3 then return findings end
    if #val >= 8 then
        local d = _b64Decode(val)
        if d and #d >= 3 then
            table.insert(findings, { method = "base64", result = d })
        end
    end
    if val:find("\\x%x%x") then
        local d = val:gsub("\\x(%x%x)", function(hh)
            local n = tonumber(hh, 16); return n and string.char(n) or ""
        end)
        if d ~= val and _looksPrintable(d) then
            table.insert(findings, { method = "hex-escape", result = d })
        end
    end
    if #val >= 4 and #val <= 120 then
        local rev = val:reverse()
        if rev:match("^[%w%s%p]+$") and rev:match("[aeiouAEIOU]") then
            local origVowels = select(2, val:gsub("[aeiouAEIOU]", ""))
            local revVowels = select(2, rev:gsub("[aeiouAEIOU]", ""))
            if revVowels >= 2 and revVowels >= origVowels * 1.3 then
                table.insert(findings, { method = "reverse", result = rev })
            end
        end
    end
    if #val >= 4 and #val <= 120 and val:match("^[%a]+$") then
        local r = _rot13(val)
        if r ~= val and r:match("[aeiouAEIOU]") then
            local origVowels = select(2, val:gsub("[aeiouAEIOU]", ""))
            local rotVowels = select(2, r:gsub("[aeiouAEIOU]", ""))
            if rotVowels >= 2 and rotVowels >= origVowels * 1.3 then
                table.insert(findings, { method = "rot13", result = r })
            end
        end
    end
    return findings
end

-- static source decoder: finds obfuscated string constructions and evaluates them
function ArgDecoder.decodeSource(src)
    local findings = {}
    if type(src) ~= "string" or #src < 20 then return findings end
    local seen = {}
    local function push(method, result, raw)
        if not result or #result < 3 or #result > 200 then return end
        if seen[result] then return end
        seen[result] = true
        table.insert(findings, { method = method, result = result, raw = raw and raw:sub(1, 60) or nil })
    end
    for a, b in src:gmatch('"([^"\n]-)"%s*%.%.%s*"([^"\n]-)"') do
        push("concat", a .. b)
    end
    for a, b in src:gmatch("'([^'\n]-)'%s*%.%.%s*'([^'\n]-)'") do
        push("concat", a .. b)
    end
    for args in src:gmatch("string%.char%s*%(([%d%s,]+)%)") do
        local chars = {}
        for n in args:gmatch("(%d+)") do
            local nn = tonumber(n)
            if nn and nn >= 1 and nn <= 255 then
                table.insert(chars, string.char(nn))
            end
        end
        local joined = table.concat(chars)
        if #chars >= 3 and _looksPrintable(joined) then
            push("string.char", joined)
        end
    end
    for lit in src:gmatch('"([^"\n]-)"%s*:reverse%s*%(%s*%)') do
        push("literal:reverse", lit:reverse(), lit)
    end
    for lit in src:gmatch('string%.reverse%s*%(%s*"([^"\n]-)"%s*%)') do
        push("string.reverse", lit:reverse(), lit)
    end
    for lit in src:gmatch('"([A-Za-z0-9+/=]+)"') do
        if #lit >= 12 and #lit <= 200 and #lit % 4 == 0 then
            local d = _b64Decode(lit)
            if d and #d >= 3 then push("source-b64", d, lit) end
        end
    end
    return findings
end

-- ─────────────────── Causal correlator ───────────────────
local function _evKey(kind, detail)
    local d = tostring(detail or "")
    if #d > 60 then d = d:sub(1, 60) end
    return (kind or "?") .. "|" .. d
end

local function _pruneCausal()
    if #QIE.events < QIE.MAX_EVENTS then return end
    local keep = {}
    for k, rec in pairs(QIE.causal) do
        if rec.count >= 2 then keep[k] = rec end
    end
    local n = 0; for _ in pairs(keep) do n = n + 1 end
    if n > QIE.MAX_CAUSAL then
        local list = {}
        for k, rec in pairs(keep) do table.insert(list, { k = k, rec = rec }) end
        table.sort(list, function(a, b) return a.rec.count > b.rec.count end)
        local trimmed = {}
        for i = 1, QIE.MAX_CAUSAL do if list[i] then trimmed[list[i].k] = list[i].rec end end
        QIE.causal = trimmed
    else
        QIE.causal = keep
    end
end

function QIE.recordEvent(kind, detail, clock)
    if not kind then return end
    clock = clock or os.clock()
    local key = _evKey(kind, detail)
    local limit = clock - QIE.CAUSAL_WINDOW
    for i = #QIE.events, 1, -1 do
        local e = QIE.events[i]
        if e.clock < limit then break end
        if e.clock < clock then
            local predKey = _evKey(e.kind, e.detail)
            if predKey ~= key then
                local pairKey = predKey .. "→" .. key
                local rec = QIE.causal[pairKey]
                if not rec then
                    rec = { count = 0, lagSum = 0, lagMin = math.huge, lagMax = 0,
                            pred = predKey, curr = key }
                    QIE.causal[pairKey] = rec
                end
                local lag = clock - e.clock
                rec.count = rec.count + 1
                rec.lagSum = rec.lagSum + lag
                if lag < rec.lagMin then rec.lagMin = lag end
                if lag > rec.lagMax then rec.lagMax = lag end
            end
        end
    end
    table.insert(QIE.events, { kind = kind, detail = detail, clock = clock })
    if #QIE.events > QIE.MAX_EVENTS then
        table.remove(QIE.events, 1)
        QIE._pruneTick = (QIE._pruneTick or 0) + 1
        if QIE._pruneTick >= 100 then
            QIE._pruneTick = 0
            _pruneCausal()
        end
    end
end

function QIE.strongestPairs(minCount, maxPairs, filterFn)
    minCount = minCount or 2
    maxPairs = maxPairs or 12
    local list = {}
    for _, rec in pairs(QIE.causal) do
        if rec.count >= minCount and (not filterFn or filterFn(rec)) then
            rec.lagAvg = rec.lagSum / rec.count
            rec.lagSpread = rec.lagMax - rec.lagMin
            rec.score = rec.count * 10 + (1 / (rec.lagAvg + 0.1)) * 3 - rec.lagSpread
            table.insert(list, rec)
        end
    end
    table.sort(list, function(a, b) return a.score > b.score end)
    while #list > maxPairs do table.remove(list) end
    return list
end

-- ─────────────────── Gates (requirement extraction) ───────────────────
local Gates = {}

local REQ_VERBS = {
    wear = "outfit", wearing = "outfit",
    equip = "tool", equipped = "tool", hold = "tool", holding = "tool",
    find = "find", locate = "find", discover = "find",
    defeat = "defeat", kill = "defeat", slay = "defeat",
    touch = "touch", collect = "collect", gather = "collect", grab = "collect",
    reach = "reach", enter = "enter", visit = "enter",
    press = "press", activate = "activate", trigger = "activate",
    complete = "complete", solve = "complete", finish = "complete",
    sit = "sit", ride = "ride",
    donate = "donate", place = "place",
    stand = "dwell", wait = "dwell", stay = "dwell",
    talk = "dialog", speak = "dialog",
    purchase = "buy", buy = "buy",
    unlock = "unlock", open = "unlock",
    break_ = "break", destroy = "destroy",
    drop = "drop", throw = "throw",
    read = "read", inspect = "read",
    survive = "survive", escape = "escape",
}

function Gates.parseDescription(desc)
    if type(desc) ~= "string" then return {} end
    local reqs = {}
    local lower = desc:lower()
    for n, noun in lower:gmatch("(%d+)%s+(%a+)") do
        -- v20.18.4: "season 3 event" is not a "collect 3 event" requirement
        local COUNT_NOUN_STOP = {
            event = true, events = true, season = true, chapter = true,
            episode = true, volume = true, year = true, anniversary = true,
            day = true, round = true, wave = true, stage = true, badge = true,
        }
        if not COUNT_NOUN_STOP[noun] then
            table.insert(reqs, { kind = "count", n = tonumber(n), noun = noun, phrase = n .. " " .. noun })
        end
    end
    for n, noun in lower:gmatch("all%s+(%d+)%s+(%a+)") do
        table.insert(reqs, { kind = "count", n = tonumber(n), noun = noun, phrase = "all " .. n .. " " .. noun })
    end
    for verb, rest in lower:gmatch("(%a+)%s+([^%.;,!%?]+)") do
        local gate = REQ_VERBS[verb]
        if gate then
            local phrase = rest:match("^%s*(.-)%s*$") or rest
            table.insert(reqs, { kind = gate, phrase = phrase:sub(1, 60), verb = verb })
        end
    end
    return reqs
end

function Gates.matchObserved(reqs, signals)
    local matches = {}
    local function phraseWords(p)
        local ws = {}
        for w in (p or ""):lower():gmatch("%w+") do
            if #w >= 4 then table.insert(ws, w) end
        end
        return ws
    end
    for _, req in ipairs(reqs) do
        local hit, source = nil, nil
        local pw = phraseWords(req.phrase)
        local function tryMatch(list, label)
            if not list or hit then return end
            for _, v in ipairs(list) do
                local lv = tostring(v):lower()
                for _, w in ipairs(pw) do
                    if lv:find(w, 1, true) then hit = tostring(v); source = label; return end
                end
            end
        end
        if req.kind == "outfit" then
            tryMatch(signals.outfits, "OUTFIT_ADD")
        elseif req.kind == "tool" then
            tryMatch(signals.tools, "TOOL_EQUIP")
        elseif req.kind == "sit" or req.kind == "ride" then
            if signals.seats and #signals.seats > 0 then hit = signals.seats[1]; source = "SEAT" end
        elseif req.kind == "dwell" then
            if signals.regions and #signals.regions > 0 then hit = signals.regions[1]; source = "REGION_DWELL" end
        elseif req.kind == "collect" or req.kind == "find" then
            tryMatch(signals.invs, "INV_ADD")
        elseif req.kind == "touch" then
            tryMatch(signals.touches, "ANOMALY_TOUCH")
        elseif req.kind == "dialog" then
            tryMatch(signals.uiTexts, "UI_TEXT/CHAT")
        end
        table.insert(matches, {
            req = req,
            satisfied = hit ~= nil,
            matchedBy = hit,
            source = source,
        })
    end
    return matches
end

-- ─────────────────── Hypotheses ───────────────────
local Hypotheses = {}

local function _splitKey(k)
    local kind = k:match("^([^|]+)|") or "?"
    local detail = k:match("|(.*)$") or "?"
    return kind, detail
end

function Hypotheses.generate(ctx)
    ctx = ctx or {}
    local out = {}
    -- 1. temporal causal pairs
    for _, pair in ipairs(QIE.strongestPairs(2, 10)) do
        local pK, pD = _splitKey(pair.pred)
        local cK, cD = _splitKey(pair.curr)
        local lagMs = math.floor(pair.lagAvg * 1000)
        local conf = pair.count >= 3 and "high" or "medium"
        local rec
        if pK == "REMOTE" and cK == "ATTR_CHG" then
            rec = {
                icon = "💡", score = pair.score + 20, confidence = conf,
                text = string.format("Firing remote %s likely triggers attribute %s (%dx, ~%dms lag).",
                    pD, cD, pair.count, lagMs),
            }
        elseif pK == "REMOTE" and cK == "INV_ADD" then
            rec = {
                icon = "💡", score = pair.score + 20, confidence = conf,
                text = string.format("Remote %s appears to grant %s (%dx, ~%dms lag).",
                    pD, cD, pair.count, lagMs),
            }
        elseif pK == "REMOTE" and cK == "VALUE_CHG" then
            rec = {
                icon = "💡", score = pair.score + 15, confidence = conf,
                text = string.format("Remote %s appears to update value %s (%dx).", pD, cD, pair.count),
            }
        elseif pK == "SEATED_ON" and cK == "BADGE_POP" then
            rec = {
                icon = "🎯", score = pair.score + 200, confidence = "high",
                text = string.format("Sitting on %s preceded badge award by %.1fs — dwell-on-seat trigger is likely.", pD, pair.lagAvg),
            }
        elseif pK == "REGION_DWELL" and cK == "BADGE_POP" then
            rec = {
                icon = "🎯", score = pair.score + 200, confidence = "high",
                text = string.format("Dwelling in %s preceded badge award — region-dwell timer is likely the gate.", pD),
            }
        elseif pK == "TOOL_EQUIP" and (cK == "REMOTE" or cK == "INV_ADD" or cK == "BADGE_POP") then
            rec = {
                icon = "🔑", score = pair.score + 30, confidence = conf,
                text = string.format("Holding %s appears to be a prerequisite for %s.",
                    pD, cK == "BADGE_POP" and "the badge" or (cK .. " " .. cD)),
            }
        elseif pK == "OUTFIT_ADD" and (cK == "BADGE_POP" or cK == "REMOTE" or cK == "ATTR_CHG") then
            rec = {
                icon = "🔑", score = pair.score + 30, confidence = conf,
                text = string.format("Wearing %s is linked to %s.",
                    pD, cK == "BADGE_POP" and "the badge" or cD),
            }
        elseif pK == "INV_ADD" and cK == "BADGE_POP" then
            rec = {
                icon = "🎯", score = pair.score + 150, confidence = "high",
                text = string.format("Acquiring %s immediately preceded the badge — final step is likely this pickup.", pD),
            }
        elseif pK == "ANOMALY_TOUCH" and cK == "BADGE_POP" then
            rec = {
                icon = "🎯", score = pair.score + 100, confidence = "high",
                text = string.format("Touching %s preceded the badge.", pD),
            }
        elseif cK == "BADGE_POP" then
            rec = {
                icon = "🎯", score = pair.score + 50, confidence = conf,
                text = string.format("%s %s preceded the badge (%dx, ~%dms).", pK, pD, pair.count, lagMs),
            }
        else
            rec = {
                icon = "🔗", score = pair.score, confidence = conf,
                text = string.format("%s[%s] → %s[%s]  (%dx, ~%dms)",
                    pK, pD:sub(1, 30), cK, cD:sub(1, 30), pair.count, lagMs),
            }
        end
        if rec then table.insert(out, rec) end
    end
    -- 2. orphan attribute / value changes (server-granted state)
    local orphanCount = {}
    for _, e in ipairs(QIE.events) do
        if e.kind == "ATTR_CHG" or e.kind == "VALUE_CHG" then
            local hasCause = false
            for _, pair in pairs(QIE.causal) do
                if pair.curr == _evKey(e.kind, e.detail) then
                    local pK = _splitKey(pair.pred)
                    if pK == "REMOTE" or pK == "TOOL_EQUIP" or pK == "ANOMALY_TOUCH" then
                        hasCause = true; break
                    end
                end
            end
            if not hasCause then
                orphanCount[e.detail] = (orphanCount[e.detail] or 0) + 1
            end
        end
    end
    for detail, count in pairs(orphanCount) do
        if count >= 2 then
            table.insert(out, {
                icon = "🧩", score = 60, confidence = "medium",
                text = string.format("%s changed %dx with no observed client cause — likely server-granted. Look for a time gate, dwell timer, or server tick.", detail, count),
            })
        end
    end
    -- 3. description-derived requirements
    if ctx.gateMatches then
        for _, m in ipairs(ctx.gateMatches) do
            local phrase = (m.req.verb or m.req.kind) .. " " .. (m.req.phrase or "")
            if m.satisfied then
                table.insert(out, {
                    icon = "🔒", score = 40, confidence = "high",
                    text = string.format("Requirement '%s' appears satisfied (matched %s %s).",
                        phrase, m.source or "?", (m.matchedBy or ""):sub(1, 40)),
                })
            else
                table.insert(out, {
                    icon = "❌", score = 25, confidence = "medium",
                    text = string.format("Requirement '%s' NOT yet observed — try to fulfil this.", phrase),
                })
            end
        end
    end
    -- 4. decoded obfuscated args
    if #QIE.decodedArgs > 0 then
        local shown = {}
        for _, da in ipairs(QIE.decodedArgs) do
            local sig = (da.remote or "?") .. "|" .. (da.method or "?") .. "|" .. tostring(da.result):sub(1, 40)
            if not shown[sig] then
                shown[sig] = true
                table.insert(out, {
                    icon = "🔓", score = 70, confidence = "high",
                    text = string.format("Obfuscated arg decoded (%s): %s  — try firing %s with this literal.",
                        da.method, tostring(da.result):sub(1, 60), da.remote or "?"),
                })
            end
        end
    end
    table.sort(out, function(a, b) return a.score > b.score end)
    return out
end

-- ─────────────────── BlackBox ───────────────────
local BlackBox = {}

function BlackBox.dump(badgeId, badgeInfo)
    local ts = os.time()
    local path = string.format("BadgeAnalyzer/blackbox/BlackBox_%d_%d.txt", badgeId, ts)
    local nowc = os.clock()
    local lines = {
        "══════════════════════════════════════════════════════════════",
        string.format(" BlackBox Forensic Dump — badge %d", badgeId),
        string.format(" time: %s   placeId: %d", os.date("%Y-%m-%d %H:%M:%S"), PlaceId),
        "══════════════════════════════════════════════════════════════",
        "",
    }
    if badgeInfo then
        table.insert(lines, " badge name:  " .. tostring(badgeInfo.Name or badgeInfo.name or "?"))
        local desc = tostring(badgeInfo.Description or badgeInfo.description or ""):gsub("\n", " ")
        if #desc > 0 then
            table.insert(lines, " description: " .. desc:sub(1, 400))
        end
        table.insert(lines, "")
    end
    table.insert(lines, "── your state at pop ──")
    local outfit = PassiveWatcher.getOutfit and PassiveWatcher.getOutfit() or nil
    local equipped = PassiveWatcher.getEquipped and PassiveWatcher.getEquipped() or nil
    if outfit then
        table.insert(lines, "  shirt:   " .. tostring(outfit.shirt or "-"))
        table.insert(lines, "  pants:   " .. tostring(outfit.pants or "-"))
        table.insert(lines, "  t-shirt: " .. tostring(outfit.tshirt or "-"))
        table.insert(lines, "  acc:     " .. (outfit.accessories and table.concat(outfit.accessories, ", ") or "-"))
    end
    table.insert(lines, "  tool:    " .. tostring(equipped or "-"))
    local team = LocalPlayer and LocalPlayer.Team and LocalPlayer.Team.Name or "none"
    table.insert(lines, "  team:    " .. team)
    local Lighting = game:GetService("Lighting")
    table.insert(lines, string.format("  clockTime: %.2f", Lighting.ClockTime or -1))
    local hrp = LocalPlayer and LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
    if hrp then
        table.insert(lines, string.format("  pos:     (%.1f, %.1f, %.1f)",
            hrp.Position.X, hrp.Position.Y, hrp.Position.Z))
    end
    table.insert(lines, "")
    table.insert(lines, "── last 30s of passive context snapshots ──")
    if PassiveWatcher and PassiveWatcher.ring then
        local start = 1
        for i = 1, #PassiveWatcher.ring do
            if (nowc - PassiveWatcher.ring[i].clock) <= 30 then start = i; break end
        end
        for i = start, #PassiveWatcher.ring do
            local s = PassiveWatcher.ring[i]
            table.insert(lines, string.format(
                "  T-%4.1fs  clock=%5.2f  state=%-10s tool=%-16s seat=%-3s pos=(%s,%s,%s)",
                nowc - s.clock, s.clockTime or -1, tostring(s.humState or "?"),
                tostring(s.equipped or "-"):sub(1, 16),
                s.seated and "YES" or "no",
                s.pos and tostring(math.floor(s.pos.x)) or "?",
                s.pos and tostring(math.floor(s.pos.y)) or "?",
                s.pos and tostring(math.floor(s.pos.z)) or "?"))
        end
    end
    table.insert(lines, "")
    table.insert(lines, "── last 5 NetCorr entries (any kind) ──")
    local netLog = NetCorr and NetCorr.log or {}
    local startIdx = math.max(1, #netLog - 4)
    for i = startIdx, #netLog do
        local e = netLog[i]
        local line = string.format("  [%s] %s", e.t or "?", e.kind or "?")
        if e.remote then line = line .. "  " .. tostring(e.remote) end
        if e.method then line = line .. "  :" .. tostring(e.method) end
        if e.args then line = line .. "  args=" .. tostring(e.args):sub(1, 140) end
        if e.reason then line = line .. "  reason=" .. tostring(e.reason) end
        if e.detail then line = line .. "  detail=" .. tostring(e.detail):sub(1, 80) end
        if e.path then line = line .. "  path=" .. tostring(e.path):sub(1, 80) end
        table.insert(lines, line)
    end
    table.insert(lines, "")
    local hs = Hypotheses.generate({})
    if #hs > 0 then
        table.insert(lines, "── inference engine's current hypotheses ──")
        for i = 1, math.min(10, #hs) do
            table.insert(lines, "  " .. hs[i].icon .. " [" .. hs[i].confidence .. "] " .. hs[i].text)
        end
        table.insert(lines, "")
    end
    table.insert(lines, "── EVENT TIMELINE (last 30s, chronological) ──")
    local eventStartClock = nowc - 30
    for _, e in ipairs(QIE.events) do
        if e.clock >= eventStartClock then
            table.insert(lines, string.format("  T-%4.1fs  %s  %s",
                nowc - e.clock, e.kind, tostring(e.detail or ""):sub(1, 100)))
        end
    end
    table.insert(lines, "")
    table.insert(lines, "─ BadgeAnalyzer v20.17 · QIE black-box · suggestions are leads, confirm by trying ─")
    local ok = pcall(writefile, path, table.concat(lines, "\n"))
    return ok and path or nil
end

-- ─────────────────── Walkthrough ───────────────────
local Walkthrough = {}

-- Build steps from the strongest signals available, preferring cold-mode
-- sources (static award-site chain, description gates, remote-target heuristics)
-- so a walkthrough is produced even when the badge has never popped. If a pop
-- HAS happened, terminal causal pairs are appended as corroboration.
function Walkthrough.inferSteps(badgeId, cold)
    local steps, seen = {}, {}
    local function add(s)
        if s and not seen[s] then seen[s] = true; table.insert(steps, s) end
    end

    cold = cold or {}

    -- 1. unsatisfied description gates come first — they are requirements
    for _, m in ipairs(cold.gateMatches or {}) do
        if not m.satisfied then
            local phrase = (m.req.verb or m.req.kind) .. " " .. tostring(m.req.phrase or "")
            add("Fulfil: " .. phrase)
        end
    end

    -- 2. static trace — the actual award-site guard, if we found it
    for _, site in ipairs(cold.staticSites or {}) do
        if site.guard then
            add(string.format("Satisfy the guard  `%s`  in %s:%d",
                site.guard:sub(1, 120), site.script, site.line or 0))
        else
            add(string.format("Reach the call site in %s:%d  (unguarded or inline)",
                site.script, site.line or 0))
        end
        for ident, hits in pairs(site.chains or {}) do
            local h = hits[1]
            if h then
                add(string.format("  → set '%s' — assigned in %s:%d  (`%s`)",
                    ident, h.script, h.line or 0, (h.snippet or ""):sub(1, 80)))
            else
                add(string.format("  → set '%s' — no client-side assignment found; likely server-only state", ident))
            end
        end
    end

    -- 3. remote-target heuristics from world scan
    for _, r in ipairs(cold.candidateRemotes or {}) do
        add(string.format("Try firing %s (%s) — name matches award/grant/check/verify pattern.",
            r.path, r.class))
    end

    -- 4. suspicious interactables surfaced by world scan
    for _, p in ipairs(cold.suspiciousParts or {}) do
        if p.reason == "invisible-collidable" then
            add(string.format("Walk through  %s  — invisible but collidable (likely hidden collectible).", p.path))
        else
            add(string.format("Interact with %s (%s).", p.path, p.reason))
        end
    end
    for _, pr in ipairs(cold.interestingPrompts or {}) do
        local hint = pr.object or pr.action or "(blank)"
        add(string.format("Hold  %s  for %.1fs at %s  — prompt hint: %q",
            pr.action or "E", pr.hold or 0, pr.path, hint))
    end
    for _, tb in ipairs(cold.textBoxes or {}) do
        add(string.format("Enter a value into TextBox  %s  — placeholder: %q",
            tb.path, tostring(tb.placeholder or "")))
    end

    -- 5. live causal pairs — pre-pop learning (A triggers B), no BADGE_POP in pair
    for _, pair in ipairs(QIE.strongestPairs(2, 10)) do
        local pK, pD = _splitKey(pair.pred)
        local cK, cD = _splitKey(pair.curr)
        if cK ~= "BADGE_POP" and (pK == "REMOTE" or pK == "TOOL_EQUIP" or pK == "OUTFIT_ADD")
           and (cK == "ATTR_CHG" or cK == "VALUE_CHG" or cK == "INV_ADD") then
            add(string.format("Observed: %s %s → %s %s (%dx). Try this transition.",
                pK, pD:sub(1, 40), cK, cD:sub(1, 40), pair.count))
        end
    end

    -- 6. corroborating terminal pairs, if any pop has ever happened
    local targetKey = _evKey("BADGE_POP", tostring(badgeId))
    local terminal = {}
    for _, pair in pairs(QIE.causal) do
        if pair.curr == targetKey or pair.curr:find("^BADGE_POP|") then
            pair.lagAvg = pair.lagAvg or (pair.lagSum / math.max(pair.count, 1))
            table.insert(terminal, pair)
        end
    end
    if #terminal > 0 then
        table.sort(terminal, function(a, b) return a.lagAvg > b.lagAvg end)
        for _, pair in ipairs(terminal) do
            local kind, detail = _splitKey(pair.pred)
            add(string.format("[confirmed by past pop] %s %s (%.1fs before award)", kind, detail:sub(1, 60), pair.lagAvg))
        end
    end

    return steps
end

function Walkthrough.build(badgeId, context)
    context = context or {}
    local ts = os.time()
    local path = string.format("BadgeAnalyzer/walkthroughs/Walkthrough_%d_%d.txt", badgeId, ts)
    local lines = {
        "═════════════════════════════════════════════════════════════",
        string.format(" Ghost Walkthrough — badge %d", badgeId),
        string.format(" synthesised %s at place %d", os.date("%Y-%m-%d %H:%M:%S"), PlaceId),
        "═════════════════════════════════════════════════════════════",
        "",
    }
    if context.badgeName then table.insert(lines, "Badge:       " .. context.badgeName) end
    if context.badgeDesc then
        local d = tostring(context.badgeDesc):gsub("\n", " ")
        table.insert(lines, "Description: " .. d:sub(1, 300))
    end
    table.insert(lines, "")
    table.insert(lines, "PRECONDITIONS (observed requirements):")
    local anyPre = false
    for _, m in ipairs(context.gateMatches or {}) do
        local phrase = (m.req.verb or m.req.kind) .. " " .. (m.req.phrase or "")
        if m.satisfied then
            table.insert(lines, string.format("  ✔  %s — matched by %s %s",
                phrase, m.source or "?", tostring(m.matchedBy or ""):sub(1, 50)))
        else
            table.insert(lines, "  •  Fulfil: " .. phrase)
        end
        anyPre = true
    end
    if not anyPre then table.insert(lines, "  (no explicit preconditions detected)") end
    table.insert(lines, "")
    table.insert(lines, "STEPS (cold inference: static trace + description + world scan + live observations):")
    local steps = Walkthrough.inferSteps(badgeId, context)
    if #steps == 0 then
        table.insert(lines, "  (no steps synthesised — AwardBadge site not found and no observed events yet)")
    else
        for i, s in ipairs(steps) do
            table.insert(lines, string.format("  %d. %s", i, s))
        end
    end
    table.insert(lines, "")
    if context.hypotheses and #context.hypotheses > 0 then
        table.insert(lines, "TOP HYPOTHESES:")
        for i = 1, math.min(10, #context.hypotheses) do
            local h = context.hypotheses[i]
            table.insert(lines, string.format("  %s [%s] %s", h.icon, h.confidence, h.text))
        end
        table.insert(lines, "")
    end
    if context.decoded and #context.decoded > 0 then
        table.insert(lines, "DECODED OBFUSCATED ARGS:")
        for _, d in ipairs(context.decoded) do
            table.insert(lines, string.format("  • [%s] %s  (from %s)",
                d.method, tostring(d.result):sub(1, 80), d.remote or "?"))
        end
        table.insert(lines, "")
    end
    if context.fallback and #context.fallback > 0 then
        table.insert(lines, "FALLBACK CANDIDATES (if steps above don't fire the badge):")
        for i, c in ipairs(context.fallback) do
            table.insert(lines, string.format("  %d. %s", i, tostring(c)))
        end
        table.insert(lines, "")
    end
    table.insert(lines, "─ generated by BadgeAnalyzer v20.17 QIE — treat as leads, confirm by trying ─")
    local ok = pcall(writefile, path, table.concat(lines, "\n"))
    return ok and path or nil
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.1: StaticTrace — reverse-engineer the AwardBadge call chain from
-- source WITHOUT needing a prior pop. For a given badgeId, finds every call
-- site (direct literal or via local-variable aliasing), extracts the
-- enclosing `if ... then` guard, pulls the identifiers from that guard, and
-- traces each identifier to its client-side assignments (plain '=' or
-- SetAttribute("<name>"). The result is a scripted recipe: "satisfy this
-- guard; here's where its parts are set".
-- ═════════════════════════════════════════════════════════════════════════════
local StaticTrace = {}

local LUA_RESERVED = {
    ["and"]=1,["or"]=1,["not"]=1,["true"]=1,["false"]=1,["nil"]=1,
    ["if"]=1,["then"]=1,["else"]=1,["elseif"]=1,["end"]=1,["return"]=1,
    ["function"]=1,["local"]=1,["do"]=1,["for"]=1,["in"]=1,["while"]=1,
    ["repeat"]=1,["until"]=1,["break"]=1,
    -- common service/globals that aren't quest state
    ["game"]=1,["workspace"]=1,["script"]=1,["self"]=1,["players"]=1,
    ["Vector3"]=1,["CFrame"]=1,["Color3"]=1,["Instance"]=1,["Enum"]=1,
    ["os"]=1,["math"]=1,["string"]=1,["table"]=1,["pairs"]=1,["ipairs"]=1,
    ["tostring"]=1,["tonumber"]=1,["type"]=1,["typeof"]=1,["pcall"]=1,["xpcall"]=1,
    ["print"]=1,["warn"]=1,["error"]=1,["assert"]=1,["select"]=1,["next"]=1,
    ["player"]=1,["plr"]=1,["Player"]=1,["humanoid"]=1,["character"]=1,
    ["BadgeService"]=1,["badgeService"]=1,
}

local function _readScriptSource(s)
    -- route through safeSource so the bytecode cap + decompile cache + phase
    -- budgets apply (raw decompile here was a fresh World Zero stall)
    return safeSource(s)
end

local function _lineOf(src, pos)
    local line = 1
    for _ in src:sub(1, pos):gmatch("\n") do line = line + 1 end
    return line
end

local function _snippetAt(src, pos)
    local lineStart = src:sub(1, pos):match(".*\n()") or 1
    local lineEnd = src:find("\n", pos) or (#src + 1)
    return (src:sub(lineStart, lineEnd - 1):gsub("^%s+", "")):sub(1, 180)
end

-- find enclosing `if <cond> then` guarding the call at `pos`. Conservative:
-- picks the nearest preceding `if` at same brace/scope depth as the call.
local function _enclosingIf(src, pos)
    local before = src:sub(1, pos)
    local guard
    local p = 1
    while true do
        local s, e = before:find("[%s%(%)%,;{}=]if%s+", p)
        if not s then break end
        local thenStart = before:find("%s+then[%s%(%)]", e)
        if thenStart then
            guard = before:match("if%s+(.-)%s+then", s)
        end
        p = e + 1
    end
    return guard and guard:gsub("%s+", " ") or nil
end

function StaticTrace.identifiersIn(guard)
    local idents = {}
    if not guard then return idents end
    for id in guard:gmatch("[%a_][%w_%.]*") do
        local base = id:match("^([%a_][%w_]*)") or id
        if not LUA_RESERVED[base] and not base:match("^%d") then
            idents[id] = true
        end
    end
    return idents
end

function StaticTrace.findAwardSites(badgeId, scripts, limit)
    limit = limit or 25
    local sites = {}
    local bidStr = tostring(badgeId)
    local t0 = os.clock()
    for _, s in ipairs(scripts or {}) do
        if #sites >= limit or (os.clock() - t0) > 8 then break end
        local src = _readScriptSource(s)
        if src and #src > 20 then
            -- (a) direct literal: AwardBadge*(player, 12345)
            local pat_direct = "()AwardBadge[%w_]*%s*%(%s*[%w_%.%[%]]+%s*,%s*" .. bidStr .. "%s*[,%)]"
            for pos in src:gmatch(pat_direct) do
                if #sites >= limit then break end
                table.insert(sites, {
                    script = s:GetFullName(),
                    line = _lineOf(src, pos),
                    snippet = _snippetAt(src, pos),
                    guard = _enclosingIf(src, pos),
                    matchKind = "direct-literal",
                })
            end
            -- (b) via local alias: local id = 12345 ... AwardBadge(..., id)
            for varName in src:gmatch("local%s+([%w_]+)%s*=%s*" .. bidStr .. "[^%d]") do
                local pat_alias = "()AwardBadge[%w_]*%s*%(%s*[%w_%.%[%]]+%s*,%s*" .. varName .. "%s*[,%)]"
                for pos in src:gmatch(pat_alias) do
                    if #sites >= limit then break end
                    table.insert(sites, {
                        script = s:GetFullName(),
                        line = _lineOf(src, pos),
                        snippet = _snippetAt(src, pos),
                        guard = _enclosingIf(src, pos),
                        matchKind = "via-alias:" .. varName,
                    })
                end
            end
            -- (c) via table field: BADGES.Secret = 12345 ... AwardBadge(..., BADGES.Secret)
            for fieldChain in src:gmatch("([%a_][%w_%.]+)%s*=%s*" .. bidStr .. "[^%d]") do
                local pat_field = "()AwardBadge[%w_]*%s*%(%s*[%w_%.%[%]]+%s*,%s*" ..
                    fieldChain:gsub("%.", "%%.") .. "%s*[,%)]"
                for pos in src:gmatch(pat_field) do
                    if #sites >= limit then break end
                    table.insert(sites, {
                        script = s:GetFullName(),
                        line = _lineOf(src, pos),
                        snippet = _snippetAt(src, pos),
                        guard = _enclosingIf(src, pos),
                        matchKind = "via-field:" .. fieldChain,
                    })
                end
            end
        end
    end
    return sites
end

function StaticTrace.findAssignments(ident, scripts, limit)
    limit = limit or 4
    local hits = {}
    local baseName = ident:match("([%a_][%w_]*)$") or ident
    if #baseName < 3 then return hits end
    local t0 = os.clock()
    for _, s in ipairs(scripts or {}) do
        if #hits >= limit or (os.clock() - t0) > 3 then break end
        local src = _readScriptSource(s)
        if src and #src > 20 then
            for pos in src:gmatch("()[%s;,{%)%(]" .. baseName .. "%s*=[^=]") do
                if #hits >= limit then break end
                table.insert(hits, {
                    script = s:GetFullName(), line = _lineOf(src, pos),
                    snippet = _snippetAt(src, pos), kind = "assign",
                })
            end
            for pos in src:gmatch('():SetAttribute%s*%(%s*"' .. baseName .. '"%s*,') do
                if #hits >= limit then break end
                table.insert(hits, {
                    script = s:GetFullName(), line = _lineOf(src, pos),
                    snippet = _snippetAt(src, pos), kind = "SetAttribute",
                })
            end
            -- OnClientEvent/OnServerEvent handlers that mention the identifier
            for pos in src:gmatch("()OnClientEvent:Connect%s*%(function[^)]-[%s%(,]" .. baseName) do
                if #hits >= limit then break end
                table.insert(hits, {
                    script = s:GetFullName(), line = _lineOf(src, pos),
                    snippet = _snippetAt(src, pos), kind = "ReceivedViaRemote",
                })
            end
        end
    end
    return hits
end

function StaticTrace.chain(badgeId, scripts)
    local sites = StaticTrace.findAwardSites(badgeId, scripts, 25)
    local t0 = os.clock()
    for _, site in ipairs(sites) do
        if (os.clock() - t0) > 10 then break end
        site.identifiers = StaticTrace.identifiersIn(site.guard)
        site.chains = {}
        local nTraced = 0
        for ident, _ in pairs(site.identifiers) do
            if nTraced >= 8 or (os.clock() - t0) > 10 then break end
            nTraced = nTraced + 1
            site.chains[ident] = StaticTrace.findAssignments(ident, scripts, 4)
        end
    end
    return sites
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.1: WorldScan — enumerate everything the client can see that could be
-- a quest surface, right now, without needing a prior pop:
--   ProximityPrompts (even blank), ClickDetectors, Seats/VehicleSeats,
--   TextBoxes in PlayerGui, Remotes whose names smell like award/check/verify,
--   suspicious BaseParts (quest-named, invisible-collidable, zero-sized groups).
-- Also mines ReplicatedStorage ModuleScript returns that look like config tables.
-- ═════════════════════════════════════════════════════════════════════════════
local WorldScan = {}

local QUESTY_NOUNS = {
    "key","secret","gift","quest","hidden","relic","fragment","shard","rune",
    "orb","token","amulet","charm","sigil","scroll","note","page","journal",
    "pedestal","altar","shrine","vault","terminal","chest","safe","podium",
    "crystal","heart","essence","piece",
}
local QUESTY_REMOTE = {
    "award","grant","unlock","badge","secret","quest","check","verify",
    "submit","complete","finish","claim","collect","dialog","dialogue",
    "progress","reward","hidden","solve","trigger","activate",
}

local function _containsAny(nameLower, list)
    for _, w in ipairs(list) do
        if nameLower:find(w, 1, true) then return w end
    end
    return nil
end

function WorldScan.gather(opts)
    opts = opts or {}
    local out = {
        prompts = {}, clickers = {}, textBoxes = {},
        suspiciousParts = {}, seats = {}, remotes = {}, moduleConfigs = {},
    }
    local maxEach = opts.maxEach or 60
    local t0 = os.clock()
    -- v20.18: fetch descendant lists once. DTI/World Zero are large enough that
    -- repeated GetDescendants() calls are themselves multi-second stalls.
    local wsDesc, rsDesc = {}, {}
    pcall(function() wsDesc = workspaceDescendants() end)
    pcall(function() rsDesc = game:GetService("ReplicatedStorage"):GetDescendants() end)
    pcall(function()
        for _, d in ipairs(wsDesc) do
            if (os.clock() - t0) > 10 then break end
            if d:IsA("ProximityPrompt") and #out.prompts < maxEach then
                table.insert(out.prompts, {
                    path = d:GetFullName(),
                    action = tostring(d.ActionText or ""),
                    object = tostring(d.ObjectText or ""),
                    hold = d.HoldDuration or 0,
                    enabled = d.Enabled,
                    range = d.MaxActivationDistance,
                })
            elseif d:IsA("ClickDetector") and #out.clickers < maxEach then
                table.insert(out.clickers, {
                    path = d:GetFullName(),
                    dist = d.MaxActivationDistance,
                })
            elseif (d:IsA("Seat") or d:IsA("VehicleSeat")) and #out.seats < maxEach then
                table.insert(out.seats, {
                    path = d:GetFullName(), class = d.ClassName,
                })
            elseif d:IsA("BasePart") and #out.suspiciousParts < maxEach then
                local nameL = d.Name:lower()
                local m = _containsAny(nameL, QUESTY_NOUNS)
                if m then
                    table.insert(out.suspiciousParts, {
                        path = d:GetFullName(),
                        transparency = d.Transparency,
                        canCollide = d.CanCollide,
                        reason = "quest-named:" .. m,
                    })
                elseif d.Transparency >= 0.99 and d.CanCollide
                       and d.Size.Magnitude < 10 and d.Size.Magnitude > 0.5 then
                    table.insert(out.suspiciousParts, {
                        path = d:GetFullName(),
                        transparency = d.Transparency,
                        canCollide = d.CanCollide,
                        reason = "invisible-collidable",
                    })
                end
            end
        end
    end)
    pcall(function()
        local pg = LocalPlayer and LocalPlayer:FindFirstChildOfClass("PlayerGui")
        if pg then
            for _, d in ipairs(pg:GetDescendants()) do
                if (os.clock() - t0) > 10 then break end
                if d:IsA("TextBox") and #out.textBoxes < maxEach then
                    table.insert(out.textBoxes, {
                        path = d:GetFullName(),
                        placeholder = tostring(d.PlaceholderText or ""),
                    })
                end
            end
        end
    end)
    pcall(function()
        local lists = { rsDesc, wsDesc }
        for li, list in ipairs(lists) do
            if (os.clock() - t0) > 10 then break end
            for _, d in ipairs(list) do
                if (os.clock() - t0) > 10 then break end
                if (d:IsA("RemoteEvent") or d:IsA("RemoteFunction")
                    or d:IsA("BindableEvent") or d:IsA("BindableFunction"))
                   and #out.remotes < maxEach then
                    local nameL = d.Name:lower()
                    local m = _containsAny(nameL, QUESTY_REMOTE)
                    if m then
                        table.insert(out.remotes, {
                            path = d:GetFullName(),
                            class = d.ClassName,
                            matched = m,
                        })
                    end
                end
            end
        end
    end)
    -- shallow scan of ReplicatedStorage ModuleScripts for config-style string
    -- literals that look like codes/passwords
    pcall(function()
        local t1 = os.clock()
        local inspected = 0
        for _, d in ipairs(rsDesc) do
            if (os.clock() - t1) > 6 or inspected >= 80 then break end
            if d:IsA("ModuleScript") and #out.moduleConfigs < maxEach then
                inspected = inspected + 1
                local src = _readScriptSource(d)
                if src and #src > 10 and #src < 200000 then
                    for key, val in src:gmatch('(%u[%w_]*)%s*=%s*"([^"\n]+)"') do
                        if #val >= 4 and #val <= 40 then
                            local kL = key:lower()
                            if kL:find("code") or kL:find("pass") or kL:find("secret")
                               or kL:find("key") or kL:find("cipher") or kL:find("answer") then
                                table.insert(out.moduleConfigs, {
                                    script = d:GetFullName(),
                                    key = key, value = val,
                                })
                                if #out.moduleConfigs >= maxEach then break end
                            end
                        end
                    end
                end
            end
        end
    end)
    return out
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.1: coldInference — ties StaticTrace + WorldScan + Gates together into
-- a single zero-prior-knowledge recipe. This is the primary cold-mode entry
-- point. Returns a context table consumed by both Walkthrough.build and the
-- Deep Analyze report.
-- ═════════════════════════════════════════════════════════════════════════════
-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.3: BadgeRelevance — filter world-scan noise. A game has one shop
-- prompt, three teleports, ten "check" remotes, dozens of quest-named parts;
-- without filtering, Synthesize would recommend them all equally. This scorer
-- ranks every candidate against two sources of specificity:
--   1. token overlap with THIS badge's name + description
--   2. instance-path commonality with the AwardBadge call site (same ancestor)
-- Items under a threshold are dropped. If nothing survives, Synthesize marks
-- the plan with a `no_badge_scoped_evidence` note instead of guessing.
-- ═════════════════════════════════════════════════════════════════════════════
local BadgeRelevance = {}

local NOISE_TOKENS = {
    "spawn","lobby","teleport","shop","buy","purchase","sell","trade","admin",
    "chat","menu","close","hide","show","settings","music","sfx","volume",
    "fps","ping","server","join","leave","respawn","camera","health","damage",
    "walkspeed","jumppower","afk","mobile","console","touchbtn","desktop",
    "gamepad","input","donate","vip","gamepass","premium","robux","purchase",
    "notification","toast","popup","loading","loadingscreen","maingui",
}

local R_STOP_WORDS = {
    ["the"]=1,["a"]=1,["an"]=1,["is"]=1,["are"]=1,["and"]=1,["or"]=1,
    ["to"]=1,["of"]=1,["in"]=1,["on"]=1,["at"]=1,["by"]=1,["for"]=1,
    ["with"]=1,["from"]=1,["that"]=1,["this"]=1,["your"]=1,["you"]=1,
    ["have"]=1,["has"]=1,["be"]=1,["been"]=1,["badge"]=1,["secret"]=1,
    ["get"]=1,["earn"]=1,["complete"]=1,["quest"]=1,["roblox"]=1,
    ["player"]=1,["players"]=1,["game"]=1,["will"]=1,["can"]=1,
}

function BadgeRelevance.isNoise(text)
    if not text or text == "" then return nil end
    local l = text:lower()
    for _, t in ipairs(NOISE_TOKENS) do
        if l:find(t, 1, true) then return t end
    end
    return nil
end

function BadgeRelevance.tokens(badgeName, badgeDesc)
    local toks = {}
    local text = ((badgeName or "") .. " " .. (badgeDesc or "")):lower()
    for w in text:gmatch("[%a][%a%-']+") do
        if #w >= 4 and not R_STOP_WORDS[w] and not SCAN_STOP_TOKENS[w] then
            toks[w] = (toks[w] or 0) + 1
        end
    end
    return toks
end

function BadgeRelevance.score(itemText, tokens)
    if not itemText or itemText == "" or not tokens then return 0 end
    local lower = itemText:lower()
    local s = 0
    for tok, _ in pairs(tokens) do
        if lower:find(tok, 1, true) then
            s = s + #tok  -- longer token weighs more
        end
    end
    return s
end

function BadgeRelevance.pathCommonality(pathA, pathB)
    if not pathA or not pathB then return 0 end
    local a, b = {}, {}
    for part in tostring(pathA):gmatch("[^%.]+") do table.insert(a, part) end
    for part in tostring(pathB):gmatch("[^%.]+") do table.insert(b, part) end
    local n = 0
    for i = 1, math.min(#a, #b) do
        if a[i]:lower() == b[i]:lower() then n = n + 1 else break end
    end
    return n
end

-- Rank items by relevance to badge; filter out noise + zero-score items unless
-- nothing survives, in which case return the top-N as fallback (flagged).
-- `getText(it)` → the text to token-match (name, hint, placeholder, …).
-- `getPath(it)` → the instance path for proximity scoring.
function BadgeRelevance.rank(items, getText, getPath, tokens, awardSitePath, opts)
    opts = opts or {}
    local keepThreshold = opts.threshold or 1
    local out, dropped = {}, 0
    for _, it in ipairs(items or {}) do
        local text = getText and getText(it) or ""
        local path = getPath and getPath(it) or ""
        local tokenScore = BadgeRelevance.score(text, tokens) + BadgeRelevance.score(path, tokens)
        local pathScore = 0
        if awardSitePath and path ~= "" then
            pathScore = BadgeRelevance.pathCommonality(path, awardSitePath) * 3
        end
        local noiseHit = BadgeRelevance.isNoise(text) or BadgeRelevance.isNoise(path)
        local noisePenalty = noiseHit and 5 or 0
        local total = tokenScore + pathScore - noisePenalty
        it._relevance = total
        it._noise = noiseHit
        if total >= keepThreshold then
            table.insert(out, it)
        else
            dropped = dropped + 1
        end
    end
    table.sort(out, function(a, b) return (a._relevance or 0) > (b._relevance or 0) end)
    return out, dropped
end

-- v20.17.4: generic placeholders secret badges carry pre-victory.
-- When the badge name is one of these (or empty), it carries zero relevance
-- signal and we must derive tokens from OTHER sources (script-scope + guard
-- identifiers + award-site path).
local GENERIC_BADGE_NAMES = {
    ["secret badge"] = true, ["secret quest badge"] = true,
    ["secret quest"] = true, ["???"] = true, ["??"] = true,
    ["hidden badge"] = true, ["unknown"] = true, ["unknown badge"] = true,
    ["mystery badge"] = true, ["easter egg"] = true,
}

local function _isGenericBadgeName(name)
    if not name or #name == 0 then return true end
    local n = tostring(name):lower():gsub("^%s+", ""):gsub("%s+$", "")
    return GENERIC_BADGE_NAMES[n] or false
end

-- Split identifier into word-tokens by snake_case / camelCase / dots.
local function _tokenize(id, out)
    if not id then return end
    local spaced = tostring(id):gsub("[%.%-_]", " "):gsub("(%u)", " %1"):lower()
    for w in spaced:gmatch("[%a][%a]+") do
        if #w >= 3 then out[w] = (out[w] or 0) + 1 end
    end
end

-- Build context tokens from the AwardBadge script itself: guard identifiers,
-- local vars, function names, string literals, and the instance ancestry.
-- Used when badge name/desc provides no signal.
function QIE._scriptScopedTokens(scripts, awardSite)
    local tokens = {}
    if not awardSite then return tokens end
    local wantPath = awardSite.script

    -- tokens from guard identifiers (strongest signal — these are LITERALLY
    -- the conditions for this specific badge)
    if awardSite.identifiers then
        for id, _ in pairs(awardSite.identifiers) do _tokenize(id, tokens) end
    end
    -- weight guard-derived tokens more by double-counting
    for w, c in pairs(tokens) do tokens[w] = c * 2 end

    -- tokens from the award-site's instance path ancestry
    for seg in tostring(wantPath or ""):gmatch("[^%.]+") do _tokenize(seg, tokens) end

    -- find the script object matching the path, then mine it
    for _, s in ipairs(scripts or {}) do
        local ok, fullName = pcall(function() return s:GetFullName() end)
        if ok and fullName == wantPath then
            local src = _readScriptSource(s)
            if src then
                -- string literals
                for lit in src:gmatch('"([^"\n]+)"') do
                    if #lit >= 3 and #lit <= 60 then _tokenize(lit, tokens) end
                end
                for lit in src:gmatch("'([^'\n]+)'") do
                    if #lit >= 3 and #lit <= 60 then _tokenize(lit, tokens) end
                end
                -- local variable names
                for id in src:gmatch("local%s+([%w_]+)%s*=") do _tokenize(id, tokens) end
                -- function names (both forms)
                for id in src:gmatch("function%s+[%w_%.:]*[%.:]([%w_]+)%s*%(") do _tokenize(id, tokens) end
                for id in src:gmatch("function%s+([%w_]+)%s*%(") do _tokenize(id, tokens) end
                for id in src:gmatch("local%s+function%s+([%w_]+)") do _tokenize(id, tokens) end
                -- FindFirstChild("Name") and :WaitForChild("Name") references
                for lit in src:gmatch('FindFirstChild%s*%(%s*"([^"]+)"') do _tokenize(lit, tokens) end
                for lit in src:gmatch('WaitForChild%s*%(%s*"([^"]+)"') do _tokenize(lit, tokens) end
                -- GetService / require path components
                for lit in src:gmatch('GetService%s*%(%s*"([^"]+)"') do _tokenize(lit, tokens) end
            end
            break
        end
    end

    -- strip reserved + generic tokens
    for w, _ in pairs(tokens) do
        if R_STOP_WORDS[w] or LUA_RESERVED[w] then tokens[w] = nil end
    end
    return tokens
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.5: QuestGraph — static signal-flow graph across all collected scripts.
-- Walks BACKWARD from the AwardBadge call site through the ways code reaches it:
--   Guard identifier ← set by `:SetAttribute` or `=` assignment in script S:L
--                      ← inside function F
--                      ← called from / Connected to a signal at S2:L2
--                      ← signal is .Triggered of a ProximityPrompt / .Touched
--                        of a BasePart / .MouseButton1Click of a GUI button /
--                        .OnClientEvent of a RemoteEvent.
-- Also finds: all `:FireServer(...)` / `:InvokeServer(...)` sites with their
-- literal args (so Synthesize can say "fire remote X with args (…)"), and
-- UI-element handlers (TextBox.FocusLost → which remote gets fired).
-- ═════════════════════════════════════════════════════════════════════════════
local QuestGraph = {}
QuestGraph.scripts = {}
QuestGraph.built = false
QuestGraph.placeId = 0

local function _enclosingFunc(src, pos)
    local before = src:sub(1, pos)
    local last
    local p = 1
    while true do
        local s, e, fname = before:find("function%s+([%w_%.:]+)%s*%(", p)
        local s2, e2, fname2 = before:find("local%s+function%s+([%w_]+)%s*%(", p)
        if s2 and (not s or s2 < s) then s, e, fname = s2, e2, fname2 end
        if not s then break end
        last = { s = s, e = e, name = fname }
        p = e + 1
    end
    return last and last.name
end

local function _qgExtract(script)
    local ok_src, src = pcall(_readScriptSource, script)
    if not ok_src or type(src) ~= "string" or #src < 20 then return nil end
    local ok_path, path = pcall(function() return script:GetFullName() end)
    if not ok_path then return nil end
    local data = {
        path = path, src = src,
        funcs = {}, attrSets = {}, assigns = {},
        connects = {}, fires = {}, calls = {},
    }
    for pos, name in src:gmatch("()function%s+([%w_%.:]+)%s*%(") do
        table.insert(data.funcs, { name = name, pos = pos, line = _lineOf(src, pos) })
        if #data.funcs >= 200 then break end
    end
    for pos, name in src:gmatch("()local%s+function%s+([%w_]+)") do
        table.insert(data.funcs, { name = name, pos = pos, line = _lineOf(src, pos), isLocal = true })
        if #data.funcs >= 400 then break end
    end
    for pos, name, val in src:gmatch('()[:%.]SetAttribute%s*%(%s*"([^"]+)"%s*,([^%)]*)%)') do
        table.insert(data.attrSets, {
            attribute = name, pos = pos, line = _lineOf(src, pos),
            value = (val or ""):gsub("^%s+", ""):sub(1, 60),
            enclosingFunc = _enclosingFunc(src, pos),
            snippet = _snippetAt(src, pos),
        })
        if #data.attrSets >= 200 then break end
    end
    for pos, ident in src:gmatch("()[%s;,{%(]([%a_][%w_%.]*)%s*=[^=]") do
        local baseName = ident:match("([%a_][%w_]*)$") or ident
        if #baseName >= 3 and not LUA_RESERVED[baseName] and not R_STOP_WORDS[baseName] then
            table.insert(data.assigns, {
                ident = ident, pos = pos, line = _lineOf(src, pos),
                enclosingFunc = _enclosingFunc(src, pos),
                snippet = _snippetAt(src, pos),
            })
            if #data.assigns >= 400 then break end
        end
    end
    for pos, signal in src:gmatch("()([%w_%.]+)[:%.]Connect%s*%(") do
        table.insert(data.connects, {
            signal = signal, pos = pos, line = _lineOf(src, pos),
            snippet = _snippetAt(src, pos):sub(1, 200),
        })
        if #data.connects >= 300 then break end
    end
    for pos, remote, method, args in src:gmatch("()([%a_][%w_%.]-)%s*:%s*(Fire%w+)%s*%(([^%)]*)%)") do
        table.insert(data.fires, {
            remote = remote, method = method, args = args:sub(1, 160),
            pos = pos, line = _lineOf(src, pos),
            enclosingFunc = _enclosingFunc(src, pos),
        })
        if #data.fires >= 300 then break end
    end
    for pos, remote, method, args in src:gmatch("()([%a_][%w_%.]-)%s*:%s*(Invoke%w+)%s*%(([^%)]*)%)") do
        table.insert(data.fires, {
            remote = remote, method = method, args = args:sub(1, 160),
            pos = pos, line = _lineOf(src, pos),
            enclosingFunc = _enclosingFunc(src, pos),
        })
        if #data.fires >= 300 then break end
    end
    for pos, fname in src:gmatch("()[^%.%w_:]([%a_][%w_]+)%s*[(]") do
        if not LUA_RESERVED[fname] then
            table.insert(data.calls, {
                fname = fname, pos = pos, line = _lineOf(src, pos),
                enclosingFunc = _enclosingFunc(src, pos),
            })
            if #data.calls >= 800 then break end
        end
    end
    return data
end

function QuestGraph.buildOnce(scripts)
    if QuestGraph.built and QuestGraph.placeId == PlaceId then return end
    QuestGraph.scripts = {}
    QuestGraph.built = false
    local t0 = os.clock()
    for _, s in ipairs(scripts or {}) do
        if (os.clock() - t0) > 10 then break end
        local ok, data = pcall(_qgExtract, s)
        if ok and data then QuestGraph.scripts[data.path] = data end
    end
    QuestGraph.built = true
    QuestGraph.placeId = PlaceId
end

function QuestGraph.reset()
    QuestGraph.scripts = {}
    QuestGraph.built = false
end

function QuestGraph.findSettersOf(ident)
    local hits = {}
    local baseName = ident:match("([%a_][%w_]*)$") or ident
    if #baseName < 3 then return hits end
    for path, data in pairs(QuestGraph.scripts) do
        for _, s in ipairs(data.attrSets) do
            if s.attribute == baseName then
                table.insert(hits, {
                    kind = "SetAttribute", script = path, line = s.line,
                    enclosingFunc = s.enclosingFunc, snippet = s.snippet,
                    value = s.value,
                })
            end
        end
        for _, a in ipairs(data.assigns) do
            local aBase = a.ident:match("([%a_][%w_]*)$") or a.ident
            if aBase == baseName then
                table.insert(hits, {
                    kind = "Assign", script = path, line = a.line,
                    enclosingFunc = a.enclosingFunc, snippet = a.snippet,
                })
            end
        end
        if #hits >= 12 then break end
    end
    return hits
end

function QuestGraph.findTriggersOf(funcName)
    if not funcName or #funcName < 2 then return {} end
    local bareName = funcName:match("([%w_]+)$") or funcName
    local hits = {}
    for path, data in pairs(QuestGraph.scripts) do
        for _, c in ipairs(data.calls) do
            if c.fname == bareName then
                table.insert(hits, {
                    kind = "call", script = path, line = c.line,
                    enclosingFunc = c.enclosingFunc,
                })
            end
        end
        for _, cn in ipairs(data.connects) do
            if cn.snippet:find(bareName, 1, true) then
                local signalKind
                local sig = cn.signal or ""
                local sigLow = sig:lower()
                if sigLow:find("triggered") then signalKind = "ProximityPrompt.Triggered"
                elseif sigLow:find("mousebutton") or sigLow:find("activated") then signalKind = "GuiButton.Click"
                elseif sigLow:find("touched") then signalKind = "BasePart.Touched"
                elseif sigLow:find("mouseclick") then signalKind = "ClickDetector.MouseClick"
                elseif sigLow:find("focuslost") then signalKind = "TextBox.FocusLost"
                elseif sigLow:find("onclientevent") or sigLow:find("onserverevent") then signalKind = "RemoteEvent"
                elseif sigLow:find("changed") then signalKind = "PropertyChanged"
                elseif sigLow:find("seated") then signalKind = "Humanoid.Seated"
                elseif sigLow:find("died") then signalKind = "Humanoid.Died"
                else signalKind = sig end
                table.insert(hits, {
                    kind = "connect", script = path, line = cn.line,
                    signal = cn.signal, signalKind = signalKind,
                    snippet = cn.snippet:sub(1, 160),
                })
            end
        end
        if #hits >= 10 then break end
    end
    return hits
end

function QuestGraph.findRemoteCallers(remotePath)
    local hits = {}
    if not remotePath then return hits end
    local baseName = remotePath:match("([%a_][%w_]*)$") or remotePath
    local argShapes = {}
    for path, data in pairs(QuestGraph.scripts) do
        for _, f in ipairs(data.fires) do
            local fBase = f.remote:match("([%a_][%w_]*)$") or f.remote
            if fBase == baseName or f.remote == remotePath then
                table.insert(hits, {
                    script = path, line = f.line,
                    method = f.method, args = f.args,
                    enclosingFunc = f.enclosingFunc,
                })
                if f.args and #f.args > 0 then
                    argShapes[f.args:sub(1, 80)] = (argShapes[f.args:sub(1, 80)] or 0) + 1
                end
            end
        end
    end
    return hits, argShapes
end

function QuestGraph.findUIHandler(elementPath)
    local hits = {}
    local tailName = elementPath:match("([%a_][%w_]*)$") or elementPath
    for path, data in pairs(QuestGraph.scripts) do
        for _, cn in ipairs(data.connects) do
            if cn.snippet:find(tailName, 1, true) then
                local nearbySrc = data.src:sub(cn.pos, cn.pos + 1200)
                local rR, rM, rA = nearbySrc:match("([%a_][%w_%.]-)%s*:%s*(Fire%w+)%s*%(([^%)]*)%)")
                if not rR then
                    rR, rM, rA = nearbySrc:match("([%a_][%w_%.]-)%s*:%s*(Invoke%w+)%s*%(([^%)]*)%)")
                end
                table.insert(hits, {
                    script = path, line = cn.line, connectSnippet = cn.snippet,
                    firedRemote = rR, firedMethod = rM, firedArgs = rA,
                })
                if #hits >= 4 then break end
            end
        end
        if #hits >= 4 then break end
    end
    return hits
end

-- Walk a reverse chain to a guard identifier up to maxDepth hops.
-- Returns tree: {ident, setters = [{setter, triggers = [...]}]}
function QuestGraph.reverseChain(ident, maxDepth, visited)
    maxDepth = maxDepth or 2
    visited = visited or {}
    if visited[ident] or maxDepth <= 0 then return nil end
    visited[ident] = true
    local setters = QuestGraph.findSettersOf(ident)
    local node = { ident = ident, setters = {} }
    for _, setter in ipairs(setters) do
        if #node.setters >= 3 then break end
        local triggers = {}
        if setter.enclosingFunc then
            triggers = QuestGraph.findTriggersOf(setter.enclosingFunc)
        end
        table.insert(node.setters, { setter = setter, triggers = triggers })
    end
    return node
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.5: DormantContent — finds dev-scaffolded secret-quest content BEFORE
-- it's activated. Highest-value pre-pop signals: disabled scripts, folders
-- named `_wip`/`pending`/`event`/`locked`, parts with Transparency=1+CanCollide,
-- attributes like `_release_date`/`_event_id`/`_pending`, UI Visible=false in
-- editor state. Quests that are literally sitting there waiting to trigger.
-- ═════════════════════════════════════════════════════════════════════════════
local DormantContent = {}
DormantContent._cache = false
DormantContent._cacheAt = 0
DormantContent._cachePlace = 0

local DORMANT_NAME_TOKENS = {
    "wip","pending","unreleased","event","locked","inactive","disabled",
    "upcoming","soon","beta","dev","placeholder","release","stage","draft",
    "future","coming","unreleased","hidden","secret","prerelease",
}
local DORMANT_ATTR_KEYS = {
    "_wip","_version","_release_date","_event_id","_pending","_active",
    "_enabled","release_at","unlock_date","activation_date","_active_from",
    "_secret","_hidden","_locked","_future","_release","StartTime","EndTime",
}
-- v20.18.5: "BreakEvent"/"DarknessPart.Event" are runtime event objects, not
-- dev scaffolding. tokens must be whole CamelCase/separator words; generic
-- event/hidden/secret/stage/dev need a second quest-context word.
local DORMANT_STRONG = {
    wip = true, pending = true, unreleased = true, prerelease = true,
    draft = true, locked = true, inactive = true, upcoming = true,
    placeholder = true, beta = true, soon = true, coming = true,
    future = true, release = true, disabled = true,
}
local DORMANT_CONTEXT = {
    quest = true, secret = true, badge = true, reward = true,
    door = true, trigger = true, event = true, stage = true, dev = true,
}
local function _dormantWords(name)
    local words = {}
    local spaced = tostring(name):gsub("([a-z0-9])([A-Z])", "%1 %2"):gsub("[_%-%.]", " ")
    for w in spaced:gmatch("[%a]+") do words[w:lower()] = true end
    return words
end

function DormantContent.scan()
    local found, seen = {}, {}
    local _cacheHit = DormantContent._cache
    if _cacheHit and DormantContent._cachePlace == PlaceId
       and (os.clock() - (DormantContent._cacheAt or 0)) < 60 then
        return _cacheHit
    end
    local function add(e)
        local k = (e.path or "") .. "|" .. (e.kind or "")
        if seen[k] then return end
        seen[k] = true
        if #found < 100 then table.insert(found, e) end
    end
    local t0 = os.clock()
    local n, attrProbe = 0, 0
    pcall(function()
        local roots = { workspace, game:GetService("ReplicatedStorage") }
        pcall(function() table.insert(roots, game:GetService("ReplicatedFirst")) end)
        pcall(function() table.insert(roots, game:GetService("ServerStorage")) end)
        for _, root in ipairs(roots) do
            if (os.clock() - t0) > 8 then break end
            local descs
            if root == workspace then
                descs = workspaceDescendants()
            else
                local ok_d, list = pcall(function() return root:GetDescendants() end)
                if ok_d then descs = list end
            end
            if descs then
                for _, d in ipairs(descs) do
                    n = n + 1
                    if n % 500 == 0 then
                        if (os.clock() - t0) > 8 then
                            DormantContent._cache = found
                            DormantContent._cacheAt = os.clock()
                            DormantContent._cachePlace = PlaceId
                            return
                        end
                        yield()
                    end
                    local ok_cls = pcall(function() return d.ClassName end)
                    if ok_cls then
                        -- disabled scripts (especially those containing AwardBadge)
                        if (d:IsA("Script") or d:IsA("LocalScript") or d:IsA("ModuleScript")) then
                            local isDisabled = false
                            pcall(function() isDisabled = (d.Disabled == true) end)
                            if isDisabled then
                                local src = _readScriptSource(d)
                                local awardHere = src and src:find("AwardBadge", 1, true)
                                add({
                                    path = d:GetFullName(), kind = "disabled-script",
                                    class = d.ClassName,
                                    hasAward = awardHere and true or false,
                                })
                            end
                        end
                        -- compound dormant names: whole words only; generic
                        -- event/hidden/secret/stage/dev need a context word
                        local words = _dormantWords(d.Name)
                        local matched = nil
                        for _, t in ipairs(DORMANT_NAME_TOKENS) do
                            if words[t] then
                                if DORMANT_STRONG[t] then matched = t; break end
                                if t == "event" or t == "hidden" or t == "secret"
                                   or t == "stage" or t == "dev" then
                                    local ctx = false
                                    for c in pairs(DORMANT_CONTEXT) do
                                        if c ~= t and words[c] then ctx = true; break end
                                    end
                                    if ctx then matched = t; break end
                                else
                                    matched = t; break
                                end
                            end
                        end
                        if matched then
                            add({ path = d:GetFullName(), kind = "dormant-named",
                                  match = matched, class = d.ClassName })
                        end
                        -- attributes flagging unreleased/scheduled content.
                        -- probing GetAttribute 17x on 100k parts is a stall.
                        if attrProbe < 20000 then
                            attrProbe = attrProbe + 1
                            pcall(function()
                                for _, key in ipairs(DORMANT_ATTR_KEYS) do
                                    local v = d:GetAttribute(key)
                                    if v ~= nil then
                                        add({ path = d:GetFullName(), kind = "dormant-attr",
                                              attr = key, value = tostring(v):sub(1, 40),
                                              class = d.ClassName })
                                    end
                                end
                            end)
                        end
                        -- UI visible=false set in editor
                        if d:IsA("GuiObject") then
                            local lower = d.Name:lower()
                            local ok_v, visible = pcall(function() return d.Visible end)
                            if ok_v and visible == false then
                                if lower:find("secret") or lower:find("hidden") or
                                   lower:find("event") or lower:find("quest") or
                                   lower:find("badge") or lower:find("reward") then
                                    add({ path = d:GetFullName(), kind = "hidden-ui",
                                          class = d.ClassName })
                                end
                            end
                        end
                    end
                end
            end
        end
    end)
    DormantContent._cache = found
    DormantContent._cacheAt = os.clock()
    DormantContent._cachePlace = PlaceId
    return found
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.6: DeepGC — the server is opaque, but Lua state on the CLIENT isn't.
-- Every ModuleScript required by any client script has been deserialised into
-- Lua values that live in memory. Functions keep their constants. Closures keep
-- their upvalues. `getgc(true)` walks the entire Lua state; `getconstants()`
-- and `getupvalues()` expose the string/number/boolean literals embedded in
-- every accessible function — including bytecode-compiled scripts whose source
-- was stripped. Badge IDs, secret codes, attribute names, remote names, hidden
-- paths — they all appear as plain Lua values here if any loaded script
-- referenced them.
-- ═════════════════════════════════════════════════════════════════════════════
local DeepGC = {}

local function _isCodeLike(s)
    if type(s) ~= "string" or #s < 4 or #s > 80 then return false end
    -- all-caps-digits-dashes code
    if s:match("^[A-Z0-9_%-%.]+$") and s:find("%d") then return true end
    -- long digit-only numeric code
    if s:match("^%d%d%d%d%d+$") then return true end
    -- base64-ish
    if #s >= 12 and #s % 4 == 0 and s:match("^[A-Za-z0-9+/]+=*$") then return true end
    -- alphanumeric mix of exact passphrase length, no spaces, no quotes
    if #s >= 6 and #s <= 32 and s:match("^[%w_]+$") and s:find("%d") and s:find("%a") then
        return true
    end
    return false
end

function DeepGC.scanConstants(opts)
    opts = opts or {}
    local maxItems = opts.maxItems or 200
    local findings = { codes = {}, attrNames = {}, remoteNames = {}, pathHints = {} }
    local seenCode, seenAttr, seenRem, seenPath = {}, {}, {}, {}
    local gcOk, gc = pcall(getgc, true)
    if not gcOk or type(gc) ~= "table" then return findings end
    local scanned = 0
    for _, v in pairs(gc) do
        if scanned >= 5000 then break end
        if type(v) == "function" then
            scanned = scanned + 1
            pcall(function()
                local consts = getconstants(v)
                if type(consts) ~= "table" then return end
                for _, c in pairs(consts) do
                    if type(c) == "string" and #c >= 3 and #c <= 120 then
                        local lc = c:lower()
                        if _isCodeLike(c) and not seenCode[c] then
                            seenCode[c] = true
                            if #findings.codes < maxItems then
                                table.insert(findings.codes, c)
                            end
                        end
                        -- attribute-like names
                        if c:match("^[%a_][%w_]*$") and #c >= 4 and #c <= 40
                           and not seenAttr[c] then
                            if lc:find("secret") or lc:find("quest") or lc:find("hidden")
                               or lc:find("badge") or lc:find("unlock") or lc:find("key")
                               or lc:find("completed") or lc:find("stage") or lc:find("step")
                               or lc:find("progress") or lc:find("reward") or lc:find("cipher")
                               or lc:find("passcode") or lc:find("answer") or lc:find("secret")
                               or lc:match("^has[A-Z]") or lc:match("^is[A-Z]")
                               or lc:match("^can[A-Z]") or lc:match("^did[A-Z]") then
                                seenAttr[c] = true
                                if #findings.attrNames < maxItems then
                                    table.insert(findings.attrNames, c)
                                end
                            end
                        end
                        -- remote / path hints
                        if (lc:find("remote") or lc:find("event") or lc:find("function"))
                           and #c >= 5 and #c <= 60 and not seenRem[c] then
                            seenRem[c] = true
                            if #findings.remoteNames < maxItems then
                                table.insert(findings.remoteNames, c)
                            end
                        end
                        -- instance-path hints (contain dots)
                        if c:find("%.") and not c:find("%s") and #c >= 8 and #c <= 120
                           and not seenPath[c] and (lc:find("workspace") or lc:find("replicated")
                           or lc:find("server") or lc:find("storage")) then
                            seenPath[c] = true
                            if #findings.pathHints < maxItems then
                                table.insert(findings.pathHints, c)
                            end
                        end
                    end
                end
            end)
        end
    end
    return findings
end

-- find every function whose constants include the target badge ID, then dump
-- ALL constants from those functions — those are the badge's associated data.
function DeepGC.findBadgeAssociatedConstants(badgeId)
    local results = {}
    local gcOk, gc = pcall(getgc, true)
    if not gcOk or type(gc) ~= "table" then return results end
    local t0 = os.clock()
    local scanned = 0
    for _, v in pairs(gc) do
        if #results >= 20 or scanned >= 60000 or (os.clock() - t0) > 6 then break end
        if type(v) == "function" then
            scanned = scanned + 1
            pcall(function()
                local consts = getconstants(v)
                if type(consts) ~= "table" then return end
                local hasTarget = false
                for _, c in pairs(consts) do
                    if type(c) == "number" and math.floor(c) == badgeId then
                        hasTarget = true; break
                    end
                end
                if hasTarget then
                    local allc = {}
                    for _, c in pairs(consts) do
                        if type(c) == "string" or type(c) == "number" or type(c) == "boolean" then
                            table.insert(allc, { t = type(c), v = tostring(c):sub(1, 80) })
                        end
                    end
                    -- also get upvalues of this function
                    local ups = {}
                    pcall(function()
                        local u = getupvalues(v)
                        if type(u) == "table" then
                            for _, uv in pairs(u) do
                                if type(uv) == "string" or type(uv) == "number" or type(uv) == "boolean" then
                                    table.insert(ups, { t = type(uv), v = tostring(uv):sub(1, 80) })
                                end
                            end
                        end
                    end)
                    table.insert(results, { constants = allc, upvalues = ups })
                end
            end)
        end
    end
    return results
end

-- Inspect return values of already-required ModuleScripts (safe: require
-- returns cache, no re-execution). Server-side modules aren't accessible
-- here, but shared modules in ReplicatedStorage often carry config tables
-- with quest data.
function DeepGC.inspectLoadedModules(opts)
    opts = opts or {}
    local out = {}
    local getModules = getloadedmodules
    if not getModules then return out end
    local ok, mods = pcall(getModules)
    if not ok or type(mods) ~= "table" then return out end
    local t0 = os.clock()
    for _, m in ipairs(mods) do
        if #out >= (opts.maxModules or 40) or (os.clock() - t0) > 6 then break end
        pcall(function()
            local ret = safeRequire(m, 1.2)
            if type(ret) ~= "table" then return end
            local keys, interesting = {}, 0
            for k, val in pairs(ret) do
                local ks = tostring(k):lower()
                if ks:find("secret") or ks:find("quest") or ks:find("badge")
                   or ks:find("code") or ks:find("passcode") or ks:find("cipher")
                   or ks:find("key") or ks:find("unlock") or ks:find("reward") then
                    interesting = interesting + 1
                    table.insert(keys, {
                        k = tostring(k):sub(1, 40),
                        t = type(val),
                        v = (type(val) == "string" or type(val) == "number")
                            and tostring(val):sub(1, 80) or nil,
                    })
                end
                if #keys >= 20 then break end
            end
            if interesting > 0 then
                table.insert(out, { module = m:GetFullName(), keys = keys })
            end
        end)
    end
    return out
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.6: BadgeOracle — query the public Roblox badges API. Server-created
-- badges have metadata the client can't see IN-GAME but CAN fetch via HTTPS.
-- Chiefly: `enabled` flag (false → unreleased), awarded count (0 → pre-release
-- or impossible), creation date (reveals quest release order), description
-- (may differ from in-game GetBadgeInfoAsync).
-- ═════════════════════════════════════════════════════════════════════════════
local BadgeOracle = {}
BadgeOracle._auditCache = false
BadgeOracle._auditAt = 0
BadgeOracle._auditPlace = 0

local function _oracleGet(url)
    local hreq = http_req
    if not hreq then return nil end
    local ok, resp = pcall(hreq, { Url = url, Method = "GET" })
    if not ok or type(resp) ~= "table" then return nil end
    local body = resp.Body or resp.body
    if resp.StatusCode and resp.StatusCode ~= 200 then return nil end
    if resp.Status and resp.Status ~= 200 then return nil end
    if not body then return nil end
    local okd, data = pcall(function()
        return game:GetService("HttpService"):JSONDecode(body)
    end)
    if not okd then return nil end
    return data
end

function BadgeOracle.fetchUniverseBadges(universeId)
    local url = string.format(
        "https://badges.roblox.com/v1/universes/%d/badges?limit=100&sortOrder=Asc",
        universeId)
    local data = _oracleGet(url)
    if not data then return nil end
    return data.data or data
end

function BadgeOracle.fetchBadgeMeta(badgeId)
    local url = "https://badges.roblox.com/v1/badges/" .. tostring(badgeId)
    return _oracleGet(url)
end

-- Summarise pre-release / rarely-awarded badges in this universe.
function BadgeOracle.audit()
    local now = os.clock()
    if BadgeOracle._auditCache and BadgeOracle._auditPlace == UniverseId
       and (now - (BadgeOracle._auditAt or 0)) < 300 then
        return BadgeOracle._auditCache
    end
    local all = BadgeOracle.fetchUniverseBadges(UniverseId or game.GameId)
    if not all or #all == 0 then return nil end
    local report = {
        total = #all, disabled = {}, zeroAwarded = {}, rareAwarded = {},
    }
    for _, b in ipairs(all) do
        if b.enabled == false then
            table.insert(report.disabled, b)
        end
        local awardedCount = b.statistics and b.statistics.awardedCount
        if awardedCount == 0 then
            table.insert(report.zeroAwarded, b)
        elseif awardedCount and awardedCount > 0 and awardedCount < 10 then
            table.insert(report.rareAwarded, b)
        end
    end
    BadgeOracle._auditCache = report
    BadgeOracle._auditAt = os.clock()
    BadgeOracle._auditPlace = UniverseId
    return report
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.6: ReplicationWatchdog — the server mutates replicated instances;
-- we listen. Hooks `AttributeChanged` and `DescendantAdded` on workspace,
-- ReplicatedStorage, and Players recursively. Every server-driven change
-- becomes a SRV_ATTR or SRV_SPAWN event fed into NetCorr/QIE so correlation
-- can catch server-authoritative mutations as they happen.
-- ═════════════════════════════════════════════════════════════════════════════
local ReplicationWatchdog = {}
ReplicationWatchdog.active = false
ReplicationWatchdog.conns = {}
ReplicationWatchdog.log = {}
ReplicationWatchdog.MAX_LOG = 600

local function _rwPush(entry)
    entry.clock = os.clock()
    entry.t = os.date("%H:%M:%S")
    table.insert(ReplicationWatchdog.log, entry)
    if #ReplicationWatchdog.log > ReplicationWatchdog.MAX_LOG then
        table.remove(ReplicationWatchdog.log, 1)
    end
end

function ReplicationWatchdog.start()
    if ReplicationWatchdog.active then return 0 end
    ReplicationWatchdog.active = true
    local wired = 0
    local function hookInstance(inst)
        local ok, c = pcall(function()
            return inst.AttributeChanged:Connect(function(attr)
                local val
                pcall(function() val = inst:GetAttribute(attr) end)
                local entry = {
                    kind = "SRV_ATTR",
                    where = inst:GetFullName(),
                    attr = attr,
                    value = tostring(val):sub(1, 60),
                }
                _rwPush(entry)
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("SRV_ATTR",
                        string.format("%s[%s]=%s", entry.where, attr, entry.value))
                end
            end)
        end)
        if ok and c then
            table.insert(ReplicationWatchdog.conns, c)
            wired = wired + 1
        end
    end
    local roots = { workspace, game:GetService("ReplicatedStorage"), Players }
    for _, root in ipairs(roots) do
        local ok_d, descs = pcall(function() return root:GetDescendants() end)
        if ok_d and descs then
            local n = 0
            for _, d in ipairs(descs) do
                hookInstance(d); n = n + 1
                if n > 2000 then break end
            end
        end
        local ok_a, dac = pcall(function()
            return root.DescendantAdded:Connect(function(d)
                hookInstance(d)
                _rwPush({ kind = "SRV_SPAWN", where = d:GetFullName(), class = d.ClassName })
                if NetCorr and NetCorr.flagStateAnchor then
                    NetCorr.flagStateAnchor("SRV_SPAWN",
                        string.format("%s (%s)", d:GetFullName(), d.ClassName))
                end
            end)
        end)
        if ok_a and dac then
            table.insert(ReplicationWatchdog.conns, dac)
            wired = wired + 1
        end
    end
    return wired
end

function ReplicationWatchdog.stop()
    for _, c in ipairs(ReplicationWatchdog.conns) do
        pcall(function() c:Disconnect() end)
    end
    ReplicationWatchdog.conns = {}
    ReplicationWatchdog.active = false
end

function ReplicationWatchdog.recentForBadge(windowSec, tokens)
    windowSec = windowSec or 60
    local now = os.clock()
    local out = {}
    for _, e in ipairs(ReplicationWatchdog.log) do
        if (now - e.clock) <= windowSec then
            local relevant = true
            if tokens and next(tokens) then
                relevant = false
                local haystack = ((e.where or "") .. " " .. (e.attr or "") .. " " .. (e.value or "")):lower()
                for tok, _ in pairs(tokens) do
                    if haystack:find(tok, 1, true) then relevant = true; break end
                end
            end
            if relevant then table.insert(out, e) end
        end
    end
    return out
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.6: LogScraper — LogService.MessageOut fires for every client-visible
-- print/warn/error. Server errors that cross the replication boundary surface
-- here (`assertion failed: hasKey`, stack traces, FilterStringAsync errors
-- naming channels, HttpService failures leaking URLs). Pattern-mine for
-- identifier names, badge IDs, remote names, quest tokens.
-- ═════════════════════════════════════════════════════════════════════════════
local LogScraper = {}
LogScraper.active = false
LogScraper.log = {}
LogScraper.MAX_LOG = 500

function LogScraper.start()
    if LogScraper.active then return end
    LogScraper.active = true
    local ok, conn = pcall(function()
        return (game:GetService("LogService") :: any).MessageOut:Connect(function(msg, msgType)
            local entry = {
                msg = tostring(msg):sub(1, 400),
                type = tostring(msgType),
                clock = os.clock(),
                t = os.date("%H:%M:%S"),
            }
            table.insert(LogScraper.log, entry)
            if #LogScraper.log > LogScraper.MAX_LOG then
                table.remove(LogScraper.log, 1)
            end
            -- mine assertion-failed patterns
            local assertMsg = msg:match("[Aa]ssert[^:]*:%s*(.+)$")
            if assertMsg and NetCorr and NetCorr.flagStateAnchor then
                NetCorr.flagStateAnchor("SRV_ASSERT", assertMsg:sub(1, 80))
            end
        end)
    end)
    if ok then LogScraper.conn = conn end
end

function LogScraper.findQuestRelated()
    local out, seen = {}, {}
    for _, e in ipairs(LogScraper.log or {}) do
        local m = e.msg:lower()
        local tag
        if m:find("badge") then tag = "badge"
        elseif m:find("quest") then tag = "quest"
        elseif m:find("secret") then tag = "secret"
        elseif m:find("assert") then tag = "assert"
        elseif m:find("permission") or m:find("unauthori") then tag = "perm"
        elseif m:find("missing") or m:find("nil ") then tag = "missing" end
        if tag and not seen[e.msg] then
            seen[e.msg] = true
            table.insert(out, { tag = tag, msg = e.msg, t = e.t })
        end
    end
    return out
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.6: ServerProber — invoke RemoteFunctions whose names indicate they
-- are READ-ONLY getters, harvest their return values. Safe because:
--   - we only call RemoteFunctions, never RemoteEvents
--   - we only match clear getter prefixes (Get, Check, Fetch, Query, Has, Is)
--   - we only pass nil / LocalPlayer as args
--   - we denylist anything with Kick/Ban/Purchase/Admin/Delete/Report/Remove
-- Many games expose GetSecretCode / CheckQuestProgress / GetPlayerData
-- functions that just dump server state back to the caller.
-- ═════════════════════════════════════════════════════════════════════════════
local ServerProber = {}

local GETTER_PREFIXES = { "get","check","fetch","query","has","is","count","list","read" }
local PROBE_DENYLIST = {
    "kick","ban","purchase","buy","admin","delete","remove","report","clear",
    "reset","wipe","sell","trade","gift","pay","award","grant","save","write",
    "set","update","change","fire","trigger","execute","run","start","stop",
    "destroy","close","kill","respawn","teleport",
}

function ServerProber.enumerateGetters()
    local out = {}
    pcall(function()
        for _, d in ipairs(game:GetDescendants()) do
            if d:IsA("RemoteFunction") then
                local nameL = d.Name:lower()
                local denied = false
                for _, bad in ipairs(PROBE_DENYLIST) do
                    if nameL:find(bad, 1, true) then denied = true; break end
                end
                if not denied then
                    local isGetter = false
                    for _, p in ipairs(GETTER_PREFIXES) do
                        if nameL:sub(1, #p) == p then isGetter = true; break end
                    end
                    if isGetter then table.insert(out, d) end
                end
            end
        end
    end)
    return out
end

local function _serialise(v, depth)
    depth = depth or 0
    if depth > 3 then return "<deep>" end
    local t = typeof(v)
    if t == "string" then return string.format("%q", v:sub(1, 80)) end
    if t == "number" or t == "boolean" then return tostring(v) end
    if t == "Instance" then return v.ClassName .. "<" .. v.Name .. ">" end
    if t == "table" then
        local parts, n = {}, 0
        for k, val in pairs(v) do
            n = n + 1
            if n > 8 then table.insert(parts, "..."); break end
            table.insert(parts, tostring(k) .. "=" .. _serialise(val, depth + 1))
        end
        return "{" .. table.concat(parts, ", ") .. "}"
    end
    return "<" .. t .. ">"
end

function ServerProber.probeAll(opts)
    opts = opts or {}
    local maxProbes = opts.maxProbes or 15
    local timeoutMs = opts.timeoutMs or 3000
    local getters = ServerProber.enumerateGetters()
    local findings = {}
    for i, fn in ipairs(getters) do
        if #findings >= maxProbes then break end
        local path = fn:GetFullName()
        local attempts = {
            { label = "no-args", args = {} },
            { label = "localplayer", args = { LocalPlayer } },
        }
        for _, a in ipairs(attempts) do
            local returned
            local thread = coroutine.create(function()
                local ok, r = pcall(function()
                    return fn:InvokeServer(unpack(a.args))
                end)
                returned = { ok = ok, value = r }
            end)
            coroutine.resume(thread)
            -- wait briefly for completion
            local start = os.clock()
            while coroutine.status(thread) ~= "dead" and (os.clock() - start) < (timeoutMs / 1000) do
                task.wait(0.05)
            end
            if returned and returned.ok and returned.value ~= nil then
                table.insert(findings, {
                    remote = path,
                    argKind = a.label,
                    returnType = typeof(returned.value),
                    returnPreview = _serialise(returned.value):sub(1, 300),
                })
                break  -- one successful probe per function is enough
            elseif returned and not returned.ok then
                local err = tostring(returned.value or ""):sub(1, 120)
                if err ~= "" and not err:find("Expected") and not err:find("Invalid") then
                    -- error message often leaks internal state names
                    table.insert(findings, {
                        remote = path, argKind = a.label,
                        error = err,
                    })
                end
                break
            end
        end
    end
    return findings
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.7: WorldHintScanner — codes and hints the dev dropped INTO THE MAP.
-- Covers: SurfaceGui/BillboardGui/ScreenGui text, Decal/Texture asset IDs,
-- Part/Model NAMES (including ordered `_1`/`_2`/`_3` folders), Attributes on
-- world props, StringValue/IntValue, single-char letter-scatter puzzles,
-- hint-prop heuristic (chalkboard/sign/scroll/plaque/tablet), and Sound/
-- Animation IDs. Everything is read-only descendant-walking in workspace.
-- Each finding carries path + source + a `codeShape` classification so
-- Synthesize can rank them: numeric > alnum-code > phrase-hint > mere-token.
-- ═════════════════════════════════════════════════════════════════════════════
local WorldHintScanner = {}

local HINT_PROP_TOKENS = {
    "sign","note","chalkboard","plaque","scroll","tablet","rune","inscription",
    "book","poster","banner","paper","message","stone","engraving","mural",
    "letter","diary","journal","paint","etching","carving","graffiti","log",
}

local QUESTY_ATTR_KEYS = {
    "hint","code","passcode","secret","answer","key","unlock","cipher","clue",
    "riddle","phrase","password","token","seed","challenge","solution",
}

local function _codeShape(s)
    if type(s) ~= "string" then return nil end
    local trim = s:gsub("^%s+",""):gsub("%s+$","")
    if #trim < 2 or #trim > 120 then return nil end
    -- pure numeric code
    if trim:match("^%d%d%d+$") then return "numeric" end
    -- ALL-CAPS-DIGITS-DASHES
    if trim:match("^[A-Z0-9_%-%.]+$") and trim:find("%d") and #trim >= 4 then return "code-caps" end
    -- base64-shaped
    if #trim >= 12 and #trim % 4 == 0 and trim:match("^[A-Za-z0-9+/]+=*$") then return "base64" end
    -- alphanumeric passphrase (no spaces, has digit + letter)
    if trim:match("^[%w_%-]+$") and #trim >= 5 and #trim <= 40
       and trim:find("%a") and trim:find("%d") then return "alnum-code" end
    -- quest-verbal hint (contains quest-like tokens, longer than one word)
    local lc = trim:lower()
    if (lc:find("find ") or lc:find("seek ") or lc:find("secret") or lc:find("hidden")
        or lc:find("hint") or lc:find("clue") or lc:find("key") or lc:find("unlock")
        or lc:find("the code") or lc:find("password") or lc:find("answer is")
        or lc:find("riddle") or lc:find("quest")) and #trim >= 10 then
        return "phrase-hint"
    end
    return nil
end

local function _isHintProp(inst)
    local ok, n = pcall(function() return inst.Name end)
    if not ok then return false end
    local lc = n:lower()
    for _, t in ipairs(HINT_PROP_TOKENS) do
        if lc:find(t, 1, true) then return t end
    end
    return false
end

local function _gatherGuiText(gui, acc, parentPath)
    local ok_descs, descs = pcall(function() return gui:GetDescendants() end)
    if not ok_descs then return end
    for _, d in ipairs(descs) do
        local ok_text, text = pcall(function()
            if d:IsA("TextLabel") or d:IsA("TextButton") or d:IsA("TextBox") then
                return d.Text
            end
            return nil
        end)
        if ok_text and type(text) == "string" and #text > 0 then
            local shape = _codeShape(text)
            if shape then
                table.insert(acc, {
                    kind = "gui-text", shape = shape, text = text:sub(1, 120),
                    where = d:GetFullName(), onProp = parentPath,
                })
            end
        end
    end
end

function WorldHintScanner.scan(opts)
    opts = opts or {}
    local maxItems = opts.maxItems or 300
    local hints = {}
    local seen = {}
    local t0 = os.clock()
    local function push(entry)
        local key = (entry.kind or "") .. "|" .. (entry.where or "") .. "|" ..
                    tostring(entry.text or entry.value or entry.name or "")
        if seen[key] then return end
        seen[key] = true
        if #hints < maxItems then table.insert(hints, entry) end
    end

    -- single-pass walk over workspace descendants
    local roots = { workspace }
    for _, root in ipairs(roots) do
        local ok_d, descs = pcall(workspaceDescendants)
        if ok_d and descs then
            local count = 0
            for _, d in ipairs(descs) do
                count = count + 1
                if count > 8000 then break end
                if count % 500 == 0 then
                    if (os.clock() - t0) > 10 then return hints end
                    yield()
                end
                local ok_cls, cls = pcall(function() return d.ClassName end)
                if ok_cls then

                -- (A) SurfaceGui / BillboardGui text
                if d:IsA("SurfaceGui") or d:IsA("BillboardGui") then
                    local parentPath
                    pcall(function() parentPath = d.Parent and d.Parent:GetFullName() end)
                    local acc = {}
                    _gatherGuiText(d, acc, parentPath)
                    for _, h in ipairs(acc) do push(h) end
                end

                -- (B) Decal / Texture — asset IDs + the editor-set Name
                if d:IsA("Decal") or d:IsA("Texture") then
                    local ok_t, tex = pcall(function() return d.Texture end)
                    if ok_t and type(tex) == "string" and #tex > 0 then
                        local nameShape = _codeShape(d.Name)
                        push({
                            kind = "decal", assetId = tex,
                            name = d.Name, nameShape = nameShape,
                            where = d:GetFullName(),
                        })
                    end
                end

                -- (C) Part / Model NAME code shapes
                if d:IsA("BasePart") or d:IsA("Model") or d:IsA("Folder") then
                    local shape = _codeShape(d.Name)
                    if shape then
                        push({
                            kind = "name-code", shape = shape, name = d.Name,
                            class = cls, where = d:GetFullName(),
                        })
                    end
                end

                -- (D) Attributes on world instances
                pcall(function()
                    local attrs = d:GetAttributes()
                    if type(attrs) == "table" then
                        for k, v in pairs(attrs) do
                            local kLow = tostring(k):lower()
                            local isQuestKey = false
                            for _, qk in ipairs(QUESTY_ATTR_KEYS) do
                                if kLow:find(qk, 1, true) then isQuestKey = true; break end
                            end
                            local vStr = tostring(v)
                            local shape = _codeShape(vStr)
                            if isQuestKey or shape then
                                push({
                                    kind = "attribute", attr = tostring(k):sub(1, 40),
                                    value = vStr:sub(1, 120), shape = shape,
                                    where = d:GetFullName(),
                                })
                            end
                        end
                    end
                end)

                -- (E) ValueBase (StringValue / IntValue / NumberValue / BoolValue)
                if d:IsA("ValueBase") then
                    local ok_v, v = pcall(function() return d.Value end)
                    if ok_v and v ~= nil then
                        local vStr = tostring(v)
                        local shape = _codeShape(vStr)
                        local nLow = d.Name:lower()
                        local isQuestKey = false
                        for _, qk in ipairs(QUESTY_ATTR_KEYS) do
                            if nLow:find(qk, 1, true) then isQuestKey = true; break end
                        end
                        if shape or isQuestKey then
                            push({
                                kind = "value-instance", class = cls,
                                name = d.Name, value = vStr:sub(1, 120), shape = shape,
                                where = d:GetFullName(),
                            })
                        end
                    end
                end

                -- (F) Sound / Animation ID with quest-named instance
                if d:IsA("Sound") or d:IsA("Animation") then
                    local nLow = d.Name:lower()
                    if nLow:find("secret") or nLow:find("quest") or nLow:find("hint")
                       or nLow:find("code") or nLow:find("morse") or nLow:find("whisper")
                       or nLow:find("cipher") or nLow:find("clue") then
                        local id
                        pcall(function()
                            id = d:IsA("Sound") and d.SoundId or d.AnimationId
                        end)
                        push({
                            kind = "asset-ref", class = cls, name = d.Name,
                            assetId = id, where = d:GetFullName(),
                        })
                    end
                end

                -- (G) Hint-prop heuristic — nearby text/decals/attributes collected
                local hintTok = _isHintProp(d)
                if hintTok and (d:IsA("BasePart") or d:IsA("Model")) then
                    push({
                        kind = "hint-prop", token = hintTok, name = d.Name,
                        class = cls, where = d:GetFullName(),
                    })
                end

                end
            end
        end
    end

    -- (H) Ordered-sibling detection: folders whose children end `_1`,`_2`,`_3`…
    -- The concatenated Names/Texts in order often spell the code.
    pcall(function()
        local function scanOrdered(parent)
            local children = parent:GetChildren()
            local indexed = {}
            for _, c in ipairs(children) do
                local idx = c.Name:match("_(%d+)$") or c.Name:match("(%d+)$")
                if idx then
                    table.insert(indexed, { idx = tonumber(idx), inst = c, name = c.Name })
                end
            end
            if #indexed >= 3 then
                table.sort(indexed, function(a, b) return a.idx < b.idx end)
                -- confirm monotonic index 1..N
                local monotonic = true
                for i, e in ipairs(indexed) do
                    if e.idx ~= i then monotonic = false; break end
                end
                if monotonic then
                    local parts = {}
                    for _, e in ipairs(indexed) do
                        local base = e.name:gsub("_?%d+$", "")
                        -- try to grab any inner text/attr first
                        local ok_a, attrVal = pcall(function()
                            local attrs = e.inst:GetAttributes()
                            if type(attrs) ~= "table" then return nil end
                            for k, v in pairs(attrs) do
                                local kL = tostring(k):lower()
                                if kL:find("letter") or kL:find("digit") or kL:find("char") then
                                    return tostring(v)
                                end
                            end
                            return nil
                        end)
                        local piece = (ok_a and attrVal) or base
                        table.insert(parts, piece)
                    end
                    local concat = table.concat(parts, "")
                    if #concat >= 2 and #concat <= 80 then
                        push({
                            kind = "ordered-sequence",
                            parentPath = parent:GetFullName(),
                            count = #indexed, concat = concat,
                            shape = _codeShape(concat),
                        })
                    end
                end
            end
        end
        local roots2 = { workspace }
        for _, r in ipairs(roots2) do
            local okD, descs = pcall(workspaceDescendants)
            if okD then
                local scanned = 0
                for _, d in ipairs(descs) do
                    scanned = scanned + 1
                    if scanned > 3000 then break end
                    if scanned % 250 == 0 then
                        if (os.clock() - t0) > 10 then return hints end
                        yield()
                    end
                    if d:IsA("Folder") or d:IsA("Model") then
                        pcall(scanOrdered, d)
                    end
                end
            end
        end
        return nil
    end)

    -- (I) Letter-scatter detection: single-character SurfaceGui texts on
    -- siblings within one parent — spatially sorted (X then Z) to read them.
    pcall(function()
        local function scanLetters(parent)
            local letters = {}
            for _, c in ipairs(parent:GetChildren()) do
                if c:IsA("BasePart") then
                    local okD, descs = pcall(function() return c:GetDescendants() end)
                    if okD then
                        for _, dd in ipairs(descs) do
                            if (dd:IsA("TextLabel") or dd:IsA("SurfaceGui")) then
                                local okT, t = pcall(function()
                                    if dd:IsA("TextLabel") then return dd.Text end
                                    return nil
                                end)
                                if okT and type(t) == "string" and #t == 1 and t:match("[%w]") then
                                    local pos = c.Position
                                    table.insert(letters, { char = t, x = pos.X, z = pos.Z,
                                                           where = c:GetFullName() })
                                end
                            end
                        end
                    end
                end
            end
            if #letters >= 3 and #letters <= 40 then
                table.sort(letters, function(a, b)
                    if math.abs(a.x - b.x) > 0.5 then return a.x < b.x end
                    return a.z < b.z
                end)
                local concat = {}
                for _, l in ipairs(letters) do table.insert(concat, l.char) end
                local word = table.concat(concat)
                push({
                    kind = "letter-scatter", parentPath = parent:GetFullName(),
                    count = #letters, concat = word, shape = _codeShape(word),
                })
            end
        end
        local okD, descs = pcall(workspaceDescendants)
        if okD then
            local scanned = 0
            for _, d in ipairs(descs) do
                scanned = scanned + 1
                if scanned > 1200 then break end
                if scanned % 200 == 0 then
                    if (os.clock() - t0) > 10 then return hints end
                    yield()
                end
                if d:IsA("Folder") or d:IsA("Model") then
                    pcall(scanLetters, d)
                end
            end
        end
        return nil
    end)

    return hints
end

-- Ranks hint shapes for Synthesize.
WorldHintScanner.SHAPE_RANK = {
    numeric = 10, ["code-caps"] = 9, ["alnum-code"] = 8, base64 = 7,
    ["phrase-hint"] = 4,
}

function WorldHintScanner.topCodes(hints, max)
    max = max or 8
    local ranked = {}
    for _, h in ipairs(hints) do
        local shape = h.shape or h.nameShape
        local rank = (WorldHintScanner.SHAPE_RANK[shape] or 0)
        if rank >= 7 then
            local code = h.text or h.value or h.name or h.concat
            if code then
                table.insert(ranked, { code = code, rank = rank, source = h })
            end
        end
    end
    table.sort(ranked, function(a, b) return a.rank > b.rank end)
    local out = {}
    for i, r in ipairs(ranked) do
        if i > max then break end
        table.insert(out, r)
    end
    return out
end

function QIE.coldInference(badgeId, scripts, badgeDesc, badgeName)
    local staticSites = StaticTrace.chain(badgeId, scripts or {})
    QuestGraph.buildOnce(scripts or {})
    local dormant = DormantContent.scan()
    local world = WorldScan.gather({ maxEach = 60 })
    local worldHints = {}
    pcall(function() worldHints = WorldHintScanner.scan({ maxItems = 300 }) end)

    -- v20.17.6: server introspection bundle — leaks the server CAN'T hide.
    local server = {}
    pcall(function() server.gcConstants = DeepGC.scanConstants({ maxItems = 60 }) end)
    pcall(function() server.gcByBadgeId = DeepGC.findBadgeAssociatedConstants(badgeId) end)
    pcall(function() server.moduleReturns = DeepGC.inspectLoadedModules({ maxModules = 30 }) end)
    pcall(function() server.oracleAudit = BadgeOracle.audit() end)
    pcall(function() server.oracleMeta = BadgeOracle.fetchBadgeMeta(badgeId) end)
    pcall(function() server.logFindings = LogScraper.findQuestRelated() end)
    -- ServerProber only runs when the user has explicitly turned on net corr
    -- (which implies they want live introspection). Guard on PassiveWatcher being active.
    if _G.BA_ALLOW_SERVER_PROBE == true and PassiveWatcher and PassiveWatcher.active then
        pcall(function() server.probeFindings = ServerProber.probeAll({ maxProbes = 10 }) end)
    end
    -- recent server-driven mutations within the token-filter scope
    if ReplicationWatchdog and ReplicationWatchdog.active then
        pcall(function()
            server.rwRecent = ReplicationWatchdog.recentForBadge(300,
                BadgeRelevance.tokens(badgeName, badgeDesc))
        end)
    end

    -- v20.17.5: enrich each guard identifier with a reverse chain from
    -- QuestGraph. For each identifier in the guard, we know not just WHERE
    -- it's set, but what TRIGGERS the setter — the full "touch X → fires Y →
    -- sets Z → guard passes" story.
    for _, site in ipairs(staticSites) do
        site.reverseChains = {}
        for ident, _ in pairs(site.identifiers or {}) do
            local chain = QuestGraph.reverseChain(ident, 2, {})
            if chain and #chain.setters > 0 then
                site.reverseChains[ident] = chain
            end
        end
    end

    -- v20.17.5: for each candidate remote (post-filter), pull arg shapes from
    -- the scripts that already fire it. Turns "try firing X" into "fire X
    -- with ("unlock", 12345)".
    for _, r in ipairs(world.remotes or {}) do
        local callers, argShapes = QuestGraph.findRemoteCallers(r.path)
        r.callers = callers
        r.argShapes = argShapes
    end

    -- v20.17.5: for each TextBox, locate the handler and the remote it fires.
    for _, tb in ipairs(world.textBoxes or {}) do
        local handlers = QuestGraph.findUIHandler(tb.path)
        tb.handlers = handlers
    end

    -- derive focus tokens + award-site path for relevance scoring
    local nameIsGeneric = _isGenericBadgeName(badgeName)
    local descIsEmpty = (not badgeDesc) or (#tostring(badgeDesc):gsub("%s+", "") == 0)
    local nameTokens = {}
    if not nameIsGeneric then nameTokens = BadgeRelevance.tokens(badgeName, badgeDesc)
    elseif not descIsEmpty then nameTokens = BadgeRelevance.tokens(nil, badgeDesc) end

    local awardSite = staticSites[1]
    local awardSitePath = awardSite and awardSite.script or nil
    local scriptTokens = {}
    local tokenSource = "name+desc"
    if awardSite then
        scriptTokens = QIE._scriptScopedTokens(scripts or {}, awardSite)
    end

    -- Merge: if badge metadata is thin, lean heavily on script-scope tokens.
    local tokens = {}
    local meaningfulNameTokens = 0
    for w, c in pairs(nameTokens) do
        tokens[w] = c
        meaningfulNameTokens = meaningfulNameTokens + 1
    end
    for w, c in pairs(scriptTokens) do
        tokens[w] = (tokens[w] or 0) + c
    end
    if meaningfulNameTokens < 2 and next(scriptTokens) then
        tokenSource = "award-site-scope"
    elseif meaningfulNameTokens < 2 and not next(scriptTokens) then
        tokenSource = "no-signal"
    elseif next(scriptTokens) then
        tokenSource = "name+desc+award-site"
    end

    local interestingPrompts = {}
    for _, p in ipairs(world.prompts or {}) do
        local t = ((p.object or "") .. " " .. (p.action or "")):lower()
        if _containsAny(t, QUESTY_NOUNS) or _containsAny(t, QUESTY_REMOTE)
           or p.object == "" or p.action == "" or p.hold > 0.4 then
            table.insert(interestingPrompts, p)
        end
    end

    -- rank everything by relevance to THIS badge; drop zero-score noise
    local relevance = { tokens = tokens, awardSitePath = awardSitePath }
    local remotesRanked, remotesDrop = BadgeRelevance.rank(world.remotes,
        function(it) return it.path or "" end, function(it) return it.path or "" end,
        tokens, awardSitePath, { threshold = 1 })
    local partsRanked, partsDrop = BadgeRelevance.rank(world.suspiciousParts,
        function(it) return it.path or "" end, function(it) return it.path or "" end,
        tokens, awardSitePath, { threshold = 1 })
    local promptsRanked, promptsDrop = BadgeRelevance.rank(interestingPrompts,
        function(it) return ((it.object or "") .. " " .. (it.action or "") .. " " .. (it.path or "")) end,
        function(it) return it.path or "" end,
        tokens, awardSitePath, { threshold = 1 })
    local boxesRanked, boxesDrop = BadgeRelevance.rank(world.textBoxes,
        function(it) return ((it.path or "") .. " " .. (it.placeholder or "")) end,
        function(it) return it.path or "" end,
        tokens, awardSitePath, { threshold = 1 })
    local configsRanked, configsDrop = BadgeRelevance.rank(world.moduleConfigs,
        function(it) return ((it.key or "") .. " " .. (it.script or "")) end,
        function(it) return it.script or "" end,
        tokens, awardSitePath, { threshold = 1 })

    -- Fallback: if NOTHING survives filtering AND there's no static site either,
    -- surface top-3 unfiltered from each class but flag them `_relevance = 0`
    -- so Synthesize/report knows these are weak.
    local function topN(list, n)
        local r = {}
        for i = 1, math.min(n, #list) do table.insert(r, list[i]) end
        return r
    end
    local totalKept = #remotesRanked + #partsRanked + #promptsRanked + #boxesRanked + #configsRanked
    local fallbackUsed = false
    if totalKept == 0 and #staticSites == 0 then
        fallbackUsed = true
        remotesRanked = topN(world.remotes, 3)
        partsRanked = topN(world.suspiciousParts, 3)
        promptsRanked = topN(interestingPrompts, 3)
        boxesRanked = topN(world.textBoxes, 3)
        configsRanked = topN(world.moduleConfigs, 3)
    end

    local gateMatches = {}
    if badgeDesc and type(badgeDesc) == "string" and #badgeDesc > 4 then
        local reqs = Gates.parseDescription(badgeDesc)
        if #reqs > 0 then
            gateMatches = Gates.matchObserved(reqs, QIE.gatherSignals())
        end
    end

    return {
        staticSites = staticSites,
        candidateRemotes = remotesRanked,
        suspiciousParts = partsRanked,
        interestingPrompts = promptsRanked,
        textBoxes = boxesRanked,
        moduleConfigs = configsRanked,
        seats = world.seats,
        clickers = world.clickers,
        gateMatches = gateMatches,
        badgeDesc = badgeDesc,
        badgeName = badgeName,
        -- diagnostics
        _relevance = relevance,
        _dropped = {
            remotes = remotesDrop, parts = partsDrop, prompts = promptsDrop,
            textBoxes = boxesDrop, moduleConfigs = configsDrop,
        },
        _fallbackUsed = fallbackUsed,
        _totalKept = totalKept,
        _tokenSource = tokenSource,
        _nameIsGeneric = nameIsGeneric,
        _descIsEmpty = descIsEmpty,
        _tokens = tokens,
        dormant = dormant,
        server = server,
        worldHints = worldHints,
    }
end

function QIE.coldHypotheses(cold)
    local out = {}
    cold = cold or {}

    -- Each static award site is a high-confidence lead
    for _, site in ipairs(cold.staticSites or {}) do
        if site.guard then
            table.insert(out, {
                icon = "🎯", score = 1000, confidence = "high",
                text = string.format(
                    "AwardBadge is gated by  `%s`  in %s:%d. Satisfy this expression to trigger the badge.",
                    site.guard:sub(1, 140), site.script, site.line or 0),
            })
            for ident, hits in pairs(site.chains or {}) do
                if #hits == 0 then
                    table.insert(out, {
                        icon = "🧩", score = 500, confidence = "high",
                        text = string.format(
                            "Guard identifier '%s' has no client-side assignment — it is server-authoritative. Look for a RemoteEvent whose server handler sets it, or a passive/timed server tick.", ident),
                    })
                else
                    local h = hits[1]
                    table.insert(out, {
                        icon = "🔑", score = 600, confidence = "high",
                        text = string.format(
                            "Guard identifier '%s' is set in %s:%d via %s  (`%s`)",
                            ident, h.script, h.line or 0, h.kind, (h.snippet or ""):sub(1, 80)),
                    })
                end
            end
        else
            table.insert(out, {
                icon = "🎯", score = 900, confidence = "high",
                text = string.format(
                    "AwardBadge call found in %s:%d with no enclosing guard — the badge likely awards on reaching this code path unconditionally.",
                    site.script, site.line or 0),
            })
        end
    end

    -- Candidate remotes by name
    for _, r in ipairs(cold.candidateRemotes or {}) do
        table.insert(out, {
            icon = "📡", score = 200, confidence = "medium",
            text = string.format("Remote %s (%s) name matches award/check/verify pattern — candidate trigger.",
                r.path, r.class),
        })
    end

    -- Module-config leaked codes
    for _, mc in ipairs(cold.moduleConfigs or {}) do
        table.insert(out, {
            icon = "🔓", score = 400, confidence = "high",
            text = string.format("Config %s = %q found in %s — likely a passcode/answer to supply.",
                mc.key, mc.value, mc.script),
        })
    end

    -- Suspicious parts
    for _, p in ipairs(cold.suspiciousParts or {}) do
        local score = (p.reason == "invisible-collidable") and 180 or 120
        table.insert(out, {
            icon = "👁", score = score, confidence = "medium",
            text = string.format("Suspicious part: %s  (%s)", p.path, p.reason),
        })
    end

    -- Interesting prompts
    for _, p in ipairs(cold.interestingPrompts or {}) do
        table.insert(out, {
            icon = "🖐", score = 150, confidence = "medium",
            text = string.format("ProximityPrompt at %s  — action=%q object=%q hold=%.1fs",
                p.path, p.action, p.object, p.hold or 0),
        })
    end

    -- TextBoxes (code-entry UIs)
    for _, tb in ipairs(cold.textBoxes or {}) do
        table.insert(out, {
            icon = "⌨", score = 170, confidence = "medium",
            text = string.format("Code-entry TextBox %s  — placeholder=%q. Try values from config leaks + decoded args above.",
                tb.path, tb.placeholder),
        })
    end

    -- Description gates not yet satisfied — turn them into hypotheses too
    for _, m in ipairs(cold.gateMatches or {}) do
        if not m.satisfied then
            local phrase = (m.req.verb or m.req.kind) .. " " .. tostring(m.req.phrase or "")
            table.insert(out, {
                icon = "❌", score = 100, confidence = "medium",
                text = string.format("Description says '%s' — not yet observed, try to fulfil.", phrase),
            })
        else
            table.insert(out, {
                icon = "🔒", score = 80, confidence = "high",
                text = string.format("Description requirement '%s %s' observed satisfied (%s).",
                    m.req.verb or m.req.kind, tostring(m.req.phrase or ""), m.source or "?"),
            })
        end
    end

    table.sort(out, function(a, b) return a.score > b.score end)
    return out
end

-- ═════════════════════════════════════════════════════════════════════════════
-- v20.17.2: Synthesize — the whole point of this engine.
-- Takes everything cold inference found and produces a single, ordered,
-- imperative "HOW TO EARN THIS BADGE" plan. Printed at the top of the Deep
-- Analyze output (before every data dump) and written to a Solution_<id>.txt.
--
-- Priorities:
--   1. Unsatisfied description preconditions ("wear X", "find N Y", …)
--   2. Each guard identifier translated into a natural-language action,
--      ordered by dependency (preconditions before the trigger itself)
--   3. The final trigger (reach the code path / fire the remote / touch the part)
--   4. Fallback world-scan leads when no client-side chain exists
-- ═════════════════════════════════════════════════════════════════════════════

-- translate an assignment snippet into human-readable "do this to set it"
local function _describeAssignment(ident, hit)
    local s = tostring(hit.snippet or "")
    local kind = hit.kind
    local sLower = s:lower()
    local sr = string.format(" (see %s:%d)", hit.script, hit.line or 0)
    if kind == "SetAttribute" then
        -- SetAttribute("hasKey", true) — fire whatever runs this line
        if sLower:find(", *true") then
            return string.format("Trigger the code path that runs the SetAttribute call%s — it flips %s to true.", sr, ident)
        elseif sLower:find(", *false") then
            return string.format("Trigger whatever makes %s true (currently set to false here%s — the true-setter is elsewhere).", ident, sr)
        else
            return string.format("Reach the code at%s so %s is set via :SetAttribute.", sr, ident)
        end
    end
    if kind == "ReceivedViaRemote" then
        return string.format("%s is received from a server RemoteEvent handler%s — watch for the server to grant it, or fire the remote that triggers it.", ident, sr)
    end
    -- plain assignment: inspect RHS
    local rhs = s:match("=%s*(.+)$") or s
    local rhsLower = rhs:lower()
    if rhsLower:find("tick%s*%(") or rhsLower:find("os%.time") or rhsLower:find("os%.clock") then
        return string.format("Wait / dwell — %s is assigned from a time function%s (so it's a duration gate).", ident, sr)
    end
    if rhs:find("^%s*#") or rhs:find("[%w_]+%s*%+%s*1") then
        return string.format("Collect / increment — %s is a count%s. Keep gathering items.", ident, sr)
    end
    if rhsLower:find("true%s*$") or rhsLower:find("= *true") then
        return string.format("Trigger the code at%s — it sets %s to true.", sr, ident)
    end
    if rhs:find("Humanoid") and rhsLower:find("seat") then
        return string.format("Sit on a seat — %s depends on Humanoid.Seated%s.", ident, sr)
    end
    if rhsLower:find("backpack") or rhsLower:find("findfirstchild") then
        return string.format("Have the referenced item in your inventory — %s checks for it%s.", ident, sr)
    end
    if rhs:find("%d") and rhs:match("^%s*%d") then
        return string.format("Reach value `%s` for %s%s.", rhs:sub(1, 60), ident, sr)
    end
    return string.format("Set %s%s — assignment: `%s`", ident, sr, s:sub(1, 90))
end

function QIE.synthesize(cold, badgeName, badgeDesc)
    local plan = {
        verdict = "NO_INFO",
        confidence = "low",
        preconditions = {},
        actions = {},
        notes = {},
    }
    cold = cold or {}

    -- 1) preconditions from unsatisfied description gates
    for _, m in ipairs(cold.gateMatches or {}) do
        if not m.satisfied then
            local verb = m.req.verb or m.req.kind or ""
            local phrase = tostring(m.req.phrase or ""):gsub("%s+$", "")
            if #phrase > 0 then
                table.insert(plan.preconditions, (verb .. " " .. phrase):sub(1, 140))
            end
        end
    end

    -- v20.17.5: dormant content signals — a disabled script holding
    -- AwardBadge means the quest is gated by an event the dev hasn't flipped
    -- yet; a `_release_date` attribute tells you WHEN the quest opens.
    local dormantAwardHits, dormantAttrHits = 0, 0
    for _, d in ipairs(cold.dormant or {}) do
        if d.kind == "disabled-script" and d.hasAward then
            dormantAwardHits = dormantAwardHits + 1
            table.insert(plan.notes, string.format(
                "A Disabled script containing AwardBadge sits at %s — this quest may be event-gated and waiting to activate.",
                d.path))
        elseif d.kind == "dormant-attr" then
            dormantAttrHits = dormantAttrHits + 1
            table.insert(plan.notes, string.format(
                "Instance %s carries dormant attribute %s = %s — a scheduled release/activation flag the server checks.",
                d.path, d.attr, d.value))
        end
    end

    -- 2) static trace drives the main action chain
    local sites = cold.staticSites or {}
    if #sites > 0 then
        local site = sites[1]
        if site.guard then
            plan.verdict = "CLIENT_GUARDED"
            local knownCount, unknownCount = 0, 0
            local knownIdents = {}
            for ident, hits in pairs(site.chains or {}) do
                if #hits > 0 then
                    knownCount = knownCount + 1
                    table.insert(knownIdents, { ident = ident, hit = hits[1] })
                else
                    unknownCount = unknownCount + 1
                    table.insert(plan.actions, string.format(
                        "Make `%s` true/valid — NO client-side setter found, so a server tick, a timed server grant, or a server-only remote handler is doing it. Try firing name-matched remotes below, and watch passive observation for when this flips.",
                        ident))
                end
            end
            -- known identifiers first, in stable order; attach reverse-chain triggers
            table.sort(knownIdents, function(a, b) return a.ident < b.ident end)
            for _, k in ipairs(knownIdents) do
                table.insert(plan.actions, _describeAssignment(k.ident, k.hit))
                local rc = site.reverseChains and site.reverseChains[k.ident]
                if rc and rc.setters then
                    for _, setterNode in ipairs(rc.setters) do
                        for _, trig in ipairs(setterNode.triggers or {}) do
                            local what
                            if trig.kind == "connect" then
                                what = string.format(
                                    "   ↳ triggered by  %s  (%s at %s:%d)",
                                    trig.signalKind or trig.signal or "signal",
                                    trig.signal or "?", trig.script, trig.line or 0)
                            elseif trig.kind == "call" then
                                what = string.format(
                                    "   ↳ called from %s:%d  (inside function `%s`)",
                                    trig.script, trig.line or 0,
                                    trig.enclosingFunc or "<top-level>")
                            end
                            if what then table.insert(plan.actions, what) end
                        end
                    end
                end
            end
            table.insert(plan.actions, string.format(
                "Once the guard `%s` evaluates true, the badge awards from %s:%d.",
                site.guard:sub(1, 120), site.script, site.line or 0))
            if knownCount > 0 and unknownCount == 0 then
                plan.confidence = "high"
            elseif knownCount > 0 then
                plan.confidence = "medium"
                table.insert(plan.notes, string.format(
                    "%d of %d guard identifier(s) are server-authoritative — the plan cannot be fully resolved without observing the server-side setter in play.",
                    unknownCount, knownCount + unknownCount))
            else
                plan.confidence = "low"
                table.insert(plan.notes, "All guard identifiers are server-authoritative — the actual setter is in server code the client cannot read.")
            end
        else
            plan.verdict = "UNGUARDED_CODE_PATH"
            plan.confidence = "medium"
            table.insert(plan.actions, string.format(
                "Trigger whatever makes the code at %s:%d run — there's no `if` guard, so just reaching that line awards the badge.",
                site.script, site.line or 0))
            table.insert(plan.notes,
                "Trace what calls the enclosing function. Often it's a RemoteEvent handler, a Touched listener, or a prompt .Triggered handler nearby in the same script.")
        end
    else
        plan.verdict = "SERVER_ONLY"
        plan.confidence = "low"
        table.insert(plan.notes,
            "No client-side AwardBadge call found — the server grants this badge directly. Plan below is assembled from world-scan heuristics.")
    end

    -- 2.5) honor the BadgeRelevance filter verdict + describe token source
    if cold._nameIsGeneric then
        table.insert(plan.notes, string.format(
            "Badge name is a generic pre-victory placeholder (%q) and %s. Relevance tokens were derived from %s instead of badge metadata.",
            cold.badgeName or "",
            cold._descIsEmpty and "the description is empty" or "the description provided little signal",
            cold._tokenSource or "nothing available"))
    end
    if cold._tokenSource == "no-signal" then
        plan.confidence = "low"
        table.insert(plan.notes,
            "No badge-scoped relevance tokens could be derived at all — no useful badge name, no description, and no AwardBadge site in client code. Every item below is a game-wide guess.")
    elseif cold._fallbackUsed then
        plan.confidence = "low"
        table.insert(plan.notes,
            "No items scored above the relevance threshold. The fallback list below does NOT match this badge's token set — treat as weak leads.")
    elseif (cold._totalKept or 0) == 0 and #(cold.staticSites or {}) == 0 then
        table.insert(plan.notes,
            "Nothing specific to this badge was found. Start NET CORR and play — passive observation is the only path forward.")
    end

    -- 3) fallbacks from world scan (always, but weighted by verdict)
    local isServer = (plan.verdict == "SERVER_ONLY")
    local cap = isServer and 14 or 6
    local function nudge(txt)
        if #plan.actions >= cap then return end
        table.insert(plan.actions, txt)
    end
    -- Nudges are now filtered-first: only items with relevance > 0 are used
    -- unless `_fallbackUsed` is true (nothing survived). Highest-scoring items
    -- surface first within each category.
    local function relevant(it) return (it and (it._relevance or 0) > 0) end
    for _, mc in ipairs(cold.moduleConfigs or {}) do
        if relevant(mc) or cold._fallbackUsed then
            nudge(string.format("Try the leaked code `%s` (found as %s in %s) on any TextBox or a `:FireServer` with a string arg.",
                mc.value, mc.key, mc.script))
        end
    end
    for _, r in ipairs(cold.candidateRemotes or {}) do
        if relevant(r) or cold._fallbackUsed then
            -- v20.17.5: show arg shape(s) from real caller sites
            local argStr = ""
            if r.argShapes and next(r.argShapes) then
                local shapes = {}
                for s, c in pairs(r.argShapes) do
                    table.insert(shapes, string.format("(%s) ×%d", s, c))
                end
                table.sort(shapes, function(a, b) return a < b end)
                argStr = " · existing callers fire with: " .. table.concat(shapes, " | "):sub(1, 180)
            end
            nudge(string.format("Fire  %s  — matches `%s` (rel=%d)%s",
                r.path, r.matched or "?", r._relevance or 0, argStr))
        end
    end
    for _, tb in ipairs(cold.textBoxes or {}) do
        if relevant(tb) or cold._fallbackUsed then
            local handlerNote = ""
            if tb.handlers and #tb.handlers > 0 then
                for _, h in ipairs(tb.handlers) do
                    if h.firedRemote then
                        handlerNote = string.format(
                            " · handler at %s:%d fires %s:%s(%s)",
                            h.script, h.line or 0, h.firedRemote,
                            h.firedMethod or "?", (h.firedArgs or ""):sub(1, 60))
                        break
                    end
                end
            end
            nudge(string.format("Submit into TextBox %s  (placeholder: %q)%s",
                tb.path, tostring(tb.placeholder or ""), handlerNote))
        end
    end
    for _, p in ipairs(cold.interestingPrompts or {}) do
        if relevant(p) or cold._fallbackUsed then
            nudge(string.format("Hold %s on %s for %.1fs — prompt hint: %q.",
                p.action ~= "" and p.action or "E", p.path, p.hold or 0,
                p.object ~= "" and p.object or "(blank — often the secret ones)"))
        end
    end
    for _, part in ipairs(cold.suspiciousParts or {}) do
        if relevant(part) or cold._fallbackUsed then
            nudge(string.format("Approach / touch %s  (%s).", part.path, part.reason))
        end
    end

    -- 4) decoded obfuscated args become concrete suggestions
    for _, d in ipairs(QIE.decodedArgs or {}) do
        nudge(string.format("Fire remote %s with the decoded literal `%s` (via %s).",
            d.remote or "?", tostring(d.result):sub(1, 60), d.method or "?"))
    end

    -- 5) server-introspection leaks — the server cannot hide these
    local srv = cold.server or {}
    if srv.gcByBadgeId and #srv.gcByBadgeId > 0 then
        for _, entry in ipairs(srv.gcByBadgeId) do
            local strings = {}
            for _, c in ipairs(entry.constants or {}) do
                if c.t == "string" and #c.v >= 4 and #c.v <= 60 then
                    table.insert(strings, c.v)
                end
            end
            if #strings > 0 then
                nudge(string.format(
                    "A loaded function references THIS badge ID and these string constants (likely the award chain): %s",
                    table.concat(strings, " | "):sub(1, 180)))
            end
        end
    end
    if srv.gcConstants and srv.gcConstants.codes and #srv.gcConstants.codes > 0 then
        local topCodes = {}
        for i, c in ipairs(srv.gcConstants.codes) do
            if i > 5 then break end
            table.insert(topCodes, c)
        end
        nudge(string.format(
            "Code-shaped constants found in loaded Lua state (try on TextBoxes / passcode UIs): %s",
            table.concat(topCodes, " | ")))
    end
    if srv.moduleReturns and #srv.moduleReturns > 0 then
        for i, mr in ipairs(srv.moduleReturns) do
            if i > 3 then break end
            local vals = {}
            for _, k in ipairs(mr.keys or {}) do
                if k.v then table.insert(vals, k.k .. "=" .. k.v) end
            end
            if #vals > 0 then
                nudge(string.format("Module %s exports quest-keyed values: %s",
                    mr.module, table.concat(vals, " | "):sub(1, 180)))
            end
        end
    end
    if srv.oracleMeta and srv.oracleMeta.enabled == false then
        table.insert(plan.notes, string.format(
            "Public badges API says this badge is `enabled=false` — it's not yet awardable. Look for a release date or activation attribute (see dormant content), or wait for release."))
    end
    if srv.oracleMeta and srv.oracleMeta.statistics
       and srv.oracleMeta.statistics.awardedCount == 0 then
        table.insert(plan.notes,
            "Public API: 0 awards exist for this badge. No one has solved it yet — you're first or it's not live.")
    end
    if srv.logFindings and #srv.logFindings > 0 then
        for i, lf in ipairs(srv.logFindings) do
            if i > 3 then break end
            if lf.tag == "assert" then
                nudge(string.format(
                    "Server leaked an assertion failure (%s) — satisfy this exact condition.", lf.msg:sub(1, 120)))
            end
        end
    end
    if srv.probeFindings then
        for _, pf in ipairs(srv.probeFindings) do
            if pf.returnPreview then
                nudge(string.format(
                    "Getter %s returned server state: %s  (inspect for your progress/flags)",
                    pf.remote, pf.returnPreview:sub(1, 120)))
            end
        end
    end
    if srv.rwRecent and #srv.rwRecent > 0 then
        for i, e in ipairs(srv.rwRecent) do
            if i > 2 then break end
            if e.kind == "SRV_ATTR" then
                nudge(string.format(
                    "Server recently set %s[%s]=%s — this attribute is on the award path.",
                    e.where, e.attr, e.value))
            end
        end
    end

    -- 6) world-hint codes dropped INTO the map (signs, decals, ordered props)
    if cold.worldHints and #cold.worldHints > 0 then
        local top = WorldHintScanner.topCodes(cold.worldHints, 5)
        if #top > 0 then
            local codes = {}
            for _, r in ipairs(top) do table.insert(codes, string.format("%q", r.code)) end
            nudge(string.format(
                "Codes written on the map (signs/decals/names/ordered props) — try these on the passcode TextBox: %s",
                table.concat(codes, ", ")))
        end
        -- call out ordered-sequence + letter-scatter specifically (they're puzzles)
        for _, h in ipairs(cold.worldHints) do
            if h.kind == "ordered-sequence" and h.concat and #h.concat >= 2 then
                nudge(string.format(
                    "Ordered sibling sequence under %s spells %q — the code reads left-to-right by index.",
                    h.parentPath or "?", h.concat))
            elseif h.kind == "letter-scatter" and h.concat and #h.concat >= 3 then
                nudge(string.format(
                    "Scattered-letter puzzle under %s reads %q (spatially sorted).",
                    h.parentPath or "?", h.concat))
            end
        end
        -- any hint-prop within token scope is a place to GO look
        local tokens = BadgeRelevance.tokens(badgeName or "", badgeDesc or "")
        for _, h in ipairs(cold.worldHints) do
            if h.kind == "hint-prop" and h.where then
                local lc = h.where:lower()
                local relevant = false
                for tok, _ in pairs(tokens) do
                    if lc:find(tok, 1, true) then relevant = true; break end
                end
                if relevant then
                    table.insert(plan.preconditions, string.format(
                        "Inspect hint-prop (%s): %s", h.token or "?", h.where))
                end
            end
        end
    end

    return plan
end

function QIE.formatSolution(plan, badgeName, badgeDesc, badgeId)
    local lines = {
        "══════════════════════════════════════════════════════════════════════",
        "   HOW TO EARN:  " .. tostring(badgeName or ("badge " .. (badgeId or "?"))),
        "══════════════════════════════════════════════════════════════════════",
    }
    if badgeDesc and #badgeDesc > 0 then
        local d = tostring(badgeDesc):gsub("\n", " "):sub(1, 220)
        table.insert(lines, "   (" .. d .. ")")
    end
    table.insert(lines, "")
    table.insert(lines, "   verdict:    " .. tostring(plan.verdict))
    table.insert(lines, "   confidence: " .. tostring(plan.confidence))
    table.insert(lines, "")
    if #plan.preconditions > 0 then
        table.insert(lines, "   PRECONDITIONS (do these first):")
        for i, p in ipairs(plan.preconditions) do
            table.insert(lines, string.format("      %d. %s", i, p))
        end
        table.insert(lines, "")
    end
    if #plan.actions > 0 then
        table.insert(lines, "   STEPS:")
        for i, a in ipairs(plan.actions) do
            table.insert(lines, string.format("      %d. %s", i, a))
        end
        table.insert(lines, "")
    end
    if #plan.notes > 0 then
        table.insert(lines, "   NOTES:")
        for _, n in ipairs(plan.notes) do
            table.insert(lines, "      · " .. n)
        end
        table.insert(lines, "")
    end
    return table.concat(lines, "\n")
end

function QIE.writeSolution(badgeId, plan, badgeName, badgeDesc)
    local ts = os.time()
    local path = string.format("BadgeAnalyzer/solutions/Solution_%d_%d.txt", badgeId, ts)
    local body = QIE.formatSolution(plan, badgeName, badgeDesc, badgeId)
    local ok = pcall(writefile, path, body)
    return ok and path or nil, body
end

-- ─────────────────── Public QIE feeders ───────────────────
function QIE.feedStateAnchor(reason, detail)
    pcall(QIE.recordEvent, reason, detail)
end

function QIE.feedRemote(remote, method, argsStr)
    local detail = (remote or "?") .. ":" .. (method or "?")
    pcall(QIE.recordEvent, "REMOTE", detail)
    if type(argsStr) == "string" and #argsStr > 0 then
        -- pull quoted strings out of the args-preview and try to decode them
        for lit in argsStr:gmatch('"([^"]+)"') do
            local hits = ArgDecoder.decodeLive(lit)
            for _, h in ipairs(hits) do
                if #QIE.decodedArgs < 60 then
                    table.insert(QIE.decodedArgs, {
                        remote = remote, method = h.method,
                        result = h.result, source = lit:sub(1, 40),
                    })
                end
            end
        end
    end
end

function QIE.feedTouch(path)
    pcall(QIE.recordEvent, "ANOMALY_TOUCH", path)
end

function QIE.feedBadgePop(badgeId)
    pcall(QIE.recordEvent, "BADGE_POP", tostring(badgeId))
    QIE.lastBadgePop = { badgeId = badgeId, clock = os.clock(), epoch = os.time() }
end

-- gather signal catalog from PassiveWatcher for description-matching
function QIE.gatherSignals()
    local sig = { outfits = {}, tools = {}, seats = {}, regions = {}, invs = {}, touches = {}, uiTexts = {} }
    for _, e in ipairs(QIE.events) do
        if e.kind == "OUTFIT_ADD" then table.insert(sig.outfits, e.detail)
        elseif e.kind == "TOOL_EQUIP" then table.insert(sig.tools, e.detail)
        elseif e.kind == "SEATED_ON" or e.kind == "SEAT_LEAVE" then table.insert(sig.seats, e.detail)
        elseif e.kind == "REGION_DWELL" then table.insert(sig.regions, e.detail)
        elseif e.kind == "INV_ADD" then table.insert(sig.invs, e.detail)
        elseif e.kind == "ANOMALY_TOUCH" then table.insert(sig.touches, e.detail)
        elseif e.kind == "UI_TEXT" or e.kind == "CHAT_MSG" then table.insert(sig.uiTexts, e.detail)
        end
    end
    return sig
end

-- static-decode every script in cachedScripts (called from Deep Analyze)
function QIE.staticDecodeScripts(scripts, limit)
    limit = limit or 400
    local findings = {}
    local n = 0
    local t0 = os.clock()
    for _, s in ipairs(scripts or {}) do
        if n >= limit or (os.clock() - t0) > 6 then break end
        local src = safeSource(s)
        if src and #src > 20 then
            local hits = ArgDecoder.decodeSource(src)
            for _, h in ipairs(hits) do
                if #findings < limit then
                    h.where = s:GetFullName()
                    table.insert(findings, h)
                end
            end
            n = n + 1
        end
    end
    return findings
end

-- external entry points for the Deep Analyze report / black box
QIE.Hypotheses = Hypotheses
QIE.Gates = Gates
QIE.ArgDecoder = ArgDecoder
QIE.BlackBox = BlackBox
QIE.Walkthrough = Walkthrough
QIE.StaticTrace = StaticTrace
QIE.WorldScan = WorldScan
QIE.BadgeRelevance = BadgeRelevance
QIE.QuestGraph = QuestGraph
QIE.DormantContent = DormantContent
QIE.DeepGC = DeepGC
QIE.BadgeOracle = BadgeOracle
QIE.ReplicationWatchdog = ReplicationWatchdog
QIE.LogScraper = LogScraper
QIE.ServerProber = ServerProber
QIE.WorldHintScanner = WorldHintScanner

-- v20.11.3 UI MAKEOVER: glassmorphism palette (darker base, lighter stroke)
local C = {
    bg       = Color3.fromRGB(15, 15, 20),   -- darker, cleaner
    panel    = Color3.fromRGB(20, 20, 28),   -- slightly lighter
    panel2   = Color3.fromRGB(25, 25, 35),
    panel3   = Color3.fromRGB(35, 35, 48),
    stroke   = Color3.fromRGB(80, 80, 100),  -- lighter stroke for contrast
    text     = Color3.fromRGB(240, 240, 245),
    textDim  = Color3.fromRGB(140, 140, 155),
    accent   = Color3.fromRGB(140, 110, 255),
    good     = Color3.fromRGB(120, 220, 150),
    warn     = Color3.fromRGB(255, 180, 90),
    bad      = Color3.fromRGB(240, 100, 110),
    hidden   = Color3.fromRGB(255, 90, 150),
    foreign  = Color3.fromRGB(100, 180, 255),
}

local function corner(parent, r)
    local c = Instance.new("UICorner", parent)
    c.CornerRadius = UDim.new(0, r or 6)
    return c
end
local function strokeIt(parent, col, t)
    local s = Instance.new("UIStroke", parent)
    s.Color = col or C.stroke
    s.Thickness = t or 1
    s.ApplyStrokeMode = Enum.ApplyStrokeMode.Border
    return s
end
local function pad(parent, p)
    local u = Instance.new("UIPadding", parent)
    u.PaddingLeft   = UDim.new(0, p)
    u.PaddingRight  = UDim.new(0, p)
    u.PaddingTop    = UDim.new(0, p)
    u.PaddingBottom = UDim.new(0, p)
    return u
end

local function fetchBadges()
    local badges, cursor = {}, ""
    repeat
        local url = ("https://badges.roblox.com/v1/universes/%d/badges?limit=100&sortOrder=Asc&cursor=%s")
            :format(UniverseId, cursor)
        local ok, res = pcall(http_req, { Url = url, Method = "GET" })
        if not ok or not res or res.StatusCode ~= 200 then break end
        local data = HttpService:JSONDecode(res.Body)
        for _, b in ipairs(data.data or {}) do
            table.insert(badges, {
                id = b.id, name = b.name or "<unnamed>", description = b.description or "",
                enabled = b.enabled,
                awardedCount = (b.statistics and b.statistics.awardedCount) or 0,
                winRate = (b.statistics and b.statistics.winRatePercentage) or 0,
                created = b.created, updated = b.updated, iconId = b.displayIconImageId,
            })
        end
        cursor = data.nextPageCursor or ""
    until cursor == "" or cursor == nil
    return badges
end

local function fetchBadgeById(badgeId)
    -- try single endpoint first
    local url = ("https://badges.roblox.com/v1/badges/%d"):format(badgeId)
    local ok, res = pcall(http_req, { Url = url, Method = "GET" })
    if ok and res and res.StatusCode == 200 then
        local decoded
        local jok, j = pcall(function() return HttpService:JSONDecode(res.Body) end)
        if jok then decoded = j end
        if decoded and decoded.id then
            return {
                id = decoded.id, name = decoded.name or ("hidden " .. badgeId),
                description = decoded.description or "",
                enabled = decoded.enabled,
                awardedCount = (decoded.statistics and decoded.statistics.awardedCount) or 0,
                winRate = (decoded.statistics and decoded.statistics.winRatePercentage) or 0,
                created = decoded.created, updated = decoded.updated,
                iconId = decoded.displayIconImageId,
                awardingUniverseId   = decoded.awardingUniverse and decoded.awardingUniverse.id,
                awardingUniverseName = decoded.awardingUniverse and decoded.awardingUniverse.name,
            }
        end
    end
    -- NOTE: there is no batch-by-IDs endpoint. /v1/badges?badgeIds= returns 404,
    -- which is why every earlier "verified" discovery silently produced zero.
    return nil, (ok and res and res.StatusCode) or nil
end

local badgeInfoCache = {}   -- [id] = badge table | false (definitive 404)

local function fetchBadgeInfo(badgeId)
    badgeId = tonumber(badgeId)
    if not badgeId then return nil end
    local cached = badgeInfoCache[badgeId]
    if cached ~= nil then return cached or nil end
    local b, status = fetchBadgeById(badgeId)
    if b then
        badgeInfoCache[badgeId] = b
        return b
    end
    if status == 404 then badgeInfoCache[badgeId] = false end
    return nil
end

-- stub for when the api won't give us anything but user wants to analyze the id anyway
local function stubBadge(badgeId)
    return {
        id = badgeId,
        name = "unknown badge " .. badgeId,
        description = "<api refused — stub injected for analysis>",
        enabled = false,
        awardedCount = 0, winRate = 0,
        created = nil, updated = nil, iconId = nil,
        awardingUniverseId = nil, awardingUniverseName = nil,
        isStub = true,
    }
end

-- per-ID verification (no batch endpoint exists). Cached, rate-limited, and
-- bounded; aborts early if the API starts refusing everything.
local BADGE_FETCH_DELAY = 0.09
local function fetchBadgesBatch(ids, opts)
    opts = opts or {}
    local out, seen = {}, {}
    local maxN = opts.max or 300
    local missStreak, fetched = 0, 0
    for _, raw in ipairs(ids) do
        if fetched >= maxN then break end
        local id = tonumber(raw)
        if id and id >= 1e8 and not seen[id] then
            seen[id] = true
            local cached = badgeInfoCache[id]
            local b
            if cached == false then
                b = nil
            elseif cached ~= nil then
                b = cached
            else
                b = fetchBadgeInfo(id)
                fetched = fetched + 1
                missStreak = b and 0 or (missStreak + 1)
                task.wait(BADGE_FETCH_DELAY)
            end
            if b then out[#out + 1] = b end
            if missStreak >= 20 then break end
        end
    end
    return out
end

-- badge IDs are issued sequentially, so a hidden badge from this universe is
-- usually a few IDs away from a known one. returns unseen neighbor ids.
local function collectNeighborIds(badges, radius, cap, knownIds)
    local ids, seen = {}, {}
    radius = radius or 6
    local function add(id)
        if id > 0 and not seen[id] and not (knownIds and knownIds[id]) then
            seen[id] = true
            ids[#ids + 1] = id
        end
    end
    for _, b in ipairs(badges) do
        if #ids >= cap then break end
        if b.id and (not b.awardingUniverseId or b.awardingUniverseId == UniverseId) then
            for off = -radius, radius do
                if off ~= 0 then add(b.id + off) end
                if #ids >= cap then break end
            end
        end
    end
    return ids
end

local function fetchUserBadgesForUniverse(userId, universeId, maxPages)
    local out, cursor, page = {}, "", 0
    maxPages = maxPages or 20
    repeat
        page = page + 1
        local url = ("https://badges.roblox.com/v1/users/%d/badges?limit=100&sortOrder=Desc&cursor=%s")
            :format(userId, cursor)
        local ok, res = pcall(http_req, { Url = url, Method = "GET" })
        if not ok or not res or res.StatusCode ~= 200 then break end
        local data = HttpService:JSONDecode(res.Body)
        for _, b in ipairs(data.data or {}) do
            if not universeId or (b.awarder and b.awarder.type == "Universe" and b.awarder.id == universeId) then
                out[#out + 1] = {
                    id = b.id, name = b.name, description = b.description or "",
                    enabled = b.enabled, awardedCount = 0, winRate = 0,
                    created = b.created, updated = b.updated, iconId = b.displayIconImageId,
                    awardingUniverseId   = b.awarder and b.awarder.id,
                    awardingUniverseName = b.awarder and b.awarder.name,
                }
            end
        end
        cursor = data.nextPageCursor or ""
        task.wait(0.1)
    until cursor == "" or cursor == nil or page >= maxPages
    return out
end

local function probeNeighborhood(seedId, radius, onlyUniverse)
    radius = math.clamp(radius or 20, 1, 100)
    local ids = {}
    for offset = -radius, radius do
        if offset ~= 0 then ids[#ids + 1] = seedId + offset end
    end
    local found = fetchBadgesBatch(ids, { max = #ids })
    if onlyUniverse then
        local kept = {}
        for _, b in ipairs(found) do
            if b.awardingUniverseId == onlyUniverse then kept[#kept + 1] = b end
        end
        return kept
    end
    return found
end

local function classifyBadge(b, scanCtx)
    if not b.enabled then return "hidden", "disabled on site" end
    if b.awardedCount == 0 then
        if scanCtx and (scanCtx.candidateCount or 0) == 0
           and (scanCtx.remoteHits or 0) == 0 then
            return "zombie", "enabled but content stripped"
        end
        return "hidden", "zero awards"
    end
    if b.awardedCount < 25 then return "tester", ("%d awards"):format(b.awardedCount) end
    if b.winRate < 0.5 and b.awardedCount < 500 then
        return "rare", ("%.2f%% win rate"):format(b.winRate)
    end
    return "public", nil
end

local function fetchUniversePlaces()
    local places, cursor = {}, ""
    repeat
        local url = ("https://develop.roblox.com/v1/universes/%d/places?limit=100&cursor=%s")
            :format(UniverseId, cursor)
        local ok, res = pcall(http_req, { Url = url, Method = "GET" })
        if not ok or not res or res.StatusCode ~= 200 then
            local url2 = ("https://games.roblox.com/v1/games?universeIds=%d"):format(UniverseId)
            local ok2, res2 = pcall(http_req, { Url = url2, Method = "GET" })
            if ok2 and res2 and res2.StatusCode == 200 then
                local d = HttpService:JSONDecode(res2.Body)
                for _, g in ipairs(d.data or {}) do
                    table.insert(places, { id = g.rootPlaceId, name = (g.name or "root") .. " (root)" })
                end
            end
            break
        end
        local data = HttpService:JSONDecode(res.Body)
        for _, p in ipairs(data.data or {}) do
            table.insert(places, { id = p.id, name = p.name or ("place " .. p.id) })
        end
        cursor = data.nextPageCursor or ""
    until cursor == "" or cursor == nil
    return places
end

local SEARCH_ROOTS = {
    workspace,
    game:GetService("ReplicatedStorage"),
    game:GetService("ReplicatedFirst"),
    game:GetService("StarterPlayer"),
    game:GetService("StarterGui"),
    game:GetService("StarterPack"),
    game:GetService("Lighting"),
    game:GetService("SoundService"),
    game:GetService("Chat"),
}

local sourceCache = setmetatable({}, { __mode = "k" })

function safeSource(inst)
    local cached = sourceCache[inst]
    if cached ~= nil then return cached or nil end
    local src
    local ok, s = pcall(function() return inst.Source end)
    if ok and s and #s > 0 then
        sourceCache[inst] = s
        return s
    end
    local bc = ""
    pcall(function() bc = getscriptbytecode(inst) or "" end)
    if #bc > BYTECODE_SIZE_CAP then
        sourceCache[inst] = false
        return nil
    end
    local t0 = os.clock()
    local ok2, result = pcall(function() return decompile(inst) end)
    if ok2 and result and #result > 0 and (os.clock() - t0) < DECOMPILE_TIMEOUT then
        src = result
    end
    sourceCache[inst] = src or false
    return src
end

local function collectScripts(progress, cancelled)
    local scripts, seen = {}, {}
    local n = 0
    local t0 = os.clock()
    local cap = math.min(MAX_SCRIPTS, 1500)
    for _, root in ipairs(SEARCH_ROOTS) do
        if cancelled() then return scripts end
        if (os.clock() - t0) > 12 then return scripts end
        for _, d in ipairs(root:GetDescendants()) do
            n = n + 1
            if n % 300 == 0 then
                if cancelled() then return scripts end
                if (os.clock() - t0) > 12 then return scripts end
                if progress then progress(#scripts) end
                yield()
            end
            if d:IsA("LuaSourceContainer") and not seen[d] then
                seen[d] = true
                scripts[#scripts + 1] = d
                if #scripts >= cap then return scripts end
            end
        end
    end
    for _, m in ipairs(getloadedmodules()) do
        if not seen[m] then
            seen[m] = true
            scripts[#scripts + 1] = m
            if #scripts >= cap then break end
        end
    end
    return scripts
end

-- expanded discovery: scripts (literal + concatenated), instance values, attributes, module returns
local BADGE_KEYWORDS = {
    "Badge", "Award", "HasBadge", "BadgeId", "badge_id", "badgeId",
    "badges", "AwardBadge", "UserHasBadge", "BadgeService",
}

local function discoverFromScripts(scripts, progress, cancelled)
    local ids = {}
    local sources = {}  -- [id] = { "script:path", ... }
    local function record(id, where)
        id = tonumber(id)
        if not id or id < 1e8 then return end
        ids[id] = true
        sources[id] = sources[id] or {}
        local already = false
        for _, w in ipairs(sources[id]) do if w == where then already = true; break end end
        if not already then sources[id][#sources[id] + 1] = where end
    end

    -- v20.17.2: huge games (World Zero) cannot decompile every script. scan a
    -- relevance-first, time-boxed sample instead of hanging for minutes.
    local ordered, rest = {}, {}
    for _, s in ipairs(scripts) do
        local nm = s.Name:lower()
        if nm:find("badge", 1, true) or nm:find("quest", 1, true) or nm:find("secret", 1, true)
           or nm:find("reward", 1, true) or nm:find("mission", 1, true)
           or nm:find("event", 1, true) or nm:find("config", 1, true) then
            ordered[#ordered + 1] = s
        else
            rest[#rest + 1] = s
        end
    end
    local scanList = ordered
    for _, s in ipairs(rest) do scanList[#scanList + 1] = s end
    local MAX_DISCOVER_SCRIPTS = 600
    local t0 = os.clock()
    for i, s in ipairs(scanList) do
        if cancelled() then break end
        if i > MAX_DISCOVER_SCRIPTS or (os.clock() - t0) > 15 then break end
        if progress and i % PROGRESS_EVERY == 0 then progress(i, math.min(#scanList, MAX_DISCOVER_SCRIPTS)) end
        local src = safeSource(s)
        yield()
        if src then
            -- numeric IDs: scan every occurrence with its real position (the
            -- old code re-found the first occurrence of the same string and
            -- checked the wrong window, dropping valid IDs)
            local init = 1
            while true do
                local sPos, ePos, num = src:find("(%d%d%d%d%d%d%d%d%d+)", init)
                if not sPos then break end
                init = ePos + 1
                local n = tonumber(num)
                if n and n >= 1e8 and n < 1e16 then
                    local window = src:sub(math.max(1, sPos - 400), math.min(#src, ePos + 400))
                    for _, kw in ipairs(BADGE_KEYWORDS) do
                        if window:find(kw, 1, true) then
                            record(num, "script:" .. s:GetFullName())
                            break
                        end
                    end
                end
            end

            -- concatenated string ids: "123" .. "4567890123456"
            for a, b in src:gmatch('"(%d+)"%s*%.%.%s*"(%d+)"') do
                local joined = a .. b
                if tonumber(joined) and #joined >= 10 then
                    record(joined, "script-concat:" .. s:GetFullName())
                end
            end
            -- 3-part concat
            for a, b, c in src:gmatch('"(%d+)"%s*%.%.%s*"(%d+)"%s*%.%.%s*"(%d+)"') do
                local joined = a .. b .. c
                if tonumber(joined) and #joined >= 10 then
                    record(joined, "script-concat3:" .. s:GetFullName())
                end
            end
        end
    end
    return ids, sources
end

local function discoverFromInstances(progress, cancelled)
    local ids = {}
    local sources = {}
    local function record(id, where)
        id = tonumber(id)
        if not id or id < 1e8 then return end
        ids[id] = true
        sources[id] = sources[id] or {}
        sources[id][#sources[id] + 1] = where
    end

    local function nameMatches(name)
        local lower = name:lower()
        for _, kw in ipairs(BADGE_KEYWORDS) do
            if lower:find(kw:lower(), 1, true) then return true end
        end
        return false
    end

    local n = 0
    local t0 = os.clock()
    for _, root in ipairs(SEARCH_ROOTS) do
        if cancelled() then break end
        if (os.clock() - t0) > 10 then break end
        for _, d in ipairs(root:GetDescendants()) do
            n = n + 1
            if n % 500 == 0 then
                if cancelled() then return ids, sources end
                if (os.clock() - t0) > 10 then return ids, sources end
                if progress then progress(n) end
                yield()
            end
            -- NumberValue / StringValue / IntValue
            if (d:IsA("NumberValue") or d:IsA("IntValue")) and nameMatches(d.Name) then
                record(tostring(d.Value), "instance:" .. d:GetFullName())
            elseif d:IsA("StringValue") and nameMatches(d.Name) then
                for num in d.Value:gmatch("(%d%d%d%d%d%d%d%d%d+)") do
                    record(num, "stringvalue:" .. d:GetFullName())
                end
            end
            -- attributes
            local ok, attrs = pcall(function() return d:GetAttributes() end)
            if ok and attrs then
                for k, v in pairs(attrs) do
                    if nameMatches(k) then
                        if type(v) == "number" then
                            record(tostring(v), "attr:" .. d:GetFullName() .. "@" .. k)
                        elseif type(v) == "string" then
                            for num in v:gmatch("(%d%d%d%d%d%d%d%d%d%d+)") do
                                record(num, "attr-str:" .. d:GetFullName() .. "@" .. k)
                            end
                        end
                    end
                end
            end
        end
    end
    return ids, sources
end

local function discoverFromModules(modules, cancelled)
    -- try to require each loaded module in a sandboxed pcall, walk the returned table for badge-shaped numbers
    local ids = {}
    local sources = {}
    local function record(id, where)
        id = tonumber(id)
        if not id or id < 1e8 then return end
        ids[id] = true
        sources[id] = sources[id] or {}
        sources[id][#sources[id] + 1] = where
    end

    local function walk(tbl, where, depth)
        if type(tbl) ~= "table" or depth > 4 then return end
        for k, v in pairs(tbl) do
            if type(v) == "number" and v > 1e8 then
                local kname = tostring(k):lower()
                for _, kw in ipairs(BADGE_KEYWORDS) do
                    if kname:find(kw:lower(), 1, true) then
                        record(tostring(v), where .. "@" .. tostring(k))
                        break
                    end
                end
            elseif type(v) == "string" then
                local kname = tostring(k):lower()
                for _, kw in ipairs(BADGE_KEYWORDS) do
                    if kname:find(kw:lower(), 1, true) then
                        for num in v:gmatch("(%d%d%d%d%d%d%d%d%d%d+)") do
                            record(num, where .. "@" .. tostring(k))
                        end
                        break
                    end
                end
            elseif type(v) == "table" then
                walk(v, where .. "." .. tostring(k), depth + 1)
            end
        end
    end

    local _t0 = os.clock()
    local requiredCount = 0
    for _, m in ipairs(modules) do
        if cancelled() then break end
        if (os.clock() - _t0) > 10 or requiredCount >= 40 then break end
        if m:IsA("ModuleScript") then
            -- v20.17.2: requiring arbitrary modules can yield forever
            -- (top-level WaitForChild / while loops). only touch modules whose
            -- names look quest/badge/config-related, and time-box the require.
            local nm = m.Name:lower()
            local interesting = nm:find("badge", 1, true) or nm:find("quest", 1, true)
                or nm:find("secret", 1, true) or nm:find("config", 1, true)
                or nm:find("reward", 1, true) or nm:find("mission", 1, true)
                or nm:find("event", 1, true)
            if interesting then
                requiredCount = requiredCount + 1
                local done, ok, ret = false, false, nil
                task.spawn(function()
                    local o, r = pcall(require, m)
                    ok, ret = o, r
                    done = true
                end)
                local waited = 0
                while not done and waited < 1.5 do
                    task.wait(0.1)
                    waited = waited + 0.1
                end
                if done and ok and type(ret) == "table" then
                    walk(ret, "module:" .. m:GetFullName(), 0)
                end
            end
            yield()
        end
    end
    return ids, sources
end

local STOPWORDS = {
    ["the"] = true, ["a"] = true, ["an"] = true, ["and"] = true, ["or"] = true, ["of"] = true,
    ["to"] = true, ["in"] = true, ["on"] = true, ["at"] = true, ["for"] = true, ["with"] = true,
    ["by"] = true, ["from"] = true, ["is"] = true, ["be"] = true, ["as"] = true, ["that"] = true,
    ["this"] = true, ["you"] = true, ["your"] = true, ["it"] = true, ["its"] = true, ["get"] = true,
    ["find"] = true, ["badge"] = true, ["into"] = true, ["out"] = true, ["up"] = true, ["down"] = true,
}

local function tokenize(text)
    local tokens, seen = {}, {}
    for w in text:lower():gmatch("[%w]+") do
        if #w >= 4 and not STOPWORDS[w] and not seen[w] then
            seen[w] = true
            tokens[#tokens + 1] = w
        end
    end
    return tokens
end

local function extractCondition(src, pos)
    local before = src:sub(1, pos)
    local ifStart = before:match(".*()if%s")
    if not ifStart then return nil end
    local chunk = src:sub(ifStart, pos + 200)
    local cond = chunk:match("if%s+(.-)%s+then")
    if cond then cond = cond:gsub("%s+", " "):sub(1, 300) end
    local fnName = before:match(".*function%s+([%w_%.:]+)%s*%b()[^f]*$")
                or before:match(".*local%s+function%s+([%w_]+)%s*%b()[^f]*$")
    return cond, fnName
end

-- ========================================================================
-- v8 UPGRADE: BADGE-ID CONTEXTUAL TRACER
-- parses the 400 chars on either side of each badge-id hit, pulls out
-- required items (FindFirstChild/WaitForChild), CollectionService tags,
-- remote string-payloads. no hardcoded keywords.
-- ========================================================================
local function traceBadgeContext(badgeId, scripts, cancelled)
    local idStr = tostring(badgeId)
    local trace = { items = {}, tags = {}, remotes = {}, locations = {} }
    local seenItems, seenTags, seenRemotes, seenLocs = {}, {}, {}, {}

    for i, s in ipairs(scripts) do
        if cancelled and cancelled() then return trace end
        if i % 30 == 0 then yield() end
        local src = safeSource(s)
        if src then
            local searchFrom = 1
            while searchFrom < #src do
                local pos = src:find(idStr, searchFrom, true)
                if not pos then break end
                searchFrom = pos + #idStr

                local startIdx = math.max(1, pos - 400)
                local endIdx = math.min(#src, pos + 400)
                local context = src:sub(startIdx, endIdx)

                -- items / tools (FindFirstChild + WaitForChild)
                for item in context:gmatch("FindFirstChild%s*%(%s*[\"']([^\"']+)[\"']") do
                    if #item >= 2 and not seenItems[item] then
                        seenItems[item] = true; table.insert(trace.items, item)
                    end
                end
                for item in context:gmatch("WaitForChild%s*%(%s*[\"']([^\"']+)[\"']") do
                    if #item >= 2 and not seenItems[item] then
                        seenItems[item] = true; table.insert(trace.items, item)
                    end
                end

                -- CollectionService tags
                for tag in context:gmatch("HasTag%s*%([^,]+,%s*[\"']([^\"']+)[\"']") do
                    if not seenTags[tag] then
                        seenTags[tag] = true; table.insert(trace.tags, tag)
                    end
                end
                for tag in context:gmatch("GetTagged%s*%(%s*[\"']([^\"']+)[\"']") do
                    if not seenTags[tag] then
                        seenTags[tag] = true; table.insert(trace.tags, tag)
                    end
                end
                for tag in context:gmatch("AddTag%s*%([^,]+,%s*[\"']([^\"']+)[\"']") do
                    if not seenTags[tag] then
                        seenTags[tag] = true; table.insert(trace.tags, tag)
                    end
                end

                -- remote string-payloads inside FireServer / InvokeServer calls
                for call in context:gmatch("FireServer%s*%b()") do
                    for arg in call:gmatch("[\"']([^\"']+)[\"']") do
                        if #arg >= 2 and #arg <= 60 and not seenRemotes[arg] then
                            seenRemotes[arg] = true; table.insert(trace.remotes, arg)
                        end
                    end
                end
                for call in context:gmatch("InvokeServer%s*%b()") do
                    for arg in call:gmatch("[\"']([^\"']+)[\"']") do
                        if #arg >= 2 and #arg <= 60 and not seenRemotes[arg] then
                            seenRemotes[arg] = true; table.insert(trace.remotes, arg)
                        end
                    end
                end

                -- location-ish string literals (CFrame.new coords, MoveTo, Vector3.new)
                for x, y, z in context:gmatch("Vector3%.new%s*%(%s*(%-?%d+%.?%d*)%s*,%s*(%-?%d+%.?%d*)%s*,%s*(%-?%d+%.?%d*)%s*%)") do
                    local key = x .. "," .. y .. "," .. z
                    if not seenLocs[key] then
                        seenLocs[key] = true
                        table.insert(trace.locations, {x = tonumber(x), y = tonumber(y), z = tonumber(z)})
                    end
                end
            end
        end
    end
    return trace
end

local function scanScripts(badgeId, scripts, progress, cancelled)
    local idStr = tostring(badgeId)
    local hits = {}
    local t0 = os.clock()
    for i, s in ipairs(scripts) do
        if cancelled() then return hits end
        if (os.clock() - t0) > 20 then break end
        if progress and i % PROGRESS_EVERY == 0 then progress(i, #scripts) end
        local src = safeSource(s)
        yield()
        if src then
            local pos = src:find(idStr, 1, true)
            while pos do
                local lineStart = src:sub(1, pos):gsub("[^\n]", ""):len() + 1
                local snippetStart = math.max(1, pos - 180)
                local snippetEnd   = math.min(#src, pos + 180)
                local cond, fnName = extractCondition(src, pos)
                hits[#hits + 1] = {
                    path = s:GetFullName(), class = s.ClassName, line = lineStart,
                    snippet = src:sub(snippetStart, snippetEnd),
                    condition = cond, inFunction = fnName,
                }
                pos = src:find(idStr, pos + #idStr, true)
                if #hits >= MAX_HITS then return hits end
            end
        end
    end
    return hits
end

local function scanSemantic(tokens, scripts, progress, cancelled)
    local trigger_patterns = { "AwardBadge", "UserHasBadge", "BadgeService", "FireServer", "InvokeServer" }
    local hits = {}
    local t0 = os.clock()
    for i, s in ipairs(scripts) do
        if cancelled() then return hits end
        if (os.clock() - t0) > 12 then break end
        if progress and i % PROGRESS_EVERY == 0 then progress(i, #scripts) end
        local src = safeSource(s)
        yield()
        if src then
            local lower = src:lower()
            local matchedTokens = {}
            for _, t in ipairs(tokens) do
                if lower:find(t, 1, true) then matchedTokens[#matchedTokens + 1] = t end
            end
            if #matchedTokens >= 2 then
                for _, pat in ipairs(trigger_patterns) do
                    local pos = src:find(pat, 1, true)
                    while pos do
                        local window = src:sub(math.max(1, pos - 400), math.min(#src, pos + 400)):lower()
                        local nearTokens = {}
                        for _, t in ipairs(matchedTokens) do
                            if window:find(t, 1, true) then nearTokens[#nearTokens + 1] = t end
                        end
                        if #nearTokens > 0 then
                            local lineStart = src:sub(1, pos):gsub("[^\n]", ""):len() + 1
                            local hit = {
                                path = s:GetFullName(), trigger = pat, line = lineStart,
                                nearTokens = nearTokens,
                                snippet = src:sub(math.max(1, pos - 150), math.min(#src, pos + 200)):gsub("%s+", " "),
                            }
                            -- v20.11.5 HOLE FILL: capture remote + string payload
                            -- (e.g. Remotes.Lab:FireServer("Enter Lab"))
                            if pat == "FireServer" or pat == "InvokeServer" then
                                local pre = src:sub(math.max(1, pos - 80), math.min(#src, pos + 160))
                                local rname, payload = pre:match(
                                    "([%w_%.]+)%s*[:%.]%s*" .. pat .. "%s*%(%s*[\"']([^\"']+)[\"']")
                                if payload then
                                    hit.payloadRemote = rname
                                    hit.payload = payload
                                end
                            end
                            hits[#hits + 1] = hit
                            if #hits >= 40 then return hits end
                        end
                        pos = src:find(pat, pos + #pat, true)
                    end
                end
            end
        end
    end
    return hits
end

local function scanBadgeGraph(scripts, progress, cancelled)
    local graph = {}
    local t0 = os.clock()
    local function record(id, where)
        id = tonumber(id)
        if not id or id < 1e8 then return end
        graph[id] = graph[id] or { count = 0, where = {} }
        graph[id].count = graph[id].count + 1
        graph[id].where[where] = true
    end
    for i, s in ipairs(scripts) do
        if cancelled() then return graph end
        if (os.clock() - t0) > 8 then break end
        if progress and i % PROGRESS_EVERY == 0 then progress(i, #scripts) end
        local src = safeSource(s)
        yield()
        if src then
            for match in src:gmatch("AwardBadge[A-Za-z]*%s*%([^%)]*(%d+)") do record(match, s:GetFullName()) end
            for match in src:gmatch("UserHasBadge[A-Za-z]*%s*%([^%)]*(%d+)") do record(match, s:GetFullName()) end
            for match in src:gmatch("BadgeId%s*=%s*(%d+)") do record(match, s:GetFullName()) end
        end
    end
    return graph
end

local function scanClosures(badgeId, progress, cancelled)
    local hits = {}
    progress(0, 1)
    yield()
    local gc = getgc(true)
    local cap = math.min(#gc, MAX_GC_OBJS, 60000)
    local t0 = os.clock()
    local i = 1
    while i <= cap do
        if cancelled() or (os.clock() - t0) > 6 then return hits end
        local chunkEnd = math.min(i + GC_CHUNK - 1, cap)
        for j = i, chunkEnd do
            local obj = gc[j]
            if type(obj) == "function" then
                local matched
                local ok, consts = pcall(getconstants, obj)
                if ok and consts then
                    for _, c in ipairs(consts) do
                        if c == badgeId or c == tostring(badgeId) then matched = "constant"; break end
                    end
                end
                if not matched then
                    local ok2, ups = pcall(getupvalues, obj)
                    if ok2 and ups then
                        for _, u in ipairs(ups) do
                            if u == badgeId or u == tostring(badgeId) then matched = "upvalue"; break end
                        end
                    end
                end
                if matched then
                    local info: any = {}
                    pcall(function() info = debug.getinfo(obj) or {} end)
                    hits[#hits + 1] = {
                        kind = matched, source = info.source or "<?>",
                        line = info.linedefined or -1, name = info.name or "<anon>",
                    }
                    if #hits >= 40 then return hits end
                end
            end
        end
        progress(chunkEnd, cap)
        yield()
        i = chunkEnd + 1
    end
    return hits
end

local function extractTriggers(badgeId, scripts, progress, cancelled)
    local idStr = tostring(badgeId)
    local triggers = {}
    local t0 = os.clock()
    for i, s in ipairs(scripts) do
        if cancelled() then return triggers end
        if (os.clock() - t0) > 8 then break end
        if progress and i % PROGRESS_EVERY == 0 then progress(i, #scripts) end
        local src = safeSource(s)
        yield()
        if src and src:find(idStr, 1, true) then
            for award in src:gmatch("AwardBadge%s*%b()") do
                if award:find(idStr, 1, true) then
                    triggers[#triggers + 1] = { kind = "AwardBadge", where = s:GetFullName(), code = award }
                end
            end
            for call in src:gmatch("[%w_%.:]+:FireServer%s*%b()") do
                if call:find(idStr, 1, true) then
                    triggers[#triggers + 1] = { kind = "FireServer", where = s:GetFullName(), code = call }
                end
            end
            for call in src:gmatch("[%w_%.:]+:InvokeServer%s*%b()") do
                if call:find(idStr, 1, true) then
                    triggers[#triggers + 1] = { kind = "InvokeServer", where = s:GetFullName(), code = call }
                end
            end
            if #triggers >= 30 then return triggers end
        end
    end
    return triggers
end

-- v20.9.9 FIX #1: character-body-part filter. Humanoid internals,
-- HumanoidDescription, BodyPartDescription, AvatarPartScaleType, accessories,
-- and anything under a rig's own folder are NEVER quest triggers. universal
-- across all Roblox games — every Humanoid rig has this garbage.
local _CHARACTER_NOISE_PATTERNS = {
    "humanoiddescription", "bodypartdescription", "avatarpartscaletype",
    "humanoidrootpartnocollision", ".humanoid.", ".animator",
    "accessoryweld", "bodycolors", "shirtgraphic",
}
local _CHARACTER_NOISE_TAILS = {
    -- rig body-part names (R15 + R6). matched against trailing path segment.
    ["head"]=true, ["torso"]=true, ["uppertorso"]=true, ["lowertorso"]=true,
    ["lefthand"]=true, ["righthand"]=true, ["leftfoot"]=true, ["rightfoot"]=true,
    ["leftarm"]=true, ["rightarm"]=true, ["leftleg"]=true, ["rightleg"]=true,
    ["leftupperarm"]=true, ["rightupperarm"]=true,
    ["leftlowerarm"]=true, ["rightlowerarm"]=true,
    ["leftupperleg"]=true, ["rightupperleg"]=true,
    ["leftlowerleg"]=true, ["rightlowerleg"]=true,
    ["leftwrist"]=true, ["rightwrist"]=true,
    ["leftshoulder"]=true, ["rightshoulder"]=true,
    ["lefthip"]=true, ["righthip"]=true, ["leftknee"]=true, ["rightknee"]=true,
    ["leftankle"]=true, ["rightankle"]=true, ["leftelbow"]=true, ["rightelbow"]=true,
    ["humanoidrootpart"]=true, ["rootjoint"]=true, ["waist"]=true, ["neck"]=true,
}
local function _isCharacterNoise(fullPath)
    local lp = fullPath:lower()
    -- any explicit noise pattern
    for _, pat in ipairs(_CHARACTER_NOISE_PATTERNS) do
        if lp:find(pat, 1, true) then return true end
    end
    -- descendant of a live Character folder (Players.<name>.Character or Workspace.<name>)
    -- check for Humanoid sibling by path shape: segments containing ".humanoid" or
    -- a known rig part as a mid-path segment
    for seg in lp:gmatch("[^%.]+") do
        if _CHARACTER_NOISE_TAILS[seg] then
            -- if this segment is NOT the terminal one, it's a rig-interior path
            -- (the terminal case like "Workspace.Door.Handle" is fine, since Handle
            -- is only noise when parent is a Humanoid rig — which we catch via the
            -- descendant check). keep it simple: if any mid-segment is a rig part, filter.
            return true
        end
    end
    return false
end

-- v20.11.0 FIX #22: ZONE CLUSTERING
-- groups scattered workspace hints into named zones by (a) name-pattern tagging
-- (basement/backyard/attic/garage/lobby/boss-room etc.) and (b) Y-altitude
-- bucketing. replaces a flat random-looking anchor list with a curated map of
-- distinct areas. universal: every multi-room Roblox game has named zones.
local _ZONE_NAME_PATTERNS = {
    { tag = "BASEMENT",   patterns = { "basement", "cellar", "underground", "crypt", "catacomb", "sewer" } },
    { tag = "BACKYARD",   patterns = { "backyard", "yard", "garden", "lawn", "patio" } },
    { tag = "GARAGE",     patterns = { "garage", "carport", "driveway" } },
    { tag = "ATTIC",      patterns = { "attic", "loft", "roof", "upstairs" } },
    { tag = "KITCHEN",    patterns = { "kitchen", "pantry" } },
    { tag = "BEDROOM",    patterns = { "bedroom", "bed", "sleep" } },
    { tag = "BATHROOM",   patterns = { "bathroom", "toilet", "shower" } },
    { tag = "LIVING_ROOM",patterns = { "livingroom", "living", "lounge", "dining" } },
    { tag = "LOBBY",      patterns = { "lobby", "foyer", "entrance_hall", "entryway" } },
    { tag = "BOSS_ROOM",  patterns = { "bossroom", "boss_room", "arena", "throneroom", "throne_room" } },
    { tag = "SECRET_ROOM",patterns = { "secret", "hidden", "distorted", "forbidden", "ruined" } },
    { tag = "OUTDOOR",    patterns = { "forest", "woods", "beach", "shore", "mountain", "cave" } },
    { tag = "EXIT",       patterns = { "exit", "escape", "finish", "endzone", "goal" } },
}
local function _zoneTagFor(path)
    local l = path:lower()
    for _, entry in ipairs(_ZONE_NAME_PATTERNS) do
        for _, p in ipairs(entry.patterns) do
            if l:find(p, 1, true) then return entry.tag end
        end
    end
    return nil
end
local function _altitudeTag(y)
    if y < -20 then return "SUBTERRANEAN"
    elseif y < 5 then return "GROUND_LEVEL"
    elseif y < 25 then return "UPPER_FLOOR"
    else return "ELEVATED"
    end
end

-- cluster a list of coord-bearing items into zones. input items need {path, pos}.
-- returns: list of { tag, altitudeTag, center, items, count }
local function _clusterZones(items)
    local tagged = {}
    for _, it in ipairs(items or {}) do
        if it.pos then
            local tag = _zoneTagFor(it.path or it.name or "") or _altitudeTag(it.pos.Y)
            tagged[tag] = tagged[tag] or { tag = tag, items = {}, sx = 0, sy = 0, sz = 0 }
            table.insert(tagged[tag].items, it)
            tagged[tag].sx = tagged[tag].sx + it.pos.X
            tagged[tag].sy = tagged[tag].sy + it.pos.Y
            tagged[tag].sz = tagged[tag].sz + it.pos.Z
        end
    end
    local out = {}
    for _, z in pairs(tagged) do
        local n = #z.items
        z.center = Vector3.new(z.sx / n, z.sy / n, z.sz / n)
        z.count = n
        z.altitudeTag = _altitudeTag(z.center.Y)
        z.sx, z.sy, z.sz = nil, nil, nil
        table.insert(out, z)
    end
    -- sort by name-tag priority (SECRET > BOSS > BASEMENT > others) then by count desc
    local tagPriority = { SECRET_ROOM = 100, BOSS_ROOM = 90, EXIT = 80, BASEMENT = 70,
                          ATTIC = 60, GARAGE = 55, BACKYARD = 50 }
    table.sort(out, function(a, b)
        local pa = tagPriority[a.tag] or 10
        local pb = tagPriority[b.tag] or 10
        if pa ~= pb then return pa > pb end
        return a.count > b.count
    end)
    return out
end

-- v20.11.0 FIX #21: INVENTORY / QUEST-STATE PROBE
-- enumerates LocalPlayer.Backpack, Character (equipped tool), player attributes,
-- and leaderstats to tell the operator what quest-state they're ALREADY IN.
-- universal: every game stores quest progress somewhere in LP-reachable surfaces.
local function probePlayerInventoryAndState()
    local out = {
        backpack = {},
        equipped = {},
        attributes = {},
        leaderstats = {},
        questFlags = {},
    }
    local lp = game:GetService("Players").LocalPlayer
    if not lp then return out end

    -- backpack tools
    local bp = lp:FindFirstChild("Backpack")
    if bp then
        for _, t in ipairs(bp:GetChildren()) do
            if t:IsA("Tool") or t:IsA("Model") or t:IsA("Folder") then
                table.insert(out.backpack, { name = t.Name, class = t.ClassName })
            end
        end
    end
    -- equipped tool on character
    if lp.Character then
        for _, t in ipairs(lp.Character:GetChildren()) do
            if t:IsA("Tool") then
                table.insert(out.equipped, { name = t.Name, class = t.ClassName })
            end
        end
    end
    -- player attributes — flag anything that looks like a quest flag
    for k, v in pairs(lp:GetAttributes() or {}) do
        table.insert(out.attributes, { key = k, value = tostring(v):sub(1, 60) })
        local lk = k:lower()
        if lk:find("has") or lk:find("obtained") or lk:find("found")
           or lk:find("complete") or lk:find("done") or lk:find("unlock")
           or lk:find("quest") or lk:find("step") or lk:find("progress") then
            table.insert(out.questFlags, { key = k, value = tostring(v):sub(1, 60) })
        end
    end
    -- leaderstats
    local ls = lp:FindFirstChild("leaderstats")
    if ls then
        for _, stat in ipairs(ls:GetChildren()) do
            if stat:IsA("ValueBase") then
                table.insert(out.leaderstats, { name = stat.Name, value = tostring(stat.Value):sub(1, 60) })
            end
        end
    end
    return out
end

-- v20.11.0 FIX #20: IN-PLACE PORTAL DETECTOR
-- different from cross-place teleport bypass (scanTeleportBypass). detects
-- intra-place CFrame-teleport mechanisms: wells, holes, portals, time machines,
-- warps, mirrors — anything that MOVES the player INSIDE the current place
-- rather than between places. universal across any Roblox game with hidden
-- entrances (World//Zero well, Piggy time machine, Pet Sim portals, every
-- obby's "fall in" shortcut, every open-world game's hidden-area entry).
local _PORTAL_NAME_PATTERNS = {
    -- dimensional
    "portal", "warp", "rift", "gate", "gateway", "teleporter", "transporter",
    -- time-based
    "timemachine", "time_machine", "timeportal", "timegate",
    -- water/hole (fall-in style, includes World//Zero well)
    "well", "hole", "pit", "drain", "abyss", "void", "crevice",
    "pool", "pond", "fountain", "lake", "sinkhole", "manhole",
    -- thematic (narnia-style)
    "mirror", "painting", "wardrobe", "closet",
    -- entries + vertical drops (v20.11.2 — added for Rocket Arena chimney,
    -- Base Wars pebbles, SFOTH ring, generic ladder-descent patterns)
    "entrance", "entry", "enter", "jumpin", "dropdown", "chimney",
    "ladder", "ringoffire", "ring_of_fire", "grate", "shaft", "tunnel",
    "stairwell", "elevator",
}
local function _isPortalName(nm)
    if not nm or nm == "" then return nil end
    -- split on non-alphanumerics AND CamelCase boundaries, then match whole
    -- words. this stops "Center" matching "enter" (the 28-false-portal bug).
    local segments = {}
    local spaced = nm:gsub("([a-z0-9])([A-Z])", "%1 %2"):gsub("[^%w]+", " ")
    for seg in spaced:gmatch("%w+") do
        segments[#segments + 1] = seg:lower()
    end
    local set = {}
    for _, seg in ipairs(segments) do set[seg] = true end
    local full = nm:lower():gsub("[^%w]", "")
    -- compound / multi-word patterns: match against the joined lowercase name
    local _COMPOUND = {
        timemachine = true, time_machine = true, timeportal = true,
        timegate = true, ringoffire = true, ring_of_fire = true,
        sinkhole = true, manhole = true, stairwell = true,
    }
    for _, p in ipairs(_PORTAL_NAME_PATTERNS) do
        if _COMPOUND[p] then
            if full:find((p:gsub("_", "")), 1, true) then return p end
        end
    end
    -- single-word patterns: exact segment match only
    for _, p in ipairs(_PORTAL_NAME_PATTERNS) do
        if not _COMPOUND[p] and set[p] then return p end
    end
    return nil
end

-- scans a script source for a CFrame-mutation pattern that teleports the
-- player inside the same place. covers all five idioms Roblox devs use.
local function _hasCFrameTeleportIdiom(src)
    if not src or #src == 0 then return false end
    -- direct CFrame assignment on HumanoidRootPart or Character PrimaryPart
    if src:find("HumanoidRootPart%.CFrame%s*=") then return true, "hrp.CFrame assign" end
    if src:find("PrimaryPart%.CFrame%s*=") then return true, "primary.CFrame assign" end
    -- SetPrimaryPartCFrame (deprecated but still common)
    if src:find(":SetPrimaryPartCFrame") then return true, "SetPrimaryPartCFrame" end
    -- :PivotTo on character or part
    if src:find(":PivotTo") then return true, "PivotTo" end
    -- :MoveTo on character (not Humanoid:MoveTo which is navigation)
    if src:find("Character:MoveTo") then return true, "Character:MoveTo" end
    -- teleportation-feel attribute assignments
    if src:find("CFrame%.new%(") and src:find("Touched") then
        return true, "CFrame.new in Touched"
    end
    return false
end

-- v20.11.2 FIX #29: INVISIBLE-ITEM DETECTOR
-- scans for BaseParts with Transparency ≥ 0.95 AND CanTouch=true AND a
-- descriptive name (not "Part" / "MeshPart" / etc). these are quest items
-- devs hide via Transparency rather than Enabled=false. BABFT's 25 puzzle
-- pieces are the textbook case — invisible without the magnifying glass lens.
-- universal across: BABFT, every hidden-collectible quest, scavenger hunts
-- with "look through X to see the items" mechanics.
local _GENERIC_PART_NAMES = {
    ["part"]=true, ["meshpart"]=true, ["unionoperation"]=true,
    ["wedgepart"]=true, ["cornerwedgepart"]=true, ["truss"]=true,
    ["basepart"]=true, ["model"]=true,
    -- v20.11.6: prop/furniture scaffolding that floods invisible-items
    ["main"]=true, ["seat"]=true, ["hinge"]=true, ["hingeanchor"]=true,
    ["emitter"]=true, ["chair"]=true, ["board"]=true,
    ["adpart"]=true, ["effects"]=true, ["swing holder"]=true,
    ["blinds"]=true, ["handlebase"]=true, ["chaching"]=true,
    ["interactive"]=true, ["touch"]=true, ["base"]=true, ["engine"]=true,
}
-- v20.11.5 HOLE FILL: vehicle / fuel-pump props are normal gameplay, not quest
-- anchors. AR2 flooded portals/invisible-items with car seats, mirrors, pumps.
local function _isVehicleNoise(path)
    local p = (path or ""):lower()
    return p:find(".vehicles.", 1, true) ~= nil
        or p:find("workspace.vehicles", 1, true) ~= nil
        or p:find("fuelpump", 1, true) ~= nil
        or p:find("interact point", 1, true) ~= nil
end
-- v20.11.7: social-space furniture and environment decor are not portals.
local function _isFurniturePath(path)
    local p = (path or ""):lower()
    return p:find(".prop_", 1, true) ~= nil
        or p:find(".fur_", 1, true) ~= nil
        or p:find("socialspace", 1, true) ~= nil
        or p:find(".env_", 1, true) ~= nil
        or p:find("dressingtable", 1, true) ~= nil
        -- v20.11.16: salon/beauty furniture — dresser mirrors, makeup/hair/nail
        -- seats, mannequins. these matched "mirror" as portals in IT GIRL.
        or p:find("makeupseats", 1, true) ~= nil
        or p:find("hairseats", 1, true) ~= nil
        or p:find("nailseats", 1, true) ~= nil
        or p:find("dresser", 1, true) ~= nil
        or p:find("mannequin", 1, true) ~= nil
        -- v20.11.19: terrain/vehicle props that matched portal keywords
        or p:find(".oceandirtmodel.", 1, true) ~= nil
        or p:find("lakedirtfloor", 1, true) ~= nil
        or p:find("tunnelbarrier", 1, true) ~= nil
        or p:find(".model.semi.", 1, true) ~= nil
end
local function scanInvisibleItems(cancelled)
    local invisibles = {}
    local MAX_SCAN = 20000
    local n = 0
    local t0 = os.clock()
    -- v20.11.5 HOLE FILL: engine scaffolding that floods this list
    local _ENGINE_NOISE = {
        boltpart = true, bolt = true, ["$classiccylinder"] = true,
        classiccylindercollider = true, collider = true,
        humanoidrootpart = true, effectloader = true, spawnlocation = true,
        -- v20.18.4: BABFT paint/collision helper used by every lily pad,
        -- cattail and gem mesh; it is never the quest item itself.
        ppart = true,
    }
    for _, d in ipairs(workspaceDescendants()) do
        n = n + 1
        if n > MAX_SCAN or #invisibles >= 50 then break end
        if n % 500 == 0 then
            if cancelled and cancelled() then return invisibles end
            if (os.clock() - t0) > 8 then return invisibles end
            yield()
        end
        if d:IsA("BasePart") and d.Transparency >= 0.95 and d.CanTouch then
            local nm = d.Name:lower()
            -- v20.11.5: skip $Attribute reflections, engine colliders, camera bolts
            local isDollar = d.Name:sub(1, 1) == "$"
            local engineNoise = _ENGINE_NOISE[nm]
                or nm:find("collider", 1, true)
                or nm:find("boltpart", 1, true)
            -- absurd coordinates = engine scaffolding parked far away
            local absurd = math.abs(d.Position.Y) > 10000
                or d.Position.Magnitude > 50000
            -- filter: skip generic names + character internals (character
            -- filter from FIX #1 handles the latter but double-guard here)
            local fullLower = d:GetFullName():lower()
            local isDebris = fullLower:find(".debris.", 1, true) ~= nil
                or fullLower:find("dropvisual", 1, true) ~= nil
            -- v20.11.16: map/hub props (teleport nodes, robots, mannequins,
            -- podiums) are not quest items.
            local isMapNoise = fullLower:find(".teleportlocations.", 1, true) ~= nil
                or fullLower:find(".robots.", 1, true) ~= nil
                or fullLower:find(".mannequins.", 1, true) ~= nil
                or fullLower:find(".accessorymannequins.", 1, true) ~= nil
                or fullLower:find(".podiums.", 1, true) ~= nil
                -- v20.11.17: live players' hitboxes/hands, style-shop effects,
                -- safezones and ring spectate-bounds are not quest items.
                or fullLower:find(".live.", 1, true) ~= nil
                or fullLower:find(".welds.", 1, true) ~= nil
                or fullLower:find(".styleshop.", 1, true) ~= nil
                or fullLower:find(".safezones.", 1, true) ~= nil
                or fullLower:find("spectatebounds", 1, true) ~= nil
                -- v20.17.1: decorative invisible volumes that flooded the list
                -- (fish, cinema screens, prize displays, stage FX, chest hardware)
                or fullLower:find(".fish.", 1, true) ~= nil
                or fullLower:find("koifish", 1, true) ~= nil
                or fullLower:find(".screen.", 1, true) ~= nil
                or fullLower:find("displayprizes", 1, true) ~= nil
                or fullLower:find(".effects.", 1, true) ~= nil
                or fullLower:find(".decor", 1, true) ~= nil
                or fullLower:find("cherryblossomstage.stage", 1, true) ~= nil
                or fullLower:find(".goldenchest.base.", 1, true) ~= nil
                or fullLower:find(".goldenchest.cap.", 1, true) ~= nil
                or nm == "water"
            if not isDollar and not engineNoise and not absurd and not isDebris
               and not isMapNoise
               and not _isVehicleNoise(d:GetFullName())
               and not _GENERIC_PART_NAMES[nm] and #nm > 2 then
                local path = fullLower
                -- skip character/rig internals (secondary check)
                if not (path:find("humanoid", 1, true)
                     or path:find("humanoidrootpart", 1, true)
                     or path:find("accessory", 1, true)
                     or path:find(".camera.", 1, true)) then
                    table.insert(invisibles, {
                        path = d:GetFullName(),
                        name = d.Name,
                        class = d.ClassName,
                        pos = d.Position,
                        transparency = d.Transparency,
                        canCollide = d.CanCollide,
                        hasProx = d:FindFirstChildOfClass("ProximityPrompt") ~= nil,
                    })
                end
            end
        end
    end
    return invisibles
end

-- v20.11.1 FIX #28: BLANK-PROMPT DETECTOR
-- scans ProximityPrompts and ClickDetectors for the "quest-item hidden signal":
-- active prompt with BOTH ActionText and ObjectText empty. in a normal game
-- devs write "Interact" / "Take" / "Open" / etc. on every player-facing prompt.
-- a blank prompt that's still Enabled=true means the dev INTENTIONALLY hid the
-- hint text — which happens almost exclusively on quest-gated objects
-- (Berry Avenue 3-item scavenger, Adopt Me secret pets, any ARG-style quest).
-- rare (3-5% of all prompts in a typical game), distinctive, high signal.
local function scanBlankPrompts(cancelled)
    local blanks = {}
    local MAX_SCAN = 20000
    local n = 0
    -- v20.11.6 HOLE FILL: generic prop interactions (drawers, cupboards, taps,
    -- blinds, faucets) are not quest signals — they're furniture.
    local _PROP_CLICK_NAMES = {
        interactive = true, door = true, drawer = true, cupboard = true,
        handle = true, blinds = true, blindtemplate = true, faucet = true,
        tap = true, knob = true, hinge = true, seat = true, chair = true,
        ["swing holder"] = true, adpart = true, effects = true,
        chaching = true, base = true,
    }
    for _, d in ipairs(workspaceDescendants()) do
        n = n + 1
        if n > MAX_SCAN or #blanks >= 40 then break end
        if n % 500 == 0 then
            if cancelled and cancelled() then return blanks end
            yield()
        end
        if d:IsA("ProximityPrompt") then
            local actionTxt = d.ActionText or ""
            local objectTxt = d.ObjectText or ""
            if actionTxt == "" and objectTxt == "" and d.Enabled then
                -- grab parent coord if it's a BasePart (or search upward)
                local pos, parentPath
                local parent = d.Parent
                while parent and parent ~= workspace do
                    if parent:IsA("BasePart") then
                        pos = parent.Position
                        break
                    end
                    parent = parent.Parent
                end
                parentPath = (d.Parent and d.Parent:GetFullName()) or "?"
                -- also surface parent object class so you can distinguish
                -- a blank prompt on a Model/BasePart from one on an accessory
                table.insert(blanks, {
                    path = d:GetFullName(),
                    parentPath = parentPath,
                    parentClass = (d.Parent and d.Parent.ClassName) or "?",
                    parentName = (d.Parent and d.Parent.Name) or "?",
                    pos = pos,
                    keyboardKey = tostring(d.KeyboardKeyCode or ""):gsub("^Enum.KeyCode%.", ""),
                    holdDuration = d.HoldDuration or 0,
                    maxActivationDistance = d.MaxActivationDistance or 10,
                })
            end
        elseif d:IsA("ClickDetector") then
            -- ClickDetectors don't have text but a quest-hidden one has
            -- MaxActivationDistance set unusually (not 32 default)
            -- and sits on a Part without a nameplate SurfaceGui
            local isHidden = false
            if d.MaxActivationDistance and d.MaxActivationDistance < 32
               and d.MaxActivationDistance > 0 then
                -- check if parent has NO visible SurfaceGui / BillboardGui (unlabeled)
                local parent = d.Parent
                if parent then
                    local pname = parent.Name:lower()
                    local ppname = parent.Parent and parent.Parent.Name:lower() or ""
                    -- v20.11.11: skip dropped-weapon models (Stock/Barrel/SP_* etc.)
                    local parentFull = (parent:GetFullName() or ""):lower()
                    local isDroppedWeapon = parentFull:find(".droppedweapons.", 1, true) ~= nil
                        or parentFull:find("dropvisual", 1, true) ~= nil
                    -- v20.11.16: skip mannequin dress-up clickies
                    local isMannequin = parentFull:find(".mannequins.", 1, true) ~= nil
                        or parentFull:find(".accessorymannequins.", 1, true) ~= nil
                    -- v20.11.6: skip furniture/prop interactions
                    if not isDroppedWeapon and not isMannequin
                       and not _PROP_CLICK_NAMES[pname] and not _PROP_CLICK_NAMES[ppname] then
                        local hasLabel = false
                        for _, c in ipairs(parent:GetChildren()) do
                            if c:IsA("SurfaceGui") or c:IsA("BillboardGui") then
                                hasLabel = true; break
                            end
                        end
                        if not hasLabel then isHidden = true end
                    end
                end
            end
            if isHidden then
                local pos
                if d.Parent and d.Parent:IsA("BasePart") then pos = d.Parent.Position end
                table.insert(blanks, {
                    path = d:GetFullName(),
                    parentPath = (d.Parent and d.Parent:GetFullName()) or "?",
                    parentClass = (d.Parent and d.Parent.ClassName) or "?",
                    parentName = (d.Parent and d.Parent.Name) or "?",
                    pos = pos,
                    keyboardKey = "ClickDetector",
                    maxActivationDistance = d.MaxActivationDistance,
                    isClickDetector = true,
                })
            end
        end
    end
    return blanks
end

local function scanInPlacePortals(scripts, cancelled)
    local portals = {}
    local seen = {}
    local MAX_SCAN = 20000
    local n = 0

    -- PASS A: name-based scan over Workspace parts
    for _, d in ipairs(workspaceDescendants()) do
        n = n + 1
        if n > MAX_SCAN or #portals >= 30 then break end
        if n % 500 == 0 then
            if cancelled and cancelled() then return portals end
            yield()
        end
        if d:IsA("BasePart") and not seen[d] then
            local matched = _isPortalName(d.Name)
            if matched and not _isVehicleNoise(d:GetFullName())
               and not _isFurniturePath(d:GetFullName()) then
                -- check for interaction surface
                local hasProx = d:FindFirstChildOfClass("ProximityPrompt") ~= nil
                local hasClick = d:FindFirstChildOfClass("ClickDetector") ~= nil
                local touchable = d.CanTouch
                if hasProx or hasClick or touchable then
                    seen[d] = true
                    local promptText = ""
                    local pp = d:FindFirstChildOfClass("ProximityPrompt")
                    if pp then promptText = (pp.ActionText or "") .. " / " .. (pp.ObjectText or "") end
                    table.insert(portals, {
                        path = d:GetFullName(),
                        name = d.Name,
                        pos = d.Position,
                        source = "name-match",
                        detection = "name: '" .. matched .. "'",
                        interaction = hasProx and "ProximityPrompt" or hasClick and "ClickDetector" or "Touched",
                        promptText = promptText,
                        shape = (d:IsA("Part") and d.Shape and tostring(d.Shape)) or nil,
                        transparency = d.Transparency,
                    })
                end
            end
        end
    end

    -- PASS B: mechanism-based scan over scripts — CFrame-teleport idioms
    -- that fire from a Touched handler. this catches the unnamed cases.
    local scriptHits = 0
    for _, scriptInfo in ipairs(scripts or {}) do
        scriptHits = scriptHits + 1
        if scriptHits > 400 or #portals >= 50 then break end
        if scriptHits % 50 == 0 then
            if cancelled and cancelled() then return portals end
            yield()
        end
        local src = scriptInfo.source or ""
        if #src > 0 and #src < 300000 then
            -- quick prefilter: must mention Touched AND a CFrame mutation
            if src:find("Touched") and
               (src:find("HumanoidRootPart%.CFrame") or src:find(":SetPrimaryPartCFrame")
                or src:find(":PivotTo") or src:find("Character:MoveTo")) then
                local ok, idiom = _hasCFrameTeleportIdiom(src)
                if ok then
                    table.insert(portals, {
                        path = scriptInfo.path or "?",
                        name = (scriptInfo.path or "?"):match("([^%.]+)$") or "?",
                        pos = nil,
                        source = "mechanism-match",
                        detection = "touched-teleport: " .. (idiom or "cfram-mutation"),
                        interaction = "script-driven",
                    })
                end
            end
        end
    end

    return portals
end

-- resolve a world position for ANY instance, not just BaseParts.
-- Models/Folders (secret walls, passages, stairs) were previously dropped from
-- the treasure map because they had no .Position. This fixes that hole.
local function _instancePos(d)
    if not d then return nil end
    if d:IsA("BasePart") then return d.Position end
    if d:IsA("Model") then
        local ok, cf = pcall(function() return d:GetBoundingBox() end)
        if ok and cf then return cf.Position end
        local ok2, piv = pcall(function() return d:GetPivot() end)
        if ok2 and piv then return piv.Position end
    end
    if d:IsA("Model") or d:IsA("Folder") then
        local child = d:FindFirstChildWhichIsA("BasePart", true)
        if child then return child.Position end
    end
    return nil
end

local function scanWorkspaceHints(tokens, cancelled)
    if #tokens == 0 then return {} end
    local raw = {}
    local n = 0
    for _, d in ipairs(workspaceDescendants()) do
        n = n + 1
        if n % 500 == 0 then
            if cancelled() then break end
            yield()
        end
        if n > MAX_WS_DESC then break end
        local fullPath = d:GetFullName()
        -- v20.11.6: skip other players' character models (Workspace.<username>.*)
        local isPlayerChar = false
        do
            local second = fullPath:match("^Workspace%.([^%.]+)%.")
            if second then
                local plr = Players:FindFirstChild(second)
                if plr and plr:IsA("Player") then isPlayerChar = true end
            end
        end
        -- v20.9.9 FIX #1: skip character/accessory noise
        if _isCharacterNoise(fullPath) or isPlayerChar then
            -- continue
        elseif d.Name:sub(1, 1) == "$" then
            -- v20.11.5 HOLE FILL: skip $Attribute* engine reflections (noise)
        elseif d.Name:match("^[Mm]_ENV_") or d.Name:match("^ENV_") then
            -- v20.11.7: skip environment decor meshes (M_ENV_*, ENV_*)
        elseif fullPath:lower():find(".destructiblespawn.", 1, true)
            or fullPath:lower():find(".model.semi.", 1, true)
            or fullPath:lower():find("jailbreaktree", 1, true) then
            -- v20.11.19: skip destructible props / vehicle wheel parts
        else
            local nm = d.Name:lower()
            for _, t in ipairs(tokens) do
                -- v20.15.6: plural fallback. badge "secrets" must match a
                -- "secret cave" object, otherwise the best lead scores 0.
                local matched = nm:find(t, 1, true)
                if not matched and #t > 4 and t:sub(-1) == "s" then
                    matched = nm:find(t:sub(1, -2), 1, true)
                end
                if matched then
                    local touchable = false
                    if d:IsA("BasePart") then
                        touchable = CollectionService:HasTag(d, "Trigger")
                                 or CollectionService:HasTag(d, "Zone")
                                 or d.CanTouch
                    end
                    raw[#raw + 1] = {
                        path = fullPath, class = d.ClassName, match = t,
                        pos = _instancePos(d),
                        touchable = touchable,
                        _parentPath = (d.Parent and d.Parent:GetFullName()) or "",
                        _name = d.Name,
                    }
                    break
                end
            end
            if #raw >= 400 then break end  -- oversample; projectile-pool collapse will trim
        end
    end

    -- v20.9.9 FIX #7: PROJECTILE-POOL / MASS-IDENTICAL-CHILDREN COLLAPSE.
    -- when a single parent holds >10 children with the same name all at the
    -- same altitude (±2 studs), it's a bullet pool / particle pool / spawner,
    -- NOT quest geometry. collapse to one summary entry. universal across any
    -- bullet-hell boss (IsekaiGunter, Deepwoken, any Touhou-style) or any
    -- mass-spawner (coin shower, mob wave, debris field).
    local poolGroups = {}  -- key: parentPath .. "::" .. childName → list of hits
    for _, h in ipairs(raw) do
        if h.pos then
            local key = h._parentPath .. "::" .. h._name
            poolGroups[key] = poolGroups[key] or {}
            table.insert(poolGroups[key], h)
        end
    end
    local collapsedKeys = {}  -- key → summary hit
    for key, group in pairs(poolGroups) do
        if #group > 10 then
            -- altitude variance check
            local ys = {}
            for _, g in ipairs(group) do table.insert(ys, g.pos.Y) end
            table.sort(ys)
            local yMin, yMax = ys[1], ys[#ys]
            if (yMax - yMin) <= 4 then
                -- same altitude → projectile pool. collapse.
                local parent = group[1]._parentPath
                local nm = group[1]._name
                -- centroid for the summary pos
                local cx, cy, cz = 0, 0, 0
                for _, g in ipairs(group) do
                    cx, cy, cz = cx + g.pos.X, cy + g.pos.Y, cz + g.pos.Z
                end
                collapsedKeys[key] = {
                    path = parent .. "." .. nm,
                    class = group[1].class,
                    match = group[1].match,
                    pos = Vector3.new(cx/#group, cy/#group, cz/#group),
                    touchable = false,
                    _poolCount = #group,
                    _poolSummary = true,
                }
            end
        end
    end

    -- rebuild hints: skip members of collapsed pools, insert one summary each
    local hints = {}
    local emittedCollapse = {}
    for _, h in ipairs(raw) do
        local key = (h._parentPath or "") .. "::" .. (h._name or "")
        if collapsedKeys[key] then
            if not emittedCollapse[key] then
                emittedCollapse[key] = true
                hints[#hints + 1] = collapsedKeys[key]
            end
            -- else skip; already summarized
        else
            hints[#hints + 1] = h
        end
        if #hints >= 60 then break end
    end
    return hints
end

local function scanTags(tokens)
    local hits = {}
    local allTags = {}
    pcall(function()
        local n = 0
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            for _, t in ipairs(CollectionService:GetTags(d)) do
                allTags[t] = true
            end
            if n > 5000 then break end
        end
    end)
    for tag in pairs(allTags) do
        local lt = tag:lower()
        for _, t in ipairs(tokens) do
            if lt:find(t, 1, true) then
                hits[#hits + 1] = { tag = tag, token = t, count = #CollectionService:GetTagged(tag) }
                break
            end
        end
    end
    return hits
end

-- v20.11.5 HOLE FILL: SEARCH-BOX TRIGGER SCANNER
-- finds "type a secret phrase in the search/input box" quest triggers.
-- runs even when the badge is disabled or has zero client references, because
-- these quests encode the phrase as a hardcoded string comparison, not a badge id.
local function scanSearchTriggers(cancelled, scripts)
    local out = {}
    local seenLit = {}
    local scanned = 0
    -- common UI/type strings that are NOT search triggers
    local _UI_NOISE = {
        spectate=true, gamepad=true, explosive=true, detonator=true,
        ["placed explosive"]=true, firearm=true, color3=true, enumitem=true,
        string=true, player=true, global=true, ["when aiming"]=true,
        interact=true, ["interact alt"]=true, ["next menu page"]=true,
        ["chat channel next"]=true, camera=true, default=true, none=true,
        enter=true, exit=true, back=true, close=true, open=true,
    }
    for _, s in ipairs(scripts or {}) do
        scanned = scanned + 1
        if scanned > 400 or #out >= 24 then break end
        if scanned % 25 == 0 then
            if cancelled and cancelled() then break end
            yield()
        end
        local src = safeSource(s)
        local sname = s:GetFullName()
        local snl = sname:lower()
        local isUiLib = snl:find(".ui.", 1, true) ~= nil
            or snl:find("windower", 1, true) ~= nil
            or snl:find(".styles.", 1, true) ~= nil
            or snl:find("rbxts_include", 1, true) ~= nil
            or snl:find(".node_modules.", 1, true) ~= nil
        -- must actually touch a TextBox, and not be a UI-library script
        if not isUiLib and src and src:find("TextBox") then
            local function addLit(lit)
                if not lit then return end
                lit = lit:gsub("\\(.)", "%1")
                local lower = lit:lower()
                if #lit < 4 or #lit > 80 or seenLit[lit] or _UI_NOISE[lower] then return end
                -- v20.11.11: skip asset ids and Roblox type names
                if lower:match("^rbxassetid://") then return end
                if lower == "udim2" or lower == "udim" or lower == "vector2"
                   or lower == "vector3" or lower == "vector4" or lower == "color3"
                   or lower == "color4" or lower == "cframe" or lower == "rect"
                   or lower == "numberrange" or lower == "numbersequence"
                   or lower == "colorsequence" or lower == "brickcolor"
                   or lower == "enum" or lower == "enumitem" or lower == "number"
                   or lower == "boolean" or lower == "table" or lower == "function"
                   or lower == "userdata" or lower == "thread" or lower == "nil" then
                    return
                end
                -- require a multi-word phrase OR a code-like token (digit/#)
                local phrase = lit:find(" ", 1, true) ~= nil
                local codeLike = lit:match("[%d#]") ~= nil
                if phrase or codeLike then
                    seenLit[lit] = true
                    table.insert(out, { literal = lit, script = sname })
                end
            end
            -- == "literal" / ~= "literal"
            for lit in src:gmatch('[=~]=%s*["\']([^"\']+)["\']') do addLit(lit) end
            -- :find("literal", 1, true)
            for lit in src:gmatch(':find%s*%(%s*["\']([^"\']+)["\']') do addLit(lit) end
            -- :lower() == "literal"
            for lit in src:gmatch(':lower%s*%(%)%s*==%s*["\']([^"\']+)["\']') do addLit(lit) end
        end
    end
    return out
end

-- v20.11.8 HOLE FILL: PLACE DESTINATION EXTRACTOR
-- finds sub-place teleport destinations in client scripts, including bare
-- place IDs, PlaceId comparisons, and GWB-style named sub-places. Runs
-- automatically during analysis (no UI button).
local function scanPlaceDestinations(cancelled, scripts)
    local out = {}
    local seen = {}
    local scanned = 0
    local function add(id, method, sname)
        local sid = tostring(id)
        if sid:match("^%d+$") and #sid >= 5 then
            local key = method .. "|" .. sid
            if not seen[key] then
                seen[key] = true
                table.insert(out, { id = sid, method = method, script = sname })
            end
        end
    end
    for _, s in ipairs(scripts or {}) do
        scanned = scanned + 1
        if scanned > 600 or #out >= 40 then break end
        if scanned % 25 == 0 then
            if cancelled and cancelled() then break end
            yield()
        end
        local src = safeSource(s)
        if src and (src:find("Teleport") or src:find("PlaceId") or src:find("GWB")) then
            local sname = s:GetFullName()
            for id in src:gmatch("Teleport%s*%(%s*(%d%d%d%d%d+)") do add(id, "Teleport", sname) end
            for id in src:gmatch("TeleportAsync%s*%(%s*(%d%d%d%d%d+)") do add(id, "TeleportAsync", sname) end
            for id in src:gmatch("TeleportToPlaceInstance%s*%(%s*(%d%d%d%d%d+)") do add(id, "TeleportToPlaceInstance", sname) end
            for id in src:gmatch("ReserveServer%s*%(%s*(%d%d%d%d%d+)") do add(id, "ReserveServer", sname) end
            for id in src:gmatch("PlaceId%s*==%s*(%d%d%d%d%d+)") do add(id, "PlaceId==", sname) end
            for id in src:gmatch("PlaceId%s*~=%s*(%d%d%d%d%d+)") do add(id, "PlaceId~=", sname) end
            -- GWB-style named sub-place: record the marker and nearby long IDs
            for pos in src:gmatch("()GWB") do
                local key = "GWB|" .. sname
                if not seen[key] then
                    seen[key] = true
                    table.insert(out, { id = "GWB", method = "named", script = sname })
                end
                local window = src:sub(math.max(1, pos - 120), math.min(#src, pos + 120))
                for id in window:gmatch("(%d%d%d%d%d%d%d%d%d%d+)") do add(id, "GWB-near", sname) end
            end
        end
    end
    return out
end
local FRAMEWORK_REMOTE_PATTERNS = {
    "gamebeast", "analytic", "perf", "telemetry", "loggingservice",
    "techhealth", "modelprovider", "starter", "bootservice", "crashreport",
    "ping", "heartbeat", "keepalive", "diagnostic", "metric", "errorreport",
    "sentry", "datadog", "newrelic", "mixpanel", "segment",
}
local function _isFrameworkRemote(path)
    local p = path:lower()
    for _, pat in ipairs(FRAMEWORK_REMOTE_PATTERNS) do
        if p:find(pat, 1, true) then return true end
    end
    return false
end

-- v19.1: UNIVERSAL QUEST REMOTE PATTERNS — accumulated from 20+ game investigation.
-- these substrings in a remote NAME (lowercased) mean +strong token-equivalent bonus
-- because they're known across many games to trigger quest-progression actions.
local KNOWN_QUEST_PATTERNS = {
    -- reward claim
    "claim", "claimreward", "awardbadge", "awardbadgeby",
    "collectucg", "collectugc", "collectreward",
    -- quest flow
    "questevent", "startquest", "completequest", "finishquest",
    "submitkeypad", "submitcode", "puzzlesolved", "finishaction",
    "markcomplete", "markquestcomplete", "markteleporterquestcomplete",
    -- teleport bypass (also caught by scanTeleportBypass but worth ranking in remotes too)
    "eventteleport", "teleporttoextra", "teleport2place", "teleporthere",
    "requestjoin", "requestjointrialsserver", "joinserver",
    -- state-change / flag set (API-style)
    "setbooleanflag", "setquestflag", "setprogressflag",
    -- UGC / event-specific
    "chefquest", "cutsceneended", "cutscenedone", "introseen",
    -- generic high-signal
    "questremote", "questservice",
}
local function _knownQuestPatternMatch(name)
    local lower = name:lower()
    for _, pat in ipairs(KNOWN_QUEST_PATTERNS) do
        if lower:find(pat, 1, true) then return pat end
    end
    return nil
end

local function scanRemotes(tokens)
    local hits = {}
    local rs = game:GetService("ReplicatedStorage")
    for _, d in ipairs(rs:GetDescendants()) do
        if d:IsA("RemoteEvent") or d:IsA("RemoteFunction") or d:IsA("BindableEvent") then
            local n = d.Name:lower()
            local fullPath = d:GetFullName()
            -- v18.8: skip known-framework remotes
            if _isFrameworkRemote(fullPath) then
                -- continue via empty if
            else
                -- v20.9.7 FIX #51: word-boundary token matching for remotes.
                -- kills the "quest" → "Request" false positive that made every
                -- Hunt R20 badge pick MutePlayerRequest / SayMessageRequest / QaBadgeCommand.Request.
                local function _wbFindLocal(haystack, needle)
                    local pos = haystack:find(needle, 1, true)
                    while pos do
                        local before = pos > 1 and haystack:sub(pos-1, pos-1) or ""
                        local after = haystack:sub(pos + #needle, pos + #needle)
                        if (before == "" or not before:match("[a-z]"))
                           and (after == "" or not after:match("[a-z]")) then
                            return pos
                        end
                        pos = haystack:find(needle, pos + 1, true)
                    end
                    return nil
                end
                -- count how many badge tokens the remote name matches
                local matched = {}
                for _, t in ipairs(tokens) do
                    local useWordBoundary = #t <= 6
                    local hit = useWordBoundary and _wbFindLocal(n, t) or n:find(t, 1, true)
                    if hit then
                        matched[#matched + 1] = t
                    end
                end
                -- v19.1: check for known quest-remote patterns — treats as a strong token
                local knownPattern = _knownQuestPatternMatch(d.Name)
                if knownPattern then
                    matched[#matched + 1] = "⭐" .. knownPattern
                end
                -- v19.1: colon-in-name detection (Hell's Kitchen style)
                local hasColonInName = d.Name:find(":", 1, true) ~= nil
                if #matched > 0 then
                    hits[#hits + 1] = {
                        path = fullPath,
                        class = d.ClassName,
                        token = matched[1],
                        tokenCount = #matched,
                        tokens = matched,
                        knownPattern = knownPattern,
                        hasColonInName = hasColonInName,
                    }
                end
            end
        end
    end
    -- v20.17.1: many games keep quest remotes in Workspace, not ReplicatedStorage
    -- (BABFT: Workspace.QuestMakerEvent / Workspace.BlockRequestsRemote). scan
    -- direct children + folders only, so the map is never walked.
    local function _wbFind(haystack, needle)
        local pos = haystack:find(needle, 1, true)
        while pos do
            local before = pos > 1 and haystack:sub(pos-1, pos-1) or ""
            local after = haystack:sub(pos + #needle, pos + #needle)
            if (before == "" or not before:match("[a-z]"))
               and (after == "" or not after:match("[a-z]")) then
                return pos
            end
            pos = haystack:find(needle, pos + 1, true)
        end
        return nil
    end
    local function _considerWorkspaceRemote(d)
        if not (d:IsA("RemoteEvent") or d:IsA("RemoteFunction") or d:IsA("UnreliableRemoteEvent")) then return end
        local fullPath = d:GetFullName()
        if _isFrameworkRemote(fullPath) then return end
        local n = d.Name:lower()
        local matched = {}
        for _, t in ipairs(tokens) do
            local useWordBoundary = #t <= 6
            local hit = useWordBoundary and _wbFind(n, t) or n:find(t, 1, true)
            if hit then matched[#matched + 1] = t end
        end
        local knownPattern = _knownQuestPatternMatch(d.Name)
        if knownPattern then matched[#matched + 1] = "⭐" .. knownPattern end
        if #matched > 0 then
            hits[#hits + 1] = {
                path = fullPath, class = d.ClassName,
                token = matched[1], tokenCount = #matched, tokens = matched,
                knownPattern = knownPattern,
                hasColonInName = d.Name:find(":", 1, true) ~= nil,
            }
        end
    end
    for _, c in ipairs(workspace:GetChildren()) do
        if c:IsA("Folder") then
            for _, d in ipairs(c:GetDescendants()) do _considerWorkspaceRemote(d) end
        else
            _considerWorkspaceRemote(c)
        end
    end
    -- v18.8+v19.1: rank by token count, with known-pattern remotes bubbling higher
    table.sort(hits, function(a, b)
        local aBoost = a.knownPattern and 100 or 0
        local bBoost = b.knownPattern and 100 or 0
        return ((a.tokenCount or 1) + aBoost) > ((b.tokenCount or 1) + bBoost)
    end)
    return hits
end

local function inspectTeleportData()
    local ok, data = pcall(function() return TeleportService:GetLocalPlayerTeleportData() end)
    if not ok or not data then return nil end
    return data
end

local function scanLeaderstats(tokens)
    local hits = {}
    local ls = LocalPlayer:FindFirstChild("leaderstats")
    if not ls then return hits end
    for _, stat in ipairs(ls:GetChildren()) do
        local n = stat.Name:lower()
        for _, t in ipairs(tokens) do
            if n:find(t, 1, true) then
                hits[#hits + 1] = { name = stat.Name, value = tostring(stat.Value), token = t }
                break
            end
        end
    end
    return hits
end

local liveLog, watchedIds, hookInstalled = {}, {}, false

local function installHook()
    if hookInstalled or not hookmetamethod then return end
    -- v20.11.9: NetCorr already owns the __namecall hook and mirrors watched ids.
    -- installing a second hook here can REPLACE NetCorr's on executors that
    -- don't chain hookmetamethod — which made remote capture go silent.
    if NetCorr and NetCorr.hookInstalled then
        hookInstalled = true
        return
    end
    local function containsWatched(args)
        for _, a in ipairs(args) do
            local s = tostring(a)
            for id in pairs(watchedIds) do
                if s:find(tostring(id), 1, true) then return id end
            end
        end
        return nil
    end
    local oldNamecall
    oldNamecall = hookmetamethod(game, "__namecall", function(self, ...)
        local method = getnamecallmethod()
        -- v20.11.18: fast path — non-remote namecalls pass straight through
        if method ~= "FireServer" and method ~= "InvokeServer" then
            return oldNamecall(self, ...)
        end
        local args = { ... }
        local id = containsWatched(args)
        if id then
            liveLog[id] = liveLog[id] or {}
            table.insert(liveLog[id], {
                remote = self:GetFullName(), method = method,
                args = args, time = os.date("%H:%M:%S"),
            })
            if #liveLog[id] > 200 then table.remove(liveLog[id], 1) end
        end
        return oldNamecall(self, ...)
    end)
    hookInstalled = true
end

local function destroyExisting()
    for _, parent in ipairs({ CoreGui, LocalPlayer:FindFirstChild("PlayerGui") }) do
        if parent then
            local old = parent:FindFirstChild("BadgeAnalyzer")
            if old then old:Destroy() end
        end
    end
end

local function buildGui()
    destroyExisting()

    -- forward references (defined later in this scope)
    local detailText

    local gui = Instance.new("ScreenGui")
    gui.Name = "BadgeAnalyzer"
    gui.ResetOnSpawn = false
    gui.IgnoreGuiInset = true
    gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
    local ok = pcall(function() gui.Parent = CoreGui end)
    if not ok then gui.Parent = LocalPlayer:WaitForChild("PlayerGui") end

    local root = Instance.new("Frame", gui)
    root.Size = UDim2.new(0, 920, 0, 580)
    root.Position = UDim2.new(0.5, -460, 0.5, -290)
    root.BackgroundColor3 = C.bg
    root.BackgroundTransparency = 0.15  -- v20.11.3: glass transparency
    root.BorderSizePixel = 0
    root.Active = true
    corner(root, 10)
    strokeIt(root, C.stroke, 1)

    local bar = Instance.new("Frame", root)
    bar.Size = UDim2.new(1, 0, 0, 42)
    bar.BackgroundColor3 = C.panel2
    bar.BorderSizePixel = 0
    corner(bar, 10)
    local barMask = Instance.new("Frame", bar)
    barMask.Size = UDim2.new(1, 0, 0, 10)
    barMask.Position = UDim2.new(0, 0, 1, -10)
    barMask.BackgroundColor3 = C.panel2
    barMask.BorderSizePixel = 0

    local accentBar = Instance.new("Frame", bar)
    accentBar.Size = UDim2.new(0, 4, 0, 20)
    accentBar.Position = UDim2.new(0, 14, 0.5, -10)
    accentBar.BackgroundColor3 = C.accent
    accentBar.BorderSizePixel = 0
    corner(accentBar, 2)

    local title = Instance.new("TextLabel", bar)
    title.Size = UDim2.new(1, -200, 1, 0)
    title.Position = UDim2.new(0, 28, 0, 0)
    title.BackgroundTransparency = 1
    title.Text = "badge analyzer v7"
    title.TextColor3 = C.text
    title.TextXAlignment = Enum.TextXAlignment.Left
    title.Font = Enum.Font.GothamBold
    title.TextSize = 14

    local sub = Instance.new("TextLabel", bar)
    sub.Size = UDim2.new(1, -200, 1, 0)
    sub.Position = UDim2.new(0, 28, 0, 14)
    sub.BackgroundTransparency = 1
    sub.Text = ("universe %d  ·  place %d"):format(UniverseId, PlaceId)
    sub.TextColor3 = C.textDim
    sub.TextXAlignment = Enum.TextXAlignment.Left
    sub.Font = Enum.Font.Code
    sub.TextSize = 11

    local function barBtn(label, offset, color)
        local b = Instance.new("TextButton", bar)
        b.Size = UDim2.new(0, 28, 0, 28)
        b.Position = UDim2.new(1, offset, 0.5, -14)
        b.BackgroundColor3 = color
        b.Text = label
        b.TextColor3 = C.text
        b.Font = Enum.Font.GothamBold
        b.TextSize = 14
        b.BorderSizePixel = 0
        corner(b, 6)
        return b
    end
    local closeBtn = barBtn("×", -36, C.bad)
    local minBtn   = barBtn("–", -70, C.panel3)
    closeBtn.MouseButton1Click:Connect(function() gui:Destroy() end)

    do
        local dragging, startPos, startInput
        bar.InputBegan:Connect(function(i)
            if i.UserInputType == Enum.UserInputType.MouseButton1 or i.UserInputType == Enum.UserInputType.Touch then
                dragging = true
                startInput = i.Position
                startPos = root.Position
                i.Changed:Connect(function()
                    if i.UserInputState == Enum.UserInputState.End then dragging = false end
                end)
            end
        end)
        UserInputService.InputChanged:Connect(function(i)
            if dragging and (i.UserInputType == Enum.UserInputType.MouseMovement or i.UserInputType == Enum.UserInputType.Touch) then
                local delta = i.Position - startInput
                root.Position = UDim2.new(startPos.X.Scale, startPos.X.Offset + delta.X, startPos.Y.Scale, startPos.Y.Offset + delta.Y)
            end
        end)
    end

    local body = Instance.new("Frame", root)
    body.Size = UDim2.new(1, -20, 1, -52)
    body.Position = UDim2.new(0, 10, 0, 46)
    body.BackgroundTransparency = 1

    local left = Instance.new("Frame", body)
    left.Size = UDim2.new(0, 340, 1, 0)
    left.BackgroundColor3 = C.panel
    left.BorderSizePixel = 0
    corner(left, 8)
    strokeIt(left, C.stroke)

    local search = Instance.new("TextBox", left)
    search.Size = UDim2.new(1, -16, 0, 28)
    search.Position = UDim2.new(0, 8, 0, 8)
    search.BackgroundColor3 = C.panel2
    search.BorderSizePixel = 0
    search.PlaceholderText = "search badges..."
    search.PlaceholderColor3 = C.textDim
    search.Text = ""
    search.TextColor3 = C.text
    search.Font = Enum.Font.Gotham
    search.TextSize = 12
    search.TextXAlignment = Enum.TextXAlignment.Left
    search.ClearTextOnFocus = false
    corner(search, 6)
    pad(search, 8)

    local chips = Instance.new("Frame", left)
    chips.Size = UDim2.new(1, -16, 0, 24)
    chips.Position = UDim2.new(0, 8, 0, 42)
    chips.BackgroundTransparency = 1
    local chipLayout = Instance.new("UIListLayout", chips)
    chipLayout.FillDirection = Enum.FillDirection.Horizontal
    chipLayout.Padding = UDim.new(0, 6)

    local filters = { hidden = false, enabledOnly = false, rare = false, foreign = false }
    local refresh
    local function makeChip(key, label)
        local b = Instance.new("TextButton", chips)
        b.Size = UDim2.new(0, 70, 1, 0)
        b.BackgroundColor3 = C.panel2
        b.Text = label
        b.TextColor3 = C.textDim
        b.Font = Enum.Font.GothamMedium
        b.TextSize = 11
        b.BorderSizePixel = 0
        corner(b, 12)
        b.MouseButton1Click:Connect(function()
            filters[key] = not filters[key]
            b.BackgroundColor3 = filters[key] and C.accent or C.panel2
            b.TextColor3 = filters[key] and C.text or C.textDim
            if refresh then refresh() end
        end)
    end
    makeChip("hidden", "hidden")
    makeChip("enabledOnly", "enabled")
    makeChip("rare", "rare")
    makeChip("foreign", "foreign")

    local hiddenInput = Instance.new("TextBox", left)
    hiddenInput.Size = UDim2.new(1, -16, 0, 26)
    hiddenInput.Position = UDim2.new(0, 8, 0, 72)
    hiddenInput.BackgroundColor3 = C.panel2
    hiddenInput.BorderSizePixel = 0
    hiddenInput.PlaceholderText = "paste badge id or user id..."
    hiddenInput.PlaceholderColor3 = C.textDim
    hiddenInput.Text = ""
    hiddenInput.TextColor3 = C.text
    hiddenInput.Font = Enum.Font.Code
    hiddenInput.TextSize = 11
    hiddenInput.TextXAlignment = Enum.TextXAlignment.Left
    hiddenInput.ClearTextOnFocus = false
    corner(hiddenInput, 6)
    pad(hiddenInput, 8)

    local addRow = Instance.new("Frame", left)
    addRow.Size = UDim2.new(1, -16, 0, 22)
    addRow.Position = UDim2.new(0, 8, 0, 102)
    addRow.BackgroundTransparency = 1
    local addLayout = Instance.new("UIListLayout", addRow)
    addLayout.FillDirection = Enum.FillDirection.Horizontal
    addLayout.Padding = UDim.new(0, 4)

    local function miniBtn(parent, label, w, color)
        local b = Instance.new("TextButton", parent)
        b.Size = UDim2.new(0, w, 1, 0)
        b.BackgroundColor3 = color or C.panel2
        b.Text = label
        b.TextColor3 = C.text
        b.Font = Enum.Font.GothamMedium
        b.TextSize = 10
        b.BorderSizePixel = 0
        corner(b, 4)
        -- v20.11.3 CLICK RIPPLE: tactile feedback on press
        b.MouseButton1Down:Connect(function()
            TweenService:Create(b, TweenInfo.new(0.1), { BackgroundTransparency = 0.5 }):Play()
        end)
        b.MouseButton1Up:Connect(function()
            TweenService:Create(b, TweenInfo.new(0.15), { BackgroundTransparency = 0 }):Play()
        end)
        return b
    end
    local addBtn      = miniBtn(addRow, "+ add",     50, C.accent)
    local probeBtn    = miniBtn(addRow, "probe ±50", 70, C.panel3)
    local scrapeBtn   = miniBtn(addRow, "scrape me", 70, C.panel3)
    local scrapeOther = miniBtn(addRow, "scrape id", 70, C.panel3)

    local discoverRow = Instance.new("Frame", left)
    discoverRow.Size = UDim2.new(1, -16, 0, 22)
    discoverRow.Position = UDim2.new(0, 8, 0, 128)
    discoverRow.BackgroundTransparency = 1
    local dLayout = Instance.new("UIListLayout", discoverRow)
    dLayout.FillDirection = Enum.FillDirection.Horizontal
    dLayout.Padding = UDim.new(0, 4)

    local discoverBtn = miniBtn(discoverRow, "DEEP AUTO-DISCOVER", 180, C.hidden)
    local reloadBtn   = miniBtn(discoverRow, "reload public", 100, C.panel3)

    local listScroll = Instance.new("ScrollingFrame", left)
    listScroll.Size = UDim2.new(1, -8, 1, -166)
    listScroll.Position = UDim2.new(0, 4, 0, 160)
    listScroll.BackgroundTransparency = 1
    listScroll.BorderSizePixel = 0
    listScroll.ScrollBarThickness = 3
    listScroll.ScrollBarImageColor3 = C.accent
    listScroll.CanvasSize = UDim2.new(0, 0, 0, 0)
    listScroll.AutomaticCanvasSize = Enum.AutomaticSize.Y
    local listLayout = Instance.new("UIListLayout", listScroll)
    listLayout.Padding = UDim.new(0, 4)
    pad(listScroll, 4)

    local right = Instance.new("Frame", body)
    right.Size = UDim2.new(1, -350, 1, 0)
    right.Position = UDim2.new(0, 350, 0, 0)
    right.BackgroundColor3 = C.panel
    right.BorderSizePixel = 0
    corner(right, 8)
    strokeIt(right, C.stroke)

    local header = Instance.new("Frame", right)
    header.Size = UDim2.new(1, -20, 0, 90)
    header.Position = UDim2.new(0, 10, 0, 10)
    header.BackgroundColor3 = C.panel2
    header.BorderSizePixel = 0
    corner(header, 6)

    local hIcon = Instance.new("ImageLabel", header)
    hIcon.Size = UDim2.new(0, 70, 0, 70)
    hIcon.Position = UDim2.new(0, 10, 0, 10)
    hIcon.BackgroundColor3 = C.panel3
    hIcon.BorderSizePixel = 0
    hIcon.Image = ""
    corner(hIcon, 6)

    local hName = Instance.new("TextLabel", header)
    hName.Size = UDim2.new(1, -100, 0, 22)
    hName.Position = UDim2.new(0, 90, 0, 10)
    hName.BackgroundTransparency = 1
    hName.Text = "select a badge"
    hName.TextColor3 = C.text
    hName.TextXAlignment = Enum.TextXAlignment.Left
    hName.Font = Enum.Font.GothamBold
    hName.TextSize = 15

    local hMeta = Instance.new("TextLabel", header)
    hMeta.Size = UDim2.new(1, -100, 0, 16)
    hMeta.Position = UDim2.new(0, 90, 0, 32)
    hMeta.BackgroundTransparency = 1
    hMeta.Text = ""
    hMeta.TextColor3 = C.textDim
    hMeta.TextXAlignment = Enum.TextXAlignment.Left
    hMeta.Font = Enum.Font.Code
    hMeta.TextSize = 11

    local hTag = Instance.new("TextLabel", header)
    hTag.Size = UDim2.new(0, 120, 0, 20)
    hTag.Position = UDim2.new(0, 90, 0, 54)
    hTag.BackgroundColor3 = C.panel3
    hTag.BorderSizePixel = 0
    hTag.Text = ""
    hTag.TextColor3 = C.text
    hTag.Font = Enum.Font.GothamBold
    hTag.TextSize = 10
    corner(hTag, 4)

    local hDesc = Instance.new("TextLabel", header)
    hDesc.Size = UDim2.new(1, -220, 0, 20)
    hDesc.Position = UDim2.new(0, 220, 0, 54)
    hDesc.BackgroundTransparency = 1
    hDesc.Text = ""
    hDesc.TextColor3 = C.textDim
    hDesc.TextXAlignment = Enum.TextXAlignment.Left
    hDesc.Font = Enum.Font.Gotham
    hDesc.TextSize = 11
    hDesc.TextTruncate = Enum.TextTruncate.AtEnd

    -- action-row: 2 rows of wrapping buttons so they don't overflow panel
    local actions = Instance.new("Frame", right)
    actions.Size = UDim2.new(1, -20, 0, 104)
    actions.Position = UDim2.new(0, 10, 0, 108)
    actions.BackgroundTransparency = 1
    local aLayout = Instance.new("UIListLayout", actions)
    aLayout.FillDirection = Enum.FillDirection.Horizontal
    aLayout.Padding = UDim.new(0, 5)
    aLayout.Wraps = true
    aLayout.VerticalFlex = Enum.UIFlexAlignment.Fill

    local function makeAction(label, w, color)
        local b = Instance.new("TextButton", actions)
        b.Size = UDim2.new(0, w, 0, 30)
        b.BackgroundColor3 = color or C.panel3
        b.Text = label
        b.TextColor3 = C.text
        b.Font = Enum.Font.GothamMedium
        b.TextSize = 11
        b.BorderSizePixel = 0
        corner(b, 6)
        -- v20.11.3 CLICK RIPPLE: tactile feedback on press
        b.MouseButton1Down:Connect(function()
            TweenService:Create(b, TweenInfo.new(0.1), { BackgroundTransparency = 0.5 }):Play()
        end)
        b.MouseButton1Up:Connect(function()
            TweenService:Create(b, TweenInfo.new(0.15), { BackgroundTransparency = 0 }):Play()
        end)
        return b
    end
    -- VISIBLE ROW (always shown)
    local analyzeBtn = makeAction("deep analyze", 100, C.accent)
    local cancelBtn  = makeAction("cancel", 70, C.bad)
    local watchBtn   = makeAction("watch", 70, C.panel3)
    local liveBtn    = makeAction("live log", 80, C.panel3)
    local placesBtn  = makeAction("sub-places", 90, C.panel3)
    local graphBtn   = makeAction("badge graph", 90, C.panel3)
    local copyBtn    = makeAction("📋 COPY ALL LOG", 140, C.accent)
    local moreBtn    = makeAction("⋯ MORE", 70, C.panel3)

    -- OVERFLOW ROW (hidden behind MORE toggle) · kept minimal on purpose
    local espBtn     = makeAction("🎯 SUBTLE ESP", 130, C.good)        -- toggles on/off
    local fuzzBtn    = makeAction("📋 REMOTE SCHEMA", 130, C.hidden)    -- read-only remote browser
    local stateBtn   = makeAction("👁 WATCH STATE", 120, C.hidden)      -- state watcher toggle
    local netBtn     = makeAction("🌐 NET CORRELATOR", 140, C.hidden)   -- net log toggle
    local netDumpBtn = makeAction("📡 DUMP NET", 100, C.panel3)         -- dump without stopping
    local stateDumpBtn = makeAction("📊 DUMP STATE", 110, C.panel3)     -- dump without stopping
    local coordBtn   = makeAction("📍 ESP COORDS", 100, C.good)
    local touchBtn   = makeAction("🔍 TOUCH ANCHORS", 110, C.good)
    local reconBtn   = makeAction("🕵 START RECON", 130, C.good)       -- A-D hidden-start pipeline
    local searchBtn  = makeAction("🔎 SCRIPT SEARCH", 130, C.panel3)    -- find a literal across scripts

    -- v18.5: collapse the overflow row by default
    local OVERFLOW = {espBtn, fuzzBtn, stateBtn, netBtn, netDumpBtn,
        stateDumpBtn, coordBtn, touchBtn, reconBtn, searchBtn}
    local overflowOpen = false
    for _, b in ipairs(OVERFLOW) do b.Visible = false end
    moreBtn.MouseButton1Click:Connect(function()
        overflowOpen = not overflowOpen
        for _, b in ipairs(OVERFLOW) do b.Visible = overflowOpen end
        moreBtn.Text = overflowOpen and "⋯ LESS" or "⋯ MORE"
    end)
    cancelBtn.Visible = false

    -- state shared across new handlers
    local lastScanContext = nil   -- { badge, scriptHits, semanticHits, hints, remoteHits, weirdHints, entities }


    local statusBar = Instance.new("Frame", right)
    statusBar.Size = UDim2.new(1, -20, 0, 4)
    statusBar.Position = UDim2.new(0, 10, 0, 218)
    statusBar.BackgroundColor3 = C.panel3
    statusBar.BorderSizePixel = 0
    corner(statusBar, 2)
    local statusFill = Instance.new("Frame", statusBar)
    statusFill.Size = UDim2.new(0, 0, 1, 0)
    statusFill.BackgroundColor3 = C.accent
    statusFill.BorderSizePixel = 0
    corner(statusFill, 2)

    -- v20.11.3 TAB SYSTEM: Overview / Network / Exploit panels
    local tabBar = Instance.new("Frame", right)
    tabBar.Size = UDim2.new(1, -20, 0, 26)
    tabBar.Position = UDim2.new(0, 10, 0, 228)
    tabBar.BackgroundTransparency = 1
    local tabLayout = Instance.new("UIListLayout", tabBar)
    tabLayout.FillDirection = Enum.FillDirection.Horizontal
    tabLayout.Padding = UDim.new(0, 5)

    local function makeTab(name, isActive)
        local btn = Instance.new("TextButton", tabBar)
        btn.Size = UDim2.new(0, 90, 1, 0)
        btn.BackgroundColor3 = isActive and C.accent or C.panel3
        btn.Text = name
        btn.TextColor3 = isActive and C.text or C.textDim
        btn.Font = Enum.Font.GothamBold
        btn.TextSize = 11
        btn.BorderSizePixel = 0
        corner(btn, 4)
        return btn
    end
    local tabOverview = makeTab("Overview", true)
    local tabNetwork  = makeTab("Network", false)
    local tabExploit  = makeTab("Exploit", false)

    -- PANEL 1: Overview (where detailText lives — the main scan output)
    local detail = Instance.new("ScrollingFrame", right)
    detail.Size = UDim2.new(1, -20, 1, -270)
    detail.Position = UDim2.new(0, 10, 0, 260)
    detail.BackgroundColor3 = C.panel2
    detail.BackgroundTransparency = 0.5  -- v20.11.3 glass
    detail.BorderSizePixel = 0
    detail.ScrollBarThickness = 12
    detail.ScrollBarImageColor3 = C.accent
    detail.ScrollingEnabled = true
    detail.ScrollingDirection = Enum.ScrollingDirection.Y
    detail.VerticalScrollBarInset = Enum.ScrollBarInset.Always
    detail.CanvasSize = UDim2.new(0, 0, 0, 0)
    detail.AutomaticCanvasSize = Enum.AutomaticSize.None
    detail.ElasticBehavior = Enum.ElasticBehavior.WhenScrollable
    local detailPad = Instance.new("UIPadding", detail)
    detailPad.PaddingTop = UDim.new(0, 4)
    detailPad.PaddingBottom = UDim.new(0, 8)
    corner(detail, 6)

    -- v20.15.3: removed the TOP / PAGE UP / PAGE DOWN / BOTTOM overlay.
    -- it covered the first lines of the log and did nothing useful. the
    -- detail panel is a ScrollingFrame (ScrollingEnabled + scrollbar), so
    -- mouse wheel / scrollbar scrolls the log natively.
    detail.ScrollingEnabled = true
    detail.ScrollingDirection = Enum.ScrollingDirection.Y
    detail.ScrollBarThickness = 10
    detail.VerticalScrollBarInset = Enum.ScrollBarInset.ScrollBar
    detail.ScrollBarImageColor3 = C.accent

    -- PANEL 2: Network (Net Correlator, Logs) — starts off-screen
    local panelNetwork = Instance.new("ScrollingFrame", right)
    panelNetwork.Size = detail.Size
    panelNetwork.Position = UDim2.new(0, 10, 0, 2000)
    panelNetwork.BackgroundColor3 = C.panel2
    panelNetwork.BackgroundTransparency = 0.5
    panelNetwork.BorderSizePixel = 0
    panelNetwork.ScrollBarThickness = 8
    panelNetwork.ScrollBarImageColor3 = C.accent
    panelNetwork.ScrollingEnabled = true
    panelNetwork.CanvasSize = UDim2.new(0, 0, 0, 0)
    panelNetwork.AutomaticCanvasSize = Enum.AutomaticSize.Y
    corner(panelNetwork, 6)
    local netPad = Instance.new("UIPadding", panelNetwork)
    netPad.PaddingTop = UDim.new(0, 8); netPad.PaddingBottom = UDim.new(0, 8)
    netPad.PaddingLeft = UDim.new(0, 12); netPad.PaddingRight = UDim.new(0, 12)
    local netInfo = Instance.new("TextLabel", panelNetwork)
    netInfo.Size = UDim2.new(1, 0, 0, 0)
    netInfo.AutomaticSize = Enum.AutomaticSize.Y
    netInfo.BackgroundTransparency = 1
    netInfo.Text = "📡 NETWORK CORRELATOR TAB\n\nClick 🌐 NET CORRELATOR or 📡 DUMP NET LOG in the toolbar to populate this panel with namecall-hook capture data: FireServer args, InvokeServer args, timing correlations with badge-award calls."
    netInfo.TextColor3 = C.textDim
    netInfo.TextXAlignment = Enum.TextXAlignment.Left
    netInfo.TextYAlignment = Enum.TextYAlignment.Top
    netInfo.TextWrapped = true
    netInfo.Font = Enum.Font.Code
    netInfo.TextSize = 11

    -- PANEL 3: Exploit (Remote Lab, ESP, Fuzz) — starts off-screen
    local panelExploit = Instance.new("ScrollingFrame", right)
    panelExploit.Size = detail.Size
    panelExploit.Position = UDim2.new(0, 10, 0, 2000)
    panelExploit.BackgroundColor3 = C.panel2
    panelExploit.BackgroundTransparency = 0.5
    panelExploit.BorderSizePixel = 0
    panelExploit.ScrollBarThickness = 8
    panelExploit.ScrollBarImageColor3 = C.accent
    panelExploit.ScrollingEnabled = true
    panelExploit.CanvasSize = UDim2.new(0, 0, 0, 0)
    panelExploit.AutomaticCanvasSize = Enum.AutomaticSize.Y
    corner(panelExploit, 6)
    local expPad = Instance.new("UIPadding", panelExploit)
    expPad.PaddingTop = UDim.new(0, 8); expPad.PaddingBottom = UDim.new(0, 8)
    expPad.PaddingLeft = UDim.new(0, 12); expPad.PaddingRight = UDim.new(0, 12)
    local expInfo = Instance.new("TextLabel", panelExploit)
    expInfo.Size = UDim2.new(1, 0, 0, 0)
    expInfo.AutomaticSize = Enum.AutomaticSize.Y
    expInfo.BackgroundTransparency = 1
    expInfo.Text = "🎯 EXPLOIT TAB\n\nClick 🎯 SUBTLE ESP (quest items) or 📋 REMOTE SCHEMA (read-only) in the toolbar to surface:\n • quest-item ESP highlights in-world\n • remote schema browser: full paths, arg patterns, token matches, copy snippets\n • blank-prompt + invisible-item lists from the latest scan\n\nREMOTE SCHEMA is read-only — it never fires remotes. copy paths and args manually."
    expInfo.TextColor3 = C.textDim
    expInfo.TextXAlignment = Enum.TextXAlignment.Left
    expInfo.TextYAlignment = Enum.TextYAlignment.Top
    expInfo.TextWrapped = true
    expInfo.Font = Enum.Font.Code
    expInfo.TextSize = 11

    -- Tab switch logic with slide animation
    local activePanel = detail
    local panels = { [tabOverview] = detail, [tabNetwork] = panelNetwork, [tabExploit] = panelExploit }
    local tabBtns = { tabOverview, tabNetwork, tabExploit }
    local function switchTab(tabBtn)
        if activePanel == panels[tabBtn] then return end
        -- reset old tab styles
        for _, btn in ipairs(tabBtns) do
            TweenService:Create(btn, TweenInfo.new(0.15), {
                BackgroundColor3 = C.panel3, TextColor3 = C.textDim
            }):Play()
        end
        -- highlight new tab
        TweenService:Create(tabBtn, TweenInfo.new(0.15), {
            BackgroundColor3 = C.accent, TextColor3 = C.text
        }):Play()
        -- slide panels
        local oldPanel = activePanel
        local newPanel = panels[tabBtn]
        if newPanel.Position.Y.Offset == 2000 then
            newPanel.Position = UDim2.new(0, 10, 0, 280)  -- start slightly below
            newPanel.BackgroundTransparency = 1
        end
        TweenService:Create(oldPanel, TweenInfo.new(0.3, Enum.EasingStyle.Quint), {
            Position = UDim2.new(0, 10, 0, 2000),
            BackgroundTransparency = 1
        }):Play()
        TweenService:Create(newPanel, TweenInfo.new(0.3, Enum.EasingStyle.Quint), {
            Position = UDim2.new(0, 10, 0, 260),
            BackgroundTransparency = 0.5
        }):Play()
        activePanel = newPanel
    end
    tabOverview.MouseButton1Click:Connect(function() switchTab(tabOverview) end)
    tabNetwork.MouseButton1Click:Connect(function() switchTab(tabNetwork) end)
    tabExploit.MouseButton1Click:Connect(function() switchTab(tabExploit) end)

    local detailText = Instance.new("TextLabel", detail)
    detailText.Size = UDim2.new(1, -16, 0, 0)
    detailText.Position = UDim2.new(0, 8, 0, 8)
    detailText.AutomaticSize = Enum.AutomaticSize.Y
    detailText.BackgroundTransparency = 1
    detailText.Text = "v7:\n • DEEP AUTO-DISCOVER scans scripts + concatenations + instance values + attributes + module returns\n • keeps foreign-universe badges (blue marker) — a crossover badge may belong to the partner game\n • known id? paste it in input, hit '+ add' to inject directly"
    detailText.TextColor3 = C.text
    detailText.TextXAlignment = Enum.TextXAlignment.Left
    detailText.TextYAlignment = Enum.TextYAlignment.Top
    detailText.TextWrapped = true
    detailText.Font = Enum.Font.Code
    detailText.TextSize = 12

    -- v20.15.4 SCROLL FIX: manage CanvasSize ourselves (AutomaticCanvasSize
    -- was overriding it and sometimes left the log unscrollable), and add a
    -- wheel fallback so scrolling works even if the native handler is blocked.
    local function refreshCanvas()
        if not detail or not detailText then return end
        local tb = detailText.TextBounds
        local abs = detailText.AbsoluteSize
        local h = math.max(tb.Y, abs.Y) + 24
        if h < detail.AbsoluteSize.Y then h = detail.AbsoluteSize.Y end
        detail.CanvasSize = UDim2.new(0, 0, 0, h)
    end
    detailText:GetPropertyChangedSignal("TextBounds"):Connect(refreshCanvas)
    detailText:GetPropertyChangedSignal("AbsoluteSize"):Connect(refreshCanvas)
    detailText:GetPropertyChangedSignal("Text"):Connect(function()
        task.defer(refreshCanvas)
    end)
    task.defer(refreshCanvas)
    detail.InputBegan:Connect(function(input)
        if input.UserInputType == Enum.UserInputType.MouseWheel then
            local cp = detail.CanvasPosition
            local ny = math.max(0, cp.Y - input.Position.Z * 48)
            local maxY = math.max(0, detail.CanvasSize.Y.Offset - detail.AbsoluteSize.Y)
            if ny > maxY then ny = maxY end
            detail.CanvasPosition = Vector2.new(0, ny)
        end
    end)
    detailText:GetPropertyChangedSignal("Text"):Connect(function()
        task.defer(function()
            local tb = detailText.TextBounds
            detail.CanvasSize = UDim2.new(0, 0, 0, tb.Y + 24)
        end)
    end)

    local minimized = false
    minBtn.MouseButton1Click:Connect(function()
        minimized = not minimized
        body.Visible = not minimized
        TweenService:Create(root, TweenInfo.new(0.2), {
            Size = minimized and UDim2.new(0, 920, 0, 42) or UDim2.new(0, 920, 0, 580)
        }):Play()
    end)

    local allBadges = {}
    local selected
    local cachedScripts
    local analysisRunning = false
    local cancelFlag = false

    local function tagColor(cls, b)
        if b and b.awardingUniverseId and b.awardingUniverseId ~= UniverseId then
            return C.foreign, "FOREIGN"
        end
        if cls == "hidden" then return C.hidden, "HIDDEN" end
        if cls == "zombie" then return C.textDim, "ZOMBIE" end
        if cls == "tester" then return C.warn, "TESTER" end
        if cls == "rare"   then return C.accent, "RARE" end
        return C.good, "PUBLIC"
    end

    local function setProgress(frac, label)
        statusFill.Size = UDim2.new(math.clamp(frac, 0, 1), 0, 1, 0)
        if label then detailText.Text = label end
    end

    local function addBadgeToList(b)
        for _, existing in ipairs(allBadges) do
            if existing.id == b.id then return false end
        end
        b.injected = true
        table.insert(allBadges, 1, b)
        return true
    end

    local function makeRow(b)
        local row = Instance.new("TextButton", listScroll)
        row.Size = UDim2.new(1, -8, 0, 54)
        row.BackgroundColor3 = C.panel2
        row.AutoButtonColor = false
        row.Text = ""
        row.BorderSizePixel = 0
        corner(row, 6)

        if b.injected then
            local marker = Instance.new("Frame", row)
            marker.Size = UDim2.new(0, 3, 1, -14)
            marker.Position = UDim2.new(0, 2, 0, 7)
            marker.BackgroundColor3 = (b.awardingUniverseId and b.awardingUniverseId ~= UniverseId) and C.foreign or C.hidden
            marker.BorderSizePixel = 0
            corner(marker, 2)
        end

        local icon = Instance.new("ImageLabel", row)
        icon.Size = UDim2.new(0, 40, 0, 40)
        icon.Position = UDim2.new(0, 7, 0, 7)
        icon.BackgroundColor3 = C.panel3
        icon.BorderSizePixel = 0
        icon.Image = "rbxthumb://type=BadgeIcon&id=" .. tostring(b.id) .. "&w=150&h=150"
        corner(icon, 4)

        local name = Instance.new("TextLabel", row)
        name.Size = UDim2.new(1, -110, 0, 18)
        name.Position = UDim2.new(0, 54, 0, 7)
        name.BackgroundTransparency = 1
        name.Text = b.name
        name.TextColor3 = C.text
        name.TextXAlignment = Enum.TextXAlignment.Left
        name.Font = Enum.Font.GothamMedium
        name.TextSize = 12
        name.TextTruncate = Enum.TextTruncate.AtEnd

        local meta = Instance.new("TextLabel", row)
        meta.Size = UDim2.new(1, -110, 0, 14)
        meta.Position = UDim2.new(0, 54, 0, 26)
        meta.BackgroundTransparency = 1
        meta.Text = ("id %d · %d awards"):format(b.id, b.awardedCount)
        meta.TextColor3 = C.textDim
        meta.TextXAlignment = Enum.TextXAlignment.Left
        meta.Font = Enum.Font.Code
        meta.TextSize = 10

        local cls = select(1, classifyBadge(b))
        local col, label = tagColor(cls, b)
        local tag = Instance.new("TextLabel", row)
        tag.Size = UDim2.new(0, 54, 0, 14)
        tag.Position = UDim2.new(1, -62, 0, 8)
        tag.BackgroundColor3 = col
        tag.Text = label
        tag.TextColor3 = C.bg
        tag.Font = Enum.Font.GothamBold
        tag.TextSize = 9
        tag.BorderSizePixel = 0
        corner(tag, 3)

        -- v20.11.3 HOVER PHYSICS: color + size expansion on hover
        row.MouseEnter:Connect(function()
            TweenService:Create(row, TweenInfo.new(0.15, Enum.EasingStyle.Quad), {
                BackgroundColor3 = C.panel3,
                Size = UDim2.new(1, -4, 0, 56)  -- expand slightly
            }):Play()
        end)
        row.MouseLeave:Connect(function()
            if selected ~= b then
                TweenService:Create(row, TweenInfo.new(0.15, Enum.EasingStyle.Quad), {
                    BackgroundColor3 = C.panel2,
                    Size = UDim2.new(1, -8, 0, 54)  -- return to normal
                }):Play()
            end
        end)
        row.MouseButton1Click:Connect(function()
            selected = b
            for _, c in ipairs(listScroll:GetChildren()) do
                if c:IsA("TextButton") then c.BackgroundColor3 = C.panel2 end
            end
            row.BackgroundColor3 = C.panel3
            hIcon.Image = icon.Image
            hName.Text = b.name
            local uniNote = ""
            if b.awardingUniverseId and b.awardingUniverseId ~= UniverseId then
                uniNote = (" · foreign universe %d"):format(b.awardingUniverseId)
            end
            hMeta.Text = ("id %d · %d awards · %.2f%% · enabled=%s%s"):format(
                b.id, b.awardedCount, b.winRate, tostring(b.enabled), uniNote)
            local tcol, tlbl = tagColor(cls, b)
            hTag.BackgroundColor3 = tcol
            hTag.Text = tlbl
            hDesc.Text = b.description ~= "" and b.description or "<no description>"
            detailText.Text = ("badge %d selected. hit deep analyze."):format(b.id)
        end)
    end

    function refresh()
        for _, c in ipairs(listScroll:GetChildren()) do
            if c:IsA("TextButton") then c:Destroy() end
        end
        local q = search.Text:lower()
        for _, b in ipairs(allBadges) do
            local cls = select(1, classifyBadge(b))
            local isForeign = b.awardingUniverseId and b.awardingUniverseId ~= UniverseId
            local pass = true
            if filters.enabledOnly and not b.enabled then pass = false end
            if filters.hidden and cls ~= "hidden" and cls ~= "tester" and cls ~= "zombie" then pass = false end
            if filters.rare and cls ~= "rare" and cls ~= "tester" and cls ~= "hidden" and cls ~= "zombie" then pass = false end
            if filters.foreign and not isForeign then pass = false end
            if q ~= "" and not b.name:lower():find(q, 1, true) and not tostring(b.id):find(q, 1, true) then
                pass = false
            end
            if pass then makeRow(b) end
        end
    end
    search:GetPropertyChangedSignal("Text"):Connect(refresh)

    addBtn.MouseButton1Click:Connect(function()
        local id = tonumber(hiddenInput.Text)
        if not id then detailText.Text = "paste a numeric badge id first."; return end
        detailText.Text = ("fetching badge %d..."):format(id)
        task.spawn(function()
            local b = fetchBadgeById(id)
            local wasStub = false
            if not b then
                -- api refused — inject a stub so the user can still analyze the id
                b = stubBadge(id)
                wasStub = true
            end
            local added = addBadgeToList(b)
            refresh()
            local note = ""
            if wasStub then
                note = "\n\nAPI REFUSED metadata for this id. injected as stub.\nselect it and 'deep analyze' — the scanner will still look for the id in client scripts, closures, instance values, module returns and live remotes.\nif nothing turns up, the id either doesn't exist, is private to a sub-place, or is purely server-side."
            elseif b.awardingUniverseId and b.awardingUniverseId ~= UniverseId then
                note = ("\n\nFOREIGN: belongs to universe %d (%s), not this one (%d).\nkept anyway — crossover references are often legitimate."):format(
                    b.awardingUniverseId, tostring(b.awardingUniverseName), UniverseId)
            end
            detailText.Text = (added and "added: " or "already in list: ") ..
                ("%s (id %d, enabled=%s, %d awards)%s"):format(
                    tostring(b.name), b.id, tostring(b.enabled), b.awardedCount, note)
            hiddenInput.Text = ""
        end)
    end)

    probeBtn.MouseButton1Click:Connect(function()
        local id = tonumber(hiddenInput.Text)
        if not id then detailText.Text = "paste a seed badge id."; return end
        detailText.Text = ("probing %d ± 50..."):format(id)
        task.spawn(function()
            local found = probeNeighborhood(id, 50)
            local n = 0
            for _, b in ipairs(found) do if addBadgeToList(b) then n = n + 1 end end
            refresh()
            detailText.Text = ("probe done. %d siblings found, %d new."):format(#found, n)
        end)
    end)

    scrapeBtn.MouseButton1Click:Connect(function()
        local uid = LocalPlayer.UserId
        detailText.Text = ("scraping your inventory (%d) — all universes..."):format(uid)
        task.spawn(function()
            local badges = fetchUserBadgesForUniverse(uid, nil, 20)   -- nil = no filter
            local n = 0
            for _, b in ipairs(badges) do
                local full = fetchBadgeById(b.id) or b
                if addBadgeToList(full) then n = n + 1 end
            end
            refresh()
            detailText.Text = ("scraped %d total badges from you, %d new."):format(#badges, n)
        end)
    end)

    scrapeOther.MouseButton1Click:Connect(function()
        local uid = tonumber(hiddenInput.Text)
        if not uid then detailText.Text = "paste a user id."; return end
        detailText.Text = ("scraping user %d — all universes..."):format(uid)
        task.spawn(function()
            local badges = fetchUserBadgesForUniverse(uid, nil, 20)
            local n = 0
            for _, b in ipairs(badges) do
                local full = fetchBadgeById(b.id) or b
                if addBadgeToList(full) then n = n + 1 end
            end
            refresh()
            detailText.Text = ("scraped %d from user %d, %d new."):format(#badges, uid, n)
        end)
    end)

    discoverBtn.MouseButton1Click:Connect(function()
        detailText.Text = "DEEP DISCOVER: collecting scripts..."
        task.spawn(function()
            cachedScripts = cachedScripts or collectScripts(function(n)
                detailText.Text = ("collecting scripts [%d]"):format(n)
            end, function() return false end)

            detailText.Text = ("DEEP DISCOVER: scanning %d scripts..."):format(#cachedScripts)
            local scriptIds, scriptSrc = discoverFromScripts(cachedScripts, function(i, total)
                detailText.Text = ("DEEP DISCOVER: scripts [%d/%d]"):format(i, total)
            end, function() return false end)

            detailText.Text = "DEEP DISCOVER: scanning instance values + attributes..."
            local instIds, instSrc = discoverFromInstances(function(n)
                detailText.Text = ("DEEP DISCOVER: instances [%d]"):format(n)
            end, function() return false end)

            detailText.Text = "DEEP DISCOVER: scanning module returns..."
            local modules = {}
            for _, s in ipairs(cachedScripts) do
                if s:IsA("ModuleScript") then modules[#modules + 1] = s end
            end
            local modIds, modSrc = discoverFromModules(modules, function() return false end)

            -- union
            local all = {}
            for id in pairs(scriptIds) do all[id] = true end
            for id in pairs(instIds)   do all[id] = true end
            for id in pairs(modIds)    do all[id] = true end
            local idList = {}
            for id in pairs(all) do idList[#idList + 1] = id end

            detailText.Text = ("DEEP DISCOVER: %d candidate ids. verifying via api..."):format(#idList)
            local verified = fetchBadgesBatch(idList)
            local newAdded, inUniverse, foreign = 0, 0, 0
            for _, b in ipairs(verified) do
                if b.awardingUniverseId == UniverseId then inUniverse = inUniverse + 1 end
                if b.awardingUniverseId and b.awardingUniverseId ~= UniverseId then foreign = foreign + 1 end
                if addBadgeToList(b) then newAdded = newAdded + 1 end
            end
            refresh()

            local out = {
                "=== DEEP AUTO-DISCOVER DONE ===",
                ("sources — scripts: %d, instances: %d, modules: %d"):format(
                    (function() local n = 0; for _ in pairs(scriptIds) do n = n + 1 end; return n end)(),
                    (function() local n = 0; for _ in pairs(instIds) do n = n + 1 end; return n end)(),
                    (function() local n = 0; for _ in pairs(modIds) do n = n + 1 end; return n end)()),
                ("total unique candidates: %d"):format(#idList),
                ("verified via api: %d"):format(#verified),
                ("  belong to this universe: %d"):format(inUniverse),
                ("  belong to other universes (foreign): %d"):format(foreign),
                ("  added as new entries: %d"):format(newAdded),
                "",
                "foreign badges are kept and marked blue — crossover references are legitimate signal.",
                "if the badge you want still isn't in the list after this, it's probably:",
                "  • in a sub-place not loaded here (teleport, re-run)",
                "  • fetched from a dev server at runtime (watch network, not scripts)",
                "  • fully server-authoritative with no client-side reference ever",
            }
            detailText.Text = table.concat(out, "\n")
        end)
    end)

    reloadBtn.MouseButton1Click:Connect(function()
        detailText.Text = "reloading public badges..."
        task.spawn(function()
            local fresh = fetchBadges()
            local n = 0
            for _, b in ipairs(fresh) do
                local exists = false
                for _, existing in ipairs(allBadges) do
                    if existing.id == b.id then exists = true; break end
                end
                if not exists then table.insert(allBadges, b); n = n + 1 end
            end
            table.sort(allBadges, function(a, b) return a.awardedCount < b.awardedCount end)
            refresh()
            detailText.Text = ("reloaded. %d fetched, %d new."):format(#fresh, n)
        end)
    end)

    local function cancelled() return cancelFlag end

    -- ========================================================================
    -- QUEST SYNTHESIS · universal correlation layer
    -- ========================================================================
    -- cross-references all scan outputs to answer: WHAT is this quest about?
    -- produces entity-graph, quest-type classification, action plan.

    local QUEST_TYPES = {
        { name = "FIND / DISCOVER",       signals = {"find","hidden","secret","discover","uncover","locate","search","explore"}, weight = 1.0 },
        { name = "REACH LOCATION",        signals = {"reach","visit","arrive","enter","travel","journey","get to","go to"}, weight = 1.0 },
        { name = "DEFEAT / COMBAT",       signals = {"defeat","kill","beat","boss","fight","battle","slay","vanquish"}, weight = 1.0 },
        { name = "SURVIVE / ENDURE",      signals = {"survive","last","endure","watch","wait","hold","stay","complete","finish"}, weight = 1.0 },
        { name = "PUZZLE / SOLVE",        signals = {"solve","crack","unlock","decipher","figure","puzzle","riddle","code"}, weight = 1.0 },
        { name = "COLLECT / GATHER",      signals = {"collect","gather","pick","obtain","get all","every","all the"}, weight = 1.0 },
        { name = "SPEEDRUN / TIMED",      signals = {"under","within","fast","quick","time","minute","second","record"}, weight = 1.0 },
        { name = "SOCIAL / COOP",         signals = {"friend","team","party","group","together","with others","host"}, weight = 1.0 },
        { name = "PURCHASE / ECONOMY",    signals = {"buy","purchase","own","rich","money","cash","coins","spend"}, weight = 1.0 },
        { name = "INTERACT / DIALOGUE",   signals = {"talk","speak","say","chat","greet","wave","dance","emote"}, weight = 1.0 },
        { name = "WEAR / EQUIP",          signals = {"wear","equip","dress","hat","shirt","item","accessory","outfit"}, weight = 1.0 },
        { name = "BUILD / CRAFT",         signals = {"build","craft","place","construct","make","create","assemble"}, weight = 1.0 },
    }

    local STOPWORDS = {
        ["the"]=1,["a"]=1,["an"]=1,["and"]=1,["or"]=1,["but"]=1,["for"]=1,["with"]=1,
        ["to"]=1,["of"]=1,["in"]=1,["on"]=1,["at"]=1,["by"]=1,["from"]=1,["as"]=1,
        ["is"]=1,["was"]=1,["are"]=1,["were"]=1,["be"]=1,["been"]=1,["being"]=1,
        ["you"]=1,["your"]=1,["yours"]=1,["this"]=1,["that"]=1,["these"]=1,["those"]=1,
        ["have"]=1,["has"]=1,["had"]=1,["do"]=1,["does"]=1,["did"]=1,["can"]=1,["will"]=1,
        ["get"]=1,["got"]=1,["while"]=1,["after"]=1,["before"]=1,["during"]=1,["one"]=1,
    }

    local function extractEntities(text)
        -- extract meaningful words/phrases from description
        local entities = {}
        if not text or text == "" then return entities end
        for word in text:gmatch("[%w']+") do
            local lw = word:lower()
            if #lw >= 3 and not STOPWORDS[lw] and not lw:match("^%d+$") then
                entities[lw] = (entities[lw] or 0) + 1
                -- preserve capitalized words (proper nouns) with higher weight
                if word:sub(1,1) ~= word:sub(1,1):lower() then
                    entities[lw] = entities[lw] + 2
                end
            end
        end
        return entities
    end

    local function classifyQuestType(name, description, tokens, hints, remotes, tagHits)
        local allText = ((name or "") .. " " .. (description or "")):lower()
        for _, t in ipairs(tokens or {}) do allText = allText .. " " .. t:lower() end
        for _, h in ipairs(hints or {}) do allText = allText .. " " .. (h.match or ""):lower() end
        for _, r in ipairs(remotes or {}) do allText = allText .. " " .. (r.path or ""):lower() end

        local scores = {}
        for _, qt in ipairs(QUEST_TYPES) do
            local score = 0
            local matched = {}
            for _, sig in ipairs(qt.signals) do
                if allText:find(sig, 1, true) then
                    score = score + 1
                    table.insert(matched, sig)
                end
            end
            if score > 0 then
                table.insert(scores, { type = qt.name, score = score, matched = matched })
            end
        end
        table.sort(scores, function(a, b) return a.score > b.score end)
        return scores
    end

    local function buildEntityGraph(badge, scriptHits, semanticHits, hints, remoteHits, tagHits, statHits, triggers)
        -- cross-source entity tracking
        local entities = {}
        local function add(name, source, kind, data)
            name = tostring(name):lower()
            if #name < 3 then return end
            entities[name] = entities[name] or {
                name = name, sources = {}, kinds = {}, instances = {}, score = 0,
            }
            local e = entities[name]
            e.sources[source] = (e.sources[source] or 0) + 1
            e.kinds[kind or "?"] = true
            if data then table.insert(e.instances, data) end
            e.score = e.score + 1
        end

        -- from description
        for ent, count in pairs(extractEntities((badge.name or "") .. " " .. (badge.description or ""))) do
            add(ent, "desc", "concept", { weight = count })
        end

        -- from scriptHits (sibling tokens)
        for _, h in ipairs(scriptHits or {}) do
            for tok in (h.snippet or ""):gmatch('"([%w_]+)"') do
                if #tok > 3 and #tok < 32 then
                    add(tok, "code", "string-literal", { path = h.path })
                end
            end
        end

        -- from workspace hints
        for _, h in ipairs(hints or {}) do
            add(h.match or h.path, "workspace", "instance", { path = h.path, pos = h.pos })
        end

        -- from remotes
        for _, r in ipairs(remoteHits or {}) do
            add(r.token or r.path, "remote", "communication", { path = r.path })
        end

        -- from tags
        for _, t in ipairs(tagHits or {}) do
            add(t.tag, "tag", "collection", { count = t.count })
        end

        -- from leaderstats
        for _, s in ipairs(statHits or {}) do
            add(s.name, "stats", "progress", { value = s.value })
        end

        -- from triggers
        for _, t in ipairs(triggers or {}) do
            add(t.kind or "unknown", "trigger", "event", { code = t.code })
        end

        return entities
    end

    local function rankEntities(entities)
        -- entities that appear across multiple data sources = high confidence
        local ranked = {}
        for _, e in pairs(entities) do
            local sourceCount = 0
            for _ in pairs(e.sources) do sourceCount = sourceCount + 1 end
            e.crossSourceScore = sourceCount
            e.finalScore = e.score * (1 + sourceCount * 0.5)
            table.insert(ranked, e)
        end
        table.sort(ranked, function(a, b) return a.finalScore > b.finalScore end)
        return ranked
    end

    -- ========================================================================
    -- FEATURE A · DESCRIPTION EXTRACTION · 100% pattern-based, no hardcoded lists
    -- ========================================================================
    -- universal event-detection via GENERIC MARKERS instead of a list:
    --   · any 4-digit year (20XX)
    --   · "Season N", "Chapter N", "Act N", "Part N", "Episode N"
    --   · any capitalized proper-noun (anywhere, not just sentence-start)
    --   · any 2+ capitalized words in a row → compound phrase (event title candidate)
    --   · explicit event-markers: "event", "update", "release", "anniversary",
    --     "celebration", "finale", "premiere" (generic, found across all games)
    --   · time-limited markers: "limited", "exclusive", "only during", "returning"
    local GENERIC_EVENT_MARKERS = {
        "event", "update", "release", "anniversary", "celebration", "finale",
        "premiere", "limited", "exclusive", "exclusive to", "only during",
        "returning", "halloween", "christmas", "easter", "summer", "winter",
        "spring", "autumn", "fall",
    }

    local function deepExtractFromDescription(text)
        -- returns { properNouns, keywords, eventRefs, yearRefs, phrases, periodRefs }
        local result = {
            properNouns = {}, keywords = {}, eventRefs = {},
            yearRefs = {}, phrases = {}, periodRefs = {}, markers = {},
        }
        if not text or text == "" then return result end

        -- year refs (any 4-digit 19XX / 20XX)
        for yr in text:gmatch("[12][90]%d%d") do table.insert(result.yearRefs, yr) end

        -- period refs (season/chapter/act/part/episode N)
        for kind, n in text:gmatch("([Ss]eason%s+(%d+))") do table.insert(result.periodRefs, kind) end
        for kind, n in text:gmatch("([Cc]hapter%s+(%d+))") do table.insert(result.periodRefs, kind) end
        for kind, n in text:gmatch("([Aa]ct%s+(%d+))") do table.insert(result.periodRefs, kind) end
        for kind, n in text:gmatch("([Pp]art%s+(%d+))") do table.insert(result.periodRefs, kind) end
        for kind, n in text:gmatch("([Ee]pisode%s+(%d+))") do table.insert(result.periodRefs, kind) end

        -- compound phrases (2-3 capitalized words in a row = probable event/entity name)
        for phrase in text:gmatch("[%u][%w']+%s+[%u][%w']+%s+[%u][%w']+") do
            table.insert(result.phrases, phrase)
        end
        for phrase in text:gmatch("[%u][%w']+%s+[%u][%w']+") do
            local already = false
            for _, p in ipairs(result.phrases) do if p:find(phrase, 1, true) then already = true; break end end
            if not already then table.insert(result.phrases, phrase) end
        end

        -- proper nouns (capitalized words, excluding sentence-start)
        local wordIdx = 0
        for word in text:gmatch("[%w_']+") do
            wordIdx = wordIdx + 1
            local lw = word:lower()
            if word:sub(1,1):match("[A-Z]") and wordIdx > 1 and #word >= 3 then
                table.insert(result.properNouns, word)
            end
            if #lw >= 3 and not STOPWORDS[lw] and not lw:match("^%d+$") then
                table.insert(result.keywords, lw)
            end
        end

        -- generic event/temporal markers
        local lowText = text:lower()
        for _, m in ipairs(GENERIC_EVENT_MARKERS) do
            if lowText:find(m, 1, true) then
                table.insert(result.markers, m)
            end
        end

        -- synthetic event-refs from dynamic signals:
        -- 1) proper-noun compound phrases are the actual event/entity candidates
        -- 2) year-refs establish temporal context
        -- 3) markers establish category
        if #result.phrases > 0 then
            table.insert(result.eventRefs, "candidate-title: " .. result.phrases[1])
        end
        if #result.yearRefs > 0 then
            table.insert(result.eventRefs, "time-ref: " .. result.yearRefs[1])
        end
        if #result.markers > 0 then
            table.insert(result.eventRefs, "category-marker: " .. result.markers[1])
        end

        return result
    end

    -- ========================================================================
    -- FEATURE B · WEIRD-NAME HUNTER
    -- ========================================================================
    -- generic cross-game suspicious name patterns (not tied to any specific game/event)
    local GENERIC_SUSPICIOUS_PATTERNS = {
        -- state/behavior markers
        "hidden", "secret", "mystery", "trigger", "sensor", "detector",
        "pickup", "collectible", "reward", "treasure", "cache", "stash",
        -- geometry markers
        "invisible", "void", "ghost", "phantom", "beacon", "waypoint",
        -- area markers
        "zone", "region", "area", "spot", "point",
        -- interaction markers
        "touchpart", "touchevent", "event", "interact",
    }

    local function isSuspiciousName(name, extraPatterns)
        local ln = name:lower()
        for _, p in ipairs(GENERIC_SUSPICIOUS_PATTERNS) do
            if ln:find(p, 1, true) then return p end
        end
        if extraPatterns then
            for _, p in ipairs(extraPatterns) do
                if #p >= 3 and ln:find(p:lower(), 1, true) then return "badge-token:" .. p end
            end
        end
        return nil
    end

    -- ========================================================================
    -- PLAYER FILTER · exclude anything inside a Player's Character model
    -- ========================================================================
    local R6_PARTS = {rightleg=1, leftleg=1, rightarm=1, leftarm=1, torso=1, head=1}
    local R15_PARTS = {uppertorso=1, lowertorso=1, rightupperarm=1, leftupperarm=1,
        rightlowerarm=1, leftlowerarm=1, righthand=1, lefthand=1,
        rightupperleg=1, leftupperleg=1, rightlowerleg=1, leftlowerleg=1,
        rightfoot=1, leftfoot=1, humanoidrootpart=1}
    local NOISE_NAMES = {pointlight=1, spotlight=1, attachment=1, decal=1,
        background=1, handle=1, uicorner=1, uistroke=1, uigradient=1,
        surfacegui=1, billboardgui=1, mesh=1, specialmesh=1, meshpart=1,
        weld=1, motor6d=1, particleemitter=1, trail=1, beam=1, sound=1}

    local function isNoiseOrHumanoid(inst)
        if not inst then return true end
        local p = inst
        while p and p ~= workspace do
            -- players + NPCs (anything under a Humanoid rig)
            if Players:GetPlayerFromCharacter(p) then return true end
            local ok, hum = pcall(function() return p:FindFirstChildOfClass("Humanoid") end)
            if ok and hum then return true end
            p = p.Parent
        end

        local nm = (inst.Name or ""):lower()
        if R6_PARTS[nm] or R15_PARTS[nm] or NOISE_NAMES[nm] then return true end
        return false
    end

    -- backwards-compat alias (every old call site keeps working)
    local isPlayerDescendant = isNoiseOrHumanoid

    -- ========================================================================
    -- PREREQUISITE CHECKER · scan for UserHasBadgeAsync gates
    -- ========================================================================
    local function scanBadgePrerequisites(scripts, currentBadgeId, cancelled)
        local hits = {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return hits end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
                -- UserHasBadgeAsync(player, 12345) or :UserHasBadgeAsync(player, 12345)
                for badgeId in src:gmatch("UserHasBadgeAsync%s*%([^,%)]+,%s*(%d%d%d%d%d%d%d+)") do
                    local id = tonumber(badgeId)
                    if id and id ~= currentBadgeId then
                        table.insert(hits, {
                            badgeId = id, script = s:GetFullName(),
                            pattern = "UserHasBadgeAsync",
                        })
                    end
                end
                -- CheckUserBadges({12345, 67890})
                for inner in src:gmatch("CheckUserBadges[^%(]*%(%s*[^,]*,%s*{([^}]+)}") do
                    for badgeId in inner:gmatch("(%d%d%d%d%d%d%d+)") do
                        local id = tonumber(badgeId)
                        if id and id ~= currentBadgeId then
                            table.insert(hits, {
                                badgeId = id, script = s:GetFullName(),
                                pattern = "CheckUserBadges",
                            })
                        end
                    end
                end
                -- requires = { badgeId = 12345 } config pattern
                for id in src:gmatch("require[dD]?[%w_]*%s*=%s*{[^}]-badgeId%s*=%s*(%d+)") do
                    local n = tonumber(id)
                    if n and n ~= currentBadgeId and n > 1e7 then
                        table.insert(hits, {
                            badgeId = n, script = s:GetFullName(),
                            pattern = "requires-config",
                        })
                    end
                end
            end
        end
        return hits
    end

    -- ========================================================================
    -- OBFUSCATION DECODER · run .sub()/.reverse() math via pcall
    -- ========================================================================
    local function decodeObfuscation(src, cancelled)
        local decoded = {}
        local seen = {}
        if not src then return decoded end
        -- v20.11.19: handle OPTIONAL parens + full :sub(a,b):reverse() chains.
        -- Jailbreak-style obfuscation writes ("abc"):sub(2,4):reverse(), which
        -- the old %b"" pattern missed because of the wrapping parens.
        local function _addDecoded(expr, value)
            if not value or #value == 0 or #value >= 200 or not value:match("%w") then return end
            if seen[value] then return end
            seen[value] = true
            table.insert(decoded, { expr = expr, value = value })
        end
        local function _decodeSubChain(lit, subargs, rest)
            local a, b = subargs:match("^%s*(%-?%d+)%s*,%s*(%-?%d+)%s*$")
            if not a then
                a = subargs:match("^%s*(%-?%d+)%s*$")
                b = nil
            end
            local s = lit:sub(tonumber(a) or 1, tonumber(b) or #lit)
            local revCount = select(2, rest:gsub(":reverse", ""))
            if revCount % 2 == 1 then s = s:reverse() end
            return s
        end
        -- parenthesized: ("lit"):sub(a,b):reverse()...
        for lit, subargs, rest in src:gmatch('%(%s*"([^"]*)"%s*%)%s*:sub%s*%(([^)]*)%)%s*([^\n]*)') do
            if cancelled and cancelled() then return decoded end
            local val = _decodeSubChain(lit, subargs, rest)
            _addDecoded('("' .. lit .. '"):sub(' .. subargs .. ')', val)
            if #decoded >= 40 then return decoded end
        end
        -- unparenthesized: "lit":sub(a,b):reverse()...
        for lit, subargs, rest in src:gmatch('"([^"]*)"%s*:sub%s*%(([^)]*)%)%s*([^\n]*)') do
            if cancelled and cancelled() then return decoded end
            local val = _decodeSubChain(lit, subargs, rest)
            _addDecoded('"' .. lit .. '":sub(' .. subargs .. ')', val)
            if #decoded >= 40 then return decoded end
        end
        -- standalone reverse: ("abc"):reverse()  or  "abc":reverse()
        for lit in src:gmatch('%(%s*"([^"]*)"%s*%)%s*:reverse%s*%(%s*%)') do
            if cancelled and cancelled() then return decoded end
            _addDecoded('("' .. lit .. '"):reverse()', lit:reverse())
            if #decoded >= 40 then return decoded end
        end
        for lit in src:gmatch('"([^"]*)"%s*:reverse%s*%(%s*%)') do
            if cancelled and cancelled() then return decoded end
            _addDecoded('"' .. lit .. '":reverse()', lit:reverse())
            if #decoded >= 40 then return decoded end
        end
        -- v17.1: BYTECODE CONSTANT ARRAY RECONSTRUCTOR
        -- modern obfuscators hide quest strings as numeric byte arrays:
        --   local s = string.char(83,101,99,114,101,116)  → "Secret"
        --   local t = {83,101,99,114,101,116}; print(string.char(table.unpack(t)))
        -- scan src for numeric-array literals, try string.char decode, keep
        -- the readable ones.
        for match in src:gmatch("{%s*([%d%s,]+)%s*}") do
            if cancelled and cancelled() then return decoded end
            if #decoded >= 80 then break end
            local nums, allAscii = {}, true
            for n in match:gmatch("%-?%d+") do
                local num = tonumber(n)
                if num and num >= 32 and num <= 126 then
                    nums[#nums+1] = num
                else
                    allAscii = false; break
                end
                if #nums > 200 then allAscii = false; break end
            end
            if allAscii and #nums >= 3 then
                local ok, s = pcall(string.char, table.unpack(nums))
                if ok and s then
                    -- filter: must contain at least one letter (not just punct/digits)
                    if s:match("[A-Za-z]") and not seen[s] then
                        seen[s] = true
                        table.insert(decoded, {
                            expr = "byte-array{" .. #nums .. "}",
                            value = s,
                            bytecodeArray = true,
                        })
                    end
                end
            end
        end
        return decoded
    end

    -- ========================================================================
    -- ANTI-CHEAT HINT DETECTOR · warn about movement/teleport validation
    -- ========================================================================
    local AC_PATTERNS = {
        {"anticheat", "anti-cheat keyword"},
        {"anti%-cheat", "anti-cheat keyword"},
        {"antiexploit", "anti-exploit module"},
        {"speedhack", "speed-hack detection"},
        {"flyhack", "fly-hack detection"},
        {"fly detect", "fly detection"},
        {"teleport detect", "teleport detection"},
        {"detectfly", "fly detection"},
        {"detectspeed", "speed detection"},
        {"player:kick", "Player:Kick calls (ban/kick capable)"},
        {":kick%(", "Player:Kick calls"},
        {"walkspeed > ", "WalkSpeed clamp check"},
        {"magnitude > ", "position-delta check (likely movement validation)"},
        {"cframe %.lerp", "cframe lerp (smooth-correction rollback)"},
        {"loadstring = nil", "loadstring blocked (executor-detection)"},
        {"require = nil", "require blocked (module-protection)"},
        {"byfron", "Byfron reference"},
        {"hyperion", "Hyperion reference"},
        -- expanded 2026
        {"suspicious", "suspicious-flag event name"},
        {":banplayer", "BanPlayer call"},
        {"flaghack", "flaghack remote"},
        {"reportexploit", "exploit-report remote"},
        {"client:destroy", "client-destroy-on-detect"},
        {"logflag", "server-side flag logger"},
        {"kickreason", "kick reason lookup table"},
        {"actionflag", "action-flag telemetry"},
    }

    local function scanAntiCheatHints(scripts, cancelled)
        local hits = {}
        local seenScripts = {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return hits end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
                local lower = src:lower()
                for _, pat in ipairs(AC_PATTERNS) do
                    if lower:find(pat[1], 1, false) then
                        local key = s:GetFullName() .. "·" .. pat[2]
                        if not seenScripts[key] then
                            seenScripts[key] = true
                            table.insert(hits, {
                                script = s:GetFullName(),
                                keyword = pat[1], reason = pat[2],
                            })
                        end
                        if #hits >= 30 then return hits end
                    end
                end
            end
        end
        return hits
    end

    -- ========================================================================
    -- AUTO-FUZZER · fire remotes with common argument mutations
    -- ========================================================================

    -- ========================================================================
    -- SUBTLE ESP · Highlight-based quest-item outline (anticheat-safe)
    -- ========================================================================
    local function applySubtleESP(entities, hints, weirdHints, maxCount)
        maxCount = maxCount or 20
        local n = 0
        local function hl(obj, colorKind)
            if not obj or not obj.Parent then return end
            if obj:FindFirstChild("__gr_quest_highlight") then return end
            local color = Color3.fromRGB(100, 255, 150)
            if colorKind == "weird" then color = Color3.fromRGB(255, 180, 100) end
            if colorKind == "entity" then color = Color3.fromRGB(100, 200, 255) end
            local h = Instance.new("Highlight")
            h.Name = "__gr_quest_highlight"
            h.FillColor = color
            h.OutlineColor = Color3.fromRGB(255, 255, 255)
            h.FillTransparency = 0.6
            h.OutlineTransparency = 0.2
            h.DepthMode = Enum.HighlightDepthMode.AlwaysOnTop
            h.Parent = obj
            n = n + 1
        end

        -- highlight workspace hints matching entities
        for _, h in ipairs(hints or {}) do
            if n >= maxCount then break end
            local parts = {}
            for p in (h.path or ""):gmatch("[^%.]+") do table.insert(parts, p) end
            local cur = game
            for i, p in ipairs(parts) do
                if cur then
                    if i == 1 then cur = game:FindFirstChild(p) or game:GetService(p)
                    else cur = cur:FindFirstChild(p) end
                end
            end
            if cur and not isPlayerDescendant(cur) then hl(cur, "entity") end
        end
        -- highlight weird-name hits
        for _, w in ipairs(weirdHints or {}) do
            if n >= maxCount then break end
            local parts = {}
            for p in (w.path or ""):gmatch("[^%.]+") do table.insert(parts, p) end
            local cur = game
            for i, p in ipairs(parts) do
                if cur then
                    if i == 1 then cur = game:FindFirstChild(p) or game:GetService(p)
                    else cur = cur:FindFirstChild(p) end
                end
            end
            if cur and not isPlayerDescendant(cur) then hl(cur, "weird") end
        end
        return n
    end

    local function clearSubtleESP()
        local n = 0
        for _, inst in ipairs(workspaceDescendants()) do
            if inst.Name == "__gr_quest_highlight" then
                pcall(function() inst:Destroy() end); n = n + 1
            end
        end
        return n
    end

    -- ========================================================================
    -- COORD ESP · mark scan coordinates in-world (read-only highlights)
    -- ========================================================================
    local coordEspModels = {}

    local function coordEspClear()
        for _, m in ipairs(coordEspModels) do
            pcall(function() m:Destroy() end)
        end
        coordEspModels = {}
    end

    local function coordEspMark(pos, label, color)
        if not pos or not pos.X then return end
        local m = Instance.new("Model")
        m.Name = "__gr_coord_esp"

        local part = Instance.new("Part")
        part.Size = Vector3.new(4, 4, 4)
        part.Position = pos
        part.Anchored = true
        part.CanCollide = false
        part.Transparency = 0.35
        part.Color = color or Color3.fromRGB(0, 255, 255)
        part.Material = Enum.Material.Neon
        part.Parent = m

        local h = Instance.new("Highlight")
        h.FillColor = color or Color3.fromRGB(0, 255, 255)
        h.FillTransparency = 0.6
        h.OutlineColor = color or Color3.fromRGB(0, 255, 255)
        h.OutlineTransparency = 0
        h.Adornee = part
        h.Parent = m

        local bb = Instance.new("BillboardGui")
        bb.Size = UDim2.new(0, 110, 0, 20)
        bb.StudsOffset = Vector3.new(0, 3.5, 0)
        bb.AlwaysOnTop = true
        bb.Adornee = part
        bb.Parent = part

        local tl = Instance.new("TextLabel")
        tl.Size = UDim2.new(1, 0, 1, 0)
        tl.BackgroundTransparency = 1
        tl.Text = tostring(label or "")
        tl.TextColor3 = color or Color3.fromRGB(0, 255, 255)
        tl.TextStrokeTransparency = 0
        tl.TextScaled = true
        tl.Parent = bb

        m.Parent = workspace
        table.insert(coordEspModels, m)
    end

    local function coordEspRun(coords, color, labelPrefix)
        coordEspClear()
        for i, c in ipairs(coords or {}) do
            local p
            if type(c) == "table" and c.X then p = c end
            if type(c) == "table" and c.pos and c.pos.X then p = c.pos end
            if p then
                coordEspMark(p, (labelPrefix or "ESP") .. " #" .. i, color)
            end
        end
        detailText.Text = string.format("📍 Coord ESP · %d markers placed", #coordEspModels)
    end

    -- ========================================================================
    -- TOUCH ANCHOR SCANNER · find hidden parts with TouchInterest + CanTouch
    -- These are the real quest anchors (wishing wells, keypads, etc.) that
    -- server scripts listen on. Read-only: never touches or fires them.
    -- ========================================================================
    local touchAnchorEspModels = {}

    local function touchAnchorEspClear()
        for _, m in ipairs(touchAnchorEspModels) do
            pcall(function() m:Destroy() end)
        end
        touchAnchorEspModels = {}
    end

    local function touchAnchorEspMark(pos, label, color)
        if not pos or not pos.X then return end
        local m = Instance.new("Model")
        m.Name = "__gr_touch_anchor"

        local part = Instance.new("Part")
        part.Size = Vector3.new(6, 6, 6)
        part.Position = pos
        part.Anchored = true
        part.CanCollide = false
        part.Transparency = 0.3
        part.Color = color or Color3.fromRGB(255, 170, 0)
        part.Material = Enum.Material.Neon
        part.Parent = m

        local h = Instance.new("Highlight")
        h.FillColor = color or Color3.fromRGB(255, 170, 0)
        h.FillTransparency = 0.5
        h.OutlineColor = color or Color3.fromRGB(255, 170, 0)
        h.OutlineTransparency = 0
        h.Adornee = part
        h.Parent = m

        local bb = Instance.new("BillboardGui")
        bb.Size = UDim2.new(0, 140, 0, 24)
        bb.StudsOffset = Vector3.new(0, 4, 0)
        bb.AlwaysOnTop = true
        bb.Adornee = part
        bb.Parent = part

        local tl = Instance.new("TextLabel")
        tl.Size = UDim2.new(1, 0, 1, 0)
        tl.BackgroundTransparency = 1
        tl.Text = tostring(label or "TOUCH ANCHOR")
        tl.TextColor3 = color or Color3.fromRGB(255, 170, 0)
        tl.TextStrokeTransparency = 0
        tl.TextScaled = true
        tl.Parent = bb

        m.Parent = workspace
        table.insert(touchAnchorEspModels, m)
    end

    -- character/accessory noise filter
    local function _isCharNoise(path)
        local lower = path:lower()
        return lower:find("characters") or lower:find(".humanoidrootpart")
            or lower:find(".leftleg") or lower:find(".rightleg")
            or lower:find(".leftarm") or lower:find(".rightarm")
            or lower:find(".head") or lower:find(".torso")
    end

    -- quest-relevant name keywords (wishing well, keypad, billboard, etc.)
    local _QUEST_NAME_KWS = {
        well=true, keypad=true, keypad_button=true, billboard=true,
        portal=true, altar=true, pedestal=true, button=true, chest=true,
        crate=true, shrine=true, fountain=true, statue=true, treasure=true,
        lever=true, switch=true, plaque=true, sign=true, door=true,
        gate=true, trigger=true, interact=true, touch=true, quest=true,
        relic=true, artifact=true, offering=true, gift=true, present=true,
    }

    -- quest-relevant parent-path keywords (TeleportSystem, QuestSystem, etc.)
    local _QUEST_PARENT_KWS = {
        teleport=true, teleportsystem=true, quest=true, questsystem=true,
        reward=true, rewardsystem=true, trigger=true, triggersystem=true,
        interact=true, interactsystem=true, well=true, keypad=true,
        billboard=true, altar=true, pedestal=true, shrine=true,
        event=true, eventsystem=true, dungeon=true, mission=true,
    }

    -- building-decor noise (generic mesh parts without touch listeners)
    local _DECOR_KWS = {
        meshpart=true, wall=true, floor=true, ceiling=true, roof=true,
        brick=true, pillar=true, column=true, beam=true, railing=true,
        fence=true, lamppost=true, streetlight=true, bush=true, tree=true,
        rock=true, stone=true, grass=true, path=true, road=true,
    }

    local function _questNameScore(name)
        local lower = (name or ""):lower()
        local score = 0
        for kw in pairs(_QUEST_NAME_KWS) do
            if lower:find(kw, 1, true) then score = score + 10 end
        end
        -- penalize generic decor names
        for kw in pairs(_DECOR_KWS) do
            if lower:find(kw, 1, true) then score = score - 5 end
        end
        return score
    end

    local function _questParentScore(path)
        local lower = (path or ""):lower()
        local score = 0
        for kw in pairs(_QUEST_PARENT_KWS) do
            if lower:find(kw, 1, true) then score = score + 15 end
        end
        return score
    end

    -- safe world position: BasePart → Position; otherwise use a BasePart ancestor
    local function _safePos(inst)
        if not inst then return nil end
        if inst:IsA("BasePart") then return inst.Position end
        local p = inst.Parent
        local depth = 0
        while p and depth < 4 do
            if p:IsA("BasePart") then return p.Position end
            p = p.Parent
            depth = depth + 1
        end
        return nil
    end

    local function scanTouchAnchors(maxResults)
        maxResults = maxResults or 60
        local found = {}
        local n = 0
        local done = false
        for _, d in ipairs(workspaceDescendants()) do
            if done then break end
            n = n + 1
            if n % 500 == 0 then task.wait() end
            -- guard every instance so one weird object can't abort the scan
            local ok, err = pcall(function()
                local path = d:GetFullName()
                if _isCharNoise(path) then return end
                -- ── BasePart ──────────────────────────────────────────
                if d:IsA("BasePart") then
                    local touch = d:FindFirstChildOfClass("TouchInterest")
                    local prox = d:FindFirstChildOfClass("ProximityPrompt")
                    local click = d:FindFirstChildOfClass("ClickDetector")
                    local hasListener = touch or prox or click
                    local nameScore = _questNameScore(d.Name)
                    local parentScore = _questParentScore(path)

                    -- Strong signal: server is listening (TouchInterest) or has prompt/detector
                    if hasListener then
                        local p = d.Position
                        table.insert(found, {
                            path = path, pos = p,
                            transparency = d.Transparency,
                            name = d.Name,
                            parent = d.Parent and d.Parent.Name or "?",
                            kind = touch and "TouchInterest" or (prox and "ProximityPrompt" or "ClickDetector"),
                            score = 100 + nameScore + parentScore,
                        })
                        if #found >= maxResults then done = true end
                    -- Weaker signal: CanTouch + quest-like name or quest parent path (not decor)
                    elseif d.CanTouch and (nameScore > 0 or parentScore > 0) then
                        local p = d.Position
                        table.insert(found, {
                            path = path, pos = p,
                            transparency = d.Transparency,
                            name = d.Name,
                            parent = d.Parent and d.Parent.Name or "?",
                            kind = "CanTouch+name",
                            score = nameScore + parentScore,
                        })
                        if #found >= maxResults then done = true end
                    end

                -- ── ProximityPrompt (standalone) ──────────────────────
                elseif d:IsA("ProximityPrompt") and d.Enabled then
                    -- ProximityPrompt has NO Position property — derive from ancestor BasePart
                    local p = _safePos(d)
                    table.insert(found, {
                        path = path, pos = p, transparency = 0,
                        name = d.Name,
                        parent = d.Parent and d.Parent.Name or "?",
                        kind = "ProximityPrompt", score = 90,
                    })
                    if #found >= maxResults then done = true end

                -- ── ClickDetector (standalone) ────────────────────────
                elseif d:IsA("ClickDetector") and d.MaxActivationDistance > 0 then
                    local p = _safePos(d)
                    table.insert(found, {
                        path = path, pos = p, transparency = 0,
                        name = d.Name,
                        parent = d.Parent and d.Parent.Name or "?",
                        kind = "ClickDetector", score = 85,
                    })
                    if #found >= maxResults then done = true end
                end
            end)
            -- errors are ignored per-instance; the scan keeps going
        end
        -- sort: highest score first (TouchInterest > quest-name > decor)
        table.sort(found, function(a, b)
            return (a.score or 0) > (b.score or 0)
        end)
        return found
    end

    local function touchAnchorEspRun(found, color)
        touchAnchorEspClear()
        local placed = 0
        for i, a in ipairs(found or {}) do
            if a.pos then
                touchAnchorEspMark(a.pos, "ANCHOR #" .. i .. " · a=" .. string.format("%.2f", a.transparency or 0), color or Color3.fromRGB(255, 170, 0))
                placed = placed + 1
            end
        end
        detailText.Text = string.format("🔍 Touch Anchors · %d found · %d ESP markers placed", #(found or {}), placed)
    end

    -- ========================================================================
    -- NOISE BLACKLIST · skip default Roblox part/accessory names
    -- ========================================================================
    local NOISE_BLACKLIST = {
        -- character body parts
        rightleg=1, leftleg=1, rightarm=1, leftarm=1, torso=1, head=1,
        humanoidrootpart=1, uppertorso=1, lowertorso=1, rightupperarm=1,
        leftupperarm=1, rightlowerarm=1, leftlowerarm=1, righthand=1, lefthand=1,
        rightupperleg=1, leftupperleg=1, rightlowerleg=1, leftlowerleg=1,
        rightfoot=1, leftfoot=1,
        -- accessories/handles
        handle=1, accessoryweld=1, meshes=1, specialmesh=1,
        -- lighting + decoration
        pointlight=1, spotlight=1, surfacelight=1, attachment=1,
        decal=1, texture=1, particleemitter=1, trail=1, smoke=1, fire=1,
        -- gui helpers
        background=1, imagelabel=1, uicorner=1, uilistlayout=1, uipadding=1,
        uistroke=1, uigridlayout=1, uiaspectratio=1, uiscale=1,
        -- common anchors
        baseplate=1, spawnlocation=1,
    }

    local function isNoise(name)
        if not name then return false end
        return NOISE_BLACKLIST[name:lower()] == true
    end

    -- ========================================================================
    -- MOVEMENT LIMIT ANALYSIS · parse WalkSpeed/JumpPower expectations
    -- ========================================================================
    local function scanMovementLimits(scripts, cancelled)
        local walkSpeeds, jumpPowers = {}, {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return walkSpeeds, jumpPowers end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
                for v in src:gmatch("WalkSpeed%s*=%s*(%-?%d+%.?%d*)") do
                    local n = tonumber(v)
                    if n and n > 0 and n < 1000 then walkSpeeds[#walkSpeeds+1] = n end
                end
                for v in src:gmatch("JumpPower%s*=%s*(%-?%d+%.?%d*)") do
                    local n = tonumber(v)
                    if n and n > 0 and n < 1000 then jumpPowers[#jumpPowers+1] = n end
                end
            end
        end
        local maxWS = 0; for _, v in ipairs(walkSpeeds) do if v > maxWS then maxWS = v end end
        local maxJP = 0; for _, v in ipairs(jumpPowers) do if v > maxJP then maxJP = v end end
        return maxWS, maxJP, #walkSpeeds, #jumpPowers
    end

    -- ========================================================================
    -- DATASTORE SCANNER · detects server-authoritative profile saves
    -- ========================================================================
    local DATASTORE_SIGNALS = {
        "DataStoreService", "GetDataStore", "ProfileService",
        "ProfileStore", "SaveProfile", "ProfileTemplate",
        "ReplicaService", "SessionLock", "DataStore2",
    }
    local function scanDataStore(scripts, cancelled)
        local hits = {}
        local seen = {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return hits end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
                for _, sig in ipairs(DATASTORE_SIGNALS) do
                    if src:find(sig, 1, true) and not seen[sig] then
                        seen[sig] = true
                        table.insert(hits, { signature = sig, script = s:GetFullName() })
                    end
                end
            end
        end
        return hits
    end

    -- ========================================================================
    -- v18.6: TELEPORT BYPASS SCANNER
    -- hunts for TeleportService:Teleport* calls AND remote events that fire
    -- server-side teleports. these are the "skip-the-prereq" paths — walk
    -- directly into the dungeon/trials sub-place without doing the overworld
    -- setup first. (base wars trials, world // zero OG dungeon, etc.)
    -- ========================================================================
    local function scanTeleportBypass(scripts, cancelled)
        local hits = {}
        local seen = {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return hits end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
            local scriptName = s:GetFullName()

            -- pattern 1: direct TeleportService:Teleport*(placeId, ...)
            for method, placeId in src:gmatch("TeleportService%s*[:%.](Teleport%w*)%s*%(%s*(%-?%d+)") do
                local key = scriptName .. method .. placeId
                if not seen[key] then
                    seen[key] = true
                    -- grab surrounding condition
                    local pos = src:find(placeId, 1, true)
                    local before = pos and src:sub(math.max(1, pos - 300), pos) or ""
                    local cond = before:match("if%s+([^\n]-)%s+then[^f]*$") or
                                 before:match("function%s+[%w_%.:]+%s*%b()")
                    table.insert(hits, {
                        kind = "direct",
                        script = scriptName,
                        method = method,
                        placeId = tonumber(placeId),
                        context = (cond or ""):sub(1, 150),
                    })
                    if #hits >= 30 then return hits end
                end
            end

            -- pattern 2: TeleportToPlaceInstance (shared servers)
            for placeId in src:gmatch("TeleportToPlaceInstance%s*%(%s*(%-?%d+)") do
                local key = scriptName .. "TPInst" .. placeId
                if not seen[key] then
                    seen[key] = true
                    table.insert(hits, {
                        kind = "shared-instance",
                        script = scriptName,
                        method = "TeleportToPlaceInstance",
                        placeId = tonumber(placeId),
                        context = "shared-server teleport",
                    })
                end
            end

            -- pattern 3: ReserveServer + TeleportToPrivateServer
            for placeId in src:gmatch("ReserveServer%s*%(%s*(%-?%d+)") do
                local key = scriptName .. "Reserve" .. placeId
                if not seen[key] then
                    seen[key] = true
                    table.insert(hits, {
                        kind = "private-reserve",
                        script = scriptName,
                        method = "ReserveServer",
                        placeId = tonumber(placeId),
                        context = "reserves a private sub-server",
                    })
                end
            end

            -- pattern 4: Remote-triggered server-side teleport
            -- naming heuristic: Remote names containing Teleport/Enter/Warp/Travel
            for remoteName in src:gmatch("([%w_]*[Tt]eleport[%w_]*)[:%.]FireServer") do
                local key = scriptName .. remoteName
                if not seen[key] then
                    seen[key] = true
                    table.insert(hits, {
                        kind = "remote",
                        script = scriptName,
                        method = "FireServer",
                        remoteName = remoteName,
                        context = "server-side teleport remote",
                    })
                end
            end
            for remoteName in src:gmatch("([%w_]*[Ee]nter[%w_]*)[:%.]FireServer") do
                if remoteName:lower():find("enter") then
                    local key = scriptName .. remoteName .. "E"
                    if not seen[key] then
                        seen[key] = true
                        table.insert(hits, {
                            kind = "remote",
                            script = scriptName,
                            method = "FireServer",
                            remoteName = remoteName,
                            context = "enter-* remote (may teleport)",
                        })
                    end
                end
            end
            for remoteName in src:gmatch("([%w_]*[Ww]arp[%w_]*)[:%.]FireServer") do
                local key = scriptName .. remoteName .. "W"
                if not seen[key] then
                    seen[key] = true
                    table.insert(hits, {
                        kind = "remote",
                        script = scriptName,
                        method = "FireServer",
                        remoteName = remoteName,
                        context = "warp-* remote (may teleport)",
                    })
                end
            end

            -- pattern 5: SetTeleportSetting / TeleportInitFunction (data passed between places)
            if src:find("SetTeleportSetting", 1, true) or src:find("TeleportInitFunction", 1, true) then
                local key = scriptName .. "TSet"
                if not seen[key] then
                    seen[key] = true
                    table.insert(hits, {
                        kind = "transfer-data",
                        script = scriptName,
                        method = "SetTeleportSetting/InitFn",
                        context = "quest-state passed between places — inspect to spoof",
                    })
                end
            end
            end  -- if src then
        end
        -- ====================================================================
        -- v20.5 FIX #17: physical-touch teleport parts
        -- walk workspace for BaseParts with "Teleport" in name
        -- these are usually touch-triggered pads/zones that fire on Touched
        -- ====================================================================
        local n = 0
        local seenPhys = {}
        local hrp = LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
        local origin = hrp and hrp.Position
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n % 400 == 0 then
                if cancelled and cancelled() then return hits end
                yield()
            end
            if n > MAX_WS_DESC then break end
            if d:IsA("BasePart") and d.Name and d.Name:lower():find("teleport", 1, true) then
                local key = d:GetFullName()
                if not seenPhys[key] then
                    seenPhys[key] = true
                    local ok, pos = pcall(function() return d.Position end)
                    local dist = (ok and pos and origin) and (pos - origin).Magnitude or nil
                    table.insert(hits, {
                        kind = "physical-touch",
                        partPath = d:GetFullName(),
                        partName = d.Name,
                        pos = ok and pos or nil,
                        proximity = dist,
                        canTouch = d.CanTouch ~= false,
                        transparency = d.Transparency,
                        anchored = d.Anchored,
                    })
                    if #hits > 50 then break end  -- cap
                end
            end
        end
        return hits
    end

    -- ========================================================================
    -- v19: TELEPORT REMOTE ARG EXTRACTOR
    -- for every remote-type teleport hit, find callsites in ALL scripts and
    -- extract the exact FireServer(...) / InvokeServer(...) arg patterns.
    -- this is what lets you run e.g. TeleportToExtra:FireServer("TheHunt")
    -- without having to manually decompile the caller script.
    -- ========================================================================
    local function _extractRemoteArgs(remoteName, scripts, cancelled)
        local calls = {}
        local seen = {}
        if not remoteName or #remoteName < 3 then return calls end
        -- escape magic chars so remoteName is matched literally
        local literal = remoteName:gsub("[%%%(%)%.%+%-%*%?%[%]%^%$]", "%%%1")
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return calls end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src and src:find(remoteName, 1, true) then
                local sname = s:GetFullName()
                -- pattern: <remoteName>[:|.]FireServer( <args> )
                for method, args in src:gmatch(literal .. "%s*[:%.]%s*(%w+)%s*(%b())") do
                    if method == "FireServer" or method == "InvokeServer" then
                        -- strip enclosing parens
                        local inner = args:sub(2, -2):gsub("^%s+", ""):gsub("%s+$", "")
                        local key = sname .. "|" .. method .. "|" .. inner
                        if not seen[key] and #inner <= 300 then
                            seen[key] = true
                            table.insert(calls, {
                                script = sname,
                                method = method,
                                args = inner,
                            })
                            if #calls >= 25 then return calls end
                        end
                    end
                end
            end
        end
        return calls
    end

    local function enrichTeleportHits(hits, scripts, cancelled)
        -- v20.11.4 PERF: only enrich the top 15 remote hits; each enrichment
        -- walks every script, so 50 hits × 6000 scripts was a phase-15 stall.
        local enriched = 0
        for _, h in ipairs(hits or {}) do
            if enriched >= 15 then break end
            if cancelled and cancelled() then break end
            if h.kind == "remote" and h.remoteName then
                yield()
                local argCalls = _extractRemoteArgs(h.remoteName, scripts, cancelled)
                h.callsites = argCalls
                -- dedupe arg values across callsites — these are the "known good" args
                local argSet = {}
                local argList = {}
                for _, c in ipairs(argCalls) do
                    if not argSet[c.args] then
                        argSet[c.args] = true
                        table.insert(argList, c.args)
                    end
                end
                h.uniqueArgs = argList
                enriched = enriched + 1
            end
        end
        return hits
    end

    -- ========================================================================
    -- SEQUENCE EXTRACTOR · finds puzzle-order/solution tables
    -- ========================================================================
    -- v18.8: tightened — removed "key" (too generic, matches every dict),
    -- "code" (matches many non-puzzle contexts), "recipe" (matches crafting data)
    local SEQUENCE_KEYWORDS = {
        "order", "sequence", "solution", "answer",
        "combination", "password", "puzzle",
        "puzzleorder", "puzzleanswer", "puzzlesolution",
    }
    local function scanSequences(scripts, cancelled)
        local hits = {}
        for i, s in ipairs(scripts) do
            if cancelled and cancelled() then return hits end
            if i % 30 == 0 then yield() end
            local src = safeSource(s)
            if src then
                for _, kw in ipairs(SEQUENCE_KEYWORDS) do
                    -- find {kw} = {"a", "b", "c"} patterns
                    for varName, inner in src:gmatch("([%w_]*" .. kw .. "[%w_]*)%s*=%s*{([^}]+)}") do
                        -- extract string-list contents
                        local items = {}
                        for item in inner:gmatch('"([^"]+)"') do
                            if #item < 60 then table.insert(items, item) end
                        end
                        -- also try numeric sequences
                        for num in inner:gmatch("(%-?%d+)%s*,") do
                            if #items < 20 then table.insert(items, num) end
                        end
                        if #items >= 2 and #items <= 30 then
                            table.insert(hits, {
                                varName = varName,
                                items = items,
                                script = s:GetFullName(),
                                kw = kw,
                            })
                            if #hits >= 20 then return hits end
                        end
                    end
                end
            end
        end
        return hits
    end

    -- ========================================================================
    -- v20: PASSCODE ORACLE
    -- hunts: touch-sequence keypads (chaos canyon walls, rocket arena numpad),
    --        textbox code entries (RHS basement SEV66ELL20102LRYRPS),
    --        clickdetector digit pads, proximityprompt char-pickers,
    --        chat-command listeners (Player.Chatted :: DROWSSAP et al)
    -- strategy:
    --   stage 1 — find input surfaces, record charset + position + path
    --   stage 2 — find scripts that reference each surface
    --   stage 3 — extract string/table literals matching the surface's charset
    --   stage 4 — score by (listener-proximity, charset-fit, operator-adjacency)
    -- ========================================================================
    local function _charsetOf(str)
        local set = {}
        for c in str:gmatch(".") do set[c] = true end
        return set
    end
    -- v20.4 FIX #1 (tightened): reject literals that are actually Lua source fragments
    local function _looksLikeLuaSyntax(lit)
        if lit:find("==") or lit:find("~=") or lit:find("%.%.") then return true end
        if lit:find(":lower%(") or lit:find(":upper%(") or lit:find(":sub%(")
           or lit:find(":find%(") or lit:find(":IsA%(") or lit:find(":match%(")
           or lit:find(":FindFirstChild%(") or lit:find(":WaitForChild%(")
           or lit:find(":GetService%(") or lit:find(":GetChildren%(")
           or lit:find(":FireServer%(") or lit:find(":InvokeServer%(")
           or lit:find(":Connect%(") then return true end
        if lit:find(" and ") or lit:find(" or ") or lit:find(" then") or lit:find(" else") then return true end
        if lit:find("%.Name") or lit:find("typeof%(") or lit:find("type%(") then return true end
        -- unmatched paren/brace suggests mid-expression fragment
        local closes = select(2, lit:gsub("[%)%}%]]", ""))
        local opens  = select(2, lit:gsub("[%(%{%[]", ""))
        if closes > opens + 1 or opens > closes + 1 then return true end
        -- stray leading/trailing operator chars → fragment
        if lit:match("^[%s%)%}%]]") or lit:match("[%(%{%[]$") then return true end
        return false
    end
    -- v20.4 FIX #7: Roblox service names are never passcodes
    local ROBLOX_SERVICE_NAMES = {
        TextService = true, Players = true, LocalizationService = true,
        UserInputService = true, HttpService = true, Lighting = true,
        SoundService = true, TweenService = true, RunService = true,
        GuiService = true, CollectionService = true, Debris = true,
        TeleportService = true, MarketplaceService = true, BadgeService = true,
        DataStoreService = true, MessagingService = true, PathfindingService = true,
        PhysicsService = true, ReplicatedStorage = true, ReplicatedFirst = true,
        ServerStorage = true, ServerScriptService = true, StarterPlayer = true,
        StarterGui = true, StarterPack = true, Workspace = true,
        ContextActionService = true, VRService = true, HapticService = true,
        ChatService = true, NetworkClient = true, NetworkServer = true,
        Chat = true, MemoryStoreService = true, PolicyService = true,
        AssetService = true, AnalyticsService = true, LogService = true,
    }
    local function _isServiceName(lit)
        return ROBLOX_SERVICE_NAMES[lit] == true
    end
    -- v20.4 FIX #8: identifier-style string = likely enum/field, not passcode
    local function _looksLikeIdentifier(str)
        if not str or #str == 0 then return false end
        -- CamelCase, PascalCase, snake_case — common for data schemas
        return str:match("^[A-Za-z_][A-Za-z0-9_]*$") ~= nil
    end
    -- v20.4 FIX #9: detect nested-default path chains (Workspace.Model.Model.Model.*)
    local function _isNestedDefaultPath(path)
        if not path then return false end
        local segments = {}
        for seg in path:gmatch("[^%.]+") do table.insert(segments, seg) end
        if #segments < 3 then return false end
        -- count how many segments are default names
        local defaultCount = 0
        for _, seg in ipairs(segments) do
            if seg == "Model" or seg == "Folder" or seg == "Part"
               or seg == "Workspace" or seg == "Union" then
                defaultCount = defaultCount + 1
            end
        end
        -- 3+ consecutive or 3+ total default segments = junk hierarchy
        return defaultCount >= 3
    end
    -- v20.3 FIX #2: known framework/plugin script paths — never legit puzzle listeners
    local function _isFrameworkScript(path)
        if not path then return false end
        local patterns = {
            "HD Admin", "pesde", "csqrl_", "_sift",
            "topbarplus", "foreverhd", "MainModule%.Value",
            "PlayerModule", "ControlModule", "AvatarAbilitiesInterface",
            "CoreGui", "RobloxGui", "CorePackages",
            "Nexus", "Fusion", "Roact", "Rodux", "Knit",
            "GlowTextInput",
        }
        for _, p in ipairs(patterns) do
            if path:find(p) then return true end
        end
        return false
    end
    -- v20.3 FIX #3: default parent names that indicate it's NOT a keypad
    local function _isDefaultParentName(name)
        if not name then return true end
        local defaults = {
            Folder = true, Model = true, Workspace = true, Part = true,
            Union = true, MeshPart = true, Baseplate = true,
            Terrain = true, Camera = true,
        }
        return defaults[name] == true
    end
    -- v20.3 FIX #4: scripts that match animation/dance/emote patterns
    local function _isAnimationScript(path)
        if not path then return false end
        local lower = path:lower()
        return lower:find("animate") ~= nil
            or lower:find("dance") ~= nil
            or lower:find("emote") ~= nil
            or lower:find("animation") ~= nil
    end
    local function scanPasscodeSurfaces(cancelled)
        local surfaces = {}
        local n = 0
        local roots = { workspace, game:GetService("StarterGui") }
        for _, root in ipairs(roots) do
            for _, d in ipairs(root:GetDescendants()) do
                n = n + 1
                if n % 400 == 0 then
                    if cancelled and cancelled() then return surfaces end
                    yield()
                end
                if n > MAX_WS_DESC then break end
                -- textbox input surfaces
                if d:IsA("TextBox") then
                    local parent = d.Parent
                    table.insert(surfaces, {
                        kind = "textbox",
                        instance = d,
                        path = d:GetFullName(),
                        parentPath = parent and parent:GetFullName() or "",
                        charset = nil, -- unknown until we find the literal
                        pos = nil,
                    })
                end
            end
        end
        -- group parts by parent, looking for sibling sets of short-named parts
        local parentGroups = {}
        n = 0
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n % 500 == 0 then
                if cancelled and cancelled() then return surfaces end
                yield()
            end
            if n > MAX_WS_DESC then break end
            if d:IsA("BasePart") and d.Name and #d.Name >= 1 and #d.Name <= 3 then
                local nm = d.Name
                -- single letter/digit, roman numerals, # codes
                if nm:match("^[%w#]+$") and not nm:match("^Part$") and not nm:match("^Mesh") then
                    local parent = d.Parent
                    if parent then
                        local key = parent:GetFullName()
                        parentGroups[key] = parentGroups[key] or { parent = parent, parts = {} }
                        table.insert(parentGroups[key].parts, d)
                    end
                end
            end
        end
        for key, grp in pairs(parentGroups) do
            if #grp.parts >= 3 and #grp.parts <= 60 then
                -- compute charset from part names
                local charset = {}
                local names = {}
                local hasClickDetector = false
                local hasProximity = false
                local center = Vector3.new(0, 0, 0)
                local count = 0
                for _, p in ipairs(grp.parts) do
                    for c in p.Name:gmatch(".") do charset[c:upper()] = true end
                    names[p.Name:upper()] = p
                    if p:FindFirstChildOfClass("ClickDetector") then hasClickDetector = true end
                    if p:FindFirstChildOfClass("ProximityPrompt") then hasProximity = true end
                    local ok, pos = pcall(function() return p.Position end)
                    if ok and pos then
                        center = center + pos
                        count = count + 1
                    end
                end
                if count > 0 then center = center / count end
                local kind = "touch"
                if hasClickDetector then kind = "click" end
                if hasProximity then kind = "proximity" end
                table.insert(surfaces, {
                    kind = kind,
                    path = key,
                    parentPath = key,
                    partCount = #grp.parts,
                    charset = charset,
                    names = names,
                    pos = count > 0 and center or nil,
                })
            end
        end
        -- chat-listener as a universal "any-ASCII" surface
        table.insert(surfaces, {
            kind = "chat",
            path = "LocalPlayer.Chatted / TextChatService",
            parentPath = "<chat>",
            charset = nil, -- any
            pos = nil,
        })
        return surfaces
    end

    local function scanPasscodeOracle(badgeId, surfaces, scripts, cancelled)
        local results = {}
        local globalRejected = {}
        local globalTiming = { listener_ms = 0, literal_ms = 0, surfaces_evaluated = 0 }
        local tClock = os.clock
        -- v20.11.4 PERF: badge-id guard — yield so big games don't freeze
        if badgeId and badgeId > 0 and scripts and #scripts > 0 then
            local badgeIdStr = tostring(badgeId)
            local mentionCount = 0
            for gi, s in ipairs(scripts) do
                if gi % 50 == 0 then
                    if cancelled and cancelled() then return results end
                    yield()
                end
                local src = safeSource(s)
                if src and src:find(badgeIdStr, 1, true) then
                    mentionCount = mentionCount + 1
                    break
                end
            end
            if mentionCount == 0 then
                diagNote(string.format(
                    "badge id %d referenced by 0 scripts — likely non-quest place. passcode oracle skipped.",
                    badgeId))
                return results
            end
        end
        -- v20.11.4 PERF: precompute script path+source ONCE per scan.
        -- GetFullName() on deep hierarchies is expensive; doing it inside the
        -- surface×script loop was the phase-15.5 freeze on big games.
        local scriptMeta = {}
        for mi, s in ipairs(scripts) do
            if mi % 50 == 0 then
                if cancelled and cancelled() then break end
                yield()
            end
            scriptMeta[#scriptMeta + 1] = {
                inst = s,
                path = s:GetFullName(),
                src = safeSource(s),
            }
        end
        local SURFACE_CAP = 60
        for si, surf in ipairs(surfaces or {}) do
            if si > SURFACE_CAP then break end
            if cancelled and cancelled() then return results end
            if si % 5 == 0 then yield() end
            -- stage 2: find scripts that reference this surface
            local parentName = ""
            if surf.parentPath then
                parentName = surf.parentPath:match("([^%.]+)$") or ""
            end
            -- v20.3 FIX #3 + v20.4 FIX #9: skip default-name parents AND nested-default paths
            if surf.kind ~= "chat" and surf.kind ~= "textbox"
               and (_isDefaultParentName(parentName) or _isNestedDefaultPath(surf.path)) then
                diagReject("<surface:" .. (surf.path or "?") .. ">",
                    _isNestedDefaultPath(surf.path) and "nested_default_path" or "default_parent_name",
                    { parent = parentName, path = surf.path })
                -- continue to next via if-wrap
            else
            local listenerScripts = {}
            for mi, sm in ipairs(scriptMeta) do
                if mi % 100 == 0 then
                    if cancelled and cancelled() then break end
                    yield()
                end
                local s = sm.inst
                local scriptPath = sm.path
                -- v20.3 FIX #2: framework/plugin path blacklist
                if _isFrameworkScript(scriptPath) then
                    -- skip this script entirely as a listener candidate
                else
                local src = sm.src
                if src then
                    local score = 0
                    -- v20.3 FIX #4: animation/dance/emote scripts are not puzzle listeners
                    local isAnim = _isAnimationScript(scriptPath)
                    -- chat surface: look for Chatted or MessageReceived
                    if surf.kind == "chat" then
                        if src:find(":Chatted") or src:find("Chatted:Connect") then score = score + 3 end
                        if src:find("MessageReceived") or src:find("TextChatService") then score = score + 2 end
                    else
                        -- non-chat: must reference parent name
                        if #parentName >= 3 and src:find(parentName, 1, true) then score = score + 3 end
                        -- textbox: FocusLost
                        if surf.kind == "textbox" and src:find("FocusLost") then score = score + 2 end
                        -- touch surface: .Touched:Connect
                        if surf.kind == "touch" and src:find("Touched:Connect") then score = score + 2 end
                        -- click surface: MouseClick:Connect
                        if surf.kind == "click" and src:find("MouseClick:Connect") then score = score + 2 end
                        -- proximity: Triggered:Connect
                        if surf.kind == "proximity" and src:find("Triggered:Connect") then score = score + 2 end
                        -- bonus: references multiple part names from the set
                        if surf.names then
                            local hits = 0
                            for name in pairs(surf.names) do
                                if #name >= 1 and src:find(name, 1, true) then
                                    hits = hits + 1
                                    if hits >= 3 then break end
                                end
                            end
                            score = score + hits
                        end
                    end
                    -- bonus: references the badge id
                    if badgeId and src:find(tostring(badgeId), 1, true) then score = score + 2 end
                    -- v20.3 FIX #4: hard downrank animation-related scripts
                    if isAnim then score = score - 4 end
                    if score >= 3 then
                        table.insert(listenerScripts, { script = s, score = score, src = src })
                    end
                end
                end  -- v20.3 FIX #2: close framework-blacklist branch
            end
            table.sort(listenerScripts, function(a, b) return a.score > b.score end)
            if #listenerScripts > 5 then
                for i = #listenerScripts, 6, -1 do listenerScripts[i] = nil end
            end
            -- stage 3: extract candidate literals from each listener
            local candidates = {}
            local seenLit = {}
            for _, ls in ipairs(listenerScripts) do
                local src = ls.src
                -- string literals
                for lit in src:gmatch('"([^"]+)"') do
                    if #lit >= 3 and #lit <= 40 and not seenLit[lit] then
                        -- v20.3 FIX #1: reject Lua-syntax fragments masquerading as literals
                        if _looksLikeLuaSyntax(lit) then
                            seenLit[lit] = true
                            diagReject(lit, "lua_syntax_fragment")
                        -- filter noise: must contain alphanum, no spaces beyond 1
                        elseif lit:match("[%w#]") and not lit:match("%s%s") then
                            local charsetFit = true
                            local missingChar
                            -- v20.3 FIX #5: if surface charset is tiny + all digits,
                            -- the keypad is numeric — don't try to match string literals
                            -- against it. this surface only accepts numeric arrays.
                            local isNumericKeypad = false
                            if surf.charset then
                                local charsetSize = 0
                                local allDigits = true
                                for c in pairs(surf.charset) do
                                    charsetSize = charsetSize + 1
                                    if not c:match("[%d]") then allDigits = false end
                                end
                                isNumericKeypad = (charsetSize <= 10 and allDigits)
                            end
                            if isNumericKeypad then
                                -- skip string-literal processing for numeric keypads
                                seenLit[lit] = true
                                diagReject(lit, "numeric_keypad_skips_strings",
                                    { surface_kind = surf.kind })
                                -- continue via if-wrap below (empty branch)
                            elseif surf.charset then
                                local litCharset = _charsetOf(lit:upper())
                                for c in pairs(litCharset) do
                                    if not surf.charset[c] then
                                        charsetFit = false
                                        missingChar = c
                                        break
                                    end
                                end
                            end
                            if isNumericKeypad then
                                -- no-op, skipped above
                            else
                            -- score literal
                            local lscore = 0
                            if charsetFit then lscore = lscore + 5 end
                            if lit:match("^#") then lscore = lscore + 3 end -- hashtag code
                            if lit:match("^%u+$") and #lit >= 5 then lscore = lscore + 2 end -- ALLCAPS word
                            if lit:match("^%d+$") then lscore = lscore + 2 end -- pure digits
                            -- adjacency: appears near == or string.upper or FireServer
                            local escLit = lit:gsub("[%%%(%)%.%+%-%*%?%[%]%^%$]", "%%%1")
                            local ctx = src:match("[^\n]-" .. escLit .. "[^\n]-")
                            if ctx then
                                if ctx:find("==") then lscore = lscore + 3 end
                                if ctx:find("upper") or ctx:find("lower") then lscore = lscore + 1 end
                                if ctx:find("FireServer") or ctx:find("InvokeServer") then lscore = lscore + 2 end
                                if ctx:find("if%s") then lscore = lscore + 1 end
                            end
                            -- filter: ignore common framework strings
                            local blacklisted = false
                            if lit == "RemoteEvent" or lit == "RemoteFunction" or
                               lit == "LocalPlayer" or lit == "Character" or
                               lit == "HumanoidRootPart" or lit == "false" or lit == "true" then
                                lscore = 0
                                blacklisted = true
                            end
                            -- v20.4 FIX #7: Roblox service names aren't passcodes
                            if _isServiceName(lit) then
                                lscore = 0
                                blacklisted = true
                            end
                            if lscore >= 5 then
                                seenLit[lit] = true
                                table.insert(candidates, {
                                    literal = lit,
                                    score = lscore,
                                    script = ls.script:GetFullName(),
                                    fit = charsetFit,
                                })
                            else
                                -- v20.1: log rejects for diagnostic analysis
                                if blacklisted then
                                    diagReject(lit, "framework_blacklist")
                                elseif not charsetFit then
                                    diagReject(lit, "charset_fail",
                                        { missing = missingChar, surface_kind = surf.kind })
                                else
                                    diagReject(lit, "score_too_low",
                                        { score = lscore, surface_kind = surf.kind })
                                end
                            end
                            end  -- v20.3 FIX #5: close isNumericKeypad else
                        end
                    end
                end
                -- numeric array literals: {7,4,8,3,9,1,2,6,4,3}
                for inner in src:gmatch("{%s*([%d%s,%-]+)%s*}") do
                    local nums = {}
                    for num in inner:gmatch("%-?%d+") do
                        table.insert(nums, num)
                    end
                    if #nums >= 4 and #nums <= 20 then
                        local joined = table.concat(nums, ",")
                        if not seenLit[joined] then
                            seenLit[joined] = true
                            local lscore = 4
                            -- check charset fit for numeric surfaces
                            if surf.names then
                                local allIn = true
                                for _, nm in ipairs(nums) do
                                    if not surf.names[nm] then allIn = false; break end
                                end
                                if allIn then lscore = lscore + 5 end
                            end
                            table.insert(candidates, {
                                literal = "[" .. joined .. "]",
                                score = lscore,
                                script = ls.script:GetFullName(),
                                fit = true,
                                isArray = true,
                            })
                        end
                    end
                end
                -- string array literals: {"P","E","Y","T","O","N"}
                for inner in src:gmatch('{%s*("[^}]+)%s*}') do
                    local chars = {}
                    for ch in inner:gmatch('"([^"]+)"') do
                        table.insert(chars, ch)
                    end
                    if #chars >= 3 and #chars <= 20 then
                        local joined = table.concat(chars, ",")
                        if not seenLit[joined] then
                            seenLit[joined] = true
                            local lscore = 4
                            local allIn = false
                            local identCount = 0
                            for _, ch in ipairs(chars) do
                                if _looksLikeIdentifier(ch) then
                                    identCount = identCount + 1
                                end
                            end
                            if surf.names then
                                allIn = true
                                for _, nm in ipairs(chars) do
                                    if not surf.names[nm:upper()] then allIn = false; break end
                                end
                                if allIn then lscore = lscore + 5 end
                            end
                            -- v20.4 FIX #8: identifier-style array without name-fit = enum/config, not puzzle
                            if identCount == #chars and not allIn then
                                diagReject("[" .. joined:sub(1, 40) .. "]",
                                    "enum_array_no_name_fit",
                                    { surface_kind = surf.kind, script = ls.script:GetFullName() })
                                -- skip this candidate entirely
                            else
                                table.insert(candidates, {
                                    literal = "[" .. joined .. "]",
                                    score = lscore,
                                    script = ls.script:GetFullName(),
                                    fit = true,
                                    isArray = true,
                                })
                            end
                        end
                    end
                end
            end
            -- v20.11.4: PASSCODE SUGGESTIONS (READ-ONLY INTEL — NEVER AUTO-FIRED)
            -- for numeric keypads, surface suggested codes derived from the badge id
            -- and common patterns. these are hints only — you type them manually.
            if surf.kind == "touch" or surf.kind == "click" or surf.kind == "proximity" then
                local isNumericKeypad = false
                if surf.charset then
                    local charsetSize = 0
                    local allDigits = true
                    for c in pairs(surf.charset) do
                        charsetSize = charsetSize + 1
                        if not c:match("[%d]") then allDigits = false end
                    end
                    isNumericKeypad = (charsetSize <= 10 and allDigits)
                end
                if isNumericKeypad then
                    local badgeStr = badgeId and tostring(badgeId) or ""
                    local suggestions = {}
                    -- badge-id suffixes (last 2, 3, 4 digits)
                    for len = 2, 4 do
                        if #badgeStr >= len then
                            local sub = badgeStr:sub(-len)
                            if sub:match("^%d+$") then
                                table.insert(suggestions, sub)
                            end
                        end
                    end
                    -- full badge id if short enough
                    if #badgeStr >= 3 and #badgeStr <= 8 and badgeStr:match("^%d+$") then
                        table.insert(suggestions, badgeStr)
                    end
                    -- reversed badge id
                    if #badgeStr >= 3 and #badgeStr <= 8 then
                        local rev = badgeStr:reverse()
                        if rev:match("^%d+$") then
                            table.insert(suggestions, rev)
                        end
                    end
                    -- common 4-digit patterns
                    for _, common in ipairs({ "1234", "0000", "12345", "7777", "9999", "4321", "1111", "2222" }) do
                        table.insert(suggestions, common)
                    end
                    -- dedupe suggestions
                    local seenSugg = {}
                    for _, s in ipairs(suggestions) do
                        if not seenSugg[s] and s:match("^%d+$") and #s >= 2 and #s <= 8 then
                            seenSugg[s] = true
                            local lit = "[" .. s .. "]"
                            if not seenLit[lit] then
                                seenLit[lit] = true
                                table.insert(candidates, {
                                    literal = lit,
                                    score = 3,  -- below extracted literals, so they rank after real finds
                                    script = "suggested (badge-id / common pattern)",
                                    fit = true,
                                    isArray = true,
                                    suggested = true,
                                })
                            end
                        end
                    end
                end
            end

            table.sort(candidates, function(a, b) return a.score > b.score end)
            if #candidates > 8 then
                for i = #candidates, 9, -1 do candidates[i] = nil end
            end
            -- v20.3 FIX #4: drop candidates coming from animation scripts
            if #candidates > 0 then
                local filtered = {}
                for _, c in ipairs(candidates) do
                    if _isAnimationScript(c.script) then
                        diagReject(tostring(c.literal or "?"), "animation_script_source",
                            { script = c.script })
                    else
                        table.insert(filtered, c)
                    end
                end
                candidates = filtered
            end
            if #candidates > 0 then
                -- compute proximity to player
                local prox = nil
                local hrp = LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
                if hrp and surf.pos then
                    prox = (hrp.Position - surf.pos).Magnitude
                end
                table.insert(results, {
                    surface = surf,
                    listeners = listenerScripts,
                    candidates = candidates,
                    proximity = prox,
                })
            end
            end  -- v20.3 FIX #3: close default-parent-name else branch
        end
        -- rank results: player-proximity first (closest wins), then candidate score
        table.sort(results, function(a, b)
            local ap = a.proximity or 1e9
            local bp = b.proximity or 1e9
            if ap ~= bp then return ap < bp end
            return (a.candidates[1] and a.candidates[1].score or 0) >
                   (b.candidates[1] and b.candidates[1].score or 0)
        end)
        return results
    end

    -- ========================================================================
    -- v20.2: SPATIAL BINDER — bind each remote to physical anchor(s)
    -- never commits to a single answer. emits ranked candidates with confidence
    -- and the SIGNAL that produced each binding, so you can see why it thinks
    -- what it thinks. signals:
    --   [script-parent] — callsite's nearest BasePart ancestor
    --   [touch-coupling] — callsite connects .Touched on a part AND fires remote
    --   [click-coupling] — same for ClickDetector.MouseClick
    --   [prox-coupling]  — same for ProximityPrompt.Triggered
    --   [symbolic-ref]   — callsite calls FindFirstChild("<partName>") where part exists in workspace
    --   [netcorr-pos]    — captured fire-position from a prior NetCorr session
    -- ========================================================================
    local function _nearestBasePart(inst)
        local cur = inst
        local depth = 0
        while cur and depth < 12 do
            if cur:IsA("BasePart") then return cur end
            cur = cur.Parent
            depth = depth + 1
        end
        return nil
    end

    local function _collectWorkspacePartNames(cache)
        if cache._done then return cache end
        local n = 0
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n > MAX_WS_DESC then break end
            if n % 400 == 0 then yield() end
            if d:IsA("BasePart") and d.Name and #d.Name >= 4 and #d.Name <= 40 then
                -- skip default/template names
                local nm = d.Name
                if nm ~= "Part" and nm ~= "Union" and nm ~= "MeshPart"
                   and nm ~= "Handle" and nm ~= "Head" and nm ~= "Torso"
                   and not nm:match("^Right") and not nm:match("^Left") then
                    cache.byName[nm] = cache.byName[nm] or d
                end
            end
        end
        cache._done = true
        return cache
    end

    local function bindRemoteAnchors(remoteHits, scripts, cancelled)
        local bindings = {}
        if not remoteHits or #remoteHits == 0 then return bindings end
        local partNameCache = { byName = {}, _done = false }
        _collectWorkspacePartNames(partNameCache)

        -- cap to top 12 remotes to keep this bounded
        for ri, rh in ipairs(remoteHits) do
            if ri > 12 then break end
            if cancelled and cancelled() then return bindings end
            yield()

            local remoteShortName = rh.path:match("([^%.]+)$") or rh.path
            local escShort = remoteShortName:gsub("[%%%(%)%.%+%-%*%?%[%]%^%$]", "%%%1")
            local anchors = {}
            local seenAnchor = {}

            -- v20.6 FIX #18: evidence-weighted confidence
            -- same anchor found via multiple independent sources → cumulative boost
            local function addAnchor(signal, confidence, partPath, pos, extra)
                local key = signal .. "|" .. (partPath or "nil")
                if seenAnchor[key] then
                    -- boost existing anchor: log-scaled by evidence count
                    local entry = seenAnchor[key]
                    entry.count = entry.count + 1
                    local boost = 1 + math.log(entry.count)
                    entry.anchor.confidence = math.floor(confidence * boost + 0.5)
                    entry.anchor.evidenceCount = entry.count
                    -- append extra source note if new script
                    if extra and extra.script and entry.anchor.sources then
                        local newSrc = extra.script
                        local seen = false
                        for _, src in ipairs(entry.anchor.sources) do
                            if src == newSrc then seen = true; break end
                        end
                        if not seen and #entry.anchor.sources < 5 then
                            table.insert(entry.anchor.sources, newSrc)
                        end
                    end
                    return
                end
                local a = {
                    signal = signal,
                    confidence = confidence,
                    partPath = partPath,
                    pos = pos,
                    evidenceCount = 1,
                    sources = extra and extra.script and { extra.script } or {},
                }
                if extra then for k, v in pairs(extra) do a[k] = v end end
                seenAnchor[key] = { count = 1, anchor = a }
                table.insert(anchors, a)
            end

            -- signal 1-5: script-level binding
            for si, s in ipairs(scripts) do
                if si % 50 == 0 then yield() end
                if cancelled and cancelled() then break end
                local src = safeSource(s)
                if src and src:find(remoteShortName, 1, true) then
                    -- confirm it's an actual callsite
                    local isCallsite = src:find(escShort .. "%s*[:%.]%s*FireServer")
                                   or src:find(escShort .. "%s*[:%.]%s*InvokeServer")
                                   or src:find(escShort .. "%s*[:%.]%s*Fire%s*%(")
                    if isCallsite then
                        -- [script-parent] walk the script's ancestor chain
                        local parentPart = _nearestBasePart(s)
                        if parentPart then
                            local ok, pos = pcall(function() return parentPart.Position end)
                            addAnchor("script-parent", 4,
                                parentPart:GetFullName(), ok and pos or nil,
                                { script = s:GetFullName() })
                        end

                        -- [touch-coupling] look for .Touched:Connect in same script
                        for touchedVar in src:gmatch("([%w_]+)%.Touched%s*:%s*Connect") do
                            -- try to resolve touchedVar → workspace part by name match
                            if partNameCache.byName[touchedVar] then
                                local p = partNameCache.byName[touchedVar]
                                local ok, pos = pcall(function() return p.Position end)
                                addAnchor("touch-coupling", 7,
                                    p:GetFullName(), ok and pos or nil,
                                    { script = s:GetFullName(), var = touchedVar })
                            end
                        end

                        -- [click-coupling]
                        for clickVar in src:gmatch("([%w_]+)%.MouseClick%s*:%s*Connect") do
                            if partNameCache.byName[clickVar] then
                                local p = partNameCache.byName[clickVar]
                                local ok, pos = pcall(function() return p.Position end)
                                addAnchor("click-coupling", 7,
                                    p:GetFullName(), ok and pos or nil,
                                    { script = s:GetFullName(), var = clickVar })
                            end
                        end

                        -- [prox-coupling]
                        for proxVar in src:gmatch("([%w_]+)%.Triggered%s*:%s*Connect") do
                            if partNameCache.byName[proxVar] then
                                local p = partNameCache.byName[proxVar]
                                local ok, pos = pcall(function() return p.Position end)
                                addAnchor("prox-coupling", 7,
                                    p:GetFullName(), ok and pos or nil,
                                    { script = s:GetFullName(), var = proxVar })
                            end
                        end

                        -- [symbolic-ref] FindFirstChild("PartName") / WaitForChild("PartName")
                        for refName in src:gmatch('FindFirstChild%s*%(%s*"([^"]+)"') do
                            if partNameCache.byName[refName] and #refName >= 4 then
                                local p = partNameCache.byName[refName]
                                local ok, pos = pcall(function() return p.Position end)
                                addAnchor("symbolic-ref", 5,
                                    p:GetFullName(), ok and pos or nil,
                                    { script = s:GetFullName(), ref = refName })
                            end
                        end
                        for refName in src:gmatch('WaitForChild%s*%(%s*"([^"]+)"') do
                            if partNameCache.byName[refName] and #refName >= 4 then
                                local p = partNameCache.byName[refName]
                                local ok, pos = pcall(function() return p.Position end)
                                addAnchor("symbolic-ref", 5,
                                    p:GetFullName(), ok and pos or nil,
                                    { script = s:GetFullName(), ref = refName })
                            end
                        end
                    end
                end
            end

            -- [netcorr-pos] capture positions from prior badge-pop handshakes
            if NetCorr and NetCorr.badgeHandshakes then
                for _, hs in pairs(NetCorr.badgeHandshakes) do
                    for _, entry in ipairs(hs or {}) do
                        if entry.remote and entry.pos
                           and tostring(entry.remote):find(remoteShortName, 1, true) then
                            addAnchor("netcorr-pos", 9,
                                "(captured fire)",
                                Vector3.new(entry.pos.X, entry.pos.Y, entry.pos.Z),
                                { captured_at = entry.t })
                        end
                    end
                end
            end

            table.sort(anchors, function(a, b) return a.confidence > b.confidence end)
            if #anchors > 6 then
                for i = #anchors, 7, -1 do anchors[i] = nil end
            end

            if #anchors > 0 then
                table.insert(bindings, {
                    remotePath = rh.path,
                    remoteName = remoteShortName,
                    token = rh.token,
                    anchors = anchors,
                })
            end
        end
        return bindings
    end

    -- ========================================================================
    -- v20.2: LEGITIMATE REPLAY MACRO GENERATOR
    -- formats a corpus handshake into a clean copy-pasteable Luau snippet.
    -- includes CFrame teleports, task.wait between fires, and a badge-poll tail
    -- so the executor knows when the handshake succeeded.
    -- ========================================================================
    local function generateReplayMacro(badgeId, handshakeEntries, badgeName)
        if not handshakeEntries or #handshakeEntries == 0 then return nil end
        local lines = {}
        local function emit(s) table.insert(lines, s) end

        emit(string.format("-- 📋 LEGITIMATE REPLAY MACRO · badge %d (%s)",
            badgeId, tostring(badgeName or "?"):sub(1, 40)))
        emit("-- auto-generated from captured handshake. paste into executor and run.")
        emit("local LP = game:GetService(\"Players\").LocalPlayer")
        emit("local TS = game:GetService(\"TeleportService\")")
        emit("local BS = game:GetService(\"BadgeService\")")
        emit("")
        emit("local function tp(x, y, z)")
        emit("    local c = LP.Character or LP.CharacterAdded:Wait()")
        emit("    local hrp = c:WaitForChild(\"HumanoidRootPart\")")
        emit("    hrp.CFrame = CFrame.new(x, y, z)")
        emit("end")
        emit("")

        local prevClock = nil
        for i, e in ipairs(handshakeEntries) do
            -- delay from previous fire
            if prevClock and e.clock then
                local dt = e.clock - prevClock
                if dt > 0.1 then
                    emit(string.format("task.wait(%.2f)", math.min(dt, 10.0)))
                end
            end
            -- teleport before first fire if position captured
            if i == 1 and e.pos then
                emit(string.format("tp(%.1f, %.1f, %.1f)", e.pos.X, e.pos.Y, e.pos.Z))
                emit("task.wait(0.5) -- let server register position")
            end
            -- emit the fire
            local method = e.method or "FireServer"
            local args = e.args or ""
            local path = e.remote or "?"
            if not path:find("game") then path = path end
            emit(string.format("local ok_%d = pcall(function()", i))
            emit(string.format("    %s:%s(%s)", path, method, args))
            emit("end)")
            if e.pos then
                emit(string.format("-- fired at (%.0f, %.0f, %.0f)",
                    e.pos.X, e.pos.Y, e.pos.Z))
            end
            prevClock = e.clock
        end

        emit("")
        emit("-- badge poll tail — confirms the replay worked")
        emit(string.format("local gotIt = false"))
        emit(string.format("for i = 1, 10 do"))
        emit(string.format("    task.wait(1)"))
        emit(string.format("    local ok, has = pcall(function() return BS:UserHasBadgeAsync(LP.UserId, %d) end)",
            badgeId))
        emit(string.format("    if ok and has then gotIt = true break end"))
        emit(string.format("end"))
        emit(string.format("print(gotIt and \"✓ replay worked\" or \"✗ replay did not pop badge\")"))
        return table.concat(lines, "\n")
    end

    -- ========================================================================
    -- SPATIAL CLUSTERING · group nearby hits into hotspots
    -- ========================================================================
    local function clusterHits(items, radius)
        radius = radius or 50
        local clusters = {}
        for _, item in ipairs(items) do
            if item.pos then
                local matched = false
                for _, c in ipairs(clusters) do
                    local d = (c.center - item.pos).Magnitude
                    if d <= radius then
                        table.insert(c.items, item)
                        -- update center as running average
                        c.center = (c.center * (#c.items - 1) + item.pos) / #c.items
                        matched = true
                        break
                    end
                end
                if not matched then
                    table.insert(clusters, { center = item.pos, items = { item } })
                end
            end
        end
        table.sort(clusters, function(a, b) return #a.items > #b.items end)
        return clusters
    end

    -- v20.6 FIX #20 + v20.7 FIX #22: workspace role classifier
    -- v20.7 adds REWARD-PEDESTAL detection for UGC-pedestal patterns
    local function _classifyWorkspaceRole(inst)
        if not inst or typeof(inst) ~= "Instance" then return "?" end
        -- v20.7 FIX #22: REWARD-PEDESTAL — any node inside a *Pedestal* / *Altar* / *Shrine* container
        -- OR a node that IS a model named with pedestal keywords
        local parent = inst.Parent
        local depth = 0
        while parent and depth < 8 do
            local pname = parent.Name:lower()
            if pname:find("pedestal") or pname:find("altar") or pname:find("shrine")
               or pname:find("podium") or pname:find("ugcpedestal") then
                -- bonus: check if sibling has CheckRemote → high confidence
                if parent:FindFirstChild("CheckRemote")
                   or parent:FindFirstChild("ClaimRemote")
                   or parent:FindFirstChild("CollectRemote") then
                    return "REWARD-PEDESTAL"
                end
                return "REWARD-PEDESTAL"
            end
            parent = parent.Parent
            depth = depth + 1
        end
        -- node itself is pedestal-named
        local nm = inst.Name:lower()
        if nm:find("pedestal") or nm:find("altar") or nm:find("shrine")
           or nm:find("ugcpedestal") then
            return "REWARD-PEDESTAL"
        end
        -- REWARD: inside gear/tool container
        parent = inst.Parent
        depth = 0
        while parent and depth < 6 do
            if parent:IsA("Tool") or parent:IsA("Accessory")
               or parent:IsA("HopperBin") or parent:IsA("BackpackItem") then
                return "REWARD"
            end
            parent = parent.Parent
            depth = depth + 1
        end
        -- TRIGGER: has interaction child
        if inst:FindFirstChildOfClass("ProximityPrompt")
           or inst:FindFirstChildOfClass("ClickDetector") then
            return "TRIGGER"
        end
        -- STATE: has quest-marker attributes
        local ok, attrs = pcall(function() return inst:GetAttributes() end)
        if ok and attrs then
            for k, _ in pairs(attrs) do
                local lk = tostring(k):lower()
                if lk:find("quest") or lk:find("stage") or lk:find("step")
                   or lk:find("badge") or lk:find("complete") or lk:find("claim")
                   or lk:find("unlock") or lk:find("progress") then
                    return "STATE"
                end
            end
        end
        -- CONTAINER: folder/model with many diverse children
        if (inst:IsA("Folder") or inst:IsA("Model"))
           and #inst:GetChildren() >= 5 then
            local kinds = {}
            for _, c in ipairs(inst:GetChildren()) do kinds[c.ClassName] = true end
            local n = 0
            for _ in pairs(kinds) do n = n + 1 end
            if n >= 3 then return "CONTAINER" end
        end
        -- STRUCTURE: plain basepart
        if inst:IsA("BasePart") then return "STRUCTURE" end
        return "OTHER"
    end

    -- v20.7 FIX #29: structural collectible detection
    -- v20.8.10 FIX #35: PascalCase token-match instead of substring match.
    -- the bug: "WhiteMarkings" matched "item" because "wh[item]arkings" contains
    -- it as a substring. "Phantom" would've matched "ant". garbage.
    -- new approach: split name on uppercase boundaries + underscores + hyphens,
    -- stem plural endings, require a full token to equal a keyword.
    local COLLECTIBLE_FOLDER_PATTERNS = {
        "scavenger", "collect", "trophy", "trophies", "item", "items",
        "nymph", "gem", "coin", "token", "orb", "crystal", "fragment",
        "treasure", "pickup", "hunt", "collectible", "medallion",
        "artifact", "relic", "shard",
    }
    -- plural stemmer (coins → coin, trophies → trophy, items → item)
    local function _stemPlural(s)
        if #s > 4 and s:sub(-3) == "ies" then return s:sub(1, -4) .. "y" end
        if #s > 3 and s:sub(-2) == "es" then return s:sub(1, -3) end
        if #s > 2 and s:sub(-1) == "s"  then return s:sub(1, -2) end
        return s
    end
    -- normalized keyword set for O(1) exact-match lookup
    local _COLLECTIBLE_KW = {}
    for _, pat in ipairs(COLLECTIBLE_FOLDER_PATTERNS) do
        _COLLECTIBLE_KW[_stemPlural(pat)] = true
    end
    -- split "ScavengerHunt" → ["scavenger", "hunt"]
    -- split "quest_items" → ["quest", "items"]
    -- split "nymph-drops" → ["nymph", "drops"]
    local function _nameSegments(name)
        local segs = {}
        -- normalize separators to uppercase boundaries first
        local norm = name:gsub("[_%-]", " ")
        -- split on space OR insert a space before each uppercase letter
        norm = norm:gsub("([a-z0-9])([A-Z])", "%1 %2")
        for seg in norm:gmatch("[%w]+") do
            if #seg >= 2 then table.insert(segs, seg:lower()) end
        end
        return segs
    end
    -- returns the matched keyword (stemmed) or nil
    local function _matchCollectibleKeyword(name)
        -- fast whole-name check (handles "Items", "Collectibles", "Nymphs")
        local wholeStem = _stemPlural(name:lower())
        if _COLLECTIBLE_KW[wholeStem] then return wholeStem end
        -- token walk
        for _, seg in ipairs(_nameSegments(name)) do
            local stem = _stemPlural(seg)
            if _COLLECTIBLE_KW[stem] then return stem end
        end
        return nil
    end
    -- ═════════════════════════════════════════════════════════════════════
    -- v20.9 FIX #36: STRUCTURAL FINGERPRINT PASS
    -- fires when badge metadata is sparse (empty description, generic name).
    -- three structural sources that yield signal WITHOUT text info:
    --   A. PlayerGui text scrape — quest HUDs always have descriptive text
    --   B. BadgeService:AwardBadge call-site fingerprinting
    --   C. peer hotspot clustering — other players stationary = doing quest
    -- feeds all three as supplementary tokens/anchors into the correlator.
    -- ═════════════════════════════════════════════════════════════════════

    -- A. PlayerGui text scrape
    -- walks LocalPlayer.PlayerGui, collects all text from TextLabel/Button/Box,
    -- filters to quest-ish phrases, extracts tokens.
    local _QUEST_UI_WORDS = {
        "claim", "collect", "reward", "quest", "progress", "complete",
        "unlock", "earn", "reach", "find", "defeat", "touch", "interact",
        "trophy", "trophies", "gem", "nymph", "orb", "coin", "shard",
        "fragment", "artifact", "relic", "pedestal", "summit", "peak",
        "next", "goal", "objective", "mission", "task", "challenge",
        "level", "wave", "boss", "biome", "zone", "finish", "conquer",
        "survive", "escape",
    }
    local function _scrapeUIText(cancelled)
        local out = { tokens = {}, phrases = {}, sources = {} }
        local tokenSet = {}
        local pg = LocalPlayer:FindFirstChild("PlayerGui")
        if not pg then return out end
        local n = 0
        for _, d in ipairs(pg:GetDescendants()) do
            n = n + 1
            if n > 4000 then break end
            if n % 400 == 0 then
                if cancelled and cancelled() then return out end
                yield()
            end
            if (d:IsA("TextLabel") or d:IsA("TextButton") or d:IsA("TextBox")) then
                local ok, txt = pcall(function() return d.Text end)
                if ok and txt and #txt >= 4 and #txt <= 300 then
                    local lower = txt:lower()
                    -- quest-ish?
                    local isQuestish = false
                    for _, w in ipairs(_QUEST_UI_WORDS) do
                        if lower:find(w, 1, true) then isQuestish = true; break end
                    end
                    if isQuestish then
                        table.insert(out.phrases, txt:sub(1, 120))
                        table.insert(out.sources, d:GetFullName():sub(1, 80))
                        for tok in lower:gmatch("[%a][%a']+") do
                            if #tok >= 4 and #tok <= 20 and not tokenSet[tok] then
                                tokenSet[tok] = true
                                table.insert(out.tokens, tok)
                            end
                        end
                    end
                end
            end
        end
        return out
    end

    -- B. BadgeService:AwardBadge call-site fingerprint
    -- finds every award call in loaded scripts, extracts surrounding context
    -- (remotes referenced, attributes checked, touched targets). each site
    -- is a "quest terminus" — the code block that fires AN award.
    local _AWARD_SITE_PATTERNS = {
        "BadgeService%s*:%s*AwardBadge",
        ":AwardBadge%s*%(",
        "BadgeService%s*:%s*AwardBadgeAsync",
    }
    local function _findAwardBadgeSites(scripts, cancelled)
        local sites = {}
        if not scripts then return sites end
        local MAX_SCRIPTS = 150
        local MAX_SITES = 30
        local MAX_SRC = 500000
        local t0 = os.clock()
        for si, s in ipairs(scripts) do
            if si > MAX_SCRIPTS or #sites >= MAX_SITES then break end
            if si % 20 == 0 then
                if (os.clock() - t0) > 3 then break end
                if cancelled and cancelled() then break end
                yield()
            end
            local src = safeSource(s)
            if src and #src < MAX_SRC then
                local scriptPath = s:GetFullName()
                for _, pat in ipairs(_AWARD_SITE_PATTERNS) do
                    local initAt = 1
                    while #sites < MAX_SITES do
                        local a, b = src:find(pat, initAt)
                        if not a then break end
                        -- ±400 chars context
                        local lo = math.max(1, a - 400)
                        local hi = math.min(#src, b + 400)
                        local ctx = src:sub(lo, hi)
                        -- extract nearby remote refs
                        local nearRemotes = {}
                        for rem in ctx:gmatch("([%w_]+):FireServer") do
                            table.insert(nearRemotes, rem)
                        end
                        for rem in ctx:gmatch("([%w_]+):InvokeServer") do
                            table.insert(nearRemotes, rem)
                        end
                        -- extract nearby attribute checks
                        local nearAttrs = {}
                        for attr in ctx:gmatch(":GetAttribute%s*%(%s*[\"']([%w_]+)[\"']") do
                            table.insert(nearAttrs, attr)
                        end
                        -- extract nearby .Touched / ProximityPrompt refs
                        local nearTouches = {}
                        for tn in ctx:gmatch("([%w_]+)%.Touched") do
                            table.insert(nearTouches, tn)
                        end
                        for pn in ctx:gmatch("([%w_]+)%.Triggered") do
                            table.insert(nearTouches, pn)
                        end
                        -- extract badge id (if literal)
                        local badgeId = ctx:match("AwardBadge%w*%s*%(%s*[%w_%.]+%s*,%s*(%d+)")
                        table.insert(sites, {
                            script = scriptPath,
                            pattern_used = pat,
                            badge_id = badgeId,
                            near_remotes = nearRemotes,
                            near_attrs = nearAttrs,
                            near_touches = nearTouches,
                        })
                        initAt = b + 1
                    end
                end
            end
        end
        return sites
    end

    -- C. peer hotspot clustering
    -- snapshot other players' positions. a player standing in a non-spawn,
    -- non-populated area for the duration of the scan is almost always
    -- engaged with a quest trigger. cluster by proximity.
    local function _scanPeerHotspots()
        local out = { players = {}, clusters = {} }
        for _, p in ipairs(Players:GetPlayers()) do
            if p ~= LocalPlayer and p.Character then
                local hrp = p.Character:FindFirstChild("HumanoidRootPart")
                if hrp then
                    table.insert(out.players, {
                        name = p.Name,
                        pos = hrp.Position,
                    })
                end
            end
        end
        -- cluster: anything within 30 studs collapses into one hotspot
        local CLUSTER_RADIUS = 30
        for _, pe in ipairs(out.players) do
            local assigned = false
            for _, cl in ipairs(out.clusters) do
                if (cl.center - pe.pos).Magnitude < CLUSTER_RADIUS then
                    table.insert(cl.players, pe.name)
                    cl.count = cl.count + 1
                    assigned = true
                    break
                end
            end
            if not assigned then
                table.insert(out.clusters, {
                    center = pe.pos,
                    count = 1,
                    players = { pe.name },
                })
            end
        end
        -- rank by density; drop singleton clusters at spawn-ish altitude
        table.sort(out.clusters, function(a, b) return a.count > b.count end)
        return out
    end

    local function _detectCollectibleGroups(cancelled)
        local groups = {}
        local seenContainers = {}
        -- v20.9.9 FIX #3: dedup containers with the SAME NAME + same child class
        -- + same count. the ItemLocker-style case: a dungeon has 20 rooms, each
        -- with a .ItemLocker folder → 20 identical "collectible group" entries.
        -- collapse to one entry with a count annotation.
        local groupSignatures = {}  -- "containerShort::childClass::count" → first-group index
        local MAX_SCAN = 15000
        local MAX_GROUPS = 8
        local n = 0
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n > MAX_SCAN or #groups >= MAX_GROUPS then break end
            if n % 400 == 0 then
                if cancelled and cancelled() then return groups end
                yield()
            end
            if (d:IsA("Folder") or d:IsA("Model")) and not seenContainers[d] then
                -- v20.8.10 FIX #35: token-match, not substring-match
                local matchedPattern = _matchCollectibleKeyword(d.Name)
                if matchedPattern then
                    local children = d:GetChildren()
                    if #children >= 2 and #children <= 50 then
                        -- homogeneity check
                        local classCounts = {}
                        for _, c in ipairs(children) do
                            classCounts[c.ClassName] = (classCounts[c.ClassName] or 0) + 1
                        end
                        local maxClass, maxCount = nil, 0
                        for cls, count in pairs(classCounts) do
                            if count > maxCount then maxClass = cls; maxCount = count end
                        end
                        if maxCount >= math.floor(#children * 0.5) then
                            -- confidence scoring
                            local confidence = 5  -- base: keyword match
                            if maxCount == #children then confidence = confidence + 3 end  -- fully homogeneous
                            if #children == 8 or #children == 10 or #children == 5 then
                                confidence = confidence + 2  -- round numbers = quest counts
                            end
                            local collectibles = {}
                            for _, c in ipairs(children) do
                                if c.ClassName == maxClass then
                                    local ok, pivot = pcall(function() return c:GetPivot() end)
                                    local pos = (ok and pivot) and pivot.Position or nil
                                    local pp = c:FindFirstChildOfClass("ProximityPrompt")
                                    local cd = c:FindFirstChildOfClass("ClickDetector")
                                    if pp or cd then confidence = confidence + 1 end
                                    table.insert(collectibles, {
                                        name = c.Name,
                                        path = c:GetFullName(),
                                        pos = pos,
                                        interaction = pp and "ProximityPrompt (E)"
                                                   or cd and "ClickDetector"
                                                   or "Touched",
                                    })
                                end
                            end
                            seenContainers[d] = true
                            -- v20.9.9 FIX #3: signature-based dedup. if we've
                            -- already added a group with this name+class+count,
                            -- just bump its instance-count marker instead of
                            -- adding a duplicate entry.
                            local sig = string.format("%s::%s::%d", d.Name, maxClass, #collectibles)
                            if groupSignatures[sig] then
                                local existingIdx = groupSignatures[sig]
                                local existing = groups[existingIdx]
                                existing._instances = (existing._instances or 1) + 1
                                existing._instancePaths = existing._instancePaths or { existing.container }
                                if #existing._instancePaths < 10 then
                                    table.insert(existing._instancePaths, d:GetFullName())
                                end
                            else
                                table.insert(groups, {
                                    container = d:GetFullName(),
                                    containerShort = d.Name,
                                    pattern = matchedPattern,
                                    childClass = maxClass,
                                    count = #collectibles,
                                    confidence = math.min(confidence, 15),
                                    items = collectibles,
                                    _instances = 1,
                                })
                                groupSignatures[sig] = #groups
                            end
                        end
                    end
                end
            end
        end
        return groups
    end

    -- v20.8.7 FIX #28 (proximity-scored):
    -- backward precondition chain tracer. walks claim-remote ← gates ← setters.
    -- SAFETY:
    --   · os.clock() soft timeout (4s total)
    --   · remoteShort sanity-check (rejects short/common words)
    --   · zero lazy-wildcard patterns
    --   · hard caps on every loop
    -- ACCURACY (v20.8.7):
    --   · PROXIMITY SCORING: gates only count if within ±800 chars of a remote
    --     reference in the same script. a gate in an unrelated function 2000
    --     lines away no longer gets flagged. each gate carries a confidence
    --     score 0-10 (10 = within 100 chars of remote, 1 = max distance).
    --   · DEDUP: same attribute referenced in multiple scripts → kept once,
    --     highest-confidence wins.
    --   · gate ranking: callers see the most-likely-real gate first.
    -- COVERAGE:
    --   · numeric attr gates: :GetAttribute("X") >= N
    --   · state attr gates (complete/done/found/target/unlock/ready/collected/obtained)
    --   · count-gates: #container:GetChildren() >= N
    --   · leaderstat-gates: player.leaderstats.X.Value >= N
    --   · CollectionService tag-count gates: #CollectionService:GetTagged("X") >= N
    --   · FindFirstChild presence gates near the remote
    --   · attribute setters (lines firing SetAttribute)
    local _BAD_REMOTE_SHORTS = {
        ["Fire"]=true, ["Event"]=true, ["Remote"]=true, ["Function"]=true,
        ["Bindable"]=true, ["New"]=true, ["Get"]=true, ["Set"]=true, ["Do"]=true,
        ["Run"]=true, ["Load"]=true, ["Save"]=true, ["Init"]=true, ["Main"]=true,
        ["Data"]=true, ["Info"]=true, ["Check"]=true, ["Send"]=true,
    }
    local function _traceBackwardChain(scripts, claimRemotePath, cancelled)
        if not claimRemotePath then return nil end
        if not scripts or #scripts == 0 then return nil end
        local chain = { gates = {}, setters = {}, countGates = {} }
        local remoteShort = claimRemotePath:match("([^%.]+)$") or claimRemotePath
        -- sanity: a 4-char remote name like "Fire" matches half the codebase → bail
        if #remoteShort < 5 or _BAD_REMOTE_SHORTS[remoteShort] then
            return chain
        end
        local MAX_SCRIPTS = 100
        local MAX_GATES = 5
        local MAX_SRC_LEN = 500000
        local TIMEOUT = 4.0
        local t0 = os.clock()
        local seenGate = {}
        local function timeout() return (os.clock() - t0) > TIMEOUT end

        -- step 1: for each script mentioning the remote, SLICE windows around
        -- each remote reference (±800 chars) and only scan those. this kills
        -- the biggest false-positive source: gates in unrelated functions.
        local WINDOW = 800
        local MAX_HITS_PER_SCRIPT = 20
        local bestForAttr = {}  -- attrName -> highest-confidence gate entry
        local bestForCount = {} -- containerKey -> highest-confidence entry

        local function _confidence(distance)
            -- distance 0 → 10, distance 800 → 1
            local score = 10 - math.floor((distance / WINDOW) * 9)
            if score < 1 then score = 1 end
            if score > 10 then score = 10 end
            return score
        end

        local function _registerAttr(attr, entry)
            local existing = bestForAttr[attr]
            if not existing or (entry.confidence or 0) > (existing.confidence or 0) then
                bestForAttr[attr] = entry
            end
        end
        local function _registerCount(key, entry)
            local existing = bestForCount[key]
            if not existing or (entry.confidence or 0) > (existing.confidence or 0) then
                bestForCount[key] = entry
            end
        end

        for si, s in ipairs(scripts) do
            if si > MAX_SCRIPTS then break end
            if si % 20 == 0 then
                if timeout() or (cancelled and cancelled()) then break end
                yield()
            end
            local src = safeSource(s)
            if src and #src < MAX_SRC_LEN then
                local scriptPath = s:GetFullName()
                -- collect all remote hit positions in this script
                local hitPositions = {}
                local searchFrom = 1
                while #hitPositions < MAX_HITS_PER_SCRIPT do
                    local pos = src:find(remoteShort, searchFrom, true)
                    if not pos then break end
                    table.insert(hitPositions, pos)
                    searchFrom = pos + #remoteShort
                end
                if #hitPositions > 0 then
                    -- merge overlapping windows to avoid rescanning the same slice
                    local windows = {}
                    for _, pos in ipairs(hitPositions) do
                        local lo = math.max(1, pos - WINDOW)
                        local hi = math.min(#src, pos + WINDOW)
                        if #windows > 0 and lo <= windows[#windows].hi then
                            windows[#windows].hi = math.max(windows[#windows].hi, hi)
                            windows[#windows].centers[#windows[#windows].centers + 1] = pos
                        else
                            table.insert(windows, { lo = lo, hi = hi, centers = { pos } })
                        end
                    end

                    for _, w in ipairs(windows) do
                        local slice = src:sub(w.lo, w.hi)
                        local sliceOffset = w.lo
                        local function distFromNearestRemote(offsetInSlice)
                            local absPos = sliceOffset + offsetInSlice - 1
                            local best = math.huge
                            for _, c in ipairs(w.centers) do
                                local d = math.abs(c - absPos)
                                if d < best then best = d end
                            end
                            return best
                        end

                        -- A. numeric attribute gates
                        local initAt = 1
                        while true do
                            local a, b, attrName, op, val = slice:find(
                                ":GetAttribute%s*%(%s*[\"']([%w_]+)[\"']%s*%)%s*([=~<>]+)%s*(%-?%d+)",
                                initAt)
                            if not a then break end
                            local conf = _confidence(distFromNearestRemote(a))
                            _registerAttr(attrName, {
                                attribute = attrName, operator = op, threshold = val,
                                script = scriptPath, kind = "numeric-gate",
                                confidence = conf,
                            })
                            initAt = b + 1
                        end

                        -- B. state attribute gates (keyword filter)
                        initAt = 1
                        while true do
                            local a, b, attrName = slice:find(
                                ":GetAttribute%s*%(%s*[\"']([%w_]+)[\"']%s*%)", initAt)
                            if not a then break end
                            local lk = attrName:lower()
                            if lk:find("complete") or lk:find("done") or lk:find("found")
                               or lk:find("target") or lk:find("unlock") or lk:find("ready")
                               or lk:find("collected") or lk:find("obtained") then
                                local conf = _confidence(distFromNearestRemote(a))
                                _registerAttr(attrName, {
                                    attribute = attrName, operator = "boolean/string",
                                    threshold = nil, script = scriptPath, kind = "state-gate",
                                    confidence = conf,
                                })
                            end
                            initAt = b + 1
                        end

                        -- C. #container:GetChildren() OP N
                        initAt = 1
                        while true do
                            local a, b, varName, op, val = slice:find(
                                "#([%w_]+):GetChildren%s*%(%s*%)%s*([=~<>]+)%s*(%-?%d+)", initAt)
                            if not a then break end
                            if tonumber(val) and tonumber(val) > 1 then
                                local conf = _confidence(distFromNearestRemote(a))
                                _registerCount("ch:" .. varName, {
                                    container_var = varName, operator = op, threshold = val,
                                    script = scriptPath, kind = "children-count",
                                    confidence = conf,
                                })
                            end
                            initAt = b + 1
                        end

                        -- D. leaderstats.X.Value OP N
                        initAt = 1
                        while true do
                            local a, b, statName, op, val = slice:find(
                                "leaderstats[%.%[][\"']?([%w_]+)[\"']?[%]%.]*%.Value%s*([=~<>]+)%s*(%-?%d+)",
                                initAt)
                            if not a then break end
                            if tonumber(val) then
                                local conf = _confidence(distFromNearestRemote(a))
                                _registerCount("ls:" .. statName, {
                                    container_var = statName, operator = op, threshold = val,
                                    script = scriptPath, kind = "leaderstat",
                                    confidence = conf,
                                })
                            end
                            initAt = b + 1
                        end

                        -- E. #CollectionService:GetTagged("Tag") OP N
                        initAt = 1
                        while true do
                            local a, b, tagName, op, val = slice:find(
                                "#[%w_]*CollectionService[%w_]*:GetTagged%s*%(%s*[\"']([%w_]+)[\"']%s*%)%s*([=~<>]+)%s*(%-?%d+)",
                                initAt)
                            if not a then break end
                            if tonumber(val) and tonumber(val) > 1 then
                                local conf = _confidence(distFromNearestRemote(a))
                                _registerCount("tag:" .. tagName, {
                                    container_var = tagName, operator = op, threshold = val,
                                    script = scriptPath, kind = "tag-count",
                                    confidence = conf,
                                })
                            end
                            initAt = b + 1
                        end
                    end
                end
            end
        end

        -- flush dedup tables into chain.gates/countGates, highest confidence first
        local gateList = {}
        for _, e in pairs(bestForAttr) do table.insert(gateList, e) end
        table.sort(gateList, function(a, b) return (a.confidence or 0) > (b.confidence or 0) end)
        for i = 1, math.min(MAX_GATES, #gateList) do chain.gates[i] = gateList[i] end

        local countList = {}
        for _, e in pairs(bestForCount) do table.insert(countList, e) end
        table.sort(countList, function(a, b) return (a.confidence or 0) > (b.confidence or 0) end)
        for i = 1, math.min(MAX_GATES, #countList) do chain.countGates[i] = countList[i] end

        -- mark seenGate for setter-search compatibility
        for _, g in ipairs(chain.gates) do seenGate[g.attribute] = true end

        -- step 2: setter search — line-by-line, bounded
        for _, gate in ipairs(chain.gates) do
            if timeout() or (cancelled and cancelled()) then return chain end
            local setterFragment = ":SetAttribute%s*%(%s*[\"']" .. gate.attribute .. "[\"']"
            for si, s in ipairs(scripts) do
                if si > MAX_SCRIPTS then break end
                if si % 40 == 0 then
                    if timeout() then return chain end
                    yield()
                end
                local src = safeSource(s)
                if src and #src < MAX_SRC_LEN
                   and src:find(gate.attribute, 1, true)
                   and src:find(setterFragment) then
                    local nearbyRemote = nil
                    for line in src:gmatch("[^\n]+") do
                        if line:find(setterFragment) then
                            nearbyRemote = line:match("([%w_]+):FireServer")
                                        or line:match("([%w_]+):InvokeServer")
                            break
                        end
                    end
                    table.insert(chain.setters, {
                        attribute = gate.attribute,
                        setter_script = s:GetFullName(),
                        nearby_remote = nearbyRemote,
                    })
                    break
                end
            end
        end
        return chain
    end

    -- resolve a path like "Workspace.X.Y" to an Instance (for post-hoc classification)
    local function _resolveWorkspacePath(path)
        if not path or type(path) ~= "string" then return nil end
        -- strip leading "Workspace." or "game.Workspace."
        local p = path:gsub("^game%.", ""):gsub("^Workspace%.", "")
        local cur = workspace
        for seg in p:gmatch("([^%.]+)") do
            cur = cur:FindFirstChild(seg)
            if not cur then return nil end
        end
        return cur
    end

    local function huntWeirdNames(cancelled, extraPatterns)
        -- walk workspace for parts with suspicious names and potentially
        -- hidden characteristics (invisible, CanTouch=true, in deep sub-folders)
        -- PLAYER-FILTERED: skips anything inside a Player's Character
        -- NOISE-FILTERED: skips default character/accessory/light names
        local found = {}
        local n = 0
        local t0 = os.clock()
        local hrp = LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
        local origin = hrp and hrp.Position

        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n % 400 == 0 then
                if cancelled and cancelled() then return found end
                if (os.clock() - t0) > 8 then return found end
                yield()
            end
            if n > MAX_WS_DESC then break end

            -- PLAYER FILTER: skip character-accessory/body parts
            if isPlayerDescendant(d) or isNoise(d.Name) then
                -- skip entirely (player-part or noise-default)
            else
            local suspPattern = isSuspiciousName(d.Name, extraPatterns)
            if suspPattern then
                local hidden = false
                local touchable = false
                local anchored = false
                local pos
                if d:IsA("BasePart") then
                    hidden = (d.Transparency or 0) > 0.8
                    touchable = d.CanTouch
                    anchored = d.Anchored
                    pos = d.Position
                end

                -- ANOMALY SCORE · the "Well Detector"
                -- +100 if invisible + CanTouch + Anchored + no child scripts
                local anomalyScore = 0
                if hidden then anomalyScore = anomalyScore + 30 end
                if touchable then anomalyScore = anomalyScore + 20 end
                if anchored then anomalyScore = anomalyScore + 15 end
                if d:IsA("BasePart") and (d.CanCollide == false) then anomalyScore = anomalyScore + 10 end
                -- no child scripts = less noise
                local hasScripts = false
                for _, c in ipairs(d:GetChildren()) do
                    if c:IsA("Script") or c:IsA("LocalScript") or c:IsA("ModuleScript") then
                        hasScripts = true; break
                    end
                end
                if not hasScripts and hidden and touchable and anchored then
                    anomalyScore = anomalyScore + 50  -- the perfect "quest trigger" signature
                end

                -- also flag named-numeric siblings (Rock1, Rock2... with a Rock1.BreakEvent)
                local isNamespaceAnomaly = false
                if d.Parent then
                    for _, sib in ipairs(d.Parent:GetChildren()) do
                        if sib ~= d and sib.Name:lower():find(suspPattern, 1, true) then
                            -- siblings share pattern = normal, not anomaly
                            isNamespaceAnomaly = false
                            break
                        end
                    end
                end

                local dist = pos and origin and (pos - origin).Magnitude or nil

                table.insert(found, {
                    path = d:GetFullName(),
                    class = d.ClassName,
                    name = d.Name,
                    suspiciousPattern = suspPattern,
                    hidden = hidden,
                    touchable = touchable,
                    anchored = anchored,
                    anomalyScore = anomalyScore,
                    pos = pos,
                    distance = dist,
                })
            end
            end -- end player-filter else
            if #found >= 80 then break end
        end
        return found
    end

    -- ========================================================================
    -- FEATURE C · DEAD-CODE TIER CLASSIFICATION
    -- ========================================================================
    local function classifyDeadCode(badge, scriptHits, closureHits, triggers, semanticHits)
        -- determines if a badge is "dead-code / archaeology" tier
        local score = 0
        local reasons = {}

        if badge.enabled == false then
            score = score + 10
            table.insert(reasons, "badge disabled (enabled=false)")
        end

        if #scriptHits == 0 and #closureHits == 0 and #triggers == 0 and #semanticHits == 0 then
            score = score + 5
            table.insert(reasons, "zero code references anywhere")
        end

        -- generic event-marker detection (universal, pattern-based)
        local desc = (badge.description or ""):lower()
        local lowName = (badge.name or ""):lower()
        local combined = desc .. " " .. lowName
        for _, m in ipairs(GENERIC_EVENT_MARKERS) do
            if combined:find(m, 1, true) then
                score = score + 2
                table.insert(reasons, "description contains event-marker: '" .. m .. "'")
                break
            end
        end

        -- past-time detection: any year reference older than current-year-1 = likely dead
        local yearRefs = {}
        for yr in desc:gmatch("[12][90]%d%d") do table.insert(yearRefs, tonumber(yr)) end
        local now = tonumber(os.date("%Y")) or 2026
        for _, yr in ipairs(yearRefs) do
            if yr <= now - 1 then
                score = score + 3
                table.insert(reasons, "description mentions past year: " .. yr)
                break
            end
        end

        -- past-period detection: "Season N" / "Chapter N" etc. without "current"
        -- is signal of a past time-bound content
        if desc:find("season%s+%d+", 1, false) or desc:find("chapter%s+%d+", 1, false)
           or desc:find("episode%s+%d+", 1, false) or desc:find("act%s+%d+", 1, false) then
            score = score + 1
            table.insert(reasons, "description references numbered period (season/chapter/etc)")
        end

        -- very-high award count + no recent growth = dead
        if badge.awardedCount and badge.awardedCount > 10000 and #scriptHits == 0 then
            score = score + 1
            table.insert(reasons, string.format("high award-count (%d) but no live code", badge.awardedCount))
        end

        -- v20.7 FIX #25: SERVER-AUTH LIVE RESCUE
        local hasUGCPedestalInfra = false
        pcall(function()
            for _, d in ipairs(workspace:GetChildren()) do
                local nm = d.Name:lower()
                if nm:find("pedestal") or nm:find("ugcpedestal")
                   or nm:find("altar") or nm:find("shrine") then
                    hasUGCPedestalInfra = true
                    break
                end
            end
        end)
        local isServerAuthLive = badge.enabled and (badge.awardedCount or 0) > 100
                                 and hasUGCPedestalInfra and #scriptHits == 0
        if isServerAuthLive then
            score = math.max(0, score - 6)
            table.insert(reasons, "SERVER-AUTH live rescue: pedestal infra + enabled + awards")
        end

        -- v20.8 FIX #16: TIME-GATE EXPIRED DETECTION
        -- scan semantic matches for UnixTimestamp <= <literal> patterns
        -- if the literal is in the past, badge is DEAD-TIME-GATED regardless of flags
        local isTimeGatedExpired = false
        local expiredTs = nil
        local nowTs = os.time()
        for _, hit in ipairs(semanticHits or {}) do
            local ctx = hit.context or hit.snippet or ""
            if type(ctx) == "string" then
                -- match: UnixTimestamp <= 1790614800 OR UnixTimestamp < 1790614800
                for ts in ctx:gmatch("UnixTimestamp%s*<=?%s*(%d+)") do
                    local tsNum = tonumber(ts)
                    if tsNum and tsNum > 1500000000 and tsNum < 2500000000 then
                        if tsNum < nowTs then
                            isTimeGatedExpired = true
                            expiredTs = tsNum
                            break
                        end
                    end
                end
            end
            if isTimeGatedExpired then break end
        end
        if isTimeGatedExpired then
            score = score + 10  -- force into DEAD tier
            local daysExpired = math.floor((nowTs - expiredTs) / 86400)
            table.insert(reasons, string.format(
                "TIME-GATE EXPIRED: UnixTimestamp gate %d passed %d days ago",
                expiredTs, daysExpired))
            isServerAuthLive = false  -- override live-rescue
        end

        local tier
        if isTimeGatedExpired then tier = "💀 DEAD-TIME-GATED (expired)"
        elseif isServerAuthLive then tier = "✓ LIVE SERVER-AUTH"
        elseif score >= 8 then tier = "💀 DEAD-CODE / ARCHAEOLOGY"
        elseif score >= 4 then tier = "⚠ LIKELY-DEAD / PARTIAL"
        elseif score >= 2 then tier = "? UNCERTAIN"
        else tier = "✓ LIVE"
        end

        return tier, score, reasons
    end

    -- ========================================================================
    -- FEATURE D · TREASURE-MAP BLOCK
    -- ========================================================================
    local function buildTreasureMap(badge, descriptionData, weirdHints, hints, remoteHits)
        local out = {}
        local function push(s) out[#out + 1] = s end

        push("▶ TREASURE MAP · description → environment mapping:")
        push("")

        -- description keywords
        push("  📜 DESCRIPTION CLUES:")
        if #descriptionData.properNouns > 0 then
            push("     proper nouns: " .. table.concat(descriptionData.properNouns, ", "))
        end
        if #descriptionData.phrases > 0 then
            push("     phrases: " .. table.concat(descriptionData.phrases, " / "))
        end
        if #descriptionData.eventRefs > 0 then
            push("     event-signals: " .. table.concat(descriptionData.eventRefs, " · "))
        end
        if #descriptionData.periodRefs > 0 then
            push("     period-refs: " .. table.concat(descriptionData.periodRefs, ", "))
        end
        if #descriptionData.yearRefs > 0 then
            push("     year-refs: " .. table.concat(descriptionData.yearRefs, ", "))
        end
        if #descriptionData.markers > 0 then
            push("     markers: " .. table.concat(descriptionData.markers, ", "))
        end
        push("")

        -- workspace-match coordinates
        -- v20.8.4 FIX #30: dedup by path+pos, skip (0,0,0) origin-garbage hints
        -- (Terrain-parented prompts report (0,0,0) because Terrain lives at origin;
        --  those are useless for teleport and spammed the walkthrough as duplicates.)
        local coords = {}
        local seenCoords = {}
        local function _pushCoord(c)
            if not c.pos then return end
            -- skip origin garbage: anything within 1 stud of (0,0,0)
            if math.abs(c.pos.X) < 1 and math.abs(c.pos.Y) < 1 and math.abs(c.pos.Z) < 1 then return end
            -- v20.17.1: never emit decorative geometry as a walkthrough step
            local lp = tostring(c.path or ""):lower()
            if lp:find(".fish.", 1, true) or lp:find("koifish", 1, true)
               or lp:find(".screen.", 1, true) or lp:find("displayprizes", 1, true)
               or lp:find(".effects.", 1, true) or lp:find("cherryblossomstage.stage", 1, true) then
                return
            end
            local key = string.format("%s|%d,%d,%d", c.path or "", math.floor(c.pos.X), math.floor(c.pos.Y), math.floor(c.pos.Z))
            if seenCoords[key] then return end
            seenCoords[key] = true
            table.insert(coords, c)
        end
        for _, h in ipairs(hints or {}) do
            if h.pos then
                _pushCoord({ name = h.match, path = h.path, pos = h.pos, touchable = h.touchable, source = "keyword", suspPattern = h.suspiciousPattern or h.suspPattern })
            end
        end
        for _, w in ipairs(weirdHints or {}) do
            if w.pos then
                _pushCoord({ name = w.name, path = w.path, pos = w.pos, touchable = w.touchable, suspPattern = w.suspiciousPattern, hidden = w.hidden, anomalyScore = w.anomalyScore, source = "weird" })
            end
        end

        if #coords > 0 then
            push("  🗺 STEP-BY-STEP WALKTHROUGH:")
            -- v20.9.6 FIX #48b: nseq boost per-coord so the right badge's
            -- Quest<N>* items float to the top of the treasure map.
            -- v20.10.0 FIX #12: hard-filter zero-nseq when numbered badge has
            -- matches, then sort ties by trailing numeric suffix ascending so
            -- Checkpoint_1 → Checkpoint_14 renders in the right order.
            local badgeNameForNseq = badge and badge.name or ""
            local function _coordNseq(c)
                local text = (c.path or "") .. " " .. (c.name or "")
                local lower = text:lower()
                for prefix, num in badgeNameForNseq:gmatch("([%a][%a]+)%s*(%d+)") do
                    local p = prefix:lower()
                    if #p >= 3 and #num >= 1 then
                        if lower:find(p .. num, 1, true) then return 80 end
                    end
                end
                return 0
            end
            -- compute nseq once per coord
            for _, c in ipairs(coords) do c._nseq = _coordNseq(c) end
            -- FIX #12: if badge is numbered AND any coord matches, filter rest
            local badgeIsNumberedTM = badgeNameForNseq:match("[%a][%a]+%s*%d+") ~= nil
            local anyNseqTM = false
            for _, c in ipairs(coords) do
                if (c._nseq or 0) > 0 then anyNseqTM = true; break end
            end
            if badgeIsNumberedTM and anyNseqTM then
                local filtered = {}
                for _, c in ipairs(coords) do
                    if (c._nseq or 0) > 0 then table.insert(filtered, c) end
                end
                -- if filtering wiped the walkthrough, keep non-matches too
                -- but demote them by not restoring them. show at least 1 step.
                if #filtered >= 1 then coords = filtered end
            end
            -- trailing-numeric-suffix helper for ascending tiebreak
            local function _coordTrailingNum(c)
                local path = c.path or c.name or ""
                local n = path:match("_(%d+)$") or path:match("(%d+)$")
                return tonumber(n) or 999999
            end
            table.sort(coords, function(a, b)
                local sa = (a.anomalyScore or 0) + (a.touchable and 20 or 0) + (a.hidden and 10 or 0) + (a._nseq or 0)
                local sb = (b.anomalyScore or 0) + (b.touchable and 20 or 0) + (b.hidden and 10 or 0) + (b._nseq or 0)
                if sa ~= sb then return sa > sb end
                -- tiebreak: same base score → render by numeric sequence
                return _coordTrailingNum(a) < _coordTrailingNum(b)
            end)
            for i = 1, math.min(10, #coords) do
                local c = coords[i]
                local action = "GO TO"
                local sp = (c.suspPattern or ""):lower()
                if c.touchable then action = "TOUCH / INTERACT AT" end
                if sp:find("button") then action = "CLICK THE BUTTON AT" end
                if sp:find("physics_anomaly") then action = "WALK INTO INVISIBLE TRIGGER AT" end
                if sp:find("teleport_trigger") then action = "🚪 WALK INTO TELEPORT TRIGGER AT" end
                if sp:find("npc") or sp:find("talk") then action = "TALK TO NPC AT" end

                push(string.format("     Step %d: %s (%.0f, %.0f, %.0f)",
                    i, action, c.pos.X, c.pos.Y, c.pos.Z))
                push(string.format("             Path: %s", (c.path or ""):sub(1, 60)))
                if c.suspPattern then
                    push(string.format("             Hint: %s", c.suspPattern:sub(1, 60)))
                end
                if c.anomalyScore and c.anomalyScore > 0 then
                    push(string.format("             Anomaly score: %d", c.anomalyScore))
                end
                push("")
            end
        else
            push("  🗺 WALKTHROUGH: No physical coords. Quest is server-side or in a sub-place.")
        end
        push("")

        -- remotes nearby
        -- v20.9.6 FIX #48b: nseq boost sort so badge-specific remotes rank first
        if remoteHits and #remoteHits > 0 then
            local badgeNameRm = badge and badge.name or ""
            local sortedRemotes = {}
            for _, r in ipairs(remoteHits) do table.insert(sortedRemotes, r) end
            table.sort(sortedRemotes, function(a, b)
                local function _rn(r)
                    local text = (r.path or ""):lower()
                    for prefix, num in badgeNameRm:gmatch("([%a][%a]+)%s*(%d+)") do
                        local p = prefix:lower()
                        if #p >= 3 and #num >= 1 and text:find(p .. num, 1, true) then
                            return 80
                        end
                    end
                    return 0
                end
                local sa = _rn(a) + (a.knownPattern and 50 or 0) + ((a.tokenCount or 1) * 2)
                local sb = _rn(b) + (b.knownPattern and 50 or 0) + ((b.tokenCount or 1) * 2)
                return sa > sb
            end)
            remoteHits = sortedRemotes
            push("  📡 NEARBY REMOTES (fire candidates, ranked by nseq + token + known-pattern):")
            local anyColon = false
            for i = 1, math.min(5, #remoteHits) do
                local r = remoteHits[i]
                local tokenInfo = r.tokenCount and r.tokenCount > 1
                    and string.format("×%d tokens", r.tokenCount) or ""
                local dupNote = ""
                -- v18.7: duplicate-remote detector
                if _G._BA_remoteBadgeRegistry and r.path then
                    local others = _G._BA_remoteBadgeRegistry[r.path]
                    if others then
                        local otherList = {}
                        for bid in pairs(others) do
                            if bid ~= badge.id then table.insert(otherList, bid) end
                        end
                        if #otherList > 0 then
                            dupNote = string.format("  ⚠ SHARED WITH %d OTHER BADGE(S) — likely universal validator",
                                #otherList)
                        end
                    end
                end
                -- v19.1: known-quest-pattern badge
                local patBadge = r.knownPattern and (" ⭐KNOWN-QUEST-PATTERN:" .. r.knownPattern) or ""
                -- v19.1: colon-in-name tip
                local colonTip = r.hasColonInName and "  🔸 colon-in-name (use FindFirstChild)" or ""
                if r.hasColonInName then anyColon = true end
                push(string.format("     [%d] %s (match: %s %s)%s%s%s",
                    i, (r.path or ""):sub(1, 60), r.token or "?", tokenInfo, patBadge, colonTip, dupNote))
            end
            if anyColon then
                push("     ↑ remotes with ':' in the NAME (not folder sep):")
                push("        local r = parent:FindFirstChild('ActualName:With:Colons')")
            end
            push("")
        end

        -- v18.7: register this badge's remotes into the session registry
        _G._BA_remoteBadgeRegistry = _G._BA_remoteBadgeRegistry or {}
        for _, r in ipairs(remoteHits or {}) do
            if r.path then
                _G._BA_remoteBadgeRegistry[r.path] = _G._BA_remoteBadgeRegistry[r.path] or {}
                _G._BA_remoteBadgeRegistry[r.path][badge.id] = true
            end
        end

        return table.concat(out, "\n")
    end

    -- ========================================================================
    -- KILLER-FEATURE · STILL-ACTIVE OBJECT DETECTION (READ-ONLY INTEL)
    -- ========================================================================
    -- for dead-code badges: check if workspace objects matching keywords
    -- STILL have active Touched / ProximityPrompt listeners (server-script
    -- possibly still listening = badge may still be awardable despite
    -- missing client-side code).
    -- REPORT-ONLY: never fires prompts/touches/clicks. adds distance,
    -- script locality (LocalScript vs Script), and last NetCorr fire time
    -- so you can decide manually what to try.
    -- ========================================================================
    local function detectLiveListeners(hints, weirdHints)
        local live = {}
        local getcons = getconnections or (syn and syn.get_connections)
        if not getcons then
            return live, "getconnections unavailable — executor doesn't support this probe"
        end

        -- character position for distance estimates
        local hrpPos = nil
        pcall(function()
            local c = LocalPlayer and LocalPlayer.Character
            if c then
                local h = c:FindFirstChild("HumanoidRootPart")
                if h then hrpPos = h.Position end
            end
        end)
        local function _dist(pos)
            if not pos or not hrpPos then return nil end
            local d = (pos - hrpPos).Magnitude
            return math.floor(d + 0.5)
        end
        -- ProximityPrompt / ClickDetector have no .Position — derive from ancestor BasePart
        local function _posOf(o)
            local p = o and o.Parent
            local depth = 0
            while p and depth < 4 do
                if p:IsA("BasePart") then return p.Position end
                p = p.Parent
                depth = depth + 1
            end
            return nil
        end

        local candidates = {}
        for _, h in ipairs(hints or {}) do
            if h.pos then table.insert(candidates, { path = h.path, pos = h.pos, name = h.match }) end
        end
        for _, w in ipairs(weirdHints or {}) do
            if w.pos then table.insert(candidates, { path = w.path, pos = w.pos, name = w.name }) end
        end
        -- v20.17.1: decorative touched volumes are not quest listeners
        do
            local kept = {}
            for _, c in ipairs(candidates) do
                local cp = (c.path or ""):lower()
                local decor = cp:find(".screen.", 1, true) or cp:find("koifish", 1, true)
                    or cp:find(".fish.", 1, true) or cp:find("displayprizes", 1, true)
                    or cp:find(".effects.", 1, true) or cp:find("cherryblossomstage.stage", 1, true)
                if not decor then table.insert(kept, c) end
            end
            candidates = kept
        end

        -- build a quick lookup of last NetCorr fire time per remote path
        local lastFireByPath = {}
        if NetCorr and NetCorr.log then
            for _, e in ipairs(NetCorr.log) do
                if e.remote and e.time then
                    lastFireByPath[e.remote] = e.time
                end
            end
        end

        for _, c in ipairs(candidates) do
            -- resolve path to instance
            local inst
            pcall(function()
                local parts = {}
                for p in c.path:gmatch("[^%.]+") do table.insert(parts, p) end
                local cur = game
                for _, p in ipairs(parts) do
                    if cur then cur = cur:FindFirstChild(p) end
                end
                inst = cur
            end)

            if inst then
                -- check Touched event listeners
                if inst:IsA("BasePart") then
                    local ok, cons = pcall(getcons, inst.Touched)
                    if ok and cons and #cons > 0 then
                        -- classify listener locality: LocalScript vs Script vs ModuleScript
                        local localCount = 0
                        local serverCount = 0
                        for _, con in ipairs(cons) do
                            pcall(function()
                                local fn = con.Function
                                if fn then
                                    local src = nil
                                    local ok2, info = pcall(function() return debug.getinfo(fn) end)
                                    if ok2 and info and info.source then src = info.source end
                                    if src and src:find("LocalScript") then
                                        localCount = localCount + 1
                                    elseif src and src:find("Script") then
                                        serverCount = serverCount + 1
                                    end
                                end
                            end)
                        end
                        local locStr = ""
                        if localCount > 0 and serverCount > 0 then locStr = "mixed local+server"
                        elseif localCount > 0 then locStr = "client-side (LocalScript)"
                        elseif serverCount > 0 then locStr = "server-side (Script)"
                        else locStr = "unknown" end

                        local dist = _dist(c.pos)
                        local distStr = dist and string.format(" [~%d studs]", dist) or ""

                        table.insert(live, {
                            path = c.path, pos = c.pos, kind = "Touched",
                            listenerCount = #cons,
                            locality = locStr,
                            distance = dist,
                            notice = "Touched listener active (" .. locStr .. ")" .. (distStr or ""),
                        })
                    end
                end

                -- check for ProximityPrompt children
                for _, ch in ipairs(inst:GetDescendants()) do
                    if ch:IsA("ProximityPrompt") and ch.Enabled then
                        local chPos = _posOf(ch)
                        local dist = _dist(chPos)
                        local distStr = dist and string.format(" [~%d studs]", dist) or ""
                        local lastFire = ""
                        local ppPath = ch:GetFullName()
                        if lastFireByPath[ppPath] then lastFire = " | last NetCorr fire: " .. lastFireByPath[ppPath] end
                        table.insert(live, {
                            path = ppPath, pos = chPos, kind = "ProximityPrompt",
                            listenerCount = 1, action = ch.ActionText,
                            locality = "client-side prompt",
                            distance = dist,
                            notice = "prompt still enabled" .. distStr .. lastFire .. " (read-only — fire manually)",
                        })
                    elseif ch:IsA("ClickDetector") and ch.MaxActivationDistance > 0 then
                        local chPos = _posOf(ch)
                        local dist = _dist(chPos)
                        local distStr = dist and string.format(" [~%d studs]", dist) or ""
                        local lastFire = ""
                        local cdPath = ch:GetFullName()
                        if lastFireByPath[cdPath] then lastFire = " | last NetCorr fire: " .. lastFireByPath[cdPath] end
                        table.insert(live, {
                            path = cdPath, pos = chPos, kind = "ClickDetector",
                            listenerCount = 1,
                            locality = "client-side detector",
                            distance = dist,
                            notice = "click-detector active" .. distStr .. lastFire .. " (read-only — click manually)",
                        })
                    end
                end
            end
        end

        -- sort nearest first so the closest live objects surface at top
        table.sort(live, function(a, b)
            local da = a.distance or 99999
            local db = b.distance or 99999
            return da < db
        end)

        return live, nil
    end

    -- ========================================================================
    -- SPATIAL ANOMALY ENGINE v2
    -- three signatures, all name-agnostic:
    --   (A) invisible touch-volume BaseParts
    --   (B) ProximityPrompts with RequiresLineOfSight=false in weird parents
    --   (C) ClickDetectors on invisible or deeply-buried parts
    -- ========================================================================
    local function _getPos(inst)
        if not inst then return nil end
        if inst:IsA("BasePart") then return inst.Position end
        local p = inst.Parent
        while p and p ~= workspace do
            if p:IsA("BasePart") then return p.Position end
            p = p.Parent
        end
        return nil
    end

    local function _isBuriedOrInvisible(part)
        if not part or not part:IsA("BasePart") then return false, "not a BasePart" end
        if part.Transparency >= 0.9 then return true, "invisible host" end
        -- buried = hosted inside another BasePart (overlapping center)
        local parent = part.Parent
        if parent and parent:IsA("BasePart") and parent ~= part then
            return true, "nested inside another BasePart"
        end
        -- deeply buried = >6 levels of non-Workspace ancestors
        local depth = 0
        local p = part.Parent
        while p and p ~= workspace and depth < 20 do
            depth = depth + 1
            p = p.Parent
        end
        if depth > 6 then return true, "deeply buried (depth " .. depth .. ")" end
        return false, nil
    end

    local function huntPhysicsAnomalies(cancelled)
        local found = {}
        local n = 0
        local t0 = os.clock()
        for _, d in ipairs(workspaceDescendants()) do
            n = n + 1
            if n % 500 == 0 then
                if cancelled and cancelled() then return found end
                if (os.clock() - t0) > 12 then return found end
                yield()
            end
            if n > MAX_WS_DESC then break end

            -- ─── SIGNATURE A: invisible touch-volume ───
            if d:IsA("BasePart") and not isNoiseOrHumanoid(d) then
                local fl = d:GetFullName():lower()
                -- decorative invisible volumes: fish, screens, prize displays,
                -- effects, stage dressing. they satisfy the signature but are
                -- never quest triggers (BABFT cinema screens were 10/10 steps).
                local decorPath = fl:find(".fish.", 1, true) ~= nil
                    or fl:find("koifish", 1, true) ~= nil
                    or fl:find(".screen.", 1, true) ~= nil
                    or fl:find("displayprizes", 1, true) ~= nil
                    or fl:find(".effects.", 1, true) ~= nil
                    or fl:find(".decor", 1, true) ~= nil
                    or fl:find("cherryblossomstage.stage", 1, true) ~= nil
                    or fl:find(".ppart", 1, true) ~= nil
                if not decorPath then
                local trans = d.Transparency or 0
                if trans >= 0.9 and d.CanTouch == true and d.CanCollide == false then
                    local score = 50
                    local reasons = {string.format("Transparency %.2f + Touchable + NoCollide", trans)}
                    local kind = "touch-volume"  -- default; may upgrade to "teleport-trigger"

                    if d.Anchored then
                        score = score + 10
                        table.insert(reasons, "Anchored")
                    end

                    local sz = d.Size
                    local vol = sz and (sz.X * sz.Y * sz.Z) or 0
                    if vol > 150 then
                        score = score + 20
                        table.insert(reasons, "Large Volume")
                    end

                    local hasScripts = false
                    for _, c in ipairs(d:GetChildren()) do
                        if c:IsA("LuaSourceContainer") then hasScripts = true; break end
                    end
                    if not hasScripts then
                        score = score + 30
                        table.insert(reasons, "No Child Scripts")
                    end

                    local nm = (d.Name or ""):lower()
                    if nm == "part" or nm == "invisible" or nm == "zone"
                       or nm == "trigger" or nm == "hitbox" or nm == "touchpart" then
                        score = score + 10
                        table.insert(reasons, "Generic Name")
                    end

                    -- ═══ v20.9.3 FIX #38: TELEPORT-TRIGGER DISCRIMINATOR ═══
                    -- distinguish real quest/teleport triggers from decoration
                    -- anomalies (fire particles, lava swirls, cage eyes) that
                    -- share the Transparency+Touchable+NoCollide signature.
                    -- discriminator: parent-chain keywords + size + class.
                    local parentChain = ""
                    local p = d.Parent
                    local depth = 0
                    while p and depth < 6 do
                        parentChain = parentChain .. "/" .. p.Name:lower()
                        p = p.Parent
                        depth = depth + 1
                    end

                    -- POSITIVE signals: parent chain looks like quest machinery
                    -- v20.9.4 FIX #46: STRONG vs WEAK positives. FPS player-spawn
                    -- points matched 'spawn' in the parent chain and got +25 →
                    -- false positives in Arsenal. 'spawn' is now WEAK (needs a
                    -- second corroborating keyword) and only STRONG keywords
                    -- alone trigger teleport-trigger classification.
                    local STRONG_KWS = {
                        teleport = true, warp = true, portal = true,
                        entry = true, exit = true, checkpoint = true, quest = true,
                        mission = true, gate = true,
                    }
                    local WEAK_KWS = {
                        spawn = true, trigger = true, zone = true, region = true,
                        door = true,  -- v20.11.6: store/booth doors are everywhere
                    }
                    local strongHits, weakHits = 0, 0
                    for kw in pairs(STRONG_KWS) do
                        if parentChain:find(kw, 1, true) then
                            strongHits = strongHits + 1
                            table.insert(reasons, "parent has STRONG '" .. kw .. "'")
                            if strongHits >= 3 then break end
                        end
                    end
                    for kw in pairs(WEAK_KWS) do
                        if parentChain:find(kw, 1, true) then
                            weakHits = weakHits + 1
                            if weakHits >= 3 then break end
                        end
                    end
                    -- score: strong = +25 each, weak = +8 each
                    -- classify as teleport-trigger only if strong≥1 OR weak≥2
                    local teleFlags = strongHits + weakHits
                    if strongHits > 0 then
                        score = score + (strongHits * 25) + (weakHits * 8)
                        kind = "teleport-trigger"
                    elseif weakHits >= 2 then
                        score = score + (weakHits * 8)
                        kind = "teleport-trigger"
                        table.insert(reasons, "weak-only classify (" .. weakHits .. " WEAK)")
                    elseif weakHits == 1 then
                        -- single weak keyword: not enough. stays as touch-volume.
                        score = score + 5
                    end

                    -- NEGATIVE signals: parent chain looks like decoration
                    local decorFlags = 0
                    for _, kw in ipairs({
                        "decoration", "decor", "effect", "particle", "light",
                        "fx", "overlay", "visual", "swirl", "cage", "flame",
                        "fire", "lavafloor", "lamp", "mesh", "waterfall",
                        "glow", "pulse", "sparkle", "beam",
                    }) do
                        if parentChain:find(kw, 1, true) then
                            decorFlags = decorFlags + 1
                            if decorFlags >= 3 then break end
                        end
                    end
                    if decorFlags > 0 then
                        score = score - (decorFlags * 40)
                        table.insert(reasons, "⚠ decor-chain (-" .. (decorFlags * 40) .. ")")
                    end

                    -- SIZE: room-sized blocks are teleport triggers; tiny
                    -- parts are particles/decoration
                    if sz then
                        local maxDim = math.max(sz.X, sz.Y, sz.Z)
                        if maxDim < 4 and vol < 20 then
                            score = score - 30
                            table.insert(reasons, "tiny (likely decor)")
                        elseif maxDim >= 8 then
                            score = score + 15
                            table.insert(reasons, "room-sized")
                        end
                    end

                    -- CLASS: MeshPart with a Mesh child = usually decoration
                    if d.ClassName == "MeshPart" or d:FindFirstChildOfClass("SpecialMesh") then
                        score = score - 15
                        table.insert(reasons, "has mesh (decor-bias)")
                    end

                    -- NEARBY SCRIPT REFERENCES TeleportService: strong teleport signal
                    local nearScript = d.Parent
                    local checked = 0
                    while nearScript and checked < 3 do
                        for _, sib in ipairs(nearScript:GetChildren()) do
                            if sib:IsA("LuaSourceContainer") and checked < 8 then
                                local ok, src = pcall(function() return sib.Source end)
                                if ok and src and src:find("TeleportService", 1, true) then
                                    score = score + 40
                                    table.insert(reasons, "sibling script uses TeleportService")
                                    checked = 999; break
                                end
                                checked = checked + 1
                            end
                        end
                        nearScript = nearScript.Parent
                    end

                    -- floor at 0 so decor can still appear but ranks low
                    if score < 0 then score = 0 end

                    table.insert(found, {
                        path = d:GetFullName(),
                        pos = d.Position,
                        name = d.Name,
                        size = d.Size,
                        kind = kind,
                        anomalyScore = score,
                        reasons = reasons,
                    })
                end
                end
            end

            -- ─── SIGNATURE B: ProximityPrompt no-LoS in weird parent ───
            if d:IsA("ProximityPrompt") and not isNoiseOrHumanoid(d) then
                local reqLoS = d.RequiresLineOfSight
                if reqLoS == false then
                    local score = 40
                    local reasons = {"ProximityPrompt + RequiresLineOfSight=false"}
                    local parent = d.Parent
                    local pos = _getPos(d)

                    if parent and parent:IsA("BasePart") then
                        if (parent.Transparency or 0) >= 0.9 then
                            score = score + 25
                            table.insert(reasons, "Host part invisible")
                        end
                        if parent.CanCollide == false and parent.CanTouch == true then
                            score = score + 10
                            table.insert(reasons, "Host is touch-volume")
                        end
                    end

                    -- "under the map" heuristic: Y well below 0
                    if pos and pos.Y < -50 then
                        score = score + 15
                        table.insert(reasons, string.format("Under map (Y=%.0f)", pos.Y))
                    end

                    if d.ActionText and #d.ActionText > 0 then
                        table.insert(reasons, "ActionText='" .. tostring(d.ActionText):sub(1,24) .. "'")
                    end
                    if d.ObjectText and #d.ObjectText > 0 then
                        table.insert(reasons, "ObjectText='" .. tostring(d.ObjectText):sub(1,24) .. "'")
                    end

                    table.insert(found, {
                        path = d:GetFullName(),
                        pos = pos,
                        name = d.Name,
                        kind = "proximity-prompt",
                        actionText = d.ActionText,
                        objectText = d.ObjectText,
                        anomalyScore = score,
                        reasons = reasons,
                    })
                end
            end

            -- ─── SIGNATURE C: ClickDetector on invisible or buried part ───
            if d:IsA("ClickDetector") and not isNoiseOrHumanoid(d) then
                local parent = d.Parent
                local buried, why = _isBuriedOrInvisible(parent)
                if buried then
                    local score = 45
                    local reasons = {"ClickDetector on " .. why}
                    local pos = _getPos(d)

                    if d.MaxActivationDistance and d.MaxActivationDistance > 32 then
                        score = score + 10
                        table.insert(reasons, string.format("Long reach (%.0f studs)", d.MaxActivationDistance))
                    end

                    if d.CursorIcon and d.CursorIcon ~= "" then
                        table.insert(reasons, "Custom cursor")
                    end

                    table.insert(found, {
                        path = d:GetFullName(),
                        pos = pos,
                        name = d.Name,
                        kind = "click-detector",
                        anomalyScore = score,
                        reasons = reasons,
                    })
                end
            end
        end

        table.sort(found, function(a, b) return a.anomalyScore > b.anomalyScore end)
        return found
    end

    -- ========================================================================
    -- STATE-CHANGE WATCHER
    -- hooks LocalPlayer + Workspace for sudden property/attribute changes right
    -- after an interaction. captures the "invisible reward" moment that most
    -- secret quests emit (ScreenGui visible, CFrame teleport, Attribute flip).
    -- ========================================================================
    local StateWatcher = {}
    StateWatcher.events = {}
    StateWatcher.conns = {}
    StateWatcher.active = false
    StateWatcher.startedAt = 0

    local WATCH_PROPS = {
        {cls = "ScreenGui", props = {"Enabled"}},
        {cls = "Frame",     props = {"Visible"}},
        {cls = "ImageLabel",props = {"Visible"}},
        {cls = "TextLabel", props = {"Visible", "Text"}},
        {cls = "BasePart",  props = {"CFrame", "Transparency"}},
    }

    -- v18.8 noise filter for StateWatcher (dedupe/debounce patterns)
    StateWatcher._lastByKey = {}
    local function _watchIsNoise(prop, value, path)
        if prop == "Text" and type(value) == "string" then
            if value:match("^%d+%%$") then return true end       -- percentages
            if value:match("^%-?%d+%.?%d*$") then return true end -- countdowns
        end
        if prop == "WalkSpeed" or prop == "JumpPower" or prop == "JumpHeight" then
            local key = path .. "|" .. prop
            local last = StateWatcher._lastByKey[key] or 0
            local now = tick()
            if (now - last) < 2.0 then return true end
            StateWatcher._lastByKey[key] = now
        end
        if prop == "Visible" then
            local key = path .. "|V"
            local last = StateWatcher._lastByKey[key] or 0
            local now = tick()
            if (now - last) < 0.5 then return true end
            StateWatcher._lastByKey[key] = now
        end
        return false
    end

    local function _watch(inst, prop, tag)
        local ok, conn = pcall(function()
            return inst:GetPropertyChangedSignal(prop):Connect(function()
                if not StateWatcher.active then return end
                local v = nil
                pcall(function() v = inst[prop] end)
                local path = inst:GetFullName()
                if _watchIsNoise(prop, v, path) then return end
                table.insert(StateWatcher.events, {
                    t = tick() - StateWatcher.startedAt,
                    path = path,
                    prop = prop,
                    value = tostring(v):sub(1, 60),
                    tag = tag,
                })
            end)
        end)
        if ok and conn then table.insert(StateWatcher.conns, conn) end
    end

    local function _watchAttributes(inst, tag)
        local ok, conn = pcall(function()
            return inst.AttributeChanged:Connect(function(attrName)
                if not StateWatcher.active then return end
                local v = nil
                pcall(function() v = inst:GetAttribute(attrName) end)
                table.insert(StateWatcher.events, {
                    t = tick() - StateWatcher.startedAt,
                    path = inst:GetFullName(),
                    prop = "@" .. attrName,
                    value = tostring(v):sub(1, 60),
                    tag = tag,
                })
            end)
        end)
        if ok and conn then table.insert(StateWatcher.conns, conn) end
    end

    function StateWatcher.start(opts)
        StateWatcher.stop()
        StateWatcher.events = {}
        StateWatcher.active = true
        StateWatcher.startedAt = tick()

        local lp = Players.LocalPlayer
        if lp then
            _watchAttributes(lp, "LocalPlayer")
            for _, p in ipairs({"Team", "TeamColor", "Health", "WalkSpeed"}) do
                _watch(lp, p, "LocalPlayer")
            end
            local char = lp.Character
            if char then
                _watchAttributes(char, "Character")
                local hrp = char:FindFirstChild("HumanoidRootPart")
                if hrp then _watch(hrp, "CFrame", "Character.HRP") end
                local hum = char:FindFirstChildOfClass("Humanoid")
                if hum then
                    _watch(hum, "Health", "Humanoid")
                    _watch(hum, "WalkSpeed", "Humanoid")
                    _watch(hum, "JumpPower", "Humanoid")
                end
            end
        end

        _watchAttributes(workspace, "Workspace")

        -- scan PlayerGui for ScreenGui.Enabled / Frame.Visible flips
        local pg = lp and lp:FindFirstChildOfClass("PlayerGui")
        if pg then
            local count = 0
            for _, g in ipairs(pg:GetDescendants()) do
                count = count + 1
                if count > 2000 then break end
                for _, spec in ipairs(WATCH_PROPS) do
                    if g:IsA(spec.cls) then
                        for _, pname in ipairs(spec.props) do
                            _watch(g, pname, "PlayerGui")
                        end
                        _watchAttributes(g, "PlayerGui")
                        break
                    end
                end
            end
        end
    end

    function StateWatcher.stop()
        StateWatcher.active = false
        for _, c in ipairs(StateWatcher.conns) do
            pcall(function() c:Disconnect() end)
        end
        StateWatcher.conns = {}
    end

    function StateWatcher.dump()
        return StateWatcher.events
    end

    -- ========================================================================
    -- v8 → v16: ZERO-KNOWLEDGE NETWORK CORRELATOR
    -- fully separate from Deep Analyze. runs its own __namecall hook, keeps
    -- rolling log of ALL FireServer / InvokeServer calls.
    --
    -- v16 ADDITIONS:
    --  · badge-pop anchor: polls UserHasBadgeAsync on watched badges every 2s.
    --    when a badge flips false→true, retroactively flags last 10s of remotes
    --    as BADGE_HANDSHAKE_CANDIDATE.
    --  · position tagging: every remote fire records LocalPlayer HRP position.
    --  · state-anchor integration: Backpack.ChildAdded, Attribute flips, and
    --    PlayerGui ScreenGui.Enabled flips all count as anchors too.
    --  · argument schema: per-remote type signatures, flags outliers.
    -- ========================================================================
    NetCorr = {}
    NetCorr.active = false
    NetCorr.log = {}
    NetCorr.MAX_LOG = 1000
    NetCorr.lastAnomalyTouchTime = 0
    NetCorr.lastStateAnchorTime = 0
    NetCorr.lastStateAnchorReason = nil
    NetCorr.anomalyTouchConns = {}
    NetCorr.stateAnchorConns = {}
    NetCorr.badgePollConn = nil
    NetCorr.namecallConn = nil
    NetCorr.oldNamecall = nil
    NetCorr.watchedBadges = {}        -- badgeId → lastKnown bool
    NetCorr.badgeHandshakes = {}      -- badgeId → list of remote entries captured on pop
    NetCorr.anchorWindow = 10         -- seconds of retroactive flagging on badge pop
    NetCorr.remoteSchemas = {}        -- remotePath → {sigString → count}
    NetCorr.anomalyRefs = {}

    local function _netPush(entry)
        table.insert(NetCorr.log, entry)
        if #NetCorr.log > NetCorr.MAX_LOG then
            table.remove(NetCorr.log, 1)
        end
        -- v20.17: feed QIE for causal correlation + arg decoding
        if QIE then
            pcall(function()
                if entry.kind == "REMOTE" then
                    QIE.feedRemote(entry.remote, entry.method, entry.args)
                elseif entry.kind == "STATE_ANCHOR" then
                    QIE.feedStateAnchor(entry.reason, entry.detail)
                elseif entry.kind == "ANOMALY_TOUCH" then
                    QIE.feedTouch(entry.path)
                elseif entry.kind == "BADGE_POP" then
                    QIE.feedBadgePop(entry.badgeId)
                end
            end)
        end
    end
    -- v20.11.10: dedupe when both the __namecall hook and the direct method
    -- hook observe the same fire (identical remote+method+args within 50ms).
    local _lastPushKey, _lastPushClock = nil, 0

    local function _argsToString(args)
        local out = {}
        for i, v in ipairs(args) do
            if i > 8 then out[#out+1] = "..."; break end
            local t = typeof(v)
            if t == "string" then
                out[#out+1] = string.format("%q", v:sub(1, 40))
            elseif t == "number" or t == "boolean" then
                out[#out+1] = tostring(v)
            elseif t == "Instance" then
                out[#out+1] = v.ClassName .. "<" .. v.Name .. ">"
            elseif t == "Vector3" then
                out[#out+1] = string.format("V3(%.1f,%.1f,%.1f)", v.X, v.Y, v.Z)
            elseif t == "CFrame" then
                out[#out+1] = "CF(...)"
            elseif t == "table" then
                out[#out+1] = "{...}"
            else
                out[#out+1] = t
            end
        end
        return table.concat(out, ", ")
    end

    local function _getHRPPos()
        local lp = Players.LocalPlayer
        if lp and lp.Character then
            local hrp = lp.Character:FindFirstChild("HumanoidRootPart")
            if hrp then return hrp.Position end
        end
        return nil
    end

    local function _argsSchema(args)
        local out = {}
        for i, v in ipairs(args) do
            if i > 8 then out[#out+1] = "..."; break end
            local t = typeof(v)
            if t == "string" then
                out[#out+1] = "str" .. tostring(math.min(#v, 99))
            else
                out[#out+1] = t
            end
        end
        return table.concat(out, ",")
    end

    function NetCorr.flagAnomalyTouch(partPath)
        NetCorr.lastAnomalyTouchTime = os.clock()
        _netPush({
            kind = "ANOMALY_TOUCH",
            t = os.date("%H:%M:%S"),
            clock = os.clock(),
            path = partPath or "?",
            pos = _getHRPPos(),
        })
    end

    -- v18.8: noise filter for state anchors
    NetCorr._lastAnchorByReason = {}   -- reason → last fire clock
    NetCorr._anchorRepeatCount  = {}   -- reason+detail → count in recent window
    local NOISE_DEBOUNCE = {
        ["Humanoid.WalkSpeed"] = 2.0,
        ["Humanoid.Health"] = 0.5,
        ["Humanoid.JumpPower"] = 1.0,
        ["Humanoid.JumpHeight"] = 1.0,
    }
    local function _isNoiseText(s)
        if type(s) ~= "string" then return false end
        -- progress percentages: "42%", "100%"
        if s:match("^%d+%%$") then return true end
        -- countdowns: "3", "2.9", "2.6", "0", "0.4"
        if s:match("^%-?%d+%.?%d*$") then return true end
        return false
    end

    function NetCorr.flagStateAnchor(reason, detail)
        -- v18.8 noise filter
        local now = os.clock()

        -- v20.4 FIX #11: WalkSpeed=0 happens on UI open / menu / chat open.
        -- it's essentially always a false anchor for quest-purposes.
        -- same for JumpPower=0, JumpHeight=0 which travel with it.
        if reason == "Humanoid.WalkSpeed" or reason == "Humanoid.JumpPower"
           or reason == "Humanoid.JumpHeight" then
            local d = tostring(detail or "")
            if d == "0" or d == "0.0" or d == "false" then return end
        end

        -- 1) debounce high-frequency Humanoid toggles
        local debounce = NOISE_DEBOUNCE[reason]
        if debounce then
            local last = NetCorr._lastAnchorByReason[reason] or 0
            if (now - last) < debounce then return end
            NetCorr._lastAnchorByReason[reason] = now
        end

        -- 2) suppress countdown/progress Text spam
        if reason and reason:find("Text", 1, true) and _isNoiseText(detail) then
            return
        end

        -- 3) suppress rapid Visible flips (same path flipping >1x in 0.5s)
        if reason and reason:find("Visible", 1, true) then
            local key = reason .. "|" .. tostring(detail)
            local last = NetCorr._lastAnchorByReason[key] or 0
            if (now - last) < 0.5 then return end
            NetCorr._lastAnchorByReason[key] = now
        end

        NetCorr.lastStateAnchorTime = now
        NetCorr.lastStateAnchorReason = reason
        _netPush({
            kind = "STATE_ANCHOR",
            t = os.date("%H:%M:%S"),
            clock = now,
            reason = reason,
            detail = detail,
            pos = _getHRPPos(),
        })
    end

    -- v16: retroactively flag the last N seconds of REMOTE entries as a
    -- badge-handshake candidate when a watched badge actually awards.
    -- v17: N-gram miner — treat the window as a token sequence, find common
    -- adjacent pairs & triples. output ordered sequence with delta-timings.
    local function _ngramMine(logWindow)
        -- build abstract token stream from log window
        local tokens = {}
        for _, e in ipairs(logWindow) do
            local tok
            if e.kind == "REMOTE" then
                tok = string.format("REMOTE:%s(%s)",
                    (e.remote or "?"):match("[^%.]+$") or "?",
                    e.schema or "?")
            elseif e.kind == "ANOMALY_TOUCH" then
                tok = string.format("TOUCH:%s", (e.path or "?"):match("[^%.]+$") or "?")
            elseif e.kind == "STATE_ANCHOR" then
                tok = string.format("STATE:%s", e.reason or "?")
            end
            if tok then
                tokens[#tokens+1] = { tok = tok, clock = e.clock or 0, ref = e }
            end
        end
        -- extract ordered sequence with inter-event delays
        local sequence = {}
        for i, t in ipairs(tokens) do
            local delay = 0
            if i > 1 then delay = t.clock - tokens[i-1].clock end
            table.insert(sequence, {
                step = i,
                token = t.tok,
                delaySecondsFromPrev = delay,
                raw = {
                    kind = t.ref.kind,
                    remote = t.ref.remote,
                    args = t.ref.args,
                    schema = t.ref.schema,
                    path = t.ref.path,
                    reason = t.ref.reason,
                    pos = t.ref.pos and { x = t.ref.pos.X, y = t.ref.pos.Y, z = t.ref.pos.Z } or nil,
                },
            })
        end
        -- count 2-grams and 3-grams
        local twoGrams, threeGrams = {}, {}
        for i = 1, #tokens-1 do
            local g = tokens[i].tok .. " → " .. tokens[i+1].tok
            twoGrams[g] = (twoGrams[g] or 0) + 1
        end
        for i = 1, #tokens-2 do
            local g = tokens[i].tok .. " → " .. tokens[i+1].tok .. " → " .. tokens[i+2].tok
            threeGrams[g] = (threeGrams[g] or 0) + 1
        end
        local ngramList = {}
        for g, c in pairs(twoGrams) do
            if c >= 1 then table.insert(ngramList, { gram = g, count = c, size = 2 }) end
        end
        for g, c in pairs(threeGrams) do
            if c >= 1 then table.insert(ngramList, { gram = g, count = c, size = 3 }) end
        end
        table.sort(ngramList, function(a, b)
            if a.count ~= b.count then return a.count > b.count end
            return a.size > b.size
        end)
        return sequence, ngramList
    end

    function NetCorr.flagBadgePop(badgeId)
        local now = os.clock()
        local window = NetCorr.anchorWindow
        local captured = {}
        local windowAll = {}  -- includes TOUCH + STATE_ANCHOR + REMOTE, for ngram
        for i = #NetCorr.log, 1, -1 do
            local e = NetCorr.log[i]
            if e.clock and (now - e.clock) <= window then
                table.insert(windowAll, 1, e)
                if e.kind == "REMOTE" then
                    e.badgeHandshake = badgeId
                    table.insert(captured, 1, e)
                end
            else
                break
            end
        end
        NetCorr.badgeHandshakes[badgeId] = captured

        -- v17: mine the sequence from the full window (not just remotes)
        local sequence, ngrams = _ngramMine(windowAll)
        NetCorr.sequences = NetCorr.sequences or {}
        NetCorr.sequences[badgeId] = sequence
        NetCorr.ngrams = NetCorr.ngrams or {}
        NetCorr.ngrams[badgeId] = ngrams

        -- v16.1: persist to corpus so this handshake survives the session
        local remoteDump = {}
        for _, r in ipairs(captured) do
            table.insert(remoteDump, {
                remote = r.remote,
                method = r.method,
                args = r.args,
                schema = r.schema,
                deltaFromAnchor = r.deltaFromAnchor,
                pos = r.pos and { x = r.pos.X, y = r.pos.Y, z = r.pos.Z } or nil,
                t = r.t,
            })
        end
        local placeName = nil
        pcall(function()
            -- avoid GetProductInfo: yielding web call can hang the report
            placeName = game.Name
        end)
        -- v20.12: persist the state + touch events in the award window so the
        -- reverse web can learn which replicated flag flipped on the winning run.
        local stateDump = {}
        local touchDump = {}
        for _, e in ipairs(windowAll) do
            if e.kind == "STATE_ANCHOR" then
                table.insert(stateDump, {
                    reason = e.reason, detail = e.detail, t = e.t,
                    pos = e.pos and { x = e.pos.X, y = e.pos.Y, z = e.pos.Z } or nil,
                })
            elseif e.kind == "ANOMALY_TOUCH" then
                table.insert(touchDump, {
                    path = e.path, t = e.t,
                    pos = e.pos and { x = e.pos.X, y = e.pos.Y, z = e.pos.Z } or nil,
                })
            end
        end
        corpusSave(badgeId, PlaceId, placeName, remoteDump, sequence, ngrams, stateDump, touchDump)

        -- v20.1: winner diff against last diagnostic snapshot (module-level Diag)
        pcall(function()
            local lastCands = (Diag.current and Diag.current.candidates) or {}
            diagWinner(badgeId, captured, lastCands)
        end)

        -- v20.17: feed badge-pop into QIE and write forensic black-box FIRST
        -- (before anything mutates NetCorr.log / PassiveWatcher.ring further)
        pcall(function()
            if QIE then
                QIE.feedBadgePop(badgeId)
                local bbPath = QIE.BlackBox.dump(badgeId, nil)
                if bbPath then diagNote("blackbox written: " .. bbPath) end
            end
        end)

        -- v20.16: attach passive-watcher snapshot so passive-only wins are visible
        pcall(function()
            if PassiveWatcher and PassiveWatcher.badgePopSnapshot then
                local pw = PassiveWatcher.badgePopSnapshot(NetCorr.anchorWindow * 6)
                local path = string.format("BadgeAnalyzer/diag/passive_%d_%d.json",
                    os.time(), badgeId)
                local ok, json = pcall(function()
                    return game:GetService("HttpService"):JSONEncode({
                        version = ANALYZER_VERSION, badgeId = badgeId,
                        placeId = PlaceId, passive = pw,
                        handshakeRemoteCount = #captured,
                    })
                end)
                if ok and json then pcall(writefile, path, json) end
                if Diag.current then Diag.current.passive = pw end
            end
        end)

        _netPush({
            kind = "BADGE_POP",
            t = os.date("%H:%M:%S"),
            clock = now,
            badgeId = badgeId,
            handshakeCount = #captured,
            sequenceCount = #sequence,
            pos = _getHRPPos(),
        })
    end

    function NetCorr.start()
        if NetCorr.active then return end
        NetCorr.log = {}
        NetCorr.active = true

        -- v18: try to resume from transit (teleport-in-flight state)
        local transit = transitLoad(PlaceId)
        if transit then
            if transit.log then
                for _, e in ipairs(transit.log) do table.insert(NetCorr.log, e) end
            end
            if transit.watchedBadges then
                for k, v in pairs(transit.watchedBadges) do NetCorr.watchedBadges[k] = v end
            end
            _netPush({
                kind = "TRANSIT_RESUME",
                t = os.date("%H:%M:%S"),
                clock = os.clock(),
                fromPlaceId = transit.fromPlaceId,
                toPlaceId = PlaceId,
                prevLogCount = #transit.log,
            })
        end

        -- v18: hook outbound teleports to save transit snapshot
        local tpConn = pcall(function()
            local ts = game:GetService("TeleportService")
            local c = nil
            c = (Players.LocalPlayer and Players.LocalPlayer.OnTeleport and
                 Players.LocalPlayer.OnTeleport:Connect(function(state)
                    if NetCorr.active and state == Enum.TeleportState.Started then
                        -- snapshot before we leave
                        local snapshot = {}
                        for _, e in ipairs(NetCorr.log) do
                            if #snapshot < 300 then table.insert(snapshot, e) end
                        end
                        transitSave(snapshot, NetCorr.watchedBadges, PlaceId, nil)
                    end
                end))
            if c then table.insert(NetCorr.stateAnchorConns, c) end
        end)

        -- Hook every Touched on current physics anomalies
        local anomalies = huntPhysicsAnomalies(function() return false end)
        local hooked = 0
        for _, a in ipairs(anomalies) do
            local inst
            pcall(function()
                local parts = {}
                for p in (a.path or ""):gmatch("[^%.]+") do parts[#parts+1] = p end
                local cur = game
                for i, p in ipairs(parts) do
                    if cur then
                        if i == 1 then cur = game:FindFirstChild(p) or game:GetService(p)
                        else cur = cur:FindFirstChild(p) end
                    end
                end
                inst = cur
            end)
            if inst then
                local target = inst
                if not inst:IsA("BasePart") and inst.Parent and inst.Parent:IsA("BasePart") then
                    target = inst.Parent
                end
                if target and target:IsA("BasePart") then
                    local ok, conn = pcall(function()
                        return target.Touched:Connect(function(hit)
                            local lp = Players.LocalPlayer
                            if lp and lp.Character and hit and hit:IsDescendantOf(lp.Character) then
                                NetCorr.flagAnomalyTouch(a.path)
                            end
                        end)
                    end)
                    if ok and conn then
                        table.insert(NetCorr.anomalyTouchConns, conn)
                        hooked = hooked + 1
                    end
                end
            end
            if hooked >= 50 then break end  -- cap
        end
        NetCorr.hookedCount = hooked

        -- v16: install state-anchor hooks
        local lp = Players.LocalPlayer
        if lp then
            -- Backpack additions (tool acquired)
            local bp = lp:FindFirstChildOfClass("Backpack")
            if bp then
                local okC, conn = pcall(function()
                    return bp.ChildAdded:Connect(function(child)
                        if NetCorr.active then
                            NetCorr.flagStateAnchor("Backpack.ChildAdded",
                                tostring(child.ClassName) .. ":" .. tostring(child.Name))
                        end
                    end)
                end)
                if okC and conn then table.insert(NetCorr.stateAnchorConns, conn) end
            end
            -- Attribute flips on LocalPlayer
            local okA, conn = pcall(function()
                return lp.AttributeChanged:Connect(function(attrName)
                    if NetCorr.active then
                        local v; pcall(function() v = lp:GetAttribute(attrName) end)
                        NetCorr.flagStateAnchor("LocalPlayer.@" .. attrName, tostring(v))
                    end
                end)
            end)
            if okA and conn then table.insert(NetCorr.stateAnchorConns, conn) end
            -- Character attribute flips
            if lp.Character then
                local okCA, c2 = pcall(function()
                    return lp.Character.AttributeChanged:Connect(function(attrName)
                        if NetCorr.active then
                            local v; pcall(function() v = lp.Character:GetAttribute(attrName) end)
                            NetCorr.flagStateAnchor("Character.@" .. attrName, tostring(v))
                        end
                    end)
                end)
                if okCA and c2 then table.insert(NetCorr.stateAnchorConns, c2) end

                -- v18: Humanoid-stat delta capture — WalkSpeed/JumpPower/MaxHealth/Health/DisplayName
                local hum = lp.Character:FindFirstChildOfClass("Humanoid")
                if hum then
                    local HUMANOID_WATCH = {"WalkSpeed", "JumpPower", "JumpHeight",
                        "MaxHealth", "Health", "DisplayName", "HipHeight", "MaxSlopeAngle"}
                    for _, pname in ipairs(HUMANOID_WATCH) do
                        local okH, c3 = pcall(function()
                            return hum:GetPropertyChangedSignal(pname):Connect(function()
                                if NetCorr.active then
                                    local v; pcall(function() v = hum[pname] end)
                                    NetCorr.flagStateAnchor("Humanoid." .. pname, tostring(v))
                                end
                            end)
                        end)
                        if okH and c3 then table.insert(NetCorr.stateAnchorConns, c3) end
                    end
                end
            end
            -- PlayerGui ScreenGui.Enabled flips
            local pg = lp:FindFirstChildOfClass("PlayerGui")
            if pg then
                for _, g in ipairs(pg:GetDescendants()) do
                    if g:IsA("ScreenGui") then
                        local okG, c3 = pcall(function()
                            return g:GetPropertyChangedSignal("Enabled"):Connect(function()
                                if NetCorr.active and g.Enabled then
                                    NetCorr.flagStateAnchor("ScreenGui.Enabled",
                                        g:GetFullName():sub(1, 60))
                                end
                            end)
                        end)
                        if okG and c3 then table.insert(NetCorr.stateAnchorConns, c3) end
                    end
                end
            end
        end

        -- v16: start badge-pop poller (if watched badges set)
        -- v18.7 FIX: FIRST snapshot the initial state WITHOUT firing pops for
        -- badges already owned. only subsequent false→true transitions count.
        local hasWatched = false
        for _ in pairs(NetCorr.watchedBadges) do hasWatched = true; break end
        if hasWatched then
            local badgeService = game:GetService("BadgeService") :: any
            NetCorr.badgePollConn = task.spawn(function()
                -- initial snapshot — records ownership without flagging a pop
                local lpInit = Players.LocalPlayer
                if lpInit then
                    for badgeId in pairs(NetCorr.watchedBadges) do
                        local okP, has = pcall(function()
                            return badgeService:UserHasBadgeAsync(lpInit.UserId, badgeId)
                        end)
                        if okP then
                            NetCorr.watchedBadges[badgeId] = has or false
                        end
                    end
                end

                while NetCorr.active do
                    task.wait(5)
                    local lp2 = Players.LocalPlayer
                    if lp2 then
                        for badgeId, lastKnown in pairs(NetCorr.watchedBadges) do
                            local okP, has = pcall(function()
                                return badgeService:UserHasBadgeAsync(lp2.UserId, badgeId)
                            end)
                            if okP then
                                -- only fire a pop on a genuine transition
                                if has and lastKnown == false then
                                    NetCorr.flagBadgePop(badgeId)
                                end
                                NetCorr.watchedBadges[badgeId] = has or false
                            end
                        end
                    end
                end
            end)
        end

        -- Install __namecall hook (hookmetamethod required)
        -- v20.15.1 FIX: never install a second hook. A second hook makes the
        -- previous hook's NetCorr.oldNamecall (a table lookup) point at itself,
        -- which recurses on every non-remote namecall -> C stack overflow.
        -- Capture the old method in a LOCAL closure variable and guard install.
        local ok = true
        if not NetCorr.hookInstalled then
            ok = pcall(function()
            if not hookmetamethod then error("hookmetamethod unavailable") end
            local oldNamecall
            oldNamecall = hookmetamethod(game, "__namecall", function(self, ...)
                local method = getnamecallmethod and getnamecallmethod() or ""
                -- v20.11.18 PERF: fast path — only remote calls do any work.
                -- every other namecall passes straight through with zero
                -- counters/tostring, so the hook can't lag the game or the
                -- camera/shift-lock input path.
                if method ~= "FireServer" and method ~= "InvokeServer" then
                    return oldNamecall(self, ...)
                end
                local wargs = {...}
                -- mirror watched-badge fires even when NetCorr is stopped
                if watchedIds and next(watchedIds) then
                    local wid = nil
                    for _, a in ipairs(wargs) do
                        local s = tostring(a)
                        for id in pairs(watchedIds) do
                            if s:find(tostring(id), 1, true) then wid = id; break end
                        end
                        if wid then break end
                    end
                    if wid then
                        local okp, p = pcall(function() return self:GetFullName() end)
                        liveLog[wid] = liveLog[wid] or {}
                        table.insert(liveLog[wid], {
                            remote = okp and p or tostring(self), method = method,
                            args = wargs, time = os.date("%H:%M:%S"),
                        })
                        if #liveLog[wid] > 200 then table.remove(liveLog[wid], 1) end
                    end
                end
                if NetCorr.active then
                    local args = wargs
                    local timeNow = os.clock()
                    local anomDelta = timeNow - NetCorr.lastAnomalyTouchTime
                    local stateDelta = timeNow - NetCorr.lastStateAnchorTime
                    local suspAnom = (NetCorr.lastAnomalyTouchTime > 0) and (anomDelta < 1.5)
                    local suspState = (NetCorr.lastStateAnchorTime > 0) and (stateDelta < 1.5)
                    local okPath, path = pcall(function() return self:GetFullName() end)
                    local remotePath = okPath and path or tostring(self)
                    -- v20.11.13: UNCHAINED — no framework suppression. NetCorr logs
                    -- every FireServer/InvokeServer regardless of badge or path.

                    local schema = _argsSchema(args)
                    NetCorr.remoteSchemas[remotePath] = NetCorr.remoteSchemas[remotePath] or {}
                    NetCorr.remoteSchemas[remotePath][schema] =
                        (NetCorr.remoteSchemas[remotePath][schema] or 0) + 1
                    local schemaCount = NetCorr.remoteSchemas[remotePath][schema]
                    local totalForRemote = 0
                    for _, c in pairs(NetCorr.remoteSchemas[remotePath]) do
                        totalForRemote = totalForRemote + c
                    end
                    local outlierArgs = (totalForRemote >= 5) and (schemaCount / totalForRemote < 0.2)

                    -- v19.1: RATE-LIMIT WARNING — track time between fires of the SAME remote.
                    -- quest-system remotes fired <2s apart commonly trigger "too fast" server kicks.
                    NetCorr._lastFireByRemote = NetCorr._lastFireByRemote or {}
                    local rateLimitRisk = false
                    local lastFire = NetCorr._lastFireByRemote[remotePath]
                    if lastFire and (timeNow - lastFire) < 2.0 then
                        rateLimitRisk = true
                        NetCorr._rateLimitWarnings = (NetCorr._rateLimitWarnings or 0) + 1
                    end
                    NetCorr._lastFireByRemote[remotePath] = timeNow

                    -- v18: InvokeServer return-value capture
                    -- call original, inspect returns, log them alongside args
                    local returnStr = nil
                    if method == "InvokeServer" then
                        local results = { oldNamecall(self, ...) }
                        -- log entry with return values
                        returnStr = _argsToString(results)
                        _netPush({
                            kind = "REMOTE",
                            t = os.date("%H:%M:%S"),
                            clock = timeNow,
                            method = method,
                            remote = remotePath,
                            args = _argsToString(args),
                            returns = returnStr,
                            schema = schema,
                            suspicious = suspAnom or suspState,
                            suspReason = suspAnom and "anomaly-touch" or
                                         (suspState and ("state:" .. (NetCorr.lastStateAnchorReason or "?")) or nil),
                            deltaFromAnchor = (suspAnom and anomDelta) or (suspState and stateDelta) or nil,
                            outlierArgs = outlierArgs,
                            rateLimitRisk = rateLimitRisk,
                            schemaFreq = totalForRemote > 0 and (schemaCount / totalForRemote) or nil,
                            pos = _getHRPPos(),
                        })
                        return table.unpack(results)
                    end

                    -- FireServer path (no return value)
                    _netPush({
                        kind = "REMOTE",
                        t = os.date("%H:%M:%S"),
                        clock = timeNow,
                        method = method,
                        remote = remotePath,
                        args = _argsToString(args),
                        schema = schema,
                        suspicious = suspAnom or suspState,
                        suspReason = suspAnom and "anomaly-touch" or
                                     (suspState and ("state:" .. (NetCorr.lastStateAnchorReason or "?")) or nil),
                        deltaFromAnchor = (suspAnom and anomDelta) or (suspState and stateDelta) or nil,
                        outlierArgs = outlierArgs,
                            rateLimitRisk = rateLimitRisk,
                        schemaFreq = totalForRemote > 0 and (schemaCount / totalForRemote) or nil,
                        pos = _getHRPPos(),
                    })
                end
                return oldNamecall(self, ...)
            end)
            NetCorr.oldNamecall = oldNamecall
        end)
            NetCorr.hookInstalled = ok
        end
        -- v20.11.12: REMOVED the direct hookfunction fallback. Hooking the
        -- shared FireServer C method ran on every remote call and could
        -- recurse/destabilize the engine. The __namecall hook above is the
        -- safe capture path.
        return hooked, ok
    end

    -- v16: register badges to watch for the pop anchor
    function NetCorr.watchBadge(badgeId)
        NetCorr.watchedBadges[tonumber(badgeId) or badgeId] = false
    end

    function NetCorr.clearWatched()
        NetCorr.watchedBadges = {}
    end

    function NetCorr.stop()
        NetCorr.active = false
        pcall(function()
            if PassiveWatcher and PassiveWatcher.stop then PassiveWatcher.stop() end
        end)
        for _, c in ipairs(NetCorr.anomalyTouchConns) do
            pcall(function() c:Disconnect() end)
        end
        NetCorr.anomalyTouchConns = {}
        for _, c in ipairs(NetCorr.stateAnchorConns) do
            pcall(function() c:Disconnect() end)
        end
        NetCorr.stateAnchorConns = {}
        -- badge poller is task.spawned and self-exits via NetCorr.active flag
        -- __namecall hook stays installed; NetCorr.active gates the recorder
    end

    function NetCorr.dump()
        return NetCorr.log
    end

    -- ========================================================================
    -- v11: CORRELATION SCORER
    -- every workspace hit must prove its link back to THIS badge.
    -- signals: ancestor-scripts flagged by scanScripts, name-token overlap with
    -- badge name/desc, nearby remote-refs, trigger connects to a flagged script.
    -- returns {score, reasons} -- score 0-100.
    -- ========================================================================
    -- v20.9.5 FIX #47+49+51: universal tokenizer upgrade
    -- changes applicable to ANY badge in ANY game:
    --   · PascalCase + snake_case + hyphen split so "Checkpoint1a" and
    --     "sword_of_light" become multi-token
    --   · standalone digits preserved as tokens ("Quest 3" → ["quest","3"])
    --   · sparse-rescue: if normal pass yields ≤1 token, drop min length
    --     to 2 so bare badges like "Badge" or short-name events don't
    --     collapse the correlator
    --   · "<Prefix> <N>" pattern detection ("Quest 3", "Level 5",
    --     "Chapter 12", "Zone 7") → emits a special "__nseq_<prefix><n>"
    --     tier-1 token the correlator uses for ordinal-series matching
    local function _tokens(s)
        local out = {}
        local raw = s or ""
        -- step 1: PascalCase/snake/hyphen split THEN keep ≥4 char tokens
        local norm = raw:gsub("[_%-]", " "):gsub("([a-z0-9])([A-Z])", "%1 %2")
        for w in norm:gmatch("[%w]+") do
            local lw = w:lower()
            if #lw >= 4 then out[lw] = true end
            -- also preserve standalone digit-only tokens (common in numbered quest series)
            if #lw >= 1 and lw:match("^%d+$") then out[lw] = true end
        end
        -- step 2: sparse-metadata rescue — drop min length when near-empty
        local tokenCount = 0
        for _ in pairs(out) do tokenCount = tokenCount + 1 end
        if tokenCount <= 1 then
            for w in norm:gmatch("[%w]+") do
                local lw = w:lower()
                if #lw >= 2 then out[lw] = true end
            end
        end
        -- step 3: numbered-series prefix detection ("Quest 3" / "Level 12" / "Chapter 5")
        -- emits a tier-1 pseudo-token the correlator can boost on.
        for prefix, num in raw:gmatch("([%a][%a]+)%s*(%d+)") do
            local p = prefix:lower()
            if #p >= 3 and #num >= 1 then
                out["__nseq_" .. p .. num] = true
                -- also the compact form for item names that squash it together
                out["__nseq_" .. p:sub(1,1) .. num] = true
            end
        end
        return out
    end

    -- ========================================================================
    -- v12: QUEST GRAPH TRAVERSAL
    -- transitive closure from badge id outward. starts with the one script
    -- that references the badge, extracts identifier/string tokens from its
    -- ±400 char window, scans all scripts for those tokens, adds matches to
    -- the graph, repeats. converges in 3-4 passes.
    -- output: set of script paths + the expanded keyword set the correlator
    -- treats as badge-adjacent.
    -- ========================================================================
    local QG_COMMON_BLACKLIST = {
        -- Roblox globals / language keywords / ubiquitous commons
        ["player"]=1,["players"]=1,["character"]=1,["humanoid"]=1,
        ["position"]=1,["cframe"]=1,["vector3"]=1,["workspace"]=1,
        ["game"]=1,["script"]=1,["parent"]=1,["name"]=1,["value"]=1,
        ["true"]=1,["false"]=1,["nil"]=1,["self"]=1,["string"]=1,
        ["math"]=1,["table"]=1,["pairs"]=1,["ipairs"]=1,["return"]=1,
        ["local"]=1,["function"]=1,["end"]=1,["then"]=1,["else"]=1,
        ["elseif"]=1,["while"]=1,["for"]=1,["break"]=1,["require"]=1,
        ["instance"]=1,["new"]=1,["type"]=1,["typeof"]=1,["print"]=1,
        ["warn"]=1,["error"]=1,["pcall"]=1,["spawn"]=1,["wait"]=1,
        ["task"]=1,["connect"]=1,["event"]=1,["signal"]=1,["fire"]=1,
        ["fireserver"]=1,["invokeserver"]=1,["remoteevent"]=1,
        ["remotefunction"]=1,["bindableevent"]=1,["touched"]=1,
        ["replicatedstorage"]=1,["serverstorage"]=1,
        ["userinputservice"]=1,["runservice"]=1,["tweenservice"]=1,
        ["color3"]=1,["udim2"]=1,["udim"]=1,["enum"]=1,["frame"]=1,
        ["screengui"]=1,["textbutton"]=1,["textlabel"]=1,
        ["basepart"]=1,["part"]=1,["model"]=1,["folder"]=1,
        ["children"]=1,["descendants"]=1,["findfirstchild"]=1,
        ["waitforchild"]=1,["clone"]=1,["destroy"]=1,["add"]=1,
        ["get"]=1,["set"]=1,["data"]=1,["info"]=1,
        ["util"]=1,["utils"]=1,["helper"]=1,["manager"]=1,
        ["service"]=1,["module"]=1,["main"]=1,["init"]=1,["config"]=1,
    }

    local function _qgExtractTokens(src)
        -- pull PascalCase/camelCase identifiers 5+ chars AND quoted string
        -- literals 5-40 chars. these are the "meaningful" names.
        local toks = {}
        for id in src:gmatch("[A-Z][A-Za-z0-9_]+") do
            if #id >= 5 and #id <= 40 then toks[id] = true end
        end
        for id in src:gmatch("[a-z][A-Za-z0-9_]*[A-Z][A-Za-z0-9_]+") do
            if #id >= 5 and #id <= 40 then toks[id] = true end
        end
        for s in src:gmatch([=[["]([^"\n]+)["]]=]) do
            if #s >= 5 and #s <= 40 and s:match("^[%w_]+$") then toks[s] = true end
        end
        for s in src:gmatch([=[[']([^'\n]+)[']]=]) do
            if #s >= 5 and #s <= 40 and s:match("^[%w_]+$") then toks[s] = true end
        end
        return toks
    end

    local function _qgIsCommonBlacklist(tok)
        return QG_COMMON_BLACKLIST[tok:lower()] == true
    end

    -- ========================================================================
    -- v14: require() follower — extracts module targets from a script,
    -- walks game.X.Y.Z paths and matches them against script instances.
    -- this is STRUCTURAL linkage, not string matching.
    -- ========================================================================
    local function _qgExtractRequires(src)
        local targets = {}
        -- common patterns:
        --   require(game.ReplicatedStorage.Foo.Bar)
        --   require(script.Parent.Module)
        --   require(script.Parent:WaitForChild("X"))
        --   local M = require(ReplicatedStorage:WaitForChild("X").Y)
        for expr in src:gmatch("require%s*%(([^%)]+)%)") do
            local clean = expr:gsub("%s+", "")
            -- extract trailing segments — last 3-5 are the identifier chain
            local parts = {}
            for seg in clean:gmatch("[%w_]+") do parts[#parts+1] = seg end
            if #parts >= 2 then
                -- keep the tail (last 2-4 segments) as the signature
                local tail = {}
                local start = math.max(1, #parts - 3)
                for i = start, #parts do tail[#tail+1] = parts[i] end
                table.insert(targets, table.concat(tail, "."))
            end
        end
        return targets
    end

    local function _qgFindScriptByTail(tailSig, scriptSrcCache)
        -- match a module tail like "Shared.QuestLib" against any script path
        -- ending with that suffix
        local matches = {}
        for path in pairs(scriptSrcCache) do
            if path:sub(-#tailSig) == tailSig then
                table.insert(matches, path)
            end
        end
        return matches
    end

    -- ========================================================================
    -- v14: mutex-branch detector — finds `if X then A else B end` patterns
    -- where BOTH branches touch quest-adjacent calls (badge, remote, teleport).
    -- these are decoy/real path pairs. returns list of {cond, pathA, pathB}.
    -- ========================================================================
    local function _qgExtractMutexBranches(src, questKeywords, badgeId)
        local branches = {}
        local idStr = tostring(badgeId or 0)
        -- naive if/else/end extractor — good enough for 90% of Luau style
        -- captures: if <cond> then <A> else <B> end
        for cond, a, b in src:gmatch("if%s+([^\n]-)%s+then%s+(.-)\n%s*else%s+(.-)%s+end") do
            if #cond > 4 and #cond < 200 and #a < 800 and #b < 800 then
                local aHas = false
                local bHas = false
                if a:find(idStr, 1, true) then aHas = true end
                if b:find(idStr, 1, true) then bHas = true end
                for kw in pairs(questKeywords or {}) do
                    if #kw >= 5 then
                        if not aHas and a:find(kw, 1, true) then aHas = true end
                        if not bHas and b:find(kw, 1, true) then bHas = true end
                        if aHas and bHas then break end
                    end
                end
                if aHas and bHas then
                    table.insert(branches, {
                        condition = cond:gsub("%s+", " "):sub(1, 180),
                        branchA = a:gsub("\n", " "):gsub("%s+", " "):sub(1, 150),
                        branchB = b:gsub("\n", " "):gsub("%s+", " "):sub(1, 150),
                    })
                end
            end
        end
        return branches
    end

    -- ========================================================================
    -- v14: condition humanizer — translate common Luau idioms to english.
    -- not a parser, just high-leverage regex patterns.
    -- ========================================================================
    local function _qgHumanizeCondition(cond)
        local translations = {}
        local c = cond or ""

        -- facing checks
        if c:match("LookVector[^<>]*[.:]Dot%(([^%)]+)%)%s*<%s*0") then
            table.insert(translations, "player is FACING AWAY from a reference direction")
        end
        if c:match("LookVector[^<>]*[.:]Dot%(([^%)]+)%)%s*>%s*0") then
            table.insert(translations, "player is FACING TOWARD a reference direction")
        end
        if c:match("LookVector[^<>]*[.:]Dot%([^%)]+%)%s*>%s*0%.5") then
            table.insert(translations, "player is facing within ~60° of target")
        end

        -- distance checks
        local mag = c:match("%(.-%)%.Magnitude%s*<%s*(%d+%.?%d*)")
        if mag then
            table.insert(translations, string.format("player is within %s studs of a point", mag))
        end
        mag = c:match("%(.-%)%.Magnitude%s*>%s*(%d+%.?%d*)")
        if mag then
            table.insert(translations, string.format("player is beyond %s studs from a point", mag))
        end

        -- attribute / state checks
        for attr, val in c:gmatch("GetAttribute%([\"']([^\"']+)[\"']%)%s*==%s*([^%s]+)") do
            table.insert(translations, string.format("player attribute '%s' must equal %s", attr, val))
        end

        -- badge gate
        for bid in c:gmatch("UserHasBadgeAsync%([^,]+,%s*(%d+)%s*%)") do
            table.insert(translations, string.format("player must own badge %s", bid))
        end

        -- tag check
        for tag in c:gmatch("HasTag%([^,]+,%s*[\"']([^\"']+)[\"']%)") do
            table.insert(translations, string.format("object must have CollectionService tag '%s'", tag))
        end

        -- character state
        if c:find("Humanoid%.Health%s*<=?%s*0") then
            table.insert(translations, "player is dead")
        end
        if c:find("Humanoid%.WalkSpeed%s*[<>=]") then
            table.insert(translations, "WalkSpeed is being checked (anti-cheat gate)")
        end

        -- equip check
        for item in c:gmatch("FindFirstChild%([\"']([^\"']+)[\"']%)") do
            if #item >= 3 and #item <= 40 then
                table.insert(translations, string.format("player/character must contain '%s'", item))
            end
        end

        -- inventory count
        local inv = c:match("Inventory[^<>=]*[<>=]%s*(%d+)")
        if inv then
            table.insert(translations, string.format("inventory count check against %s", inv))
        end

        -- time-of-day
        if c:find("Lighting%.ClockTime") then
            table.insert(translations, "depends on in-game time of day")
        end

        if #translations == 0 then return nil end
        return translations
    end

    local function buildQuestGraph(badgeId, scripts, badge, cancelled)
        local idStr = tostring(badgeId)
        local graphScripts = {}      -- scriptPath -> true (member set)
        local graphKeywords = {}     -- keyword -> pass number (when added)
        local scriptSrcCache = {}    -- scriptPath -> src

        -- preload src cache once
        local t0 = os.clock()
        for _, s in ipairs(scripts) do
            if cancelled and cancelled() then return graphScripts, graphKeywords end
            if (os.clock() - t0) > 10 then break end
            local path = s:GetFullName()
            local src = safeSource(s)
            if src then scriptSrcCache[path] = src end
        end

        -- seed: badge name tokens + any script that references the badge id
        local badgeNameToks = {}
        for w in ((badge.name or "") .. " " .. (badge.description or "")):gmatch("[A-Za-z][A-Za-z0-9_]+") do
            if #w >= 5 and not _qgIsCommonBlacklist(w) then
                badgeNameToks[w] = 1
                graphKeywords[w] = 1
            end
        end

        for path, src in pairs(scriptSrcCache) do
            if src:find(idStr, 1, true) then
                graphScripts[path] = true
            end
        end

        -- iterative passes
        local MAX_PASSES = 4
        local MAX_KW_PER_PASS = 60
        local stats = { passes = 0, scriptsAdded = {}, kwAdded = {} }

        for pass = 1, MAX_PASSES do
            if cancelled and cancelled() then break end
            stats.passes = pass

            -- 1) extract new tokens from every script currently in the graph
            local newToks = {}
            for path in pairs(graphScripts) do
                local src = scriptSrcCache[path]
                if src then
                    -- limit to ±2000 chars around any known keyword hit for perf,
                    -- or around badge id for the first pass
                    local windowSrc = src
                    if #src > 20000 then
                        -- for giant scripts only inspect windows around known hits
                        local snippets = {}
                        local searchFrom = 1
                        local snippetCount = 0
                        while searchFrom < #src and snippetCount < 10 do
                            local hitPos = src:find(idStr, searchFrom, true)
                            if not hitPos then break end
                            table.insert(snippets, src:sub(math.max(1, hitPos-800), math.min(#src, hitPos+800)))
                            searchFrom = hitPos + #idStr
                            snippetCount = snippetCount + 1
                        end
                        for kw in pairs(graphKeywords) do
                            if snippetCount >= 10 then break end
                            local p2 = src:find(kw, 1, true)
                            if p2 then
                                table.insert(snippets, src:sub(math.max(1, p2-500), math.min(#src, p2+500)))
                                snippetCount = snippetCount + 1
                            end
                        end
                        windowSrc = table.concat(snippets, "\n")
                    end
                    local ts = _qgExtractTokens(windowSrc)
                    for t in pairs(ts) do
                        if not graphKeywords[t] and not _qgIsCommonBlacklist(t) then
                            newToks[t] = true
                        end
                    end
                end
            end

            -- cap new tokens per pass (keep highest-signal — longer names first)
            local newList = {}
            for t in pairs(newToks) do table.insert(newList, t) end
            table.sort(newList, function(a, b) return #a > #b end)
            local added = 0
            local addedThisPass = {}
            for _, t in ipairs(newList) do
                if added >= MAX_KW_PER_PASS then break end
                graphKeywords[t] = pass
                addedThisPass[#addedThisPass+1] = t
                added = added + 1
            end
            stats.kwAdded[pass] = addedThisPass

            if added == 0 then break end

            if cancelled and cancelled() then break end
            yield()

            -- 2) scan all scripts for any new keyword → add to graph
            local scriptsAddedPass = {}
            for path, src in pairs(scriptSrcCache) do
                if not graphScripts[path] then
                    for _, t in ipairs(addedThisPass) do
                        if src:find(t, 1, true) then
                            graphScripts[path] = true
                            scriptsAddedPass[#scriptsAddedPass+1] = path
                            break
                        end
                    end
                end
            end

            -- 3) v14: structural linkage via require() — every graph script's
            -- required modules get pulled in too, even if their name shares
            -- no token with the quest. this catches shared libs devs reuse.
            for path in pairs(graphScripts) do
                local src = scriptSrcCache[path]
                if src then
                    local reqs = _qgExtractRequires(src)
                    for _, tail in ipairs(reqs) do
                        local matches = _qgFindScriptByTail(tail, scriptSrcCache)
                        for _, mpath in ipairs(matches) do
                            if not graphScripts[mpath] then
                                graphScripts[mpath] = true
                                table.insert(scriptsAddedPass, mpath .. "  [via require]")
                            end
                        end
                    end
                end
            end

            stats.scriptsAdded[pass] = scriptsAddedPass
            if #scriptsAddedPass == 0 then break end
            yield()
        end

        return graphScripts, graphKeywords, stats
    end

    local function correlateHitToBadge(hit, badge, scriptHits, remoteHits, questGraphScripts, questGraphKeywords)
        local score = 0
        local reasons = {}
        -- v20.8.3: defensive nil guards so a bad caller doesn't nuke the whole run
        if not hit then return 0, { "⚠ nil hit skipped" } end
        badge = badge or {}

        -- build a flagged-script-name set for O(1) lookup
        local flaggedScripts = {}
        for _, sh in ipairs(scriptHits or {}) do
            if sh.script then flaggedScripts[sh.script] = true end
        end

        -- resolve the instance from the hit's path (if we have one)
        local inst
        if hit.path then
            pcall(function()
                local parts = {}
                for p in hit.path:gmatch("[^%.]+") do parts[#parts+1] = p end
                local cur = game
                for i, p in ipairs(parts) do
                    if cur then
                        if i == 1 then cur = game:FindFirstChild(p) or game:GetService(p)
                        else cur = cur:FindFirstChild(p) end
                    end
                end
                inst = cur
            end)
        end

        -- signal 1: ancestor or sibling script is in the graph
        -- (direct badge-id ref OR transitively linked via quest-graph traversal)
        if inst then
            local p = inst
            local depth = 0
            while p and depth < 10 do
                local pPath = p:GetFullName()
                if flaggedScripts[pPath] then
                    score = score + 60
                    table.insert(reasons, "ancestor script refs badge id")
                    break
                end
                if questGraphScripts and questGraphScripts[pPath] then
                    score = score + 55
                    table.insert(reasons, "ancestor script in quest graph")
                    break
                end
                -- also check script siblings/children
                for _, c in ipairs(p:GetChildren()) do
                    if c:IsA("LuaSourceContainer") then
                        local cPath = c:GetFullName()
                        if flaggedScripts[cPath] then
                            score = score + 60
                            table.insert(reasons, "sibling script refs badge id")
                            break
                        elseif questGraphScripts and questGraphScripts[cPath] then
                            score = score + 55
                            table.insert(reasons, "sibling script in quest graph")
                            break
                        end
                    end
                end
                if score > 0 then break end
                p = p.Parent
                depth = depth + 1
            end
        end

        -- signal 1b: hit's own name matches a quest-graph keyword (MEDIUM)
        -- v15: downweighted +40→+25. a name match alone is weak evidence.
        if questGraphKeywords and hit.name then
            if questGraphKeywords[hit.name] then
                score = score + 25
                table.insert(reasons, "name matches quest-graph keyword '" .. hit.name .. "'")
            end
        end

        -- signal 2: name-token overlap with badge name/description
        -- v15: direct name match downweighted +35→+15. path match +20→+5.
        -- path tokens are structurally unreliable (geographic folders).
        -- v20.9 FIX #36: when badge metadata is sparse, augment with UI-scraped
        -- structural tokens from PlayerGui (set by synthesizeQuest).
        local badgeToks = _tokens((badge.name or "") .. " " .. (badge.description or ""))
        if badge._fp_tokens then
            for _, t in ipairs(badge._fp_tokens) do
                badgeToks[t:lower()] = true
            end
        end
        local hitName = (hit.name or ""):lower()
        local hitPath = (hit.path or ""):lower()
        -- v20.9.5 FIX #47: numbered-series tokens get TIER-1 treatment.
        -- "__nseq_quest3" matches "Quest3*" items in path/name → +80 boost.
        -- this handles any numbered badge: "Quest 3", "Level 5", "Chapter 12".
        local nseqBoosted = false
        for tok in pairs(badgeToks) do
            if not nseqBoosted and tok:sub(1, 6) == "__nseq" then
                local pattern = tok:sub(7)  -- e.g. "quest3" or "q3"
                if hitName:find(pattern, 1, true) or hitPath:find(pattern, 1, true) then
                    score = score + 80
                    table.insert(reasons, "⭐ numbered-series match '" .. pattern .. "'")
                    nseqBoosted = true
                end
            end
        end
        -- v20.9.7 FIX #51+52: STOPWORD FILTER + WORD-BOUNDARY MATCHING.
        -- the big false-positive killer: "quest" was matching "Request" as
        -- substring → chat remotes picked for every Hunt R20 badge.
        -- fix: short tokens (<6 chars) must match at word boundaries only
        -- (preceded/followed by non-lowercase-alpha).
        -- also: stopword blocklist for generic words like "The", "And", "has"
        -- that match everywhere.
        -- v20.9.8: stopword set built via list to avoid Lua reserved keyword
        -- collision (then/and/not/for can't be bare table field names).
        local STOPWORDS = {}
        for _, w in ipairs({
            "the", "and", "you", "are", "for", "this", "that", "has", "have",
            "with", "from", "must", "only", "when", "been", "need", "earn",
            "before", "your", "will", "can", "get", "got", "all", "any",
            "not", "but", "now", "out", "who", "was", "were", "its", "their",
            "than", "then", "more", "most", "some", "time", "available",
            "limited", "during", "going", "easy",
        }) do STOPWORDS[w] = true end
        local function _wordBoundaryFind(haystack, needle)
            -- find needle in haystack, return start pos if match is at word boundary
            local pos = haystack:find(needle, 1, true)
            while pos do
                local before = pos > 1 and haystack:sub(pos-1, pos-1) or ""
                local after = haystack:sub(pos + #needle, pos + #needle)
                local okBefore = before == "" or not before:match("[a-z]")
                local okAfter = after == "" or not after:match("[a-z]")
                if okBefore and okAfter then return pos end
                pos = haystack:find(needle, pos + 1, true)
            end
            return nil
        end
        for tok in pairs(badgeToks) do
            -- skip pseudo-tokens in the normal substring loop
            if tok:sub(1, 2) ~= "__" and not STOPWORDS[tok] then
                -- short tokens (≤6 chars) require word-boundary match.
                -- longer tokens (≥7 chars) are distinctive enough for substring.
                local useWordBoundary = #tok <= 6
                local hitNameMatch, hitPathMatch
                if useWordBoundary then
                    hitNameMatch = _wordBoundaryFind(hitName, tok)
                    hitPathMatch = _wordBoundaryFind(hitPath, tok)
                else
                    hitNameMatch = hitName:find(tok, 1, true)
                    hitPathMatch = hitPath:find(tok, 1, true)
                end
                if hitNameMatch then
                    score = score + 15
                    table.insert(reasons, "name contains badge-token '" .. tok .. "'")
                    break
                end
                if hitPathMatch then
                    score = score + 5
                    table.insert(reasons, "path contains badge-token '" .. tok .. "' (weak)")
                    break
                end
            end
        end

        -- signal 3: hit is a remote that scanScripts already flagged
        if hit.path and remoteHits then
            for _, r in ipairs(remoteHits) do
                if r.path == hit.path then
                    score = score + 50
                    table.insert(reasons, "is a flagged remote")
                    break
                end
            end
        end

        -- signal 4: physics anomaly in a region whose NAME shares a token
        -- (already covered by signal 2 via path, but bump strong physics)
        if hit.anomalyScore and hit.anomalyScore >= 100 then
            score = score + 10
            table.insert(reasons, "strong physics-anomaly signature")
        end

        -- signal 5: hit is a known-noise region → NEGATIVE
        local noiseRegions = {
            "mist", "fog", "cloud", "smoke", "lava", "fire", "emitter",
            "particle", "water", "ocean", "puddle", "hinge", "weld",
            "motor", "joint", "conveyor", "treadmill", "paintpart",
            "hitch", "bedarea",
        }
        for _, nr in ipairs(noiseRegions) do
            if hitPath:find(nr, 1, true) or hitName:find(nr, 1, true) then
                score = score - 40
                table.insert(reasons, "⚠ matches noise region '" .. nr .. "'")
                break
            end
        end

        -- signal 6: repeated-name suppression — if the SAME simple name appears
        -- many times in a batch, caller decrements. We just mark it detectable.

        -- v15 LIVE-LINK GATE: a hit must have at least ONE real code-level
        -- reference, not just folder proximity. "real" means:
        --   (a) ancestor/sibling script references badge id or is in quest graph
        --   (b) hit is a flagged remote
        --   (c) a script in the graph references this hit's NAME as a string
        --   (d) the hit has a strong standalone physics-anomaly signature
        local hasLiveLink = false
        for _, r in ipairs(reasons) do
            if r:find("script refs") or r:find("script in quest graph")
               or r:find("is a flagged remote") then
                hasLiveLink = true; break
            end
        end
        if not hasLiveLink and hit.anomalyScore and hit.anomalyScore >= 80 then
            hasLiveLink = true  -- strong physics signature stands on its own
        end
        if not hasLiveLink then
            score = score - 30
            table.insert(reasons, "⚠ no live-code link (name/path only — folder proximity, not reference)")
        end

        -- v15 GEOGRAPHIC-CONTAINER PENALTY: if path traverses a known
        -- geographic container (large folder of unrelated children), demote.
        if questGraphKeywords and questGraphKeywords.__geographicFolders then
            for folder in pairs(questGraphKeywords.__geographicFolders) do
                if hit.path and hit.path:find(folder, 1, true) then
                    score = score - 20
                    table.insert(reasons, string.format(
                        "⚠ parent folder '%s' is geographic (not quest-semantic)", folder))
                    break
                end
            end
        end

        if score < 0 then score = 0 end
        if score > 100 then score = 100 end

        return score, reasons
    end

    -- batch-filter: collapses duplicates and applies repeated-name penalty
    local function correlateAndFilterHits(hits, badge, scriptHits, remoteHits, minScore, questGraphScripts, questGraphKeywords)
        minScore = minScore or 30
        local scored = {}
        local nameCount = {}

        -- first pass: count name occurrences
        for _, h in ipairs(hits or {}) do
            local n = (h.name or ""):lower()
            if #n > 0 then nameCount[n] = (nameCount[n] or 0) + 1 end
        end

        -- v15 PRE-PASS: detect GEOGRAPHIC CONTAINERS
        -- folder is "geographic" if multiple hits share that parent folder
        -- AND those hits have semantically-unrelated names (different token roots)
        -- → folder is a map region, not a quest subsystem
        local folderChildren = {}  -- folderPath -> { childNames }
        for _, h in ipairs(hits or {}) do
            if h.path then
                local parent = h.path:match("^(.*)%.([^%.]+)$")
                local childName = h.path:match("%.([^%.]+)$")
                if parent and childName then
                    folderChildren[parent] = folderChildren[parent] or {}
                    table.insert(folderChildren[parent], childName:lower())
                end
            end
        end
        local geographicFolders = {}
        for folder, children in pairs(folderChildren) do
            if #children >= 5 then
                -- check semantic diversity: count unique 3-char prefixes
                local prefixes = {}
                for _, c in ipairs(children) do
                    local p = c:sub(1, 3)
                    prefixes[p] = true
                end
                local uniquePrefixes = 0
                for _ in pairs(prefixes) do uniquePrefixes = uniquePrefixes + 1 end
                -- 5+ children with 4+ different name prefixes → geographic
                if uniquePrefixes >= 4 then
                    -- extract the folder's last segment as the identifier
                    local tail = folder:match("([^%.]+)$") or folder
                    geographicFolders[tail] = true
                end
            end
        end
        -- stash into keywords table for correlator to read
        if questGraphKeywords then
            questGraphKeywords.__geographicFolders = geographicFolders
        end

        -- second pass: score + penalty for mass-repeated names
        for _, h in ipairs(hits or {}) do
            local s, r = correlateHitToBadge(h, badge, scriptHits, remoteHits, questGraphScripts, questGraphKeywords)
            local n = (h.name or ""):lower()
            if nameCount[n] and nameCount[n] >= 4 then
                s = s - 25
                table.insert(r, string.format("⚠ name '%s' appears %dx (structural)", n, nameCount[n]))
            end
            if s < 0 then s = 0 end
            table.insert(scored, {
                hit = h,
                score = s,
                reasons = r,
            })
        end

        -- cleanup: don't leave geographic marker in the keyword set
        if questGraphKeywords then
            questGraphKeywords.__geographicFolders = nil
        end

        -- split into verified vs unverified
        local verified, unverified = {}, {}
        for _, e in ipairs(scored) do
            if e.score >= minScore then
                table.insert(verified, e)
            else
                table.insert(unverified, e)
            end
        end

        table.sort(verified, function(a, b) return a.score > b.score end)
        table.sort(unverified, function(a, b) return a.score > b.score end)

        return verified, unverified
    end

    -- v20.9.6 FIX #48b: universal nseq-scoring helper.
    -- extracted so EVERY ranking surface (location anchors, treasure map,
    -- live listeners, nearby remotes) can boost badge-specific hits.
    -- call: _nseqBoost("Workspace.Quest3Item_2", "Quest 3") → 80 (match)
    --       _nseqBoost("Workspace.Quest5Gift1", "Quest 3") → 0  (no match)
    local function _nseqBoost(text, badgeName)
        if not text or not badgeName then return 0 end
        local lower = text:lower()
        for prefix, num in badgeName:gmatch("([%a][%a]+)%s*(%d+)") do
            local p = prefix:lower()
            if #p >= 3 and #num >= 1 then
                if lower:find(p .. num, 1, true) then return 80 end
                if lower:find(p:sub(1,1) .. num, 1, true) then return 40 end
            end
        end
        return 0
    end

    local function synthesizeQuest(badge, scriptHits, semanticHits, hints, remoteHits, tagHits, statHits, triggers, closureHits)
        local tokens = tokenize((badge.name or "") .. " " .. (badge.description or ""))
        local questTypes = classifyQuestType(badge.name, badge.description, tokens, hints, remoteHits, tagHits)
        local entities = buildEntityGraph(badge, scriptHits, semanticHits, hints, remoteHits, tagHits, statHits, triggers)
        local ranked = rankEntities(entities)

        -- NEW: Feature A — deep description extraction
        local descData = deepExtractFromDescription((badge.name or "") .. " " .. (badge.description or ""))

        -- NEW: Feature B — weird-name hunter (uses description tokens as EXTRA patterns
        -- so hunter adapts per-badge instead of being tied to hardcoded keywords)
        local extraPatterns = {}
        for _, pn in ipairs(descData.properNouns) do
            if not SCAN_STOP_TOKENS[tostring(pn):lower()] then table.insert(extraPatterns, pn) end
        end
        for _, kw in ipairs(descData.keywords) do
            if #kw >= 4 and not SCAN_STOP_TOKENS[kw] then table.insert(extraPatterns, kw) end
        end
        local weirdHints = huntWeirdNames(function() return false end, extraPatterns)

        -- NEW v8: physics-anomaly scan — finds "The Well" style triggers that
        -- name-based hunt can't see (generic names like "Part", "Invisible")
        local physicsAnomalies = huntPhysicsAnomalies(function() return false end)
        local physTokens = {}
        for _, t in ipairs(tokens) do
            if #t >= 4 and not SCAN_STOP_TOKENS[t] then physTokens[#physTokens + 1] = t end
        end
        for _, phys in ipairs(physicsAnomalies) do
            -- v20.18.4: only surface an anomaly when it shares a distinctive
            -- badge token or is a room-sized trigger. generic 90-115 point
            -- chest/lilypad/dummy parts are not steps for unrelated badges.
            local pathL = tostring(phys.path or ""):lower()
            local relevant = false
            for _, t in ipairs(physTokens) do
                if pathL:find(t, 1, true) then relevant = true; break end
            end
            if relevant or (phys.anomalyScore or 0) >= 150 then
            -- v20.9.3 FIX #38: label kind so treasure-map action text picks
            -- the right verb (TELEPORT vs touch) for discriminated triggers
            local suspTag = phys.kind == "teleport-trigger" and "teleport_trigger" or "physics_anomaly"
            local labelPrefix = phys.kind == "teleport-trigger" and "TELEPORT_TRIGGER" or "PHYSICS_ANOMALY"
            table.insert(weirdHints, {
                path = phys.path,
                name = phys.name,
                pos = phys.pos,
                hidden = true,
                touchable = true,
                anchored = true,
                anomalyScore = phys.anomalyScore,
                suspiciousPattern = labelPrefix .. ": " .. table.concat(phys.reasons, ", "),
                suspPattern = suspTag,
            })
            end
        end

        -- v11: CORRELATION FILTER — keep only hits with a proven link to this badge.
        -- noise suppression happens here, at the source, so every downstream block
        -- (treasure map, live-listener check, wiki walkthrough) only sees verified.
        -- v12: build quest graph FIRST, then feed it to the correlator
        local questGraphScripts, questGraphKeywords, qgStats = buildQuestGraph(
            badge.id, cachedScripts or {}, badge, function() return false end)

        -- v13: save THIS place's graph to disk, then merge with previously-cached
        -- graphs from OTHER places for the same badge. result: union across all
        -- sub-places the operator has scanned.
        local placeName = nil
        pcall(function()
            -- avoid GetProductInfo: yielding web call can hang the report
            placeName = game.Name
        end)
        gcSaveGraph(badge.id, PlaceId, placeName, questGraphScripts, questGraphKeywords, qgStats)

        local crossPlaceGraph = gcLoadAllForBadge(badge.id, PlaceId)
        local combinedScripts = {}
        local combinedKeywords = {}
        for k in pairs(questGraphScripts) do combinedScripts[k] = true end
        for k in pairs(questGraphKeywords) do combinedKeywords[k] = true end
        for k in pairs(crossPlaceGraph.scripts) do combinedScripts[k] = true end
        for k in pairs(crossPlaceGraph.keywords) do combinedKeywords[k] = true end

        -- v20.7 FIX #26: adaptive correlation threshold
        -- instead of hard 30, use lower threshold + guarantee keeping top 20% or 10 min
        local function applyAdaptiveFilter(rawHits, verified, minKeep)
            -- if strict pass kept enough, use that
            if #verified >= minKeep then return verified end
            -- otherwise re-sort raw by score and take top (minKeep or 20%)
            local scored = {}
            for _, e in ipairs(rawHits) do
                table.insert(scored, { hit = e, score = 0, reasons = {} })
            end
            -- include strictly-verified items with their scores
            local verifiedSet = {}
            for _, e in ipairs(verified) do
                verifiedSet[e.hit] = e
            end
            for _, entry in ipairs(scored) do
                local v = verifiedSet[entry.hit]
                if v then entry.score = v.score; entry.reasons = v.reasons end
            end
            table.sort(scored, function(a, b) return (a.score or 0) > (b.score or 0) end)
            local target = math.max(minKeep, math.floor(#rawHits * 0.2))
            local out = {}
            for i = 1, math.min(target, #scored) do
                table.insert(out, scored[i])
            end
            return out
        end

        local _verified, _unverified = correlateAndFilterHits(
            weirdHints, badge, scriptHits, remoteHits, 30,
            combinedScripts, combinedKeywords)
        _verified = applyAdaptiveFilter(weirdHints, _verified, 10)
        local weirdHintsRaw = weirdHints
        weirdHints = {}
        for _, e in ipairs(_verified) do
            e.hit.correlationScore = e.score
            e.hit.correlationReasons = e.reasons
            table.insert(weirdHints, e.hit)
        end
        -- also filter plain hints (keyword-based workspace matches)
        local _vH, _uH = correlateAndFilterHits(
            hints, badge, scriptHits, remoteHits, 30,
            combinedScripts, combinedKeywords)
        _vH = applyAdaptiveFilter(hints, _vH, 10)
        local hintsRaw = hints
        hints = {}
        for _, e in ipairs(_vH) do
            e.hit.correlationScore = e.score
            e.hit.correlationReasons = e.reasons
            table.insert(hints, e.hit)
        end

        -- NEW: Feature C — dead-code tier
        local deadTier, deadScore, deadReasons = classifyDeadCode(badge, scriptHits, closureHits or {}, triggers, semanticHits)

        -- NEW: Killer-feature — live-listener detection on hunt targets
        local okLive, liveListeners, liveNotice = pcall(function()
            local l, n = detectLiveListeners(hints, weirdHints)
            return l, n
        end)
        if not okLive then
            liveListeners, liveNotice = {}, "live-listener probe errored: " .. tostring(liveListeners)
        end

        local out = {}
        local function push(s) out[#out + 1] = s end

        push("╔══════════════════════════════════════════════╗")
        push("║            QUEST SYNTHESIS                   ║")
        push("╚══════════════════════════════════════════════╝")
        -- QUEST GRAPH summary
        local qgScriptCount = 0
        for _ in pairs(questGraphScripts or {}) do qgScriptCount = qgScriptCount + 1 end
        local qgKwCount = 0
        for _ in pairs(questGraphKeywords or {}) do qgKwCount = qgKwCount + 1 end
        push(string.format("🕸 QUEST GRAPH (this place): %d scripts · %d keywords · %d passes",
            qgScriptCount, qgKwCount, (qgStats and qgStats.passes) or 0))
        if qgStats and qgStats.kwAdded then
            for pass = 1, qgStats.passes do
                local kws = qgStats.kwAdded[pass] or {}
                local scs = qgStats.scriptsAdded[pass] or {}
                if #kws > 0 or #scs > 0 then
                    local kwShow = {}
                    for i = 1, math.min(8, #kws) do kwShow[i] = kws[i] end
                    push(string.format("   pass %d: +%d scripts, +%d keywords  [%s%s]",
                        pass, #scs, #kws,
                        table.concat(kwShow, ", "),
                        #kws > 8 and ", ..." or ""))
                end
            end
        end

        -- v13: cross-place merge diagnostic
        if crossPlaceGraph and #crossPlaceGraph.places > 0 then
            local combinedSc = 0; for _ in pairs(combinedScripts) do combinedSc = combinedSc + 1 end
            local combinedKw = 0; for _ in pairs(combinedKeywords) do combinedKw = combinedKw + 1 end
            push("")
            push(string.format("🔀 CROSS-PLACE MERGE: combined with %d prior scan(s) → %d scripts, %d keywords total",
                #crossPlaceGraph.places, combinedSc, combinedKw))
            for _, p in ipairs(crossPlaceGraph.places) do
                push(string.format("   · place %d (%s) · %d scripts · %d kw · scanned %s ago",
                    p.placeId, tostring(p.placeName or "?"):sub(1, 30),
                    p.scriptCount, p.kwCount,
                    p.age < 60 and (p.age .. "s") or (math.floor(p.age/60) .. "m")))
            end
            -- v20.9.9 FIX #2: surface cross-place remote-hits so a subplace
            -- scan reports the hub's claim remotes (SubmitCode, ClaimReward, etc.)
            local xRemotes = {}
            for key, val in pairs(crossPlaceGraph.remotes) do
                if not key:find("@__src", 1, true) and type(val) == "number" then
                    local src = crossPlaceGraph.remotes[key .. "@__src"] or "?"
                    table.insert(xRemotes, { path = key, src = src })
                end
            end
            table.sort(xRemotes, function(a, b) return a.path < b.path end)
            if #xRemotes > 0 then
                push(string.format("   📡 CROSS-PLACE REMOTES (%d from prior scans — try these if local remotes don't fire):", #xRemotes))
                for i, xr in ipairs(xRemotes) do
                    if i > 8 then push(string.format("      ...+%d more", #xRemotes - 8)); break end
                    local sh = xr.path:match("([^%.]+)$") or xr.path
                    push(string.format("      · %s  [from: %s]", sh, tostring(xr.src):sub(1, 30)))
                end
            end
        else
            push("")
            push("🔀 CROSS-PLACE MERGE: no prior scans for this badge in other places.")
            push("   → if this is a multi-place quest (dungeon, sub-world), teleport in-game")
            push("     to the other place(s) and re-run Deep Analyze. graphs will merge")
            push("     automatically via badge-id cache on disk.")
        end

        -- v13: sub-place existence probe
        local nSubPlaces = nil
        pcall(function()
            local places = fetchUniversePlaces()
            nSubPlaces = places and #places or nil
        end)
        if nSubPlaces and nSubPlaces > 1 then
            local scanned = {}
            scanned[PlaceId] = true
            if crossPlaceGraph then
                for _, p in ipairs(crossPlaceGraph.places) do scanned[p.placeId] = true end
            end
            local unscanned = 0
            for _ in pairs(scanned) do unscanned = unscanned + 1 end
            unscanned = nSubPlaces - unscanned
            if unscanned > 0 then
                push(string.format("   ⚠ universe has %d places; %d still unscanned — quest logic may live there.",
                    nSubPlaces, unscanned))
            end
        end
        push("")
        push(string.format("🔗 CORRELATION FILTER: kept %d/%d workspace hits (score ≥ 30)",
            #weirdHints, #weirdHintsRaw))
        if #weirdHintsRaw > 0 and #weirdHints == 0 then
            push("   ⚠ NONE passed correlation. this badge has no provable link from workspace")
            push("     scans — fully server-auth or trigger lives outside script-ancestry.")
            push("     → USE NET CORRELATOR while playing to catch the real handshake.")
        end
        push("")

        -- ╔════ v14: MUTEX BRANCHES — decoy/real path pairs ════╗
        do
            local allBranches = {}
            local scanned = 0
            for path in pairs(combinedScripts) do
                if scanned >= 60 then break end
                local inst
                pcall(function()
                    local parts = {}
                    for p in path:gmatch("[^%.]+") do parts[#parts+1] = p end
                    local cur = game
                    for i, p in ipairs(parts) do
                        if cur then
                            if i == 1 then cur = game:FindFirstChild(p) or game:GetService(p)
                            else cur = cur:FindFirstChild(p) end
                        end
                    end
                    inst = cur
                end)
                if inst then
                    local src = safeSource(inst)
                    if src then
                        local br = _qgExtractMutexBranches(src, combinedKeywords, badge.id)
                        for _, b in ipairs(br) do
                            b.script = path
                            table.insert(allBranches, b)
                        end
                    end
                end
                scanned = scanned + 1
            end
            if #allBranches > 0 then
                push("╔══════════════════════════════════════════════╗")
                push("║  🔀 MUTUALLY EXCLUSIVE PATHS (decoy/real)     ║")
                push("╚══════════════════════════════════════════════╝")
                push("   both branches touch quest keywords — ONE is real, ONE is a trap.")
                push("   read the condition to tell them apart.")
                push("")
                for i, b in ipairs(allBranches) do
                    if i > 5 then
                        push(string.format("   ...and %d more mutex pairs", #allBranches - 5)); break
                    end
                    push(string.format("   [%d] in %s", i, (b.script or "?"):sub(1, 60)))
                    push("        if " .. b.condition .. " then")
                    push("          path A: " .. b.branchA)
                    push("        else")
                    push("          path B: " .. b.branchB)
                    push("        end")
                    local hum = _qgHumanizeCondition(b.condition)
                    if hum then
                        push("        → interpretation: " .. table.concat(hum, "; "))
                    end
                    push("")
                end
            end
        end

        -- ╔════ v14: CONDITION HUMANIZER on extracted script conditions ════╗
        if scriptHits and #scriptHits > 0 then
            local humanLines = {}
            for _, sh in ipairs(scriptHits) do
                if sh.condition then
                    local hum = _qgHumanizeCondition(sh.condition)
                    if hum and #hum > 0 then
                        table.insert(humanLines, {
                            cond = sh.condition:sub(1, 140),
                            script = sh.script,
                            translations = hum,
                        })
                    end
                end
            end
            if #humanLines > 0 then
                push("╔══════════════════════════════════════════════╗")
                push("║  📖 CONDITION HUMANIZER                       ║")
                push("╚══════════════════════════════════════════════╝")
                for i, h in ipairs(humanLines) do
                    if i > 8 then
                        push(string.format("   ...and %d more conditions", #humanLines - 8)); break
                    end
                    push(string.format("   in %s:", (h.script or "?"):sub(1, 55)))
                    push("      raw: " .. h.cond)
                    for _, t in ipairs(h.translations) do
                        push("      → " .. t)
                    end
                    push("")
                end
            end
        end

        push("")

        -- dead-code tier verdict
        push(string.format("▶ TIER: %s  (score %d)", deadTier, deadScore))
        for _, r in ipairs(deadReasons) do push("   · " .. r) end
        push("")

        -- live listener alert (killer feature)
        -- v20.10.0 FIX #12: nseq filter — when the badge is numbered (Quest N,
        -- Chapter N, Zone N, …) and any listener matches its prefix, HIDE
        -- all zero-nseq listeners entirely. prevents sibling-quest contamination.
        -- v20.10.0 FIX #13: path+kind dedup. previously the arena scan listed
        -- Workspace.Quest6Keypad.ProximityPrompt twice because the live-listener
        -- scan found it under multiple parents (hints + weirdHints).
        if #liveListeners > 0 then
            -- compute nseq for each listener
            for _, l in ipairs(liveListeners) do
                l._nseq = _nseqBoost(l.path or "", badge.name or "")
            end
            -- FIX #12: hard filter when numbered badge has any matches
            local anyNseq = false
            for _, l in ipairs(liveListeners) do
                if (l._nseq or 0) > 0 then anyNseq = true; break end
            end
            local badgeIsNumbered = (badge.name or ""):match("[%a][%a]+%s*%d+") ~= nil
            if badgeIsNumbered and anyNseq then
                local filtered = {}
                for _, l in ipairs(liveListeners) do
                    if (l._nseq or 0) > 0 then table.insert(filtered, l) end
                end
                liveListeners = filtered
            end
            -- sort: nseq first, then by listenerCount desc as a stable tiebreak
            table.sort(liveListeners, function(a, b)
                local sa = (a._nseq or 0) + (a.listenerCount or 0) * 0.01
                local sb = (b._nseq or 0) + (b.listenerCount or 0) * 0.01
                return sa > sb
            end)
            -- FIX #13: dedup by path + kind
            local seenListener = {}
            local deduped = {}
            for _, l in ipairs(liveListeners) do
                local key = (l.path or "") .. "::" .. (l.kind or "")
                if not seenListener[key] then
                    seenListener[key] = true
                    table.insert(deduped, l)
                end
            end
            liveListeners = deduped
            push("╔══════════════════════════════════════════════╗")
            push("║  ⚡ LIVE LISTENERS FOUND — STILL AWARDABLE?  ║")
            push("╚══════════════════════════════════════════════╝")
            if badgeIsNumbered and anyNseq then
                push(string.format("   (filtered to %d listener(s) matching '%s' — sibling quests hidden)",
                    #liveListeners, badge.name))
            end
            for i, l in ipairs(liveListeners) do
                if i > 12 then break end
                local coord = l.pos and string.format(" @ (%.0f,%.0f,%.0f)", l.pos.X, l.pos.Y, l.pos.Z) or ""
                push(string.format("   • %s  [%s · %d listener%s]%s",
                    (l.path or ""):sub(1, 55), l.kind, l.listenerCount, l.listenerCount == 1 and "" or "s", coord))
                if l.action and l.action ~= "" then push("       action: " .. l.action) end
                if l.notice then push("       → " .. l.notice) end
            end
            push("")
            if badge.enabled == false then
                push("   ↑ badge is disabled: these listeners can show the route, but AwardBadge is refused.")
            else
                push("   ↑ even if badge is 'dead', these listeners may still fire the award.")
            end
            push("   ↑ walk to one and interact by hand.")
            push("")
        elseif liveNotice then
            push("   (live-listener probe: " .. liveNotice .. ")")
            push("")
        end

        -- quest-type classification
        push("▶ QUEST TYPE (confidence-ranked):")
        if #questTypes == 0 then
            push("   unclassified — description too sparse or unique.")
        else
            for i = 1, math.min(3, #questTypes) do
                local qt = questTypes[i]
                push(string.format("   [%d] %s  (score %d · signals: %s)",
                    i, qt.type, qt.score, table.concat(qt.matched, ", ")))
            end
        end
        push("")

        -- top cross-source entities
        push("▶ KEY ENTITIES (cross-referenced across data-sources):")
        local shown = 0
        for _, e in ipairs(ranked) do
            if shown >= 12 then break end
            if e.crossSourceScore >= 2 or (e.crossSourceScore >= 1 and e.score >= 3) then
                shown = shown + 1
                local srcs = {}
                for s, _ in pairs(e.sources) do table.insert(srcs, s) end
                local kinds = {}
                for k, _ in pairs(e.kinds) do table.insert(kinds, k) end
                local instances = ""
                if e.instances[1] then
                    if e.instances[1].pos then
                        instances = string.format("  @ (%.0f,%.0f,%.0f)", e.instances[1].pos.X, e.instances[1].pos.Y, e.instances[1].pos.Z)
                    elseif e.instances[1].path then
                        instances = "  → " .. tostring(e.instances[1].path):sub(1, 50)
                    end
                end
                push(string.format("   • '%s'  [%s]%s",
                    e.name, table.concat(srcs, "+"), instances))
            end
        end
        if shown == 0 then
            push("   no strong cross-source entities. fall back to single-source list below.")
        end
        push("")

        -- location anchors
        -- v20.9.6 FIX #48b: badge-specific nseq boost sort
        -- v20.10.0 FIX #12: hard-filter zero-nseq entries when numbered badge
        -- has any matches. prevents sibling-quest contamination.
        local locations = {}
        for _, h in ipairs(hints or {}) do
            if h.pos then
                local sc = _nseqBoost(h.path or h.match or "", badge.name or "")
                table.insert(locations, {
                    name = h.match or h.path,
                    path = h.path,
                    pos = h.pos,
                    touchable = h.touchable,
                    _nseq = sc,
                })
            end
        end
        -- FIX #12: hard filter
        local badgeIsNumberedLoc = (badge.name or ""):match("[%a][%a]+%s*%d+") ~= nil
        local anyNseqLoc = false
        for _, l in ipairs(locations) do
            if (l._nseq or 0) > 0 then anyNseqLoc = true; break end
        end
        if badgeIsNumberedLoc and anyNseqLoc then
            local filtered = {}
            for _, l in ipairs(locations) do
                if (l._nseq or 0) > 0 then table.insert(filtered, l) end
            end
            locations = filtered
        end
        -- stable sort: nseq-matched first, trailing-numeric-suffix ascending as tiebreak
        local function _trailingNum(path)
            local n = tostring(path or ""):match("_(%d+)$") or tostring(path or ""):match("(%d+)$")
            return tonumber(n) or 999999
        end
        table.sort(locations, function(a, b)
            if (a._nseq or 0) ~= (b._nseq or 0) then
                return (a._nseq or 0) > (b._nseq or 0)
            end
            return _trailingNum(a.path) < _trailingNum(b.path)
        end)
        if #locations > 0 then
            push("▶ LOCATION ANCHORS (coordinates to teleport to):")
            if badgeIsNumberedLoc and anyNseqLoc then
                push(string.format("   (filtered to %d anchor(s) matching '%s' — sibling quests hidden)",
                    #locations, badge.name))
            end
            for i = 1, math.min(6, #locations) do
                local l = locations[i]
                push(string.format("   [%d] %s @ (%.0f, %.0f, %.0f)%s",
                    i, (l.path or ""):sub(1, 60),
                    l.pos.X, l.pos.Y, l.pos.Z,
                    l.touchable and "  ← TOUCHABLE TRIGGER" or ""))
            end
            push("")
        end

        -- NEW: Feature D — treasure-map block (description → environment mapping)
        local treasureMap = buildTreasureMap(badge, descData, weirdHints, hints, remoteHits)
        push(treasureMap)

        -- v11: CORRELATED hunter — only hits that prove a link to the badge
        if #weirdHints > 0 then
            local verified, unverified = correlateAndFilterHits(weirdHints, badge, scriptHits, remoteHits, 30)

            if #verified > 0 then
                push("▶ ✅ CORRELATED HITS (linked to this badge):")
                for i = 1, math.min(10, #verified) do
                    local e = verified[i]
                    local w = e.hit
                    local pos = w.pos and string.format(" @ (%.0f,%.0f,%.0f)", w.pos.X, w.pos.Y, w.pos.Z) or ""
                    local tags = {}
                    if w.touchable then table.insert(tags, "TOUCHABLE") end
                    if w.hidden then table.insert(tags, "INVISIBLE") end
                    push(string.format("   [%d] score=%d  %s%s  [%s]",
                        i, e.score, (w.path or ""):sub(1, 55), pos,
                        table.concat(tags, ", ")))
                    for _, r in ipairs(e.reasons) do
                        push("        · " .. r)
                    end
                end
                push("")
            end

            if #unverified > 0 then
                push(string.format("▶ ⚠ UNVERIFIED (%d hits, no proven link to badge — likely noise):",
                    #unverified))
                for i = 1, math.min(3, #unverified) do
                    local e = unverified[i]
                    local w = e.hit
                    local pos = w.pos and string.format(" @ (%.0f,%.0f,%.0f)", w.pos.X, w.pos.Y, w.pos.Z) or ""
                    push(string.format("   [%d] score=%d  %s%s",
                        i, e.score, (w.path or ""):sub(1, 45), pos))
                end
                if #unverified > 3 then
                    push(string.format("   ...and %d more suppressed (run Net Correlator to verify by handshake)", #unverified - 3))
                end
                push("")
            end

            if #verified == 0 then
                push("▶ ⚠ NO CORRELATED HITS — this badge is fully server-side, or triggers are")
                push("    outside the script-link graph. use Net Correlator while playing to find")
                push("    the real handshake remote.")
                push("")
            end
        end

        -- interaction mechanism
        push("▶ INTERACTION MECHANISM:")
        local mech = {}
        if #triggers > 0 then table.insert(mech, string.format("direct code triggers (%d found)", #triggers)) end
        if #remoteHits > 0 then table.insert(mech, string.format("RemoteEvents/Functions (%d candidates)", #remoteHits)) end
        if #tagHits > 0 then
            local tagNames = {}
            for _, th in ipairs(tagHits) do
                table.insert(tagNames, string.format("%s(×%d)", th.tag, th.count or 0))
            end
            table.insert(mech, string.format("CollectionService tags: %s", table.concat(tagNames, ", ")))
        end
        for _, h in ipairs(hints or {}) do
            if h.touchable then
                table.insert(mech, "physical Touched/ProximityPrompt interaction")
                break
            end
        end
        if #mech == 0 then
            push("   no visible mechanism — likely server-only timer/validation.")
        else
            for i, m in ipairs(mech) do push("   • " .. m) end
        end
        push("")

        -- suggested approach (tier-aware)
        push("▶ SUGGESTED APPROACH:")
        local topType = questTypes[1] and questTypes[1].type or ""

        if deadTier:find("DEAD") or deadTier:find("ARCHAEOLOGY") then
            push("   ⚰ dead-code tier: code-paths gone, but environment may remain.")
            if #liveListeners > 0 then
                push("   1. ⚡ LIVE LISTENERS detected above — try interacting with them physically.")
                push("   2. teleport to listener coords, equip required item (if 'wear/equip'), touch.")
                push("   3. some devs leave server-scripts running after disabling badge — worth testing.")
            elseif #weirdHints > 0 or #locations > 0 then
                push("   1. no live listeners but weird-name parts exist. teleport to them.")
                push("   2. physical interaction (touch/prompt) even on dead badges sometimes fires.")
                push("   3. enable fullbright + ESP to see hidden triggers.")
            else
                push("   1. likely truly dead. badge-page remains but award-path is gone.")
                push("   2. only Roblox themselves can re-enable. appeal is impossible for player.")
            end
        elseif #scriptHits == 0 and (closureHits == nil or #closureHits == 0) and #triggers == 0 then
            if #locations > 0 or #weirdHints > 0 then
                push("   1. no code-reachable path. teleport to location/weird-name coords above.")
                push("   2. physically interact (touch / prompt / click) at each location.")
                push("   3. enable fullbright + ESP to see hidden triggers.")
            else
                push("   1. zero client-side path. this is AFK or legit-play only.")
                push("   2. if 'survive/endure' quest → use Anti-AFK.")
                push("   3. if location-based → sub-place teleport.")
            end
        elseif #triggers > 0 then
            push("   1. direct trigger found — try firing the RemoteEvent in 'award triggers' section.")
            push("   2. if validation fails, spoof attributes in 'live log' first.")
        elseif topType:find("FIND") or topType:find("REACH") then
            push("   1. this is a find/reach quest. go to LOCATION ANCHORS / HUNT TARGETS above.")
            push("   2. enable ESP on matched workspace entities.")
        elseif topType:find("SURVIVE") or topType:find("TIMED") then
            push("   1. this is a survive/timed quest. use Anti-AFK + wait.")
            push("   2. if 'minutes' mentioned → afk that long.")
        elseif topType:find("COLLECT") or topType:find("GATHER") then
            push("   1. collection quest. ESP all matching workspace entities.")
            push("   2. touch/pickup each in sequence.")
        elseif topType:find("INTERACT") or topType:find("DIALOGUE") then
            push("   1. dialogue/interact quest. find NPCs with matching keywords.")
            push("   2. trigger dialog via FireServer with correct choice-IDs.")
        elseif topType:find("WEAR") or topType:find("EQUIP") then
            push("   1. wear/equip quest. ensure item is equipped before interaction.")
            push("   2. check 'how-to-trigger' for validation conditions.")
        else
            push("   1. check 'how-to-trigger synthesis' and 'award triggers' below.")
            push("   2. attribute-spoof LocalPlayer with ranked-entity keys.")
        end
        push("")

        push("╔══════════════════════════════════════════════╗")
        push("║            END SYNTHESIS                     ║")
        push("╚══════════════════════════════════════════════╝")
        push("")

        return table.concat(out, "\n"), ranked, questTypes, weirdHints, physicsAnomalies
    end

    -- ========================================================================
    local function _rwWordHit(orig, tok)
        if not orig or not tok or tok == "" then return false end
        local low = orig:lower()
        local pos = 1
        while true do
            local p = low:find(tok, pos, true)
            if not p then return false end
            local before = p > 1 and orig:sub(p - 1, p - 1) or ""
            local after = orig:sub(p + #tok, p + #tok)
            local beforeOk = (before == "") or (not before:match("[%a%d]"))
            if not beforeOk and before:match("%l") and orig:sub(p, p):match("%u") then
                beforeOk = true
            end
            local afterOk = (after == "") or (not after:match("[%a%d]"))
            if not afterOk and after:match("%u") and orig:sub(p + #tok - 1, p + #tok - 1):match("%l") then
                afterOk = true
            end
            if beforeOk and afterOk then return true end
            pos = p + 1
        end
    end

    -- ========================================================================
    -- v20.15 · HIDDEN START RECON (A-D)
    -- Name-independent. Works when the model is "Part" and the badge has no meta.
    -- A: interaction inventory (blank prompts, click detectors, invisible touch
    --    parts, text boxes, tools) ranked by hiddenness.
    -- B: script/remote binding (which script connects, which remote fires).
    -- C: state-gate inventory (attributes/items/tags/keypads).
    -- D: runtime start detector (armed by START RECON).
    -- ========================================================================
    -- exclude player characters/body parts from every candidate path
    local function _isCharInst(inst)
        if not inst then return false end
        local dn = inst.Name:lower()
        if dn == "humanoidrootpart" or dn == "torso" or dn == "head"
           or dn == "upper torso" or dn == "lower torso" then
            return true
        end
        if LocalPlayer and LocalPlayer.Character and inst:IsDescendantOf(LocalPlayer.Character) then
            return true
        end
        local model = inst:FindFirstAncestorOfClass("Model")
        if model and model:FindFirstChildOfClass("Humanoid") then
            local ok, plr = pcall(function() return Players:GetPlayerFromCharacter(model) end)
            if ok and plr then return true end
        end
        return false
    end

    local LastTagged = {}
    local function scanStartCandidates(cancelled)
        local cands = {}
        local seen = {}
        local byPath = {}
        local tagMap = {}
        local MAX_WS = 30000
        local MAX_C = 220
        local n = 0
        local t0 = os.clock()
        local function add(inst, kind, score, detail, tag)
            if #cands >= MAX_C then return end
            local key = inst:GetFullName()
            if seen[key] then return end
            seen[key] = true
            local pos = nil
            local part = inst
            if inst:IsA("ProximityPrompt") or inst:IsA("ClickDetector") then
                part = inst.Parent
            end
            if part and part:IsA("BasePart") then pos = part.Position end
            local rec = {
                path = key, name = inst.Name, cls = inst.ClassName,
                kind = kind, score = score, detail = detail, pos = pos, inst = inst,
                tag = tag,
            }
            table.insert(cands, rec)
            byPath[key] = rec
        end
        -- v20.15.5: streaming interiors flood the list with doors, plots,
        -- vehicle blockers, hinges and shop items. those are not quest starts.
        local function _startNoisePath(p)
            local lp = tostring(p):lower()
            return lp:find(".doors.", 1, true) ~= nil
                or lp:find(".plots.", 1, true) ~= nil
                or lp:find(".vehicles.", 1, true) ~= nil
                or lp:find(".shopitems.", 1, true) ~= nil
                or lp:find("blocker", 1, true) ~= nil
                or lp:find("hinge", 1, true) ~= nil
                or lp:find("shadow", 1, true) ~= nil
                or lp:find("touchtoenter", 1, true) ~= nil
                or lp:find("workingpart", 1, true) ~= nil
                or lp:find(".houseplacement.", 1, true) ~= nil
                or lp:find("!visualeffects", 1, true) ~= nil
                or lp:find(".carstoppers.", 1, true) ~= nil
                -- v20.17.1: scenic invisible volumes (screens/fish/prizes/FX)
                or lp:find(".fish.", 1, true) ~= nil
                or lp:find("koifish", 1, true) ~= nil
                or lp:find(".screen.", 1, true) ~= nil
                or lp:find("displayprizes", 1, true) ~= nil
                or lp:find(".effects.", 1, true) ~= nil
                or lp:find(".decor", 1, true) ~= nil
                or lp:find("cherryblossomstage.stage", 1, true) ~= nil
                or lp:find(".ppart", 1, true) ~= nil
        end
        local roots = { workspace }
        local pg = LocalPlayer and LocalPlayer:FindFirstChild("PlayerGui")
        if pg then table.insert(roots, pg) end
        for _, d in ipairs((function()
            local list = {}
            for _, r in ipairs(roots) do
                for _, x in ipairs(r:GetDescendants()) do
                    list[#list + 1] = x
                    if #list >= 40000 then return list end
                end
            end
            return list
        end)()) do
            n = n + 1
            if n > MAX_WS or #cands >= MAX_C then break end
            if (os.clock() - t0) > 10 then break end
            if n % 500 == 0 then
                if cancelled and cancelled() then break end
                yield()
            end
            local dn = d.Name:lower()
            local skip = _isCharInst(d)
            if not skip and d:IsA("TextBox") then
                local full = d:GetFullName():lower()
                if full:find(".chat.", 1, true) or dn:find("chat", 1, true) then skip = true end
            end
            if not skip then
            local okT, tags = false, nil
            if d:IsA("BasePart") or d:IsA("Model") or d:IsA("Folder")
               or d:IsA("Tool") or d:IsA("ProximityPrompt") or d:IsA("ClickDetector") then
                okT, tags = pcall(function() return d:GetTags() end)
            end
            if okT and tags then
                for _, t in ipairs(tags) do
                    if not tagMap[t] then tagMap[t] = {} end
                    if #tagMap[t] < 12 then
                        local pos = nil
                        if d:IsA("BasePart") then pos = d.Position end
                        table.insert(tagMap[t], {
                            path = d:GetFullName(), cls = d.ClassName, pos = pos, inst = d,
                        })
                    end
                end
            end
            if not skip then
                if d:IsA("ProximityPrompt") then
                    local blank = (tostring(d.ActionText) == "" and tostring(d.ObjectText) == "")
                    local score = 55
                    local detail = "prompt"
                    if blank then
                        score = 95
                        detail = "blank prompt (hidden)"
                    end
                    if d.Enabled == false then
                        score = math.max(score, 80)
                        detail = detail .. " · disabled"
                    end
                    if d.MaxActivationDistance and d.MaxActivationDistance <= 10 then
                        score = score + 5
                        detail = detail .. " · short range"
                    end
                    add(d, "ProximityPrompt", score, detail)
                elseif d:IsA("ClickDetector") then
                    local score = 65
                    local detail = "click · max " .. tostring(d.MaxActivationDistance)
                    if d.MaxActivationDistance and d.MaxActivationDistance <= 10 then
                        score = score + 5
                    end
                    add(d, "ClickDetector", score, detail)
                elseif d:IsA("TextBox") then
                    add(d, "TextBox", 55, "placeholder: " .. tostring(d.PlaceholderText):sub(1, 30))
                elseif d:IsA("BasePart") and d.CanTouch and d.Transparency >= 0.95 then
                    if not _startNoisePath(d:GetFullName()) then
                        add(d, "InvisibleTouch", 75, string.format("transparency %.2f", d.Transparency))
                    end
                elseif d:IsA("BasePart") and d.CanTouch then
                    local ln = d.Name:lower()
                    if ln:find("trigger") or ln:find("quest") or ln:find("secret")
                       or ln:find("button") or ln:find("switch") or ln:find("lever")
                       or ln:find("portal") or ln:find("door") or ln:find("hatch")
                       or ln:find("keypad") or ln:find("code") then
                        add(d, "TouchTrigger", 55, "named " .. d.Name:sub(1, 30))
                    end
                elseif d:IsA("Tool") then
                    local ln = d.Name:lower()
                    if ln:find("key") or ln:find("armor") or ln:find("lens") or ln:find("coil")
                       or ln:find("potion") or ln:find("bomb") or ln:find("gear")
                       or ln:find("weapon") or ln:find("rel") or ln:find("heart") then
                        add(d, "ToolPickup", 50, "tool pickup")
                    end
                end
            end
            end
        end
        local _TAG_NOISE = {
            lava = true, regenerates = true, nametaggui = true, serverdebris = true,
            trowel = true, nametag = true, highlight = true, selectionbox = true,
            billboardgui = true, healthbar = true, humanoid = true,
            -- v20.15.5: Adopt Me / streaming map noise
            doorblocker = true, door = true, ["wrapper:streameddoor"] = true,
            interiorspecificfurnitureblocker = true, vehicleblocker = true,
            preferredpath = true, hasstreamingid = true, redtree2 = true,
            default = true, nonewwelds = true,
        }
        local tagList = {}
        for tag, insts in pairs(tagMap) do
            local lt = tag:lower()
            local score = 1
            if _TAG_NOISE[lt] or lt:match("^spawn%d*$") or lt:match("^part%d*$") then
                score = 0
            end
            if lt:find("streamingid", 1, true) or lt:find("wrapper:streamed", 1, true)
               or lt:find("blocker", 1, true) or lt:find("preferredpath", 1, true)
               or lt:find("hastreamingid", 1, true) or lt:find("redtree", 1, true) then
                score = 0
            end
            for _, w in ipairs({ "quest", "start", "end", "portal", "escape", "armor",
                "pyramid", "santa", "boat", "fire", "secret", "key", "door", "trigger",
                "puzzle", "relic", "chest", "waypoint", "item", "interact", "npc",
                "lever", "button", "hatch", "tomb", "cave", "temple", "altar",
                "painting", "rabbit", "brother", "hare", "mummy", "battle", "boss",
                "dungeon", "reward", "rocket", "arena", "launcher", "race", "run",
                "checkpoint", "pad", "teleport", "letter", "note", "flag", "sign",
                "banner", "keypad" }) do
                if lt:find(w, 1, true) then score = score + 2 end
            end
            table.insert(tagList, { tag = tag, score = score, instances = insts })
        end
        table.sort(tagList, function(a, b)
            if a.score ~= b.score then return a.score > b.score end
            return #a.instances > #b.instances
        end)
        LastTagged = tagList
        for _, t in ipairs(tagList) do
            if t.score <= 0 then break end
            for _, instRec in ipairs(t.instances) do
                if not _isCharInst(instRec.inst) then
                    local key = instRec.inst:GetFullName()
                    local existing = byPath[key]
                    if existing then
                        existing.score = math.max(existing.score, 90)
                        existing.tag = existing.tag or t.tag
                    else
                        add(instRec.inst, "TaggedObject", 90, "tag " .. t.tag, t.tag)
                    end
                end
            end
        end
        table.sort(cands, function(a, b)
            if a.score ~= b.score then return a.score > b.score end
            return tostring(a.name) < tostring(b.name)
        end)
        return cands
    end

    local function _startRemoteCalls(slice)
        local out = {}
        for obj in slice:gmatch("([%a_][%w_%.%[%]\"']*):FireServer%s*%(") do
            table.insert(out, obj .. ":FireServer")
        end
        for obj in slice:gmatch("([%a_][%w_%.%[%]\"']*):InvokeServer%s*%(") do
            table.insert(out, obj .. ":InvokeServer")
        end
        return out
    end

    local function bindStartCandidates(cands, scripts, cancelled)
        local srcs = {}
        local scanned = 0
        for _, s in ipairs(scripts or {}) do
            scanned = scanned + 1
            if scanned > 500 then break end
            if scanned % 20 == 0 then
                if cancelled and cancelled() then break end
                yield()
            end
            local src = safeSource(s)
            if src and #src < 500000 then
                table.insert(srcs, { path = s:GetFullName(), src = src })
            end
        end
        local _GENERIC = {
            part = true, model = true, anchor = true, humanoidrootpart = true,
            torso = true, head = true, handle = true, click = true, button = true,
            door = true, frame = true, window = true, ["mesh part"] = true,
            proximityprompt = true, clickdetector = true, textbox = true, prompt = true,
        }
        for _, c in ipairs(cands) do
            local hits = {}
            local remotes = {}
            local seenR = {}
            local function take(srcInfo, pos, via)
                local slice = srcInfo.src:sub(math.max(1, pos - 400), math.min(#srcInfo.src, pos + 800))
                for _, rc in ipairs(_startRemoteCalls(slice)) do
                    if not seenR[rc] then
                        seenR[rc] = true
                        table.insert(remotes, rc)
                    end
                end
                table.insert(hits, { script = srcInfo.path, via = via })
            end
            -- 1) tag binding (precise): GetTagged("Tag")
            if c.tag and #c.tag >= 3 then
                local esc = c.tag:gsub("([%(%)%.%%%+%-%*%?%[%]%^%$])", "%%%1")
                local pat = "GetTagged%s*%(%s*[\"']" .. esc .. "[\"']"
                for _, srcInfo in ipairs(srcs) do
                    if #hits >= 2 then break end
                    local pos = srcInfo.src:find(pat)
                    if pos then take(srcInfo, pos, "tag:" .. c.tag) end
                end
            end
            -- 2) name/parent binding, only when a real connection is nearby
            if #hits == 0 then
                local needles = {}
                if c.name and #c.name >= 5 and not _GENERIC[c.name:lower()] then
                    table.insert(needles, c.name)
                end
                local par = c.inst and c.inst.Parent
                if par and par.Name and #par.Name >= 5 and not _GENERIC[par.Name:lower()] then
                    table.insert(needles, par.Name)
                end
                for _, srcInfo in ipairs(srcs) do
                    if #hits >= 3 then break end
                    for _, needle in ipairs(needles) do
                        local pos = srcInfo.src:find(needle, 1, true)
                        if pos then
                            local slice = srcInfo.src:sub(math.max(1, pos - 300), math.min(#srcInfo.src, pos + 900))
                            local connected = slice:find("Touched%s*:%s*Connect")
                                or slice:find("Triggered%s*:%s*Connect")
                                or slice:find("MouseClick%s*:%s*Connect")
                                or slice:find("Activated%s*:%s*Connect")
                                or slice:find("GetTagged")
                            if connected then
                                take(srcInfo, pos, "name:" .. needle)
                                break
                            end
                        end
                    end
                end
            end
            c.scripts = hits
            c.remotes = remotes
        end
    end

    local function scanStateGates(cancelled)
        local gates = { attributes = {}, items = {}, tags = {}, keypads = {}, tagged = {} }
        local function attrs(inst, label)
            if not inst then return end
            local ok, a = pcall(function() return inst:GetAttributes() end)
            if ok and a then
                for k, v in pairs(a) do
                    table.insert(gates.attributes, {
                        name = tostring(k), value = tostring(v), where = label,
                    })
                end
            end
        end
        attrs(LocalPlayer, "LocalPlayer")
        if LocalPlayer and LocalPlayer.Character then attrs(LocalPlayer.Character, "Character") end
        attrs(workspace, "workspace")
        local bag = LocalPlayer and LocalPlayer:FindFirstChild("Backpack")
        if bag then
            for _, it in ipairs(bag:GetChildren()) do
                table.insert(gates.items, it.Name)
            end
        end
        local ls = LocalPlayer and LocalPlayer:FindFirstChild("leaderstats")
        if ls then
            for _, st in ipairs(ls:GetChildren()) do
                table.insert(gates.items, "leaderstat:" .. st.Name .. "=" .. tostring(st.Value))
            end
        end
        gates.tagged = LastTagged
        if #LastTagged > 0 then
            for _, t in ipairs(LastTagged) do
                table.insert(gates.tags, t.tag)
                if #gates.tags >= 40 then break end
            end
        else
            local seenTag = {}
            local n = 0
            for _, d in ipairs(workspaceDescendants()) do
                n = n + 1
                if n > 20000 or #gates.tags >= 40 then break end
                if n % 1000 == 0 then
                    if cancelled and cancelled() then break end
                    yield()
                end
                local ok, tags = pcall(function() return d:GetTags() end)
                if ok and tags then
                    for _, t in ipairs(tags) do
                        if not seenTag[t] then
                            seenTag[t] = true
                            table.insert(gates.tags, t)
                        end
                    end
                end
            end
        end
        local okS, surfaces = pcall(function() return scanPasscodeSurfaces(cancelled) end)
        if okS and type(surfaces) == "table" then
            for i, s in ipairs(surfaces) do
                if i > 6 then break end
                table.insert(gates.keypads, {
                    kind = s.kind, path = s.path, parts = s.partCount,
                })
            end
        end
        return gates
    end

    local LastStartCandidates = {}
    local StartDetector = {
        active = false,
        candidates = {},
        conns = {},
        triggers = {},
        pending = nil,
    }

    local function _startBaseline()
        local pos = nil
        local hrp = LocalPlayer and LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
        if hrp then pos = hrp.Position end
        return {
            net = (NetCorr and NetCorr.log) and #NetCorr.log or 0,
            state = (StateWatcher and StateWatcher.events) and #StateWatcher.events or 0,
            pos = pos,
        }
    end

    local function _startCheck(cand, t0, base)
        local changes = {}
        if NetCorr and NetCorr.log then
            for i = (base.net or 0) + 1, #NetCorr.log do
                local e = NetCorr.log[i]
                if e and e.kind == "REMOTE" then
                    table.insert(changes, "REMOTE " .. tostring(e.remote) .. "." .. tostring(e.method or "")
                        .. "(" .. tostring(e.args or ""):sub(1, 50) .. ")")
                elseif e and e.kind == "STATE_ANCHOR" then
                    table.insert(changes, "STATE " .. tostring(e.reason) .. "=" .. tostring(e.detail):sub(1, 40))
                elseif e and e.kind == "ANOMALY_TOUCH" then
                    table.insert(changes, "TOUCH " .. tostring(e.path):sub(1, 50))
                end
                if #changes >= 12 then break end
            end
        end
        if StateWatcher and StateWatcher.events and #StateWatcher.events > (base.state or 0) then
            for i = (base.state or 0) + 1, #StateWatcher.events do
                local e = StateWatcher.events[i]
                table.insert(changes, "STATE " .. tostring(e.prop) .. "=" .. tostring(e.value):sub(1, 40))
                if #changes >= 24 then break end
            end
        end
        local hrp = LocalPlayer and LocalPlayer.Character and LocalPlayer.Character:FindFirstChild("HumanoidRootPart")
        local hum = LocalPlayer and LocalPlayer.Character and LocalPlayer.Character:FindFirstChildOfClass("Humanoid")
        local moving = hum and hum.MoveDirection.Magnitude > 0.1
        if hrp and base.pos and not moving then
            local d = (hrp.Position - base.pos).Magnitude
            -- only a stationary jump counts (teleport); ignore normal walking
            if d > 20 then table.insert(changes, string.format("POSITION jumped %.0f studs (teleport?)", d)) end
        end
        if #changes > 0 then
            table.insert(StartDetector.triggers, {
                cand = cand, t = os.clock() - t0, changes = changes,
            })
            return changes
        end
        return nil
    end

    function StartDetector.disarm()
        for _, c in ipairs(StartDetector.conns) do
            pcall(function() c:Disconnect() end)
        end
        StartDetector.conns = {}
        StartDetector.active = false
    end

    function StartDetector.arm(cands)
        StartDetector.disarm()
        StartDetector.active = true
        StartDetector.candidates = cands or {}
        StartDetector.triggers = {}
        for _, c in ipairs(StartDetector.candidates) do
            local inst = c.inst
            if inst then
                local function onInteract()
                    if not StartDetector.active or StartDetector.pending then return end
                    local base = _startBaseline()
                    local t0 = os.clock()
                    StartDetector.pending = { cand = c, t0 = t0 }
                    task.delay(3, function()
                        if StartDetector.pending and StartDetector.pending.cand == c then
                            local changes = _startCheck(c, t0, base)
                            StartDetector.pending = nil
                            if changes then
                                local lines = {}
                                table.insert(lines, "🕵 START SIGNAL · " .. tostring(c.kind) .. " · " .. tostring(c.name))
                                table.insert(lines, "   " .. tostring(c.path))
                                for i, ch in ipairs(changes) do
                                    if i > 10 then break end
                                    table.insert(lines, "   + " .. ch)
                                end
                                pcall(function()
                                    detailText.Text = table.concat(lines, "\n")
                                    detail.CanvasPosition = Vector2.new(0, 0)
                                end)
                            end
                        end
                    end)
                end
                local conn
                if inst:IsA("ProximityPrompt") then
                    conn = inst.Triggered:Connect(onInteract)
                elseif inst:IsA("ClickDetector") then
                    conn = inst.MouseClick:Connect(onInteract)
                elseif inst:IsA("BasePart") then
                    conn = inst.Touched:Connect(function(hit)
                        local chr = LocalPlayer and LocalPlayer.Character
                        if chr and hit and hit:IsDescendantOf(chr) then onInteract() end
                    end)
                elseif inst:IsA("TextBox") then
                    conn = inst.FocusLost:Connect(onInteract)
                end
                if conn then table.insert(StartDetector.conns, conn) end
            end
        end
    end

    function StartDetector.dump()
        return StartDetector.triggers
    end

    local function buildStartReconText(badge, scripts, cancelled)
        local cands = scanStartCandidates(cancelled)
        bindStartCandidates(cands, scripts, cancelled)
        LastStartCandidates = cands
        local gates = scanStateGates(cancelled)
        local out = {}
        local function push(s) out[#out + 1] = s end
        push("╔══════════════════════════════════════════════╗")
        push("║  🕵 HIDDEN START RECON (name-independent)     ║")
        push("╚══════════════════════════════════════════════╝")
        push("   ranked interaction surfaces + script/remote binding + state gates.")
        push("   works when the model is 'Part' and the badge has no metadata.")
        push("")
        push(string.format("▶ A · INTERACTION CANDIDATES (%d)", #cands))
        for i, c in ipairs(cands) do
            if i > 18 then push(string.format("   ...+%d more", #cands - 18)); break end
            local posStr = c.pos and string.format(" @(%.0f,%.0f,%.0f)", c.pos.X, c.pos.Y, c.pos.Z) or ""
            push(string.format("   [%d] score %d · %s · %s%s", i, c.score, c.kind,
                tostring(c.name):sub(1, 28), posStr))
            push("        " .. tostring(c.path):sub(1, 70))
            if c.detail then push("        " .. tostring(c.detail):sub(1, 50)) end
            if c.tag then push("        tag: " .. tostring(c.tag)) end
            if c.scripts and #c.scripts > 0 then
                push("        script: " .. tostring(c.scripts[1].script):sub(1, 55)
                    .. " (" .. tostring(c.scripts[1].via or "?") .. ")")
            end
            if c.remotes and #c.remotes > 0 then
                push("        remotes: " .. table.concat(c.remotes, ", "):sub(1, 75))
            end
        end
        push("")
        local bound = 0
        for _, c in ipairs(cands) do
            if c.scripts and #c.scripts > 0 then bound = bound + 1 end
        end
        push(string.format("▶ B · SCRIPT/REMOTE BINDING: %d/%d candidates have a linked script", bound, #cands))
        push("")
        push("▶ C · STATE GATES")
        if #gates.attributes > 0 then
            local shown = 0
            for _, a in ipairs(gates.attributes) do
                if shown >= 10 then break end
                shown = shown + 1
                push(string.format("   @%s = %s  (%s)", a.name, a.value:sub(1, 40), a.where))
            end
        end
        if #gates.items > 0 then
            push("   inventory: " .. table.concat(gates.items, ", "):sub(1, 90))
        end
        if gates.tagged and #gates.tagged > 0 then
            local shownTags = 0
            for _, t in ipairs(gates.tagged) do
                if shownTags >= 10 then break end
                shownTags = shownTags + 1
                push(string.format("   tag %q ×%d", t.tag, #t.instances))
                for j, inst in ipairs(t.instances) do
                    if j > 3 then break end
                    local posStr = inst.pos and string.format(" @(%.0f,%.0f,%.0f)", inst.pos.X, inst.pos.Y, inst.pos.Z) or ""
                    push("        · " .. tostring(inst.path):sub(1, 65) .. posStr)
                end
            end
        elseif #gates.tags > 0 then
            push("   tags: " .. table.concat(gates.tags, ", "):sub(1, 90))
        end
        for _, k in ipairs(gates.keypads) do
            push(string.format("   keypad: %s · %s", tostring(k.kind), tostring(k.path):sub(1, 60)))
        end
        if #gates.attributes == 0 and #gates.items == 0 and #gates.tags == 0 and #gates.keypads == 0 then
            push("   (none visible)")
        end
        push("")
        push("▶ D · RUNTIME START DETECTOR")
        push("   press 🕵 START RECON to arm. interact with a candidate; the first")
        push("   remote/state/position change within 3s is marked the hidden trigger.")
        push("   (enable 🌐 NET CORRELATOR + 👁 WATCH STATE for remote/state capture)")
        push("")
        return table.concat(out, "\n")
    end

    -- v20.14 · QUEST DEFINITION (actual quest data, not scenery names)
    -- Requires the mission/quest modules and walks their tables for the entry
    -- that defines THIS quest (by badge id or badge name/description words).
    -- This is schema-aware: it prints objectives/rewards, not "fire light".
    -- ========================================================================
    local function buildQuestDefinitionText(badge, scripts, cancelled)
        local out = {}
        local function push(s) out[#out + 1] = s end
        local tokens = tokenize((badge.name or "") .. " " .. (badge.description or ""))
        local tokenSet = {}
        for _, t in ipairs(tokens or {}) do tokenSet[t] = true end
        local idStr = tostring(badge.id)

        local mods = {}
        local seenMod = {}
        local function consider(inst)
            local p = inst:GetFullName()
            if seenMod[p] then return end
            local lp = p:lower()
            -- skip framework/utility modules that only expose generic helpers
            if lp:find("questavailability") or lp:find("quests.attributes")
               or lp:find(".attributes") or lp:find("framework") or lp:find(".infra.") then
                return
            end
            if lp:find("mission") or lp:find("quest") or lp:find("objective")
               or lp:find("task") or lp:find("challenge") or lp:find("codex")
               or lp:find("raid") or lp:find("dungeon") then
                seenMod[p] = true
                table.insert(mods, inst)
            end
        end
        for _, s in ipairs(scripts or {}) do
            if s:IsA("ModuleScript") then consider(s) end
        end
        local rs = game:GetService("ReplicatedStorage")
        local n = 0
        for _, d in ipairs(rs:GetDescendants()) do
            n = n + 1
            if n > 8000 or #mods >= 120 then break end
            if n % 500 == 0 then yield() end
            if d:IsA("ModuleScript") then consider(d) end
        end

        local matches = {}
        local moduleInfo = {}
        local function walk(tbl, where, depth)
            if type(tbl) ~= "table" or depth > 4 or #matches >= 40 then return end
            if cancelled and cancelled() then return end
            local isMatch = false
            local score = 0
            local scalars = {}
            for k, v in pairs(tbl) do
                local tv = type(v)
                if tv == "string" or tv == "number" or tv == "boolean" then
                    local sv = tostring(v)
                    if #scalars < 10 then
                        table.insert(scalars, tostring(k) .. " = " .. sv:sub(1, 100))
                    end
                    if tv == "string" then
                        if sv:find(idStr, 1, true) then
                            isMatch = true
                            score = score + 100
                        end
                        for t in pairs(tokenSet) do
                            if #t >= 4 and _rwWordHit(sv, t) then
                                isMatch = true
                                score = score + 2
                            end
                        end
                    elseif tv == "number" and sv == idStr then
                        isMatch = true
                        score = score + 100
                    end
                end
            end
            if isMatch and #scalars >= 2 then
                table.insert(matches, { where = where, scalars = scalars, score = score })
            end
            for k, v in pairs(tbl) do
                if type(v) == "table" then
                    walk(v, where .. "." .. tostring(k), depth + 1)
                end
            end
        end

        local loaded = 0
        local tReq = os.clock()
        for _, m in ipairs(mods) do
            if cancelled and cancelled() then break end
            if loaded >= 40 or (os.clock() - tReq) > 8 then break end
            local ret = safeRequire(m, 1.2)
            if type(ret) == "table" then
                loaded = loaded + 1
                local topKeys = {}
                for k in pairs(ret) do
                    table.insert(topKeys, tostring(k))
                    if #topKeys >= 12 then break end
                end
                table.insert(moduleInfo, {
                    path = m:GetFullName(),
                    keys = topKeys,
                })
                walk(ret, m.Name, 0)
            end
            yield()
        end

        table.sort(matches, function(a, b) return a.score > b.score end)

        push("╔══════════════════════════════════════════════╗")
        push("║  📜 QUEST DEFINITION (actual quest data)      ║")
        push("╚══════════════════════════════════════════════╝")
        push("   reads mission/quest module tables, not workspace names.")
        push(string.format("   modules read: %d", loaded))
        push("")

        if #matches > 0 then
            push(string.format("▶ QUEST ENTRY MATCHES (%d)", #matches))
            for i, mt in ipairs(matches) do
                if i > 6 then push(string.format("   ...+%d more", #matches - 6)); break end
                push(string.format("   [%d] %s  (score %d)", i, tostring(mt.where):sub(1, 55), mt.score))
                for _, s in ipairs(mt.scalars) do
                    push("        " .. s)
                end
                push("")
            end
        else
            push("▶ NO ENTRY MATCHED this badge's id/name.")
            push("   below is the shape of the quest modules (so we can target the right table):")
            push("")
            for i, mi in ipairs(moduleInfo) do
                if i > 8 then push(string.format("   ...+%d more modules", #moduleInfo - 8)); break end
                push(string.format("   [%d] %s", i, (mi.path or "?"):sub(1, 70)))
                if #mi.keys > 0 then
                    push("        top keys: " .. table.concat(mi.keys, ", "):sub(1, 100))
                end
            end
        end
        push("")
        push("╔══════════════════════════════════════════════╗")
        push("║            END QUEST DEFINITION              ║")
        push("╚══════════════════════════════════════════════╝")
        push("")
        return table.concat(out, "\n")
    end

    local crashOut = nil  -- last in-progress report lines, for crash recovery

    local function runAnalysis(b)
        if analysisRunning then return end
        analysisRunning = true
        crashOut = nil
        cancelFlag = false
        cancelBtn.Visible = true
        analyzeBtn.Visible = false

        local function finish(text)
            detailText.Text = text or detailText.Text
            analysisRunning = false
            cancelFlag = false
            cancelBtn.Visible = false
            analyzeBtn.Visible = true
        end

        setProgress(0, ("deep analyzing %s (%d)..."):format(b.name, b.id))
        diagStart(b.id)  -- v20.1: start silent diagnostic capture

        -- AUTO-SCALE caps based on game size
        setProgress(0.02, "auto-scaling caps · probing game size...")
        autoScaleCaps()

        if not cachedScripts then
            cachedScripts = collectScripts(function(n)
                setProgress(0.05, ("phase 1/7: scripts [%d]"):format(n))
            end, cancelled)
        end
        if cancelled() then finish("cancelled."); setProgress(0); return end
        local nScripts = #cachedScripts

        local tokens = tokenize((b.name or "") .. " " .. (b.description or ""))
        -- drop generic words when a distinctive token exists; fall back to all
        -- if the badge has nothing else (e.g. literally "Secret Badge")
        local scanTokens = {}
        for _, t in ipairs(tokens) do
            if not SCAN_STOP_TOKENS[t] then scanTokens[#scanTokens + 1] = t end
        end
        if #scanTokens == 0 then scanTokens = tokens end

        setProgress(0.1, ("phase 2/7: literal id scan"))
        local scriptHits = scanScripts(b.id, cachedScripts, function(i, total)
            setProgress(0.1 + 0.2 * (i / total), ("phase 2/7: literal [%d/%d]"):format(i, total))
        end, cancelled)
        if cancelled() then finish("cancelled."); setProgress(0); return end

        setProgress(0.3, "phase 3/7: semantic scan")
        local semanticHits = scanSemantic(scanTokens, cachedScripts, function(i, total)
            setProgress(0.3 + 0.2 * (i / total), ("phase 3/7: semantic [%d/%d]"):format(i, total))
        end, cancelled)
        if cancelled() then finish("cancelled."); setProgress(0); return end

        setProgress(0.5, "phase 4/7: gc closure walk")
        local closureHits = scanClosures(b.id, function(i, total)
            setProgress(0.5 + 0.15 * (i / total), ("phase 4/7: gc [%d/%d]"):format(i, total))
        end, cancelled)
        if cancelled() then finish("cancelled."); setProgress(0); return end

        setProgress(0.65, "phase 5/7: trigger extraction")
        local triggers = extractTriggers(b.id, cachedScripts, function(i, total)
            setProgress(0.65 + 0.1 * (i / total), ("phase 5/7: triggers [%d/%d]"):format(i, total))
        end, cancelled)
        if cancelled() then finish("cancelled."); setProgress(0); return end

        setProgress(0.75, "phase 6/7: badge graph")
        local graph = scanBadgeGraph(cachedScripts, function(i, total)
            setProgress(0.75 + 0.15 * (i / total), ("phase 6/7: graph [%d/%d]"):format(i, total))
        end, cancelled)
        if cancelled() then finish("cancelled."); setProgress(0); return end

        setProgress(0.9, "phase 7/7: workspace / remotes / tags / stats")
        local hints = scanWorkspaceHints(scanTokens, cancelled)
        local tagHits = scanTags(scanTokens)
        local remoteHits = scanRemotes(scanTokens)
        local statHits = scanLeaderstats(scanTokens)
        local teleData = inspectTeleportData()

        -- v20.9.9 FIX #2: save remote-hits to a separate per-place cache so
        -- subsequent subplace scans see this place's claim remotes.
        pcall(function()
            local rPaths = {}
            for _, r in ipairs(remoteHits or {}) do
                local rp = r.path or r.name
                if rp then table.insert(rPaths, rp) end
            end
            if #rPaths > 0 then
                local plName = nil
                pcall(function()
                    -- avoid GetProductInfo: yielding web call can hang the report
                    plName = game.Name
                end)
                local payload = {
                    badgeId = b.id, placeId = PlaceId, placeName = plName,
                    remotes = rPaths, timestamp = os.time(),
                }
                local okJ, j = pcall(function() return HttpService:JSONEncode(payload) end)
                if okJ and j then
                    pcall(writefile, string.format(
                        "BadgeAnalyzer/graph_cache/badge_%d_place_%d_remotes.json",
                        b.id, PlaceId), j)
                end
            end
        end)

        -- new 2026 features
        setProgress(0.90, "phase 8/14: prerequisite badge gates")
        local prereqHits = scanBadgePrerequisites(cachedScripts, b.id, cancelled)

        setProgress(0.92, "phase 9/14: anti-cheat hints")
        local acHits = scanAntiCheatHints(cachedScripts, cancelled)

        setProgress(0.94, "phase 10/14: obfuscation decoding")
        local obfDecoded = {}
        for _, h in ipairs(scriptHits) do
            local more = decodeObfuscation(h.snippet or "", cancelled)
            for _, d in ipairs(more) do table.insert(obfDecoded, d) end
            if #obfDecoded >= 40 then break end
        end
        for _, h in ipairs(semanticHits) do
            if #obfDecoded >= 40 then break end
            local more = decodeObfuscation(h.snippet or "", cancelled)
            for _, d in ipairs(more) do table.insert(obfDecoded, d) end
        end

        setProgress(0.96, "phase 11/14: movement limits")
        local maxWS, maxJP, nWS, nJP = scanMovementLimits(cachedScripts, cancelled)

        setProgress(0.97, "phase 12/14: datastore detection")
        local dsHits = scanDataStore(cachedScripts, cancelled)

        setProgress(0.98, "phase 13/14: puzzle-sequence extraction")
        local seqHits = scanSequences(cachedScripts, cancelled)
        -- v20.15.5: drop avatar/pet/housing/content-pack "order" tables.
        -- they are customization data, not quest puzzle answers.
        do
            local filtered = {}
            for _, s in ipairs(seqHits or {}) do
                local sn = tostring(s.script or s.scriptName or ""):lower()
                local isCustomization = sn:find("avatar", 1, true) ~= nil
                    or sn:find("colortheme", 1, true) ~= nil
                    or sn:find("petavatar", 1, true) ~= nil
                    or sn:find("contentpacks", 1, true) ~= nil
                    or sn:find("furnitureuse", 1, true) ~= nil
                    or sn:find("cmdr", 1, true) ~= nil
                    or sn:find("housing", 1, true) ~= nil
                if not isCustomization then
                    table.insert(filtered, s)
                end
            end
            seqHits = filtered
        end

        setProgress(0.99, "phase 14/14: spatial clustering")
        -- cluster the workspace hints by proximity → hotspots
        local hintItems = {}
        for _, h in ipairs(hints) do
            if h.pos then table.insert(hintItems, h) end
        end
        local hotspots = clusterHits(hintItems, 50)

        setProgress(0.994, "phase 15/16: teleport bypass scan")
        -- v20.11.4: pcall-guard every heavy phase so one bad instance
        -- (e.g. a UnionOperation lacking `.Shape`) can't abort the whole scan.
        local okTP, tpHits = pcall(function()
            local h = scanTeleportBypass(cachedScripts, cancelled)
            return enrichTeleportHits(h, cachedScripts, cancelled)
        end)
        if not okTP then
            diagNote("teleport scan error: " .. tostring(tpHits))
            tpHits = {}
        end

        -- v20.11.0 FIX #20+21: in-place portals + inventory state probe
        local okPortals, inPlacePortals = pcall(function()
            return scanInPlacePortals(cachedScripts, cancelled)
        end)
        if not okPortals then
            diagNote("scanInPlacePortals error: " .. tostring(inPlacePortals))
            inPlacePortals = {}
        end
        local okPS, playerState = pcall(probePlayerInventoryAndState)
        if not okPS or not playerState then
            playerState = { backpack = {}, equipped = {}, attributes = {}, leaderstats = {}, questFlags = {} }
        end
        -- v20.11.1 FIX #28: blank-prompt detector (quest-item signal)
        local okBP, blankPrompts = pcall(function() return scanBlankPrompts(cancelled) end)
        if not okBP then
            diagNote("scanBlankPrompts error: " .. tostring(blankPrompts))
            blankPrompts = {}
        end
        -- v20.11.2 FIX #29: invisible-item detector (Transparency=1 quest items)
        local okInv, invisibleItems = pcall(function() return scanInvisibleItems(cancelled) end)
        if not okInv then
            diagNote("scanInvisibleItems error: " .. tostring(invisibleItems))
            invisibleItems = {}
        end

        setProgress(0.9955, "phase 15.5/16: passcode oracle scan")
        -- v20.4 FIX #10: skip passcode oracle on explicitly disabled/dead badges
        local passcodeSurfaces, passcodeHits
        if b.enabled == false then
            diagNote(string.format(
                "badge %d enabled=false (dead) — passcode oracle skipped. restore-path = Roblox admin only.",
                b.id))
            passcodeSurfaces = {}
            passcodeHits = {}
        else
            local okSurf, surfOrErr = pcall(function()
                return scanPasscodeSurfaces(cancelled)
            end)
            passcodeSurfaces = okSurf and surfOrErr or {}
            if not okSurf then diagNote("scanPasscodeSurfaces error: " .. tostring(surfOrErr)) end

            local okHits, hitsOrErr = pcall(function()
                return scanPasscodeOracle(b.id, passcodeSurfaces, cachedScripts, cancelled)
            end)
            passcodeHits = okHits and hitsOrErr or {}
            if not okHits then diagNote("scanPasscodeOracle error: " .. tostring(hitsOrErr)) end
        end
        -- v20.1: populate diagnostic with surfaces + top candidates per surface
        if Diag.current then
            Diag.current.surfaces_found = #(passcodeSurfaces or {})
            Diag.current.surfaces_with_candidates = #(passcodeHits or {})
            for hi, h in ipairs(passcodeHits or {}) do
                if hi > 12 then break end
                local surfSummary = {
                    kind = h.surface.kind,
                    path = (h.surface.path or ""):sub(1, 120),
                    partCount = h.surface.partCount,
                    proximity = h.proximity,
                    charset_size = h.surface.charset and
                        (function() local n=0; for _ in pairs(h.surface.charset) do n=n+1 end; return n end)() or 0,
                    listeners = {},
                    candidates = {},
                }
                for li, ls in ipairs(h.listeners or {}) do
                    if li > 3 then break end
                    table.insert(surfSummary.listeners, {
                        script = (ls.script:GetFullName() or ""):sub(1, 100),
                        score = ls.score,
                    })
                end
                for ci, c in ipairs(h.candidates or {}) do
                    if ci > 8 then break end
                    local candRecord = {
                        literal = c.literal,
                        score = c.score,
                        fit = c.fit,
                        script = (c.script or ""):sub(1, 100),
                        rank = ci,
                        surface_kind = h.surface.kind,
                        surface_path = (h.surface.path or ""):sub(1, 120),
                    }
                    table.insert(surfSummary.candidates, candRecord)
                    -- also add to global candidate list for winner-diff
                    table.insert(Diag.current.candidates, candRecord)
                end
                table.insert(Diag.current.surfaces, surfSummary)
            end
        end

        setProgress(0.9965, "phase 15.6/16: spatial binder")
        local okBind, remoteBindings = pcall(function()
            return bindRemoteAnchors(remoteHits, cachedScripts, cancelled)
        end)
        if not okBind then
            diagNote("bindRemoteAnchors error: " .. tostring(remoteBindings))
            remoteBindings = {}
        end
        if Diag.current then Diag.current.remote_bindings = {} end
        for _, rb in ipairs(remoteBindings or {}) do
            if Diag.current then
                local rec = { remote = rb.remoteName, anchors = {} }
                for _, a in ipairs(rb.anchors) do
                    table.insert(rec.anchors, {
                        signal = a.signal, confidence = a.confidence,
                        partPath = (a.partPath or ""):sub(1, 120),
                    })
                end
                table.insert(Diag.current.remote_bindings, rec)
            end
        end

        setProgress(0.997, "phase 16/16: badge-id contextual trace")
        local okTrace, ctxTrace = pcall(function()
            return traceBadgeContext(b.id, cachedScripts, cancelled)
        end)
        if not okTrace then
            diagNote("traceBadgeContext error: " .. tostring(ctxTrace))
            ctxTrace = { items = {}, tags = {}, remotes = {}, locations = {} }
        end

        setProgress(1, "done, formatting...")

        local scanCtx = {
            candidateCount = (Diag.current and Diag.current.candidates and #Diag.current.candidates) or 0,
            remoteHits = (remoteHits and #remoteHits) or 0,
        }
        local cls, reason = classifyBadge(b, scanCtx)
        watchedIds[b.id] = true
        installHook()

        local out = {}
        crashOut = out
        local outChars = 0
        local outTruncated = false
        local MAX_OUT_CHARS = 500000
        local function push(s)
            if outTruncated then return end
            s = tostring(s)
            if #s > 4000 then s = s:sub(1, 4000) .. " …" end
            outChars = outChars + #s + 1
            if outChars > MAX_OUT_CHARS then
                outTruncated = true
                out[#out + 1] = "\n… [report truncated at " .. MAX_OUT_CHARS .. " chars; raw diag dump is complete]"
                return
            end
            out[#out + 1] = s
        end

        -- v16.1: CORPUS LOOKUP — known handshake from a prior session?
        local corpusEntry = corpusLoad(b.id)
        if corpusEntry and corpusEntry.remotes and #corpusEntry.remotes > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🏆 KNOWN HANDSHAKE (FROM CORPUS)             ║")
            push("╚══════════════════════════════════════════════╝")
            push(string.format("   stored %s ago · place %d (%s)",
                corpusEntry.timestamp and ((os.time() - corpusEntry.timestamp) .. "s") or "?",
                corpusEntry.placeId or 0,
                tostring(corpusEntry.placeName or "?"):sub(1, 30)))
            push(string.format("   %d remote fire(s) captured during the pop:", #corpusEntry.remotes))
            for i, r in ipairs(corpusEntry.remotes) do
                if i > 10 then
                    push(string.format("     ...and %d more", #corpusEntry.remotes - 10)); break
                end
                local posStr = r.pos and string.format("@(%.0f,%.0f,%.0f)", r.pos.x, r.pos.y, r.pos.z) or ""
                push(string.format("   [%d] %s:%s %s",
                    i, r.method or "?", (r.remote or "?"):sub(1, 60), posStr))
                push("        args: " .. (r.args or ""))
            end
            if corpusEntry.sequence and #corpusEntry.sequence > 0 then
                push("")
                push(string.format("   SEQUENCE (%d steps, from n-gram miner):", #corpusEntry.sequence))
                for i, s in ipairs(corpusEntry.sequence) do
                    if i > 12 then
                        push(string.format("     ...and %d more", #corpusEntry.sequence - 12)); break
                    end
                    local d = s.delaySecondsFromPrev or 0
                    push(string.format("     %2d. [+%.2fs] %s", i, d, s.token or "?"))
                end
            end
            if corpusEntry.ngrams and #corpusEntry.ngrams > 0 then
                push("")
                push("   TOP PATTERNS (frequency-ranked):")
                for i, g in ipairs(corpusEntry.ngrams) do
                    if i > 5 then break end
                    push(string.format("     ×%d  %s", g.count or 1, g.gram or "?"))
                end
            end
            push("   → re-run 🎲 AUTO-FUZZ to replay this handshake directly.")
            push("")

            -- v20.6 FIX #21: causal chain from multi-session corpus
            local causal = extractCausalChain(corpusEntry)
            if causal then
                push("╔══════════════════════════════════════════════╗")
                push("║  🧬 CAUSAL CHAIN (learned from %d sessions)   ║")
                push("╚══════════════════════════════════════════════╝")
                push(string.format("   learned from %d corpus handshakes:",
                    causal.sessionCount))
                push("")
                if #causal.required > 0 then
                    push(string.format("   🔴 REQUIRED (fires in 95-100%% of sessions) — MUST include:"))
                    for i, r in ipairs(causal.required) do
                        if i > 10 then
                            push(string.format("        ...+%d more", #causal.required - 10)); break
                        end
                        push(string.format("     · %s:%s  [%d/%d sessions · %.0f%%]",
                            r.method, (r.remote or ""):sub(1, 50),
                            r.sessions, r.totalSessions, r.frequency * 100))
                        if #r.uniqueArgs == 1 then
                            push(string.format("         args (stable): %s", (r.uniqueArgs[1] or ""):sub(1, 80)))
                        elseif #r.uniqueArgs > 1 then
                            push(string.format("         args (%d variants): %s …",
                                #r.uniqueArgs, (r.uniqueArgs[1] or ""):sub(1, 60)))
                        end
                    end
                    push("")
                end
                if #causal.conditional > 0 then
                    push(string.format("   🟡 CONDITIONAL (fires in 30-95%%) — may be relevant:"))
                    for i, r in ipairs(causal.conditional) do
                        if i > 8 then
                            push(string.format("        ...+%d more", #causal.conditional - 8)); break
                        end
                        push(string.format("     · %s:%s  [%d/%d · %.0f%%]",
                            r.method, (r.remote or ""):sub(1, 50),
                            r.sessions, r.totalSessions, r.frequency * 100))
                    end
                    push("")
                end
                if #causal.noise > 0 then
                    push(string.format("   ⚫ NOISE: %d remote(s) fired in <30%% of sessions (skipped)",
                        #causal.noise))
                    push("")
                end
                -- show consistent orderings
                local strongOrders = {}
                for pair, count in pairs(causal.orderPairs or {}) do
                    if count >= math.max(2, causal.sessionCount * 0.8) then
                        table.insert(strongOrders, { pair = pair, count = count })
                    end
                end
                if #strongOrders > 0 then
                    table.sort(strongOrders, function(a, b) return a.count > b.count end)
                    push("   🔀 CONSISTENT ORDERING (first-fire comparisons):")
                    for i, o in ipairs(strongOrders) do
                        if i > 6 then break end
                        push(string.format("     %s  (%d/%d)",
                            (o.pair or ""):sub(1, 90), o.count, causal.sessionCount))
                    end
                    push("")
                end
                push("   → REQUIRED remotes are the minimal replay set.")
                push("   → consistent orderings tell you the exact sequence.")
                push("")
            end

            -- v20.2: emit the clean replay macro
            local macro = generateReplayMacro(b.id, corpusEntry.remotes, b.name)
            if macro then
                push("╔══════════════════════════════════════════════╗")
                push("║  📋 LEGITIMATE REPLAY MACRO (copy-paste)      ║")
                push("╚══════════════════════════════════════════════╝")
                for line in macro:gmatch("[^\n]*") do push("   " .. line) end
                push("")
                push("   ⚠ server-authoritative games may still reject if pos/state missing.")
                push("   ⚠ if replay fails, re-run NetCorr live — dev may have patched.")
                push("")
            end
        end

        -- AUTO-SCALE report
        if lastScaleReport then
            push("┌─ AUTO-SCALE ──────────────────────────────┐")
            for line in (lastScaleReport or ""):gmatch("[^\n]+") do push("  " .. line) end
            push("└───────────────────────────────────────────┘")
            push("")
        end

        -- ╔════ NEW: PREREQUISITE GATES ════╗
        if #prereqHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  ⛔ PREREQUISITE BADGES REQUIRED              ║")
            push("╚══════════════════════════════════════════════╝")
            local seen = {}
            for _, h in ipairs(prereqHits) do
                if not seen[h.badgeId] then
                    seen[h.badgeId] = true
                    push(string.format("   • Badge %d  [%s]  @ %s",
                        h.badgeId, h.pattern, (h.script or ""):sub(1, 55)))
                end
            end
            push("   ↑ you MUST own these badges first, or quest-prompts won't show.")
            push("")
        end

        -- ╔════ NEW: ANTI-CHEAT HINTS ════╗
        if #acHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  ⚠  ANTI-CHEAT DETECTION HINTS                ║")
            push("╚══════════════════════════════════════════════╝")
            local uniqueReasons = {}
            for _, h in ipairs(acHits) do
                uniqueReasons[h.reason] = (uniqueReasons[h.reason] or 0) + 1
            end
            for reason, count in pairs(uniqueReasons) do
                push(string.format("   • %s  (×%d scripts)", reason, count))
            end
            push("   ↑ AVOID fly/TP/noclip in this game — use legit movement or remote-bypass.")
            push("")
        end

        -- ╔════ v8: DYNAMIC REQUIREMENTS (contextual trace) ════╗
        if ctxTrace and (#ctxTrace.items > 0 or #ctxTrace.tags > 0 or #ctxTrace.remotes > 0 or #ctxTrace.locations > 0) then
            push("╔══════════════════════════════════════════════╗")
            push("║  🎒 DYNAMIC REQUIREMENTS (from badge-id ctx)  ║")
            push("╚══════════════════════════════════════════════╝")
            if #ctxTrace.items > 0 then
                local show = {}
                for i = 1, math.min(15, #ctxTrace.items) do show[i] = ctxTrace.items[i] end
                push("   Required items/tools: " .. table.concat(show, ", "))
                if #ctxTrace.items > 15 then push(string.format("      (+%d more)", #ctxTrace.items - 15)) end
            end
            if #ctxTrace.tags > 0 then
                push("   CollectionService tags: " .. table.concat(ctxTrace.tags, ", "))
            end
            if #ctxTrace.remotes > 0 then
                local show = {}
                for i = 1, math.min(12, #ctxTrace.remotes) do show[i] = '"'..ctxTrace.remotes[i]..'"' end
                push("   Remote string-payloads: " .. table.concat(show, ", "))
                if #ctxTrace.remotes > 12 then push(string.format("      (+%d more)", #ctxTrace.remotes - 12)) end
            end
            if #ctxTrace.locations > 0 then
                push(string.format("   Hard-coded coords near ID: %d Vector3 literals", #ctxTrace.locations))
                for i = 1, math.min(5, #ctxTrace.locations) do
                    local l = ctxTrace.locations[i]
                    push(string.format("      (%.0f, %.0f, %.0f)", l.x, l.y, l.z))
                end
            end
            push("   ↑ these came from the ±400 char window around the badge id itself.")
            push("")
        end

        -- ╔════ NEW: OBFUSCATION DECODED ════╗
        if #obfDecoded > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🔓 OBFUSCATION DECODED                       ║")
            push("╚══════════════════════════════════════════════╝")
            for i, d in ipairs(obfDecoded) do
                if i > 20 then
                    push(string.format("   ...and %d more", #obfDecoded - 20)); break
                end
                push(string.format("   %s", d.expr:sub(1, 55)))
                push(string.format("      → %q", d.value))
            end
            push("")
        end

        -- ╔════ NEW: MOVEMENT LIMITS ════╗
        if maxWS and maxWS > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  ⚡ MOVEMENT LIMITS DETECTED                  ║")
            push("╚══════════════════════════════════════════════╝")
            local safeWS = math.floor(maxWS * 1.5)
            push(string.format("   game WalkSpeed cap: %d studs/s", maxWS))
            if maxJP and maxJP > 0 then
                push(string.format("   game JumpPower cap: %d", maxJP))
            end
            push(string.format("   → SAFE EXPLOIT LIMIT: WalkSpeed ≤ %d. do NOT exceed.", safeWS))
            push("   ↑ anything higher = instant anti-cheat flag.")
            push("")
        end

        -- ╔════ NEW: DATASTORE WARNING ════╗
        if dsHits and #dsHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  💾 SERVER-AUTHORITATIVE GATING               ║")
            push("╚══════════════════════════════════════════════╝")
            push("   WARNING: this quest uses DataStore / ProfileService.")
            push("   → the timer, counter, or gate is stored SERVER-SIDE.")
            push("   → you CANNOT bypass it client-side. save your time.")
            local shown = 0
            for _, h in ipairs(dsHits) do
                if shown >= 5 then break end
                push(string.format("   · %s  [%s]", tostring(h.signature or h.pattern or "?"), (h.script or h.scriptName or "?"):sub(1,40)))
                shown = shown + 1
            end
            push("")
        end

        -- ╔════ NEW: PUZZLE SEQUENCES FOUND ════╗
        if seqHits and #seqHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🧩 PUZZLE SEQUENCE / SOLUTION CANDIDATES     ║")
            push("╚══════════════════════════════════════════════╝")
            for i, s in ipairs(seqHits) do
                if i > 10 then
                    push(string.format("   ...and %d more", #seqHits - 10)); break
                end
                local listStr = ""
                if s.items and type(s.items) == "table" then
                    listStr = table.concat(s.items, ", ")
                end
                push(string.format("   %s = {%s}", tostring(s.varName or s.key or "?"), listStr))
                local sn = s.script or s.scriptName
                if sn then
                    push(string.format("      in: %s  [kw:%s]", sn:sub(1, 50), tostring(s.kw or "?")))
                end
            end
            push("   ↑ likely the answer order. try these first.")
            push("")
        end

        -- ╔════ v18.8: HOTSPOT CLUSTERS (empty-cluster filter) ════╗
        if hotspots and #hotspots > 0 then
            -- filter out empty/zero-coord clusters
            local real = {}
            for _, c in ipairs(hotspots) do
                if (c.count or 0) > 0 and not (c.x == 0 and c.y == 0 and c.z == 0) then
                    table.insert(real, c)
                end
            end
            if #real > 0 then
                push("╔══════════════════════════════════════════════╗")
                push("║  🔥 SPATIAL HOTSPOTS (clustered triggers)     ║")
                push("╚══════════════════════════════════════════════╝")
                for i, c in ipairs(real) do
                    if i > 8 then
                        push(string.format("   ...and %d more clusters", #real - 8)); break
                    end
                    push(string.format("   HOTSPOT #%d — %d items @ (%.0f, %.0f, %.0f)",
                        i, c.count, c.x, c.y, c.z))
                    if c.sample then
                        push(string.format("      sample: %s", c.sample:sub(1, 50)))
                    end
                end
                push("   ↑ investigate these before single-part hits.")
                push("")
            end
        end

        -- ╔════ v18.6: TELEPORT BYPASS CANDIDATES ════╗
        if tpHits and #tpHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🚪 TELEPORT BYPASS CANDIDATES                ║")
            push("╚══════════════════════════════════════════════╝")
            push("   skip prerequisite steps and jump straight into the quest sub-place.")
            push("   base wars → trials, world // zero → OG dungeon, etc.")
            push("")
            for i, t in ipairs(tpHits) do
                if i > 12 then
                    push(string.format("   ...and %d more", #tpHits - 12)); break
                end
                if t.kind == "direct" then
                    push(string.format("   [%d] 🎯 DIRECT  TeleportService:%s(%d)",
                        i, t.method, t.placeId or 0))
                    push(string.format("        script: %s", (t.script or ""):sub(1, 60)))
                    if t.context and #t.context > 0 then
                        push("        gated by: " .. t.context)
                    end
                    push(string.format("        → RUN: game:GetService(\"TeleportService\"):%s(%d, game:GetService(\"Players\").LocalPlayer)",
                        t.method, t.placeId or 0))
                elseif t.kind == "shared-instance" then
                    push(string.format("   [%d] 👥 SHARED  TeleportToPlaceInstance(%d)",
                        i, t.placeId or 0))
                    push(string.format("        script: %s", (t.script or ""):sub(1, 60)))
                    push("        → requires a running instance JobId; grab from PublicServer list API")
                elseif t.kind == "private-reserve" then
                    push(string.format("   [%d] 🔒 PRIVATE  ReserveServer(%d)",
                        i, t.placeId or 0))
                    push(string.format("        script: %s", (t.script or ""):sub(1, 60)))
                    push("        → ReserveServer returns a code → feed to TeleportToPrivateServer")
                elseif t.kind == "remote" then
                    push(string.format("   [%d] 📡 REMOTE  %s:FireServer()",
                        i, t.remoteName or "?"))
                    push(string.format("        script: %s", (t.script or ""):sub(1, 60)))
                    -- v19: show extracted callsite args
                    if t.uniqueArgs and #t.uniqueArgs > 0 then
                        push(string.format("        🎯 ARGS FOUND (%d unique pattern%s):",
                            #t.uniqueArgs, #t.uniqueArgs == 1 and "" or "s"))
                        for ai, argStr in ipairs(t.uniqueArgs) do
                            if ai > 5 then
                                push(string.format("           ...and %d more", #t.uniqueArgs - 5))
                                break
                            end
                            local shown = argStr == "" and "(no args)" or argStr
                            push(string.format("           · %s:FireServer(%s)",
                                t.remoteName, shown:sub(1, 100)))
                        end
                        if t.callsites and #t.callsites > 0 then
                            push(string.format("        🗂 %d callsite(s) found across scripts", #t.callsites))
                        end
                        push("        → paste the exact call above into your executor to replay")
                    else
                        push("        → no client callsites found. inspect args via Net Correlator")
                    end
                elseif t.kind == "transfer-data" then
                    push(string.format("   [%d] 📦 TRANSFER-DATA  %s",
                        i, t.method or "?"))
                    push(string.format("        script: %s", (t.script or ""):sub(1, 60)))
                    push("        → quest-state passed between places; can be spoofed on arrival")
                elseif t.kind == "physical-touch" then
                    -- v20.5 FIX #17: physical teleport pad
                    local proxStr = t.proximity and string.format(" [%.0f studs away]", t.proximity) or ""
                    push(string.format("   [%d] 🟪 TOUCH-PAD  %s%s",
                        i, t.partName or "?", proxStr))
                    push(string.format("        part: %s", (t.partPath or ""):sub(1, 65)))
                    if t.pos then
                        push(string.format("        pos: (%.0f, %.0f, %.0f)",
                            t.pos.X, t.pos.Y, t.pos.Z))
                    end
                    local tags = {}
                    if t.canTouch == false then table.insert(tags, "CanTouch=false (dead)") end
                    if t.transparency and t.transparency >= 0.9 then table.insert(tags, "invisible") end
                    if t.anchored == false then table.insert(tags, "unanchored") end
                    if #tags > 0 then
                        push("        flags: " .. table.concat(tags, ", "))
                    end
                    push("        → PASTE to remote-trigger (no physical movement needed):")
                    push(string.format(
                        "          local hrp=game.Players.LocalPlayer.Character.HumanoidRootPart"))
                    push(string.format(
                        "          firetouchinterest(hrp, workspace:FindFirstChild(\"%s\",true), 0)",
                        (t.partName or ""):gsub('"', '\\"')))
                    push(string.format(
                        "          task.wait(0.1); firetouchinterest(hrp, workspace:FindFirstChild(\"%s\",true), 1)",
                        (t.partName or ""):gsub('"', '\\"')))
                end
                push("")
            end
            push("   ⚠ AC may flag unexpected cross-place teleports — check anti-cheat section.")
            push("")
        end

        -- ╔════ v20.11.0 FIX #20: IN-PLACE PORTALS ════╗
        if inPlacePortals and #inPlacePortals > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🌀 IN-PLACE PORTALS / HIDDEN ENTRANCES       ║")
            push("╚══════════════════════════════════════════════╝")
            push("   intra-place teleport mechanisms. wells, holes, time machines,")
            push("   portals, warps, mirrors — anything that MOVES you INSIDE this place.")
            push("   (different from cross-place teleport bypass above.)")
            push("")
            local nameMatchCount, mechMatchCount = 0, 0
            for _, p in ipairs(inPlacePortals) do
                if p.source == "name-match" then nameMatchCount = nameMatchCount + 1
                else mechMatchCount = mechMatchCount + 1 end
            end
            for i, p in ipairs(inPlacePortals) do
                if i > 10 then
                    push(string.format("   ...and %d more portals", #inPlacePortals - 10)); break
                end
                local coord = p.pos and string.format(" @ (%.0f,%.0f,%.0f)", p.pos.X, p.pos.Y, p.pos.Z) or ""
                push(string.format("   [%d] %s  %s%s",
                    i, (p.path or ""):sub(1, 55),
                    p.detection or "?", coord))
                if p.interaction and p.interaction ~= "script-driven" then
                    push(string.format("        interaction: %s", p.interaction))
                end
                if p.promptText and p.promptText ~= "" and p.promptText ~= " / " then
                    push(string.format("        prompt text: '%s'", p.promptText:sub(1, 50)))
                end
                if p.pos and p.interaction ~= "script-driven" then
                    push(string.format(
                        "        → TP + touch-fire:\n"
                     .. "          local hrp=game.Players.LocalPlayer.Character.HumanoidRootPart\n"
                     .. "          hrp.CFrame = CFrame.new(%.0f, %.0f, %.0f)\n"
                     .. "          task.wait(0.3)\n"
                     .. "          local t = workspace:FindFirstChild('%s', true)\n"
                     .. "          if t then firetouchinterest(hrp, t, 0); task.wait(0.1); firetouchinterest(hrp, t, 1) end",
                        p.pos.X, p.pos.Y, p.pos.Z, p.name))
                end
                push("")
            end
            push(string.format("   ↑ %d by name-match, %d by mechanism-match (Touched → CFrame teleport)",
                nameMatchCount, mechMatchCount))
            push("")
        end

        -- ╔════ v20.11.1 FIX #28: BLANK-PROMPT DETECTOR ════╗
        if blankPrompts and #blankPrompts > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🔍 BLANK PROMPTS (quest-item signals)        ║")
            push("╚══════════════════════════════════════════════╝")
            push("   active ProximityPrompts with EMPTY action+object text.")
            push("   devs hide quest-item hints this way. normal prompts always")
            push("   have text (\"Interact\", \"Take\", \"Open\"). blank = intentional hide.")
            push("")
            local pCount, cdCount = 0, 0
            for _, b in ipairs(blankPrompts) do
                if b.isClickDetector then cdCount = cdCount + 1 else pCount = pCount + 1 end
            end
            for i, b in ipairs(blankPrompts) do
                if i > 15 then push(string.format("   ...and %d more", #blankPrompts - 15)); break end
                local coord = b.pos and string.format(" @ (%.0f,%.0f,%.0f)", b.pos.X, b.pos.Y, b.pos.Z) or ""
                local kind = b.isClickDetector and "🖱 CLICK-DETECTOR" or "📍 BLANK-PROMPT"
                push(string.format("   [%d] %s  on %s (%s)%s",
                    i, kind, b.parentName, b.parentClass, coord))
                push(string.format("        path: %s", (b.parentPath or ""):sub(1, 70)))
                if b.isClickDetector then
                    push(string.format("        max distance: %d studs (unusually short — hidden)",
                        math.floor(b.maxActivationDistance or 0)))
                else
                    local keyStr = b.keyboardKey ~= "" and b.keyboardKey or "E"
                    local holdStr = (b.holdDuration or 0) > 0 and string.format(" (hold %.1fs)", b.holdDuration) or ""
                    push(string.format("        key: %s%s  · max distance: %d studs",
                        keyStr, holdStr, math.floor(b.maxActivationDistance or 10)))
                end
                if b.pos then
                    push(string.format("        → TP + activate:"))
                    push(string.format("          local hrp=game.Players.LocalPlayer.Character.HumanoidRootPart"))
                    push(string.format("          hrp.CFrame = CFrame.new(%.0f, %.0f, %.0f)",
                        b.pos.X, b.pos.Y + 3, b.pos.Z))
                    push(string.format("          task.wait(0.3); fireproximityprompt(workspace:FindFirstChild(\"%s\", true):FindFirstChildOfClass(\"ProximityPrompt\"))",
                        (b.parentName or ""):gsub('"', '\\"')))
                end
                push("")
            end
            push(string.format("   ↑ %d blank ProximityPrompt(s), %d hidden ClickDetector(s)", pCount, cdCount))
            push("   ↑ walk to each → press E (or click). text-hidden = quest-gated interaction.")
            push("")
        end

        -- ╔════ v20.11.2 FIX #29: INVISIBLE-ITEM DETECTOR ════╗
        if invisibleItems and #invisibleItems > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  👻 INVISIBLE ITEMS (Transparency ≥ 0.95)     ║")
            push("╚══════════════════════════════════════════════╝")
            push("   BaseParts the player CAN'T SEE but CAN touch. devs hide quest items")
            push("   via Transparency instead of Enabled=false. workspace scan ignores")
            push("   visibility — these surface regardless of magnifying-glass / lens gates.")
            push("   (BABFT's 25 puzzle pieces are the textbook case.)")
            push("")
            for i, inv in ipairs(invisibleItems) do
                if i > 25 then
                    push(string.format("   ...and %d more invisible items", #invisibleItems - 25)); break
                end
                local touchMarker = inv.hasProx and " [PROMPT]" or ""
                local collideMarker = inv.canCollide and " [SOLID]" or ""
                push(string.format("   [%d] %s  (%s) @ (%.0f,%.0f,%.0f)  α=%.2f%s%s",
                    i, inv.name, inv.class,
                    inv.pos.X, inv.pos.Y, inv.pos.Z,
                    inv.transparency, touchMarker, collideMarker))
                push(string.format("        path: %s", (inv.path or ""):sub(1, 70)))
            end
            push(string.format("   ↑ %d invisible touchable item(s) found", #invisibleItems))
            push("   ↑ walk into / touch each one by hand; press E on any prompt.")
            push("")
        end

        -- ╔════ v20.11.0 FIX #21: CURRENT INVENTORY / QUEST STATE ════╗
        if playerState then
            local anyState = (#playerState.backpack > 0) or (#playerState.equipped > 0)
                          or (#playerState.questFlags > 0) or (#playerState.leaderstats > 0)
            if anyState then
                push("╔══════════════════════════════════════════════╗")
                push("║  📦 CURRENT INVENTORY / QUEST STATE           ║")
                push("╚══════════════════════════════════════════════╝")
                push("   what you ALREADY have. tells you which step of a chained quest you're on.")
                push("")
                if #playerState.backpack > 0 then
                    push(string.format("   🎒 BACKPACK (%d item(s)):", #playerState.backpack))
                    for i, t in ipairs(playerState.backpack) do
                        if i > 10 then push(string.format("        ...+%d more", #playerState.backpack - 10)); break end
                        push(string.format("        · %s (%s)", t.name, t.class))
                    end
                end
                if #playerState.equipped > 0 then
                    push(string.format("   ⚔ EQUIPPED (%d tool(s)):", #playerState.equipped))
                    for _, t in ipairs(playerState.equipped) do
                        push(string.format("        · %s (%s)", t.name, t.class))
                    end
                end
                if #playerState.questFlags > 0 then
                    push(string.format("   🚩 QUEST FLAGS (%d attribute(s)):", #playerState.questFlags))
                    for i, a in ipairs(playerState.questFlags) do
                        if i > 12 then push(string.format("        ...+%d more", #playerState.questFlags - 12)); break end
                        push(string.format("        · @%s = %s", a.key, a.value))
                    end
                end
                if #playerState.leaderstats > 0 then
                    push(string.format("   📊 LEADERSTATS (%d stat(s)):", #playerState.leaderstats))
                    for _, s in ipairs(playerState.leaderstats) do
                        push(string.format("        · %s = %s", s.name, s.value))
                    end
                end
                push("")
            end
        end

        -- ╔════ v20.11.0 FIX #22: ZONE CLUSTERING ════╗
        -- re-cluster the correlated hints by zone + altitude to replace the
        -- flat anchor list with a named-area map. runs AFTER the existing
        -- location anchors so both views are available.
        do
            local clusterInput = {}
            for _, h in ipairs(hints or {}) do
                if h.pos then
                    table.insert(clusterInput, { path = h.path, name = h.match, pos = h.pos })
                end
            end
            -- also include portals in the clustering if coord-bearing
            if inPlacePortals then
                for _, p in ipairs(inPlacePortals) do
                    if p.pos then
                        table.insert(clusterInput, { path = p.path, name = p.name, pos = p.pos })
                    end
                end
            end
            local zones = _clusterZones(clusterInput)
            if #zones > 0 then
                push("╔══════════════════════════════════════════════╗")
                push("║  🗺 ZONES (clustered anchors)                 ║")
                push("╚══════════════════════════════════════════════╝")
                push("   workspace hints grouped by zone-name pattern + altitude.")
                push("   SECRET_ROOM / BOSS_ROOM / BASEMENT / EXIT prioritized at top.")
                push("")
                for i, z in ipairs(zones) do
                    if i > 8 then
                        push(string.format("   ...and %d more zones", #zones - 8)); break
                    end
                    push(string.format("   [%d] %s (%s · %d trigger%s) center (%.0f, %.0f, %.0f)",
                        i, z.tag, z.altitudeTag, z.count, z.count == 1 and "" or "s",
                        z.center.X, z.center.Y, z.center.Z))
                    for ii, it in ipairs(z.items) do
                        if ii > 3 then push(string.format("        ...+%d more", #z.items - 3)); break end
                        push(string.format("        · %s @ (%.0f,%.0f,%.0f)",
                            (it.path or ""):sub(1, 50),
                            it.pos.X, it.pos.Y, it.pos.Z))
                    end
                end
                push("")
            end
        end

        -- ╔════ v20: PASSCODE ORACLE ════╗
        if passcodeHits and #passcodeHits > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🔑 PASSCODE ORACLE                           ║")
            push("╚══════════════════════════════════════════════╝")
            push("   keypads, textboxes, touch-sequences, chat-code listeners.")
            push("   ranked by player proximity then literal score.")
            push("")
            for i, h in ipairs(passcodeHits) do
                if i > 8 then
                    push(string.format("   ...and %d more surface(s)", #passcodeHits - 8)); break
                end
                local s = h.surface
                local kindTag = ({
                    touch = "🟦 TOUCH-SEQUENCE",
                    click = "🖱 CLICK-KEYPAD",
                    proximity = "🎯 PROX-PICKER",
                    textbox = "📝 TEXTBOX",
                    chat = "💬 CHAT-LISTENER",
                })[s.kind] or "❓"
                local proxStr = h.proximity and string.format(" [%.0f studs away]", h.proximity) or ""
                push(string.format("   [%d] %s%s", i, kindTag, proxStr))
                push(string.format("        surface: %s", (s.path or ""):sub(1, 70)))
                if s.partCount then
                    push(string.format("        %d part(s)", s.partCount))
                end
                if h.listeners and #h.listeners > 0 then
                    push(string.format("        listener: %s", (h.listeners[1].script:GetFullName() or ""):sub(1, 70)))
                end
                push("        candidate solutions (ranked):")
                for ci, c in ipairs(h.candidates) do
                    if ci > 6 then
                        push(string.format("           ...+%d more", #h.candidates - 6))
                        break
                    end
                    local fit = c.fit and "✓" or "·"
                    local tag = c.suggested and "  [SUGGESTED — type manually]" or ""
                    push(string.format("           %s score=%d  %s%s", fit, c.score, c.literal, tag))
                end
                push("")
            end
            push("   ⚠ ✓ = charset fits the surface. · = literal from listener but might be unrelated.")
            push("   [SUGGESTED] = derived from badge-id / common pattern — try typing these first.")
            push("   for TOUCH: walk over parts in order. for CHAT: type the string. for TEXTBOX: paste it.")
            push("   NEVER auto-fired — these are read-only hints only.")
            push("")
        end

        -- ╔════ v20.2: SPATIAL BINDINGS ════╗
        if remoteBindings and #remoteBindings > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🔗 REMOTE ↔ PHYSICAL ANCHOR BINDINGS         ║")
            push("╚══════════════════════════════════════════════╝")
            push("   multi-signal ranking. never commits. shows WHY the link was made.")
            push("   confidence: 9=NetCorr fire, 7=touch/click/prox coupling,")
            push("               5=symbolic ref, 4=script parent. higher = stronger.")
            push("")
            for i, rb in ipairs(remoteBindings) do
                if i > 8 then
                    push(string.format("   ...and %d more remote(s)", #remoteBindings - 8)); break
                end
                push(string.format("   [%d] %s  (token: %s)", i, rb.remoteName, tostring(rb.token or "?")))
                for ai, a in ipairs(rb.anchors) do
                    if ai > 4 then
                        push(string.format("        ...+%d more anchor candidates", #rb.anchors - 4))
                        break
                    end
                    local posStr = a.pos and string.format(" @(%.0f,%.0f,%.0f)",
                        a.pos.X, a.pos.Y, a.pos.Z) or ""
                    -- v20.6 FIX #18: show evidence count when >1
                    local evStr = (a.evidenceCount and a.evidenceCount > 1)
                        and string.format(" (%d evidence sources)", a.evidenceCount) or ""
                    push(string.format("        [c%d] %s %s%s%s",
                        a.confidence, a.signal,
                        (a.partPath or ""):sub(1, 55), posStr, evStr))
                    if a.var then push(string.format("              coupled via: %s", a.var)) end
                    if a.ref then push(string.format("              referenced as: \"%s\"", a.ref)) end
                end
                push("")
            end
            push("   ⚠ confidence boosted by evidence count (log-scale).")
            push("   touch/click/prox coupling is usually more reliable than script-parent alone.")
            push("")
        end

        -- ╔════ v20.7 FIX #29: STRUCTURAL COLLECTIBLE GROUPS ════╗
        -- ═══════ v20.9 FIX #36: STRUCTURAL FINGERPRINT ═══════
        -- fires on every badge. its value is HIGHEST when badge.name/.description
        -- are empty. opt-out per-source for perf tuning.
        local fpUI = (not _G.DISABLE_FP_UI) and _scrapeUIText(cancelled) or { tokens={}, phrases={}, sources={} }
        local fpAwardSites = (not _G.DISABLE_FP_AWARD) and _findAwardBadgeSites(cachedScripts, cancelled) or {}
        local fpPeers = (not _G.DISABLE_FP_PEERS) and _scanPeerHotspots() or { players={}, clusters={} }

        -- heuristic: is this badge's metadata sparse?
        -- v20.9.2: runAnalysis uses `b`, synthesizeQuest uses `badge`. this
        -- is runAnalysis scope. defensive fallback either way.
        local _fpBadge = b or {}
        local badgeNameStr = _fpBadge.name or ""
        local badgeDescStr = _fpBadge.description or ""
        local metadataSparse = (#badgeNameStr < 10) or (#badgeDescStr < 20 and #badgeNameStr < 20)

        if #fpUI.tokens > 0 or #fpAwardSites > 0 or #fpPeers.clusters > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  🔬 STRUCTURAL FINGERPRINT (text-independent) ║")
            push("╚══════════════════════════════════════════════╝")
            if metadataSparse then
                push("   ⚠ badge metadata sparse — signals below WEIGHTED UP in correlation.")
            end
            if #fpUI.phrases > 0 then
                push(string.format("   📺 UI TEXT (%d quest-ish phrase(s) in PlayerGui):", #fpUI.phrases))
                for i, ph in ipairs(fpUI.phrases) do
                    if i > 6 then push(string.format("      ...+%d more", #fpUI.phrases - 6)); break end
                    push(string.format("      · \"%s\"", ph))
                end
                if #fpUI.tokens > 0 then
                    local tokList = {}
                    for i = 1, math.min(12, #fpUI.tokens) do table.insert(tokList, fpUI.tokens[i]) end
                    push(string.format("      derived tokens: %s", table.concat(tokList, ", ")))
                end
                push("")
            end
            if #fpAwardSites > 0 then
                push(string.format("   🏅 AWARD CALL SITES (%d BadgeService:AwardBadge references):", #fpAwardSites))
                for i, site in ipairs(fpAwardSites) do
                    if i > 6 then push(string.format("      ...+%d more sites", #fpAwardSites - 6)); break end
                    local hit = string.format("      · %s", (site.script or ""):sub(1, 60))
                    if site.badge_id then hit = hit .. string.format("  [awards %s]", site.badge_id) end
                    push(hit)
                    if #site.near_remotes > 0 then
                        local rs = {}
                        for j = 1, math.min(3, #site.near_remotes) do table.insert(rs, site.near_remotes[j]) end
                        push(string.format("            nearby remotes: %s", table.concat(rs, ", ")))
                    end
                    if #site.near_attrs > 0 then
                        local ats = {}
                        for j = 1, math.min(3, #site.near_attrs) do table.insert(ats, "@" .. site.near_attrs[j]) end
                        push(string.format("            nearby attrs:   %s", table.concat(ats, ", ")))
                    end
                    if #site.near_touches > 0 then
                        local ts = {}
                        for j = 1, math.min(3, #site.near_touches) do table.insert(ts, site.near_touches[j]) end
                        push(string.format("            nearby touches: %s", table.concat(ts, ", ")))
                    end
                end
                push("")
            end
            if #fpPeers.clusters > 0 then
                push(string.format("   👥 PEER HOTSPOTS (%d player(s) across %d cluster(s)):",
                    #fpPeers.players, #fpPeers.clusters))
                for i, cl in ipairs(fpPeers.clusters) do
                    if i > 5 then push(string.format("      ...+%d more clusters", #fpPeers.clusters - 5)); break end
                    if cl.count >= 1 then
                        push(string.format("      · ×%d @ (%.0f, %.0f, %.0f)  — players standing here: %s",
                            cl.count, cl.center.X, cl.center.Y, cl.center.Z,
                            table.concat(cl.players, ", "):sub(1, 50)))
                    end
                end
                push("   ↑ players stationary in non-spawn areas = ACTIVE quest triggers nearby.")
                push("")
            end
            push("")
        end

        -- feed structural tokens into the badge token set when metadata sparse
        -- (used by correlateHitToBadge signal 2 for name-match scoring)
        if metadataSparse and #fpUI.tokens > 0 then
            -- synthesize an augmented badge-name-ish string for the correlator
            local augTokens = {}
            for i = 1, math.min(8, #fpUI.tokens) do table.insert(augTokens, fpUI.tokens[i]) end
            _fpBadge._fp_tokens = augTokens  -- consumed downstream if correlator checks for it
        end

        -- v20.8.5: RE-ENABLED by default. _detectCollectibleGroups is bounded
        -- (MAX_SCAN=15000, MAX_GROUPS=8, yield every 400) so it's safe.
        -- the hang that caused v20.8.2 to gate this came from FIX #28, not #29.
        -- opt-out: _G.DISABLE_COLLECTIBLES = true
        local collectibleGroups = (not _G.DISABLE_COLLECTIBLES) and _detectCollectibleGroups(cancelled) or {}
        if collectibleGroups and #collectibleGroups > 0 then
            push("╔══════════════════════════════════════════════╗")
            push("║  💎 COLLECTIBLE GROUPS (structural detect)    ║")
            push("╚══════════════════════════════════════════════╝")
            push("   folders with quest-keywords containing homogeneous children.")
            push("   detects items even when individually named 'Model' or default.")
            push("")
            for gi, g in ipairs(collectibleGroups) do
                if gi > 6 then
                    push(string.format("   ...and %d more groups", #collectibleGroups - 6)); break
                end
                -- v20.9.9 FIX #3: surface dedup count when multiple identical
                -- container instances were collapsed (e.g. per-room ItemLocker)
                local instTag = ""
                if g._instances and g._instances > 1 then
                    instTag = string.format("  [×%d IDENTICAL INSTANCES]", g._instances)
                end
                push(string.format("   [%d] 📦 %s  × %d children (class: %s, confidence: %d/15)%s",
                    gi, g.containerShort, g.count, g.childClass, g.confidence, instTag))
                push(string.format("        container: %s", (g.container or ""):sub(1, 70)))
                if g._instances and g._instances > 1 and g._instancePaths then
                    for _pIdx = 2, math.min(4, #g._instancePaths) do
                        push(string.format("        + also at: %s",
                            (g._instancePaths[_pIdx] or ""):sub(1, 70)))
                    end
                    if #g._instancePaths > 4 then
                        push(string.format("        + %d more instance(s)", #g._instancePaths - 4))
                    end
                end
                push(string.format("        matched keyword: '%s'", g.pattern))
                for ii, item in ipairs(g.items) do
                    if ii > 12 then
                        push(string.format("        ...+%d more items", #g.items - 12)); break
                    end
                    local posStr = item.pos and string.format(" @(%.0f,%.0f,%.0f)",
                        item.pos.X, item.pos.Y, item.pos.Z) or ""
                    push(string.format("        [%d] %s%s · %s",
                        ii, item.name, posStr, item.interaction))
                end
                push("")
            end
            push("   ⚠ use ESP to visualize · firetouchinterest on each to collect")
            push("")
        end

        -- ╔════ v20.7 FIX #28 (hardened v20.8.6): BACKWARD PRECONDITION CHAIN ════╗
        -- v20.8.6: RE-ENABLED by default. _traceBackwardChain now has:
        --   · os.clock() 4s timeout
        --   · remoteShort sanity filter (rejects "Fire", "Event", <5 chars)
        --   · zero lazy-wildcard patterns
        --   · count-gates + leaderstat-gates added for scavenger-hunt coverage
        -- opt-out: _G.DISABLE_BACKWARD_CHAIN = true
        local traceTarget = nil
        if not _G.DISABLE_BACKWARD_CHAIN then
            pcall(function()
                for _, d in ipairs(workspaceDescendants()) do
                    if d.Name == "CheckRemote" or d.Name == "ClaimRemote" then
                        local par = d.Parent
                        if par and par.Name:lower():match("pedestal") then
                            traceTarget = d:GetFullName()
                            break
                        end
                    end
                end
            end)
            if not traceTarget and remoteHits and #remoteHits > 0 then
                traceTarget = remoteHits[1].path
            end
        end
        local backwardChain = nil
        if traceTarget then
            backwardChain = _traceBackwardChain(cachedScripts or {}, traceTarget, cancelled)
            local chain = backwardChain
            if chain and (#chain.gates > 0 or #chain.setters > 0 or (chain.countGates and #chain.countGates > 0)) then
                push("╔══════════════════════════════════════════════╗")
                push("║  ⬆ BACKWARD PRECONDITION CHAIN                ║")
                push("╚══════════════════════════════════════════════╝")
                push(string.format("   target: %s", traceTarget:sub(1, 70)))
                push("")
                if #chain.gates > 0 then
                    push("   🚪 GATING ATTRIBUTES (claim requires):")
                    local seenAttr = {}
                    for i, g in ipairs(chain.gates) do
                        if i > 10 then break end
                        if not seenAttr[g.attribute] then
                            seenAttr[g.attribute] = true
                            local confTag = g.confidence and string.format(" [conf %d/10]", g.confidence) or ""
                            if g.kind == "numeric-gate" then
                                push(string.format("      · @%s %s %s  (%s)%s",
                                    g.attribute, g.operator, tostring(g.threshold), g.kind, confTag))
                            else
                                push(string.format("      · @%s  (%s)%s",
                                    g.attribute, g.kind, confTag))
                            end
                            push(string.format("            checked in: %s",
                                (g.script or ""):sub(1, 60)))
                        end
                    end
                    push("")
                end
                -- v20.8.7: count-gates with confidence
                if chain.countGates and #chain.countGates > 0 then
                    push("   🔢 COUNT GATES (collect/kill/reach N):")
                    for i, g in ipairs(chain.countGates) do
                        if i > 6 then break end
                        local confTag = g.confidence and string.format(" [conf %d/10]", g.confidence) or ""
                        if g.kind == "children-count" then
                            push(string.format("      · #%s:GetChildren() %s %s  → collect %s items from '%s'%s",
                                g.container_var, g.operator, tostring(g.threshold),
                                tostring(g.threshold), g.container_var, confTag))
                        elseif g.kind == "leaderstat" then
                            push(string.format("      · leaderstats.%s %s %s  → reach %s in '%s'%s",
                                g.container_var, g.operator, tostring(g.threshold),
                                tostring(g.threshold), g.container_var, confTag))
                        elseif g.kind == "tag-count" then
                            push(string.format("      · #CollectionService:GetTagged(\"%s\") %s %s  → collect %s tagged '%s'%s",
                                g.container_var, g.operator, tostring(g.threshold),
                                tostring(g.threshold), g.container_var, confTag))
                        end
                        push(string.format("            checked in: %s", (g.script or ""):sub(1, 60)))
                    end
                    push("")
                end
                if #chain.setters > 0 then
                    push("   🔧 ATTRIBUTE SETTERS (what unlocks each gate):")
                    local seenSet = {}
                    for i, s in ipairs(chain.setters) do
                        if i > 10 then break end
                        if not seenSet[s.attribute] then
                            seenSet[s.attribute] = true
                            push(string.format("      · @%s set by: %s",
                                s.attribute, (s.setter_script or ""):sub(1, 50)))
                            if s.nearby_remote then
                                push(string.format("            triggers: %s:FireServer/InvokeServer",
                                    s.nearby_remote))
                            end
                        end
                    end
                    push("")
                end
                push("   ⬆ walk upstream: claim ← gates ← setters ← player action")
                push("")
            end
        end

        -- ╔════ NEW: WIKI WALKTHROUGH (synthesized) ════╗
        push("╔══════════════════════════════════════════════╗")
        push("║  📖 WIKI WALKTHROUGH                          ║")
        push("╚══════════════════════════════════════════════╝")

        -- v20.9.4 FIX #45: RETIRED-BADGE DETECTION
        -- if the badge is dead by every observable metric, don't waste the user's
        -- time with a bypass walkthrough. replace with "RETIRED" notice.
        -- criteria: enabled=false + winRate≈0 + last updated > 60 days ago.
        local _wkBadge = (type(b) == "table" and b) or {}
        local isRetired = false
        local daysSinceUpdate = 0
        do
            local enabled = _wkBadge.enabled
            local winRate = tonumber(_wkBadge.winRate or 0) or 0
            local updatedISO = _wkBadge.updated
            if enabled == false and winRate < 0.01 then
                if updatedISO and type(updatedISO) == "string" then
                    -- parse yyyy-mm-dd prefix, compute days since (rough)
                    local y, m, d = updatedISO:match("^(%d%d%d%d)-(%d%d)-(%d%d)")
                    if y then
                        local updatedEpoch = os.time({ year=tonumber(y), month=tonumber(m), day=tonumber(d), hour=0 })
                        daysSinceUpdate = math.floor((os.time() - updatedEpoch) / 86400)
                        if daysSinceUpdate > 60 then isRetired = true end
                    else
                        -- can't parse date but badge is enabled=false + 0% winrate → still retired
                        isRetired = true
                    end
                else
                    isRetired = true
                end
            end
        end
        local step = 0
        local function wstep(txt)
            step = step + 1
            push(string.format("   Step %d: %s", step, txt))
        end

        if isRetired then
            push("")
            push("   🚫 RETIRED — this badge cannot be earned anymore.")
            push("")
            push("      · enabled=false on roblox site")
            push("      · win-rate 0% (nobody earns it currently)")
            if daysSinceUpdate > 0 then
                push(string.format("      · last dev update: %d days ago", daysSinceUpdate))
            end
            push("")
            push(string.format("      %d players earned it historically. displaying analysis",
                _wkBadge.awardedCount or 0))
            push("      below for archaeology only — don't waste time on the walkthrough.")
            push("")
        elseif prereqHits and #prereqHits > 0 then
            wstep(string.format("earn %d prerequisite badge(s) first — see list above.", #prereqHits))
        end
        if not isRetired then
        -- v20.8.5 FIX #32: COLLECTIBLE PRECONDITION PRE-STEP
        -- if the badge pairs with a REWARD-PEDESTAL AND there's a structural
        -- collectible group nearby, the server almost always gates claim on
        -- having collected N of them. surface that as a pre-step so the
        -- walkthrough doesn't say "fire CheckRemote" when the real answer is
        -- "collect 10 models first, THEN fire CheckRemote". generic — fires
        -- for any badge, any event (nymphs, trophies, gems, orbs, whatever).
        if collectibleGroups and #collectibleGroups > 0 then
            -- pick the highest-confidence group
            local topGroup = collectibleGroups[1]
            for _, g in ipairs(collectibleGroups) do
                if (g.confidence or 0) > (topGroup.confidence or 0) then topGroup = g end
            end
            if topGroup and topGroup.count and topGroup.count > 0 then
                wstep(string.format(
                    "COLLECT %d × %s from %s FIRST (precondition — server will reject claim without them). see 💎 COLLECTIBLE GROUPS block for coords.",
                    topGroup.count,
                    topGroup.childClass or "item",
                    topGroup.containerShort or "container"))
            end
        end
        -- v20.8.7 FIX #33 (confidence-gated): BACKWARD-CHAIN PRE-STEPS
        -- only surface gates with confidence ≥ 5 as walkthrough steps.
        -- low-confidence guesses still appear in the ⬆ CHAIN diagnostic block
        -- but don't pollute the step list.
        local MIN_WSTEP_CONF = 5
        if backwardChain then
            local gateSteps = 0
            if backwardChain.countGates then
                for _, g in ipairs(backwardChain.countGates) do
                    if gateSteps >= 3 then break end
                    if (g.confidence or 0) >= MIN_WSTEP_CONF then
                        gateSteps = gateSteps + 1
                        if g.kind == "children-count" then
                            wstep(string.format(
                                "GATE: collect %s items (code checks #%s:GetChildren() %s %s near the claim remote, conf %d/10).",
                                tostring(g.threshold), g.container_var, g.operator, tostring(g.threshold), g.confidence))
                        elseif g.kind == "leaderstat" then
                            wstep(string.format(
                                "GATE: reach %s in leaderstats.%s (checked near claim, conf %d/10).",
                                tostring(g.threshold), g.container_var, g.confidence))
                        elseif g.kind == "tag-count" then
                            wstep(string.format(
                                "GATE: collect %s tagged '%s' (code checks CollectionService:GetTagged near claim, conf %d/10).",
                                tostring(g.threshold), g.container_var, g.confidence))
                        end
                    end
                end
            end
            if backwardChain.gates then
                for _, g in ipairs(backwardChain.gates) do
                    if gateSteps >= 3 then break end
                    if g.kind == "numeric-gate" and (g.confidence or 0) >= MIN_WSTEP_CONF then
                        gateSteps = gateSteps + 1
                        wstep(string.format(
                            "GATE: @%s must satisfy %s %s (attribute gate near claim, conf %d/10).",
                            g.attribute, g.operator, tostring(g.threshold), g.confidence))
                    end
                end
            end
        end
        if tpHits and #tpHits > 0 then
            local direct
            for _, t in ipairs(tpHits) do
                if t.kind == "direct" and t.placeId then direct = t; break end
            end
            if direct then
                wstep(string.format("BYPASS: teleport directly to place %d (skips overworld setup).",
                    direct.placeId))
            else
                wstep(string.format("BYPASS available: %d teleport route(s) found — see 🚪 block.",
                    #tpHits))
            end
        end
        -- v20: passcode step
        if passcodeHits and #passcodeHits > 0 then
            local top = passcodeHits[1]
            local topCand = top.candidates and top.candidates[1]
            if topCand then
                local verb = ({
                    touch = "touch parts in order",
                    click = "click keypad in order",
                    proximity = "trigger prompts in order",
                    textbox = "type into textbox",
                    chat = "say in chat",
                })[top.surface.kind] or "enter"
                wstep(string.format("PASSCODE (%s): %s %s — see 🔑 block for %d more candidates.",
                    top.surface.kind, verb, topCand.literal, (#top.candidates - 1)))
            end
        end
        local realHotspot = nil
        if hotspots then
            for _, hs in ipairs(hotspots) do
                local hx, hy, hz = hs.x or 0, hs.y or 0, hs.z or 0
                if not (hx == 0 and hy == 0 and hz == 0) then realHotspot = hs; break end
            end
        end
        if realHotspot then
            wstep(string.format("travel to the primary hotspot near (%.0f, %.0f, %.0f).",
                realHotspot.x, realHotspot.y, realHotspot.z))
        elseif triggers and #triggers > 0 then
            local t = triggers[1]
            if t.pos then
                wstep(string.format("travel to trigger at (%.0f, %.0f, %.0f) — %s.",
                    t.pos.x, t.pos.y, t.pos.z, tostring(t.name or "unnamed")))
            else
                wstep(string.format("locate trigger: %s.", tostring(t.name or "unnamed")))
            end
        end
        if seqHits and #seqHits > 0 then
            local firstList = ""
            if seqHits[1].items and type(seqHits[1].items) == "table" then
                firstList = table.concat(seqHits[1].items, ", ")
            end
            wstep(string.format("if a puzzle appears, use solution: {%s}.", firstList))
        end
        if maxWS and maxWS > 0 then
            wstep(string.format("keep WalkSpeed ≤ %d to avoid detection.", math.floor(maxWS * 1.5)))
        end
        if acHits and #acHits > 0 then
            wstep("DO NOT use fly / noclip / TP — anti-cheat is active.")
        end
        if remoteHits and #remoteHits > 0 then
            -- v20.7 FIX #27: UGC pedestal priority — if workspace has pedestal.CheckRemote,
            -- that's the real claim path, not generic ReplicatedStorage.Remotes.BlockClaimed
            -- v20.8.8 FIX #34: pick the pedestal whose CHILDREN name-match the badge tokens
            -- rather than the first pedestal with a CheckRemote. Cloudtop's UGC sits on
            -- UGCPedestal_8 (child TA_Cloudtop Tower) — previously picked _1 or _7 arbitrarily.
            local pedestalClaim = nil
            local pedestalPath = nil
            -- v20.8.9: this scope uses `b`, not `badge` (runAnalysis convention).
            -- also defensive: fall back to safe empty tokens if badge object malformed.
            local _bg = b or {}
            local badgeNameLower = (_bg.name or ""):lower()
            local badgeTokens = {}
            for tok in badgeNameLower:gmatch("[%w]+") do
                if #tok >= 4 then badgeTokens[tok] = true end
            end
            -- v20.9 FIX #36: merge FP-scraped tokens for sparse-metadata cases
            if _bg._fp_tokens then
                for _, t in ipairs(_bg._fp_tokens) do
                    if #t >= 4 then badgeTokens[t:lower()] = true end
                end
            end
            pcall(function()
                local candidates = {}  -- { {remotePath, parentPath, score}, ... }
                for _, d in ipairs(workspaceDescendants()) do
                    if (d.Name == "CheckRemote" or d.Name == "ClaimRemote"
                       or d.Name == "CollectRemote") then
                        local parent = d.Parent
                        if parent then
                            local pname = parent.Name:lower()
                            if pname:find("pedestal") or pname:find("altar")
                               or pname:find("shrine") then
                                -- score this pedestal by children name-match vs. badge
                                local score = 0
                                local reasons = {}
                                for _, child in ipairs(parent:GetChildren()) do
                                    local cn = child.Name:lower()
                                    for tok in pairs(badgeTokens) do
                                        if cn:find(tok, 1, true) then
                                            score = score + 100
                                            table.insert(reasons, "child '" .. child.Name .. "' matches '" .. tok .. "'")
                                        end
                                    end
                                    -- recurse ONE level (Model → TA_X pattern)
                                    if child:IsA("Model") then
                                        for _, gc in ipairs(child:GetChildren()) do
                                            local gcn = gc.Name:lower()
                                            for tok in pairs(badgeTokens) do
                                                if gcn:find(tok, 1, true) then
                                                    score = score + 80
                                                    table.insert(reasons, "grandchild '" .. gc.Name .. "' matches '" .. tok .. "'")
                                                end
                                            end
                                        end
                                    end
                                end
                                table.insert(candidates, {
                                    remotePath = d:GetFullName(),
                                    parentPath = parent:GetFullName(),
                                    score = score,
                                    reasons = reasons,
                                })
                            end
                        end
                    end
                end
                -- highest-score wins; ties broken by first occurrence
                table.sort(candidates, function(a, b) return a.score > b.score end)
                if #candidates > 0 then
                    local top = candidates[1]
                    -- only use the match-based pick if score > 0;
                    -- otherwise fall back to first pedestal (preserves old behaviour on no-match)
                    if top.score > 0 then
                        pedestalClaim = top.remotePath
                        pedestalPath = top.parentPath
                    else
                        pedestalClaim = candidates[1].remotePath
                        pedestalPath = candidates[1].parentPath
                    end
                end
            end)
            if pedestalClaim then
                wstep(string.format("walk to pedestal %s", pedestalPath or "?"))
                wstep(string.format("fire remote: %s:InvokeServer() (no args)", pedestalClaim))
                -- v20.11.5 HOLE FILL: only mention SetHeldItem if it actually exists
                local hasSetHeld = false
                pcall(function()
                    hasSetHeld = workspace:FindFirstChild("SetHeldItem", true) ~= nil
                        or game:GetService("ReplicatedStorage"):FindFirstChild("SetHeldItem", true) ~= nil
                end)
                if hasSetHeld then
                    wstep("if @HeldItem gets set, fire SetHeldItem:FireServer() to commit")
                end
            else
                -- v18.8 fallback: prefer remote that matches MULTIPLE badge tokens
                -- v20.9.5 FIX #48: also apply numbered-series boost from FIX #47.
                -- compute nseq patterns from this badge's name ONCE.
                local nseqPatterns = {}
                local _bForNseq = b or {}
                for prefix, num in (_bForNseq.name or ""):gmatch("([%a][%a]+)%s*(%d+)") do
                    local p = prefix:lower()
                    if #p >= 3 and #num >= 1 then
                        table.insert(nseqPatterns, p .. num)
                        table.insert(nseqPatterns, p:sub(1,1) .. num)
                    end
                end
                -- v20.11.3 FIX: rebuild the cross-place script set here (was out of scope)
                local combinedScripts = {}
                for k in pairs(gcLoadAllForBadge(b.id, PlaceId).scripts or {}) do
                    combinedScripts[k] = true
                end
                local best = nil
                local bestScore = -1
                for _, r in ipairs(remoteHits) do
                    local score = (r.tokenCount or 1) * 2
                    if combinedScripts and r.path then
                        for sp in pairs(combinedScripts) do
                            if r.path:find(sp:match("[^%.]+$") or "", 1, true) then
                                score = score + 10; break
                            end
                        end
                    end
                    -- v20.8.4 FIX #31: ⭐KNOWN-QUEST-PATTERN remotes win hard.
                    if r.knownPattern then score = score + 50 end
                    -- v20.7 FIX #24: deprioritize generic BlockClaimed WHEN NOT tagged claim.
                    if r.path and r.path:find("BlockClaimed") and not r.knownPattern then
                        score = score - 5
                    end
                    -- v20.9.5 FIX #48: numbered-series boost for remote picking.
                    -- "Quest 3" badge → prefer remote with "Quest3" or "q3" in path.
                    if #nseqPatterns > 0 and r.path then
                        local rlower = r.path:lower()
                        for _, pat in ipairs(nseqPatterns) do
                            if rlower:find(pat, 1, true) then
                                score = score + 80
                                break
                            end
                        end
                    end
                    if score > bestScore then bestScore = score; best = r end
                end
                best = best or remoteHits[1]
                local remoteLabel = best.path or best.name or best.remote or (type(best) == "string" and best) or "<unnamed>"
                -- v20.11.6 HOLE FILL: a remote that only matched the generic
                -- "claim" pattern (token starts with ⭐) shares no badge tokens
                -- — don't present it as the quest action (e.g. ClaimBeesmas).
                -- v20.11.7: also treat generic-word tokens (quest/secret/…) as weak.
                local _GEN_REMOTE_TOKENS = {
                    quest = true, secret = true, roblox = true, item = true,
                    event = true, reward = true, badge = true, hunt = true,
                    game = true, time = true, find = true,
                }
                local bestToken = best.token and tostring(best.token):lower() or ""
                local knownOnly = (best.token and tostring(best.token):find("⭐", 1, true) ~= nil)
                    or _GEN_REMOTE_TOKENS[bestToken] == true
                if knownOnly then
                    wstep(string.format("⚠ generic claim/quest remote: %s — name shares NO badge-specific token, likely unrelated. verify via Net Correlator.", tostring(remoteLabel)))
                elseif bestScore < 2 then
                    wstep(string.format("try remote: %s (weak match — only 1 token, verify via Net Correlator).", tostring(remoteLabel)))
                else
                    wstep(string.format("fire remote: %s (see RAW DATA for args).", tostring(remoteLabel)))
                end
            end
            -- v19.1: if we have 2+ remotes to fire, warn about rate-limiting
            if remoteHits and #remoteHits >= 2 and dsHits and #dsHits > 0 then
                wstep("⏱ ANTI-RATELIMIT: add `task.wait(30-60)` BETWEEN remote fires on server-auth games — firing too fast triggers 'too fast' kick.")
            end
        end
        if dsHits and #dsHits > 0 then
            wstep("complete the task legitimately — server validates. no shortcut.")
        else
            wstep("touch / activate the final trigger to award the badge.")
        end
        if step == 0 and not isRetired then
            push("   (not enough data — see RAW DATA below.)")
        end
        push("")
        end  -- close `if not isRetired then` from FIX #45

        -- SYNTHESIS block (universal correlation, human-readable).
        -- computed first so its ranked entities + physical hints can feed the web.
        setProgress(1, "synthesis: world scan + quest graph...")
        local okSynth, synthText, synthRanked, _, synthWeird, synthPhys =
            pcall(synthesizeQuest, b, scriptHits, semanticHits, hints, remoteHits, tagHits, statHits, triggers, closureHits)
        if not okSynth then
            synthText = "QUEST SYNTHESIS ERROR: " .. tostring(synthText)
            synthRanked, synthWeird, synthPhys = {}, {}, {}
        end
        setProgress(1, "formatting: quest definition + start recon...")

        -- v20.14: QUEST DEFINITION — read the actual mission/quest tables.
        local okQD, qdText = pcall(function()
            return buildQuestDefinitionText(b, cachedScripts, cancelled)
        end)
        if okQD and type(qdText) == "string" and #qdText > 0 then
            push(qdText)
        elseif not okQD then
            diagNote("buildQuestDefinitionText error: " .. tostring(qdText))
        end

        -- v20.15: HIDDEN START RECON (A-C) — name-independent interaction intel.
        local okSR, srText = pcall(function()
            return buildStartReconText(b, cachedScripts, cancelled)
        end)
        if okSR and type(srText) == "string" and #srText > 0 then
            push(srText)
        elseif not okSR then
            diagNote("buildStartReconText error: " .. tostring(srText))
        end

        push(synthText)

        -- v20.11.5 HOLE FILL: search-box trigger phrases (BABFT-style)
        -- runs regardless of badge enabled/ref state.
        local searchTriggers = {}
        do
            local okST, st = pcall(function() return scanSearchTriggers(cancelled, cachedScripts) end)
            if okST and type(st) == "table" then searchTriggers = st end
        end
        if #searchTriggers > 0 then
            push("")
            push("╔══════════════════════════════════════════════╗")
            push("║  🔎 SEARCH-BOX TRIGGERS (type-to-unlock)      ║")
            push("╚══════════════════════════════════════════════╝")
            push("   literal strings compared against TextBox input in client scripts.")
            push("   open the search/input box and type one of these literally.")
            for i, st in ipairs(searchTriggers) do
                if i > 12 then
                    push(string.format("   ...and %d more", #searchTriggers - 12))
                    break
                end
                push(string.format("   [%d] %q  ← %s", i, st.literal, (st.script or ""):sub(1, 55)))
            end
            push("")
        end

        -- v20.11.5 HOLE FILL: promote quest-action remote payloads from
        -- semantic matches (e.g. Remotes.Lab:FireServer("Enter Lab")).
        -- filters state-sync payloads (RequestSnapshot etc.) which match
        -- only because nearby text contains "secret"/"quest".
        local _ACTION_NOISE = {
            requestsnapshot = true, requeststate = true, requestdata = true,
            requestinfo = true, getdata = true, getstate = true, sync = true,
            ping = true, heartbeat = true, poll = true, fetch = true,
            init = true, ready = true, update = true, refresh = true,
            ["request snapshot"] = true, ["sync state"] = true,
        }
        -- v20.11.6: generic tokens that appear in most games' normal quest
        -- systems. a match that only touches these is likely NOT the secret quest.
        local _GENERIC_TOKENS = {
            quest = true, secret = true, roblox = true, badge = true,
            event = true, reward = true, item = true, player = true,
            time = true, find = true, collect = true, complete = true,
            hunt = true, game = true, easy = true, first = true,
            only = true, must = true, before = true, going = true,
            available = true, limited = true, during = true, right = true,
            found = true, something = true, discover = true, fate = true,
        }
        local questActions = {}
        local seenAction = {}
        for _, h in ipairs(semanticHits or {}) do
            if h.payload and h.payloadRemote then
                local pl = h.payload:lower()
                local hp = (h.path or ""):lower()
                -- v20.11.7: skip admin/dev panel + perf harness commands —
                -- they are dev tools, not the player-facing quest flow.
                local isDevTool = hp:find(".admin.", 1, true) ~= nil
                    or hp:find("devpanel", 1, true) ~= nil
                    or hp:find("perfharness", 1, true) ~= nil
                    or hp:find("cmdrclient", 1, true) ~= nil
                if not _ACTION_NOISE[pl] and not isDevTool then
                    -- dedupe across mirrored PlayerScripts copies
                    local key = h.payloadRemote .. "|" .. h.payload
                    if not seenAction[key] then
                        seenAction[key] = true
                        table.insert(questActions, {
                            remote = h.payloadRemote, payload = h.payload,
                            path = h.path, tokens = h.nearTokens,
                        })
                    end
                end
            end
        end
        if #questActions > 0 then
            push("")
            push("╔══════════════════════════════════════════════╗")
            push("║  🎯 QUEST ACTIONS (remote + payload)          ║")
            push("╚══════════════════════════════════════════════╝")
            push("   remote calls with string payloads found near badge tokens.")
            push("   these are direct action candidates — fire them manually.")
            for i, qa in ipairs(questActions) do
                if i > 12 then
                    push(string.format("   ...and %d more", #questActions - 12))
                    break
                end
                local genericOnly = true
                for _, t in ipairs(qa.tokens or {}) do
                    if not _GENERIC_TOKENS[tostring(t):lower()] then genericOnly = false; break end
                end
                local tag = genericOnly and "  [generic token — possibly normal quest system]" or ""
                push(string.format("   [%d] %s:FireServer(%q)  ← %s%s",
                    i, qa.remote, qa.payload, (qa.path or ""):sub(1, 50), tag))
            end
            push("")
        end

        -- v20.11.8 HOLE FILL: place destinations (GWB / sub-place teleports)
        local placeDests = {}
        do
            local okPD, pd = pcall(function() return scanPlaceDestinations(cancelled, cachedScripts) end)
            if okPD and type(pd) == "table" then placeDests = pd end
        end
        if #placeDests > 0 then
            push("")
            push("╔══════════════════════════════════════════════╗")
            push("║  🌍 PLACE DESTINATIONS (sub-place teleports)  ║")
            push("╚══════════════════════════════════════════════╝")
            push("   place IDs / named sub-places found in client scripts.")
            push("   use these with TeleportService or the matching remote.")
            for i, pd in ipairs(placeDests) do
                if i > 16 then
                    push(string.format("   ...and %d more", #placeDests - 16))
                    break
                end
                push(string.format("   [%d] %s [%s]  ← %s",
                    i, tostring(pd.id), tostring(pd.method), (pd.script or ""):sub(1, 50)))
            end
            push("")
        end

        push(("=== RAW DATA · %s ==="):format(b.name))
        push(("id: %d   icon: %s"):format(b.id, tostring(b.iconId)))
        push(("awards: %d   win rate: %.2f%%   enabled: %s"):format(b.awardedCount, b.winRate, tostring(b.enabled)))
        if b.awardingUniverseId then
            push(("awarding universe: %d (%s)%s"):format(
                b.awardingUniverseId, tostring(b.awardingUniverseName),
                b.awardingUniverseId == UniverseId and "  [THIS UNIVERSE]" or "  [FOREIGN]"))
        end
        push(("created: %s   updated: %s"):format(tostring(b.created), tostring(b.updated)))
        push(("classification: %s"):format(cls:upper()))
        if reason then push("  reason: " .. reason) end
        push(("description: %s"):format(b.description ~= "" and b.description or "<none>"))
        push(("tokens: %s"):format(table.concat(tokens, ", ")))
        push("")

        push(("--- literal id references [%d] ---"):format(#scriptHits))
        for i, h in ipairs(scriptHits) do
            push((" [%d] %s  (line ~%d)"):format(i, h.path, h.line))
            push("     " .. h.snippet:gsub("%s+", " "):sub(1, 220))
        end
        push("")

        push(("--- semantic matches [%d] ---"):format(#semanticHits))
        for i, h in ipairs(semanticHits) do
            push((" [%d] %s @ %s line ~%d  tokens=%s"):format(
                i, h.trigger, h.path, h.line, table.concat(h.nearTokens, ",")))
            push("     " .. h.snippet:sub(1, 220))
        end
        push("")

        push(("--- gc closure refs [%d] ---"):format(#closureHits))
        for i, h in ipairs(closureHits) do
            push((" [%d] %s  (%s: %s)"):format(i, h.name, h.kind, h.source))
        end
        push("")

        push(("--- award triggers [%d] ---"):format(#triggers))
        for i, t in ipairs(triggers) do
            push((" [%d] %s @ %s"):format(i, t.kind, t.where))
            push(("     %s"):format(tostring(t.code):sub(1, 240)))
        end
        push("")

        push("--- how-to-trigger synthesis ---")
        local anyCond = false
        for i, h in ipairs(scriptHits) do
            if h.condition then
                anyCond = true
                push((" [%d] in fn '%s' @ %s"):format(i, tostring(h.inFunction or "<anon>"), h.path))
                push("     condition: if " .. h.condition .. " then <award>")
            end
        end
        if not anyCond then push(" no explicit client-side condition.") end
        push("")

        push(("--- workspace hints [%d] ---"):format(#hints))
        for i, h in ipairs(hints) do
            local p = h.pos and (" @ %.0f,%.0f,%.0f"):format(h.pos.X, h.pos.Y, h.pos.Z) or ""
            local tp = h.touchable and "  [TOUCHABLE]" or ""
            -- v20.6 FIX #20: role classification
            local inst = _resolveWorkspacePath(h.path)
            local role = inst and _classifyWorkspaceRole(inst) or "?"
            local roleTag = ({
                ["REWARD-PEDESTAL"] = " 🏆[REWARD-PEDESTAL]",
                TRIGGER   = " 🎯[TRIGGER]",
                REWARD    = " 🎁[REWARD]",
                STATE     = " 📊[STATE]",
                CONTAINER = " 📦[CONTAINER]",
                STRUCTURE = " 🧱[STRUCTURE]",
            })[role] or ""
            push((" [%d] %s  ('%s')%s%s%s"):format(i, h.path, h.match, p, tp, roleTag))
        end
        push("")

        push(("--- remotes [%d] ---"):format(#remoteHits))
        for i, r in ipairs(remoteHits) do
            push((" [%d] %s  ('%s')"):format(i, r.path, r.token))
        end
        push("")

        push(("--- tags [%d] ---"):format(#tagHits))
        for i, t in ipairs(tagHits) do
            push((" [%d] tag '%s'  %d tagged"):format(i, t.tag, t.count))
        end
        push("")

        push(("--- leaderstats [%d] ---"):format(#statHits))
        for i, s in ipairs(statHits) do
            push((" [%d] %s = %s"):format(i, s.name, s.value))
        end
        push("")

        push("--- teleport data on join ---")
        if teleData then
            local jok, j = pcall(function() return HttpService:JSONEncode(teleData) end)
            push(jok and ("  " .. j:sub(1, 500)) or "  <non-serializable>")
        else
            push("  no teleport data")
        end
        push("")

        local related = {}
        for id, info in pairs(graph) do
            if id ~= b.id and info.count > 0 then
                related[#related + 1] = { id = id, count = info.count }
            end
        end
        table.sort(related, function(x, y) return x.count > y.count end)
        push(("--- related badge ids [%d] ---"):format(#related))
        for i = 1, math.min(10, #related) do
            local r = related[i]
            push(("  id %d  (seen %d times)"):format(r.id, r.count))
        end
        push("")

        push("--- live hook active ---")
        push("")

        push("--- diagnosis ---")
        if #scriptHits == 0 and #closureHits == 0 and #triggers == 0 and #semanticHits == 0 then
            push(" zero client-side references.")
            push("   1. sub-places — teleport and re-run")
            push("   2. server-authoritative — use live hook")
            push("   3. crossover — if awarding universe differs, go there")
        elseif #semanticHits > 0 and #scriptHits == 0 then
            push(" id obfuscated — read semantic matches.")
        elseif #triggers > 0 then
            push(" direct trigger found above.")
        elseif #hints > 0 then
            push(" workspace triggers — tp to coords.")
        end

        -- store context for ESP + AUTO-FUZZ buttons
        lastScanContext = {
            badge = b, scriptHits = scriptHits, semanticHits = semanticHits,
            hints = hints, remoteHits = remoteHits, weirdHints = {},
            entities = {},
        }
        -- compute weirdHints once more so button can use them
        pcall(function() lastScanContext.weirdHints = huntWeirdNames(function() return false end, {}) end)

        -- v20.16: passive-watcher summary (sit-for-time, dwell, UI narration,
        -- silently-granted inventory, time-of-day) — the gap the remote
        -- correlator can't see on its own.
        pcall(function()
            if not PassiveWatcher or not PassiveWatcher.badgePopSnapshot then return end
            local pw = PassiveWatcher.badgePopSnapshot(300)
            local hasAny = (pw.currentSeat) or (#pw.seats > 0) or (#pw.invAdds > 0)
                or (#pw.uiText > 0) or (#pw.regions > 0)
            push("")
            push("╔════ PASSIVE WATCHER (server-side signal catcher) ════╗")
            push(string.format("   Lighting.ClockTime at report: %.2f", pw.clockTimeAtPop or -1))
            local lastSnap = pw.snapshots and pw.snapshots[#pw.snapshots]
            if lastSnap then
                if lastSnap.equipped then
                    push("   🛠 equipped tool: " .. lastSnap.equipped)
                end
                local out = lastSnap.outfit
                if out then
                    local bits = {}
                    if out.shirt then table.insert(bits, "shirt=" .. out.shirt) end
                    if out.pants then table.insert(bits, "pants=" .. out.pants) end
                    if out.accessories and #out.accessories > 0 then
                        table.insert(bits, "acc=" .. table.concat(out.accessories, "/"))
                    end
                    if #bits > 0 then push("   👕 outfit: " .. table.concat(bits, ", ")) end
                end
                local cam = lastSnap.camera
                if cam and cam.fov then
                    push(string.format("   🎥 camera: fov=%.1f type=%s", cam.fov, tostring(cam.type)))
                end
            end
            if pw.currentSeat then
                push("   🪑 currently seated on: " .. pw.currentSeat)
            end
            if #pw.seats > 0 then
                push(string.format("   🪑 recent seat sessions (%d):", #pw.seats))
                for i, s in ipairs(pw.seats) do
                    if i > 6 then break end
                    push(string.format("      %s — %dx sits, max=%.1fs, total=%.1fs",
                        s.path, s.sitCount, s.maxDwell, s.totalDwell))
                end
            end
            if #pw.regions > 0 then
                push(string.format("   📍 top dwell regions (%d ≥ 10s):", #pw.regions))
                for i, r in ipairs(pw.regions) do
                    if i > 6 then break end
                    push(string.format("      %.1fs — %s", r.totalDwell, r.path))
                end
            end
            if #pw.invAdds > 0 then
                push(string.format("   🎒 inventory / PlayerGui adds (%d):", #pw.invAdds))
                for i, a in ipairs(pw.invAdds) do
                    if i > 8 then break end
                    push(string.format("      [%s] %s/%s (%s)",
                        a.t, a.where, a.name, a.class))
                end
            end
            if #pw.uiText > 0 then
                push(string.format("   💬 UI text changes (%d):", #pw.uiText))
                for i, u in ipairs(pw.uiText) do
                    if i > 8 then break end
                    push(string.format("      [%s] %q", u.t, u.text))
                end
            end
            if not hasAny then
                push("   (no passive signals yet — move around, try chairs, wait for UI/attr changes)")
            end
            -- v20.16.2: unified chronological recipe (if a pop just happened)
            if pw.recipe and #pw.recipe > 0 then
                push("")
                push("   🧾 timeline (oldest → newest, max 20 steps):")
                for i, step in ipairs(pw.recipe) do
                    if i > 20 then break end
                    push("      " .. step)
                end
            end
            -- v20.16.2: cross-session intersection — signals that recur across
            -- multiple winning dumps for THIS badge. recurrence >= 2 is strong,
            -- 100% recurrence is almost certainly part of the recipe.
            if selected and selected.id then
                local ok_cs, matches, sessionCount = pcall(PassiveWatcher.crossSessionRecipe, selected.id)
                if ok_cs and matches and sessionCount and sessionCount >= 1 then
                    push("")
                    push(string.format("   🔁 cross-session intersection (%d past pop(s)):", sessionCount))
                    local shown = 0
                    for _, m in ipairs(matches) do
                        if shown >= 12 then break end
                        if m.count >= math.max(1, math.floor(sessionCount * 0.5)) then
                            shown = shown + 1
                            local mark = (m.ratio >= 0.999) and "✅" or ((m.ratio >= 0.5) and "🟡" or "·")
                            push(string.format("      %s %d/%d  %s  %s",
                                mark, m.count, sessionCount, m.kind,
                                tostring(m.detail):sub(1, 80)))
                        end
                    end
                    if shown == 0 then
                        push("      (no signal recurred across sessions yet)")
                    end
                end
            end
            -- server-intent string scan: leaks server-side mechanics via module names
            local ok_si, hits = pcall(PassiveWatcher.scanServerIntent)
            if ok_si and hits and #hits > 0 then
                push(string.format("   🧭 server-intent strings in shared modules (%d):", #hits))
                local shown = 0
                for _, h in ipairs(hits) do
                    if shown >= 14 then break end
                    shown = shown + 1
                    push(string.format("      %s  ← %s", h.pattern, h.where))
                end
                if #hits > 14 then
                    push(string.format("      ...and %d more (full list in diag)", #hits - 14))
                end
            end
        end)

        -- ╔════ v20.17.1: QUEST INFERENCE ENGINE (cold-mode first) ════╗
        -- Lead with static analysis + live world scan — produces a walkthrough
        -- WITHOUT needing a prior pop. Observed causal pairs (if any) appear
        -- afterwards as corroboration, not as the primary source.
        pcall(function()
            if not QIE then return end
            push("")
            push("╔════ QUEST INFERENCE ENGINE v20.18.7 (zero-prior-knowledge first) ════╗")

            -- 1. badge metadata — already fetched from the web API. never call
            -- GetBadgeInfoAsync here: client-side it can yield indefinitely and
            -- freeze the report at "done, formatting".
            local badgeDesc = b and b.description
            local badgeName = b and b.name
            if badgeDesc and #badgeDesc > 0 then
                push("   📜 description: " .. tostring(badgeDesc):gsub("\n", " "):sub(1, 180))
            end

            -- 2. COLD INFERENCE — StaticTrace + WorldScan + description gates,
            -- all filtered by BadgeRelevance against THIS badge's tokens +
            -- award-site path.
            local cold: any = {}
            if selected and selected.id then
                setProgress(1, "cold inference: award-site trace + world scan...")
                local ok_c, c = pcall(QIE.coldInference, selected.id, cachedScripts or {}, badgeDesc, badgeName)
                if ok_c and c then cold = c end
                setProgress(1, "formatting report...")
            end

            -- ╔════ SOLUTION (printed first — the answer to "how do I earn this?") ════╗
            local plan = QIE.synthesize(cold, badgeName, badgeDesc)
            local solPath, solBody = QIE.writeSolution(selected and selected.id or 0, plan, badgeName, badgeDesc)
            push("")
            for line in (solBody or ""):gmatch("([^\n]*)\n?") do
                if line and #line > 0 then push(line) end
            end
            if solPath then push("   💾 solution saved → " .. solPath) end
            push("")
            if cold._tokenSource then
                local tokPreview = {}
                for w, _ in pairs(cold._tokens or {}) do
                    table.insert(tokPreview, w)
                    if #tokPreview >= 10 then break end
                end
                push(string.format("   🏷 relevance tokens derived from %s%s: %s",
                    cold._tokenSource,
                    cold._nameIsGeneric and " (badge name is a generic placeholder)" or "",
                    #tokPreview > 0 and table.concat(tokPreview, ", ") or "(none)"))
            end
            local dropped = cold._dropped or {}
            local totalDropped = (dropped.remotes or 0) + (dropped.parts or 0)
                + (dropped.prompts or 0) + (dropped.textBoxes or 0) + (dropped.moduleConfigs or 0)
            if cold._fallbackUsed then
                push(string.format("   ⚠  BadgeRelevance filter kept 0 items — showing top-3 per class as weak fallback"))
            elseif totalDropped > 0 then
                push(string.format("   ✎  BadgeRelevance filtered out %d game-wide noise items (remotes=%d, parts=%d, prompts=%d, textBoxes=%d, configs=%d); only badge-scoped items remain below.",
                    totalDropped, dropped.remotes or 0, dropped.parts or 0,
                    dropped.prompts or 0, dropped.textBoxes or 0, dropped.moduleConfigs or 0))
            end
            push("── evidence below (static trace, world scan, observed events) ──")

            -- 2a. award-site chain — the actual code path that triggers the badge
            if cold.staticSites and #cold.staticSites > 0 then
                push(string.format("   🎯 AwardBadge call sites found: %d  (the trigger code path)",
                    #cold.staticSites))
                local shown = 0
                for _, site in ipairs(cold.staticSites) do
                    if shown >= 6 then break end
                    shown = shown + 1
                    push(string.format("      %s:%d  [%s]",
                        site.script, site.line or 0, site.matchKind or "?"))
                    push(string.format("         code: %s", (site.snippet or ""):sub(1, 120)))
                    if site.guard then
                        push(string.format("         GUARD: `%s`", site.guard:sub(1, 140)))
                        for ident, hits in pairs(site.chains or {}) do
                            if #hits == 0 then
                                push(string.format("           · %s  — NO client assignment (server-authoritative)", ident))
                            else
                                local h = hits[1]
                                push(string.format("           · %s  ← set in %s:%d  [%s]  `%s`",
                                    ident, h.script, h.line or 0, h.kind,
                                    (h.snippet or ""):sub(1, 80)))
                            end
                        end
                    else
                        push("         (no enclosing `if … then` — unconditional on this path)")
                    end
                end
            else
                push("   🎯 AwardBadge call sites: NONE FOUND in client scripts.")
                push("      → badge is awarded entirely server-side; rely on world scan + passive dwell/time inference.")
            end

            -- 2b. world scan — remotes, suspicious parts, prompts, textboxes, module configs
            if cold.candidateRemotes and #cold.candidateRemotes > 0 then
                push(string.format("   📡 candidate remotes (name-matched): %d", #cold.candidateRemotes))
                for i, r in ipairs(cold.candidateRemotes) do
                    if i > 8 then break end
                    push(string.format("      %s  [%s]  ← matches %q",
                        r.path, r.class, r.matched or "?"))
                end
            end
            if cold.moduleConfigs and #cold.moduleConfigs > 0 then
                push(string.format("   🔓 leaked module-config codes: %d", #cold.moduleConfigs))
                for i, mc in ipairs(cold.moduleConfigs) do
                    if i > 10 then break end
                    push(string.format("      %s = %q  ← %s", mc.key, mc.value, mc.script))
                end
            end
            if cold.suspiciousParts and #cold.suspiciousParts > 0 then
                push(string.format("   👁 suspicious parts: %d", #cold.suspiciousParts))
                for i, p in ipairs(cold.suspiciousParts) do
                    if i > 8 then break end
                    push(string.format("      %s  (%s)", p.path, p.reason))
                end
            end
            if cold.interestingPrompts and #cold.interestingPrompts > 0 then
                push(string.format("   🖐 interesting prompts: %d", #cold.interestingPrompts))
                for i, p in ipairs(cold.interestingPrompts) do
                    if i > 8 then break end
                    push(string.format("      %s  action=%q object=%q hold=%.1fs",
                        p.path, p.action, p.object, p.hold or 0))
                end
            end
            if cold.textBoxes and #cold.textBoxes > 0 then
                push(string.format("   ⌨ code-entry TextBoxes: %d", #cold.textBoxes))
                for i, tb in ipairs(cold.textBoxes) do
                    if i > 6 then break end
                    local hs = ""
                    if tb.handlers and #tb.handlers > 0 then
                        for _, h in ipairs(tb.handlers) do
                            if h.firedRemote then
                                hs = string.format("  → fires %s:%s(%s) @ %s:%d",
                                    h.firedRemote, h.firedMethod or "?",
                                    (h.firedArgs or ""):sub(1, 60),
                                    h.script, h.line or 0)
                                break
                            end
                        end
                    end
                    push(string.format("      %s  placeholder=%q%s",
                        tb.path, tb.placeholder, hs))
                end
            end
            -- v20.17.5: dormant / dev-scaffolded content (pre-activation signals)
            if cold.dormant and #cold.dormant > 0 then
                push(string.format("   💤 dormant / dev-scaffolded content: %d (pre-activation)", #cold.dormant))
                local shown = 0
                for _, d in ipairs(cold.dormant) do
                    if shown >= 10 then break end
                    shown = shown + 1
                    if d.kind == "disabled-script" then
                        push(string.format("      [disabled-script%s] %s",
                            d.hasAward and " · AwardBadge inside!" or "", d.path))
                    elseif d.kind == "dormant-named" then
                        push(string.format("      [named:%s] %s", d.match, d.path))
                    elseif d.kind == "dormant-attr" then
                        push(string.format("      [attr %s=%s] %s", d.attr, d.value, d.path))
                    elseif d.kind == "hidden-ui" then
                        push(string.format("      [hidden-ui] %s", d.path))
                    end
                end
                if #cold.dormant > 10 then
                    push(string.format("      ...and %d more", #cold.dormant - 10))
                end
            end
            -- v20.17.5: candidate remote caller counts (showing actual arg shapes)
            local remoteCallerShown = false
            for _, r in ipairs(cold.candidateRemotes or {}) do
                if r.argShapes and next(r.argShapes) then
                    if not remoteCallerShown then
                        push("   🔌 candidate-remote arg shapes (from real callers):")
                        remoteCallerShown = true
                    end
                    local shapes = {}
                    for s, c in pairs(r.argShapes) do
                        table.insert(shapes, string.format("(%s) ×%d", s:sub(1, 60), c))
                    end
                    push(string.format("      %s  →  %s",
                        r.path, table.concat(shapes, " | "):sub(1, 180)))
                end
            end

            -- 2c. description-derived requirements (gate matches)
            if cold.gateMatches and #cold.gateMatches > 0 then
                push(string.format("   🔒 description-derived requirements: %d", #cold.gateMatches))
                local shown = 0
                for _, m in ipairs(cold.gateMatches) do
                    if shown >= 8 then break end
                    shown = shown + 1
                    local phrase = (m.req.verb or m.req.kind) .. " " .. tostring(m.req.phrase or "")
                    if m.satisfied then
                        push(string.format("      ✔  %s   — matched by %s %s",
                            phrase:sub(1, 70), m.source or "?",
                            tostring(m.matchedBy or ""):sub(1, 40)))
                    else
                        push(string.format("      ✗  %s   — not yet observed", phrase:sub(1, 70)))
                    end
                end
            end

            -- 3. static + live decoded obfuscated args
            local staticFindings = {}
            if cachedScripts and #cachedScripts > 0 then
                local ok_sd, fd = pcall(QIE.staticDecodeScripts, cachedScripts, 60)
                if ok_sd and fd then staticFindings = fd end
            end
            local liveDecoded = QIE.decodedArgs or {}
            if #liveDecoded > 0 or #staticFindings > 0 then
                push(string.format("   🔓 obfuscated-arg decoder (live: %d, static: %d):",
                    #liveDecoded, #staticFindings))
                local shown = 0
                for _, d in ipairs(liveDecoded) do
                    if shown >= 6 then break end
                    shown = shown + 1
                    push(string.format("      LIVE  [%s] %s  ← remote %s",
                        d.method, tostring(d.result):sub(1, 70), d.remote or "?"))
                end
                shown = 0
                for _, d in ipairs(staticFindings) do
                    if shown >= 8 then break end
                    shown = shown + 1
                    push(string.format("      STATIC [%s] %s  ← %s",
                        d.method, tostring(d.result):sub(1, 70),
                        tostring(d.where or ""):sub(1, 60)))
                end
            end

            -- ╔════ v20.17.6: SERVER INTROSPECTION ════╗
            -- Server scripts aren't readable, but leaks are. Showing: Lua-GC
            -- constants (badge-linked), loaded ModuleScript return tables,
            -- public badges-API audit (disabled / zero-awarded), live
            -- replication-watchdog mutations, log-scraped assertion failures,
            -- and getter-remote probe results.
            local srv = cold.server or {}
            local anyServer = false
            if srv.gcByBadgeId and #srv.gcByBadgeId > 0 then
                anyServer = true
                push(string.format("   🧠 GC functions that reference this badge ID directly: %d",
                    #srv.gcByBadgeId))
                for i, entry in ipairs(srv.gcByBadgeId) do
                    if i > 4 then break end
                    local vals = {}
                    for j, c in ipairs(entry.constants or {}) do
                        if j > 8 then table.insert(vals, "..."); break end
                        table.insert(vals, c.v)
                    end
                    push("      consts: " .. table.concat(vals, " | "):sub(1, 220))
                    if entry.upvalues and #entry.upvalues > 0 then
                        local u = {}
                        for j, uv in ipairs(entry.upvalues) do
                            if j > 6 then table.insert(u, "..."); break end
                            table.insert(u, uv.v)
                        end
                        push("      upvals: " .. table.concat(u, " | "):sub(1, 220))
                    end
                end
            end
            if srv.gcConstants then
                local gc = srv.gcConstants
                if #(gc.codes or {}) > 0 then
                    anyServer = true
                    push(string.format("   🔐 code-shaped constants in Lua state: %d", #gc.codes))
                    for i, c in ipairs(gc.codes) do
                        if i > 10 then push("      ..."); break end
                        push("      " .. c)
                    end
                end
                if #(gc.attrNames or {}) > 0 then
                    anyServer = true
                    push(string.format("   🏷 quest-ish attribute/identifier names in Lua state: %d",
                        #gc.attrNames))
                    local shown = 0
                    for _, n in ipairs(gc.attrNames) do
                        if shown >= 12 then break end
                        shown = shown + 1
                        push("      " .. n)
                    end
                end
            end
            if srv.moduleReturns and #srv.moduleReturns > 0 then
                anyServer = true
                push(string.format("   📦 loaded ModuleScript return tables carrying quest keys: %d",
                    #srv.moduleReturns))
                for i, mr in ipairs(srv.moduleReturns) do
                    if i > 6 then break end
                    push("      " .. mr.module)
                    for j, k in ipairs(mr.keys or {}) do
                        if j > 5 then break end
                        push(string.format("         %s (%s)%s",
                            k.k, k.t, k.v and ("=" .. k.v) or ""))
                    end
                end
            end
            if srv.oracleAudit then
                local oa = srv.oracleAudit
                anyServer = true
                push(string.format("   🌐 badges.roblox.com audit: %d total | %d disabled | %d zero-awarded | %d rare(<10)",
                    oa.total or 0, #(oa.disabled or {}), #(oa.zeroAwarded or {}), #(oa.rareAwarded or {})))
                for _, b in ipairs(oa.disabled or {}) do
                    push(string.format("      [DISABLED] id=%s  name=%q",
                        tostring(b.id), tostring(b.name)))
                end
                local shownZero = 0
                for _, b in ipairs(oa.zeroAwarded or {}) do
                    if shownZero >= 4 then break end
                    shownZero = shownZero + 1
                    push(string.format("      [0-AWARDED] id=%s  name=%q",
                        tostring(b.id), tostring(b.name)))
                end
            end
            if srv.oracleMeta then
                local m = srv.oracleMeta
                anyServer = true
                push(string.format("   🏅 this badge (via API): enabled=%s, awarded=%s, created=%s",
                    tostring(m.enabled), tostring(m.statistics and m.statistics.awardedCount),
                    tostring(m.created):sub(1, 10)))
            end
            if srv.rwRecent and #srv.rwRecent > 0 then
                anyServer = true
                push(string.format("   📡 replication-watchdog recent server mutations (token-filtered): %d",
                    #srv.rwRecent))
                for i, e in ipairs(srv.rwRecent) do
                    if i > 10 then break end
                    if e.kind == "SRV_ATTR" then
                        push(string.format("      [%s] ATTR %s[%s]=%s", e.t, e.where, e.attr, e.value))
                    else
                        push(string.format("      [%s] SPAWN %s (%s)", e.t, e.where, e.class or "?"))
                    end
                end
            end
            if srv.logFindings and #srv.logFindings > 0 then
                anyServer = true
                push(string.format("   📜 LogService findings (leaks from server-side errors/asserts): %d",
                    #srv.logFindings))
                for i, lf in ipairs(srv.logFindings) do
                    if i > 8 then break end
                    push(string.format("      [%s] %s", lf.tag, lf.msg:sub(1, 160)))
                end
            end
            if srv.probeFindings and #srv.probeFindings > 0 then
                anyServer = true
                push(string.format("   🔎 RemoteFunction getter probes (returned server state): %d",
                    #srv.probeFindings))
                for i, pf in ipairs(srv.probeFindings) do
                    if i > 6 then break end
                    if pf.returnPreview then
                        push(string.format("      %s (%s) → %s",
                            pf.remote, pf.argKind, pf.returnPreview))
                    elseif pf.error then
                        push(string.format("      %s (%s) ERR: %s",
                            pf.remote, pf.argKind, pf.error))
                    end
                end
            end
            if not anyServer then
                push("   ⓘ server introspection: no leaks detected yet")
            end

            -- ╔════ v20.17.7: WORLD HINT SCAN (codes on the map) ════╗
            if cold.worldHints and #cold.worldHints > 0 then
                -- group by kind for readability
                local byKind = {}
                for _, h in ipairs(cold.worldHints) do
                    byKind[h.kind] = byKind[h.kind] or {}
                    table.insert(byKind[h.kind], h)
                end
                push(string.format("   🗺 world-hint scan: %d total findings", #cold.worldHints))
                local LABELS = {
                    ["gui-text"]           = "surface/billboard text",
                    ["decal"]              = "decal/texture asset",
                    ["name-code"]          = "part/model name encodes code",
                    ["attribute"]          = "quest-key attribute on prop",
                    ["value-instance"]     = "StringValue/IntValue",
                    ["asset-ref"]          = "sound/animation asset",
                    ["hint-prop"]          = "hint-prop (sign/scroll/plaque/etc)",
                    ["ordered-sequence"]   = "ordered sibling sequence (_1,_2,_3…)",
                    ["letter-scatter"]     = "scattered letters (spatially sorted)",
                }
                for kind, items in pairs(byKind) do
                    push(string.format("      · %s: %d", LABELS[kind] or kind, #items))
                    local shown = 0
                    for _, h in ipairs(items) do
                        if shown >= 5 then break end
                        shown = shown + 1
                        if kind == "gui-text" then
                            push(string.format("         [%s] %q  @ %s",
                                h.shape or "?", h.text or "", h.where or "?"))
                        elseif kind == "decal" then
                            push(string.format("         name=%q asset=%s @ %s",
                                h.name or "", h.assetId or "?", h.where or "?"))
                        elseif kind == "name-code" then
                            push(string.format("         [%s] name=%q @ %s",
                                h.shape or "?", h.name or "", h.where or "?"))
                        elseif kind == "attribute" then
                            push(string.format("         %s=%q @ %s",
                                h.attr or "?", h.value or "", h.where or "?"))
                        elseif kind == "value-instance" then
                            push(string.format("         %s %s=%q @ %s",
                                h.class or "?", h.name or "", h.value or "", h.where or "?"))
                        elseif kind == "asset-ref" then
                            push(string.format("         %s %q assetId=%s",
                                h.class or "?", h.name or "", h.assetId or "?"))
                        elseif kind == "hint-prop" then
                            push(string.format("         [%s] %s @ %s",
                                h.token or "?", h.name or "", h.where or "?"))
                        elseif kind == "ordered-sequence" then
                            push(string.format("         (%d items) → %q @ %s",
                                h.count or 0, h.concat or "", h.parentPath or "?"))
                        elseif kind == "letter-scatter" then
                            push(string.format("         (%d letters) → %q @ %s",
                                h.count or 0, h.concat or "", h.parentPath or "?"))
                        end
                    end
                    if #items > 5 then
                        push(string.format("         ...and %d more", #items - 5))
                    end
                end
                -- RANKED top codes to try (numeric > code-caps > alnum-code > base64)
                local top = WorldHintScanner.topCodes(cold.worldHints, 8)
                if #top > 0 then
                    push("   🎯 ranked code candidates to try on passcode TextBoxes:")
                    for i, r in ipairs(top) do
                        push(string.format("      %d. %q  (rank=%d, from %s)",
                            i, r.code, r.rank, r.source.where or r.source.parentPath or "?"))
                    end
                end
            end

            -- 4. COLD HYPOTHESES — generated purely from static+world+description.
            -- These are available even when ZERO events have been observed.
            local coldHyp = QIE.coldHypotheses(cold)
            if #coldHyp > 0 then
                push(string.format("   💭 cold hypotheses (%d, ranked — no pop required):", #coldHyp))
                for i = 1, math.min(14, #coldHyp) do
                    local h = coldHyp[i]
                    push(string.format("      %s [%s] %s",
                        h.icon, h.confidence, tostring(h.text):sub(1, 220)))
                end
            end

            -- 5. LIVE observation hypotheses (A→B causal pairs seen this session)
            local liveHyp = QIE.Hypotheses.generate({ gateMatches = cold.gateMatches })
            if #liveHyp > 0 then
                push(string.format("   💭 live observations (%d, from this session):", #liveHyp))
                for i = 1, math.min(10, #liveHyp) do
                    local h = liveHyp[i]
                    push(string.format("      %s [%s] %s",
                        h.icon, h.confidence, tostring(h.text):sub(1, 220)))
                end
            end

            -- 6. ghost walkthrough built from cold + live context
            if selected and selected.id then
                local fallback = {}
                if lastScanContext and lastScanContext.candidates then
                    for i, c in ipairs(lastScanContext.candidates) do
                        if i > 8 then break end
                        table.insert(fallback, tostring(c.literal or c.name or c))
                    end
                end
                local combined = {}
                for _, h in ipairs(coldHyp) do table.insert(combined, h) end
                for _, h in ipairs(liveHyp) do table.insert(combined, h) end
                local wtPath = QIE.Walkthrough.build(selected.id, {
                    badgeName = badgeName,
                    badgeDesc = badgeDesc,
                    staticSites = cold.staticSites,
                    candidateRemotes = cold.candidateRemotes,
                    suspiciousParts = cold.suspiciousParts,
                    interestingPrompts = cold.interestingPrompts,
                    textBoxes = cold.textBoxes,
                    gateMatches = cold.gateMatches,
                    hypotheses = combined,
                    decoded = liveDecoded,
                    staticDecoded = staticFindings,
                    fallback = fallback,
                })
                if wtPath then
                    push("   📄 ghost walkthrough → " .. wtPath)
                end
            end

            -- 7. event timeline preview (last 20 events, chronological)
            if #QIE.events > 0 then
                local nowc = os.clock()
                push("   🧾 recent event timeline (last 20):")
                local start = math.max(1, #QIE.events - 19)
                for i = start, #QIE.events do
                    local e = QIE.events[i]
                    push(string.format("      T-%5.1fs  %-14s %s",
                        nowc - e.clock, e.kind, tostring(e.detail or ""):sub(1, 90)))
                end
            end
        end)

        -- v20.1: silent diagnostic flush — path appended to output
        local diagPath = diagFlush()
        if diagPath then
            push("")
            push("📊 diag → " .. diagPath)
        end

        finish(table.concat(out, "\n"))
    end

    analyzeBtn.MouseButton1Click:Connect(function()
        if not selected then return end
        local badge = selected
        task.spawn(function()
            local ok, err = xpcall(function() runAnalysis(badge) end, debug.traceback)
            if not ok then
                local partial = table.concat(crashOut or {}, "\n")
                local crashPath = string.format("BadgeAnalyzer/reports/crash_%d_%d.txt",
                    badge.id or 0, os.time())
                pcall(writefile, crashPath,
                    partial .. "\n\n=== ANALYZE/FORMAT ERROR ===\n" .. tostring(err))
                detailText.Text = "ANALYSIS ERROR — the report builder crashed.\n\n"
                    .. tostring(err):sub(1, 1800)
                    .. string.format("\n\npartial output saved → %s", crashPath)
                analysisRunning = false
                cancelFlag = false
                cancelBtn.Visible = false
                analyzeBtn.Visible = true
                setProgress(0)
            end
        end)
    end)
    cancelBtn.MouseButton1Click:Connect(function() cancelFlag = true end)

    watchBtn.MouseButton1Click:Connect(function()
        if not selected then return end
        watchedIds[selected.id] = true
        installHook()
        detailText.Text = ("watching remotes for %d."):format(selected.id)
    end)

    liveBtn.MouseButton1Click:Connect(function()
        if not selected then return end
        local log = liveLog[selected.id]
        if not log or #log == 0 then
            detailText.Text = ("no live hits for %d yet."):format(selected.id)
            return
        end
        local out = { ("=== live log for %d (%d) ==="):format(selected.id, #log) }
        for _, e in ipairs(log) do
            table.insert(out, ("[%s] %s :%s"):format(e.time, e.remote, e.method))
            for ai, av in ipairs(e.args) do
                table.insert(out, ("   arg %d (%s): %s"):format(ai, typeof(av), tostring(av):sub(1, 200)))
            end
        end
        detailText.Text = table.concat(out, "\n")
    end)

    placesBtn.MouseButton1Click:Connect(function()
        detailText.Text = "fetching sub-places..."
        task.spawn(function()
            local places = fetchUniversePlaces()
            local out = { ("=== universe %d — %d place(s) ==="):format(UniverseId, #places) }
            for i, p in ipairs(places) do
                local marker = (p.id == PlaceId) and "  [YOU ARE HERE]" or ""
                table.insert(out, (" [%d] %s   id=%d%s"):format(i, p.name, p.id, marker))
            end
            table.insert(out, "")
            table.insert(out, "teleport: TeleportService:Teleport(<id>, LocalPlayer)")
            detailText.Text = table.concat(out, "\n")
        end)
    end)

    graphBtn.MouseButton1Click:Connect(function()
        detailText.Text = "building badge graph..."
        task.spawn(function()
            cachedScripts = cachedScripts or collectScripts(function() end, function() return false end)
            local g = scanBadgeGraph(cachedScripts, function() end, function() return false end)
            local sorted = {}
            for id, info in pairs(g) do sorted[#sorted + 1] = { id = id, count = info.count } end
            table.sort(sorted, function(a, b) return a.count > b.count end)
            local out = { ("=== badge graph — %d distinct ids ==="):format(#sorted) }
            for i = 1, math.min(40, #sorted) do
                table.insert(out, (" id %d  seen %d times"):format(sorted[i].id, sorted[i].count))
            end
            detailText.Text = table.concat(out, "\n")
        end)
    end)

    copyBtn.MouseButton1Click:Connect(function()
        -- build complete dump: detail-text + live log (if any) + badge meta
        local out = {}
        if selected then
            table.insert(out, string.format("=== BADGE %d · %s ===", selected.id, selected.name or "?"))
            if selected.description then table.insert(out, "desc: " .. tostring(selected.description)) end
            if selected.awardedCount ~= nil then table.insert(out, "awarded: " .. tostring(selected.awardedCount)) end
            if selected.universeId then table.insert(out, "universe: " .. tostring(selected.universeId)) end
            table.insert(out, "")
        end
        table.insert(out, "--- DETAIL PANEL ---")
        table.insert(out, detailText.Text or "(empty)")

        if selected and liveLog[selected.id] then
            local log = liveLog[selected.id]
            table.insert(out, "")
            table.insert(out, string.format("--- LIVE LOG (%d entries) ---", #log))
            for _, e in ipairs(log) do
                table.insert(out, string.format("[%s] %s :%s", e.time, e.remote, e.method))
                for ai, av in ipairs(e.args) do
                    table.insert(out, string.format("   arg %d (%s): %s", ai, typeof(av), tostring(av):sub(1, 400)))
                end
            end
        end

        local full = table.concat(out, "\n")
        local copied = false
        local clipboardCap = 150000
        if #full <= clipboardCap then
            if setclipboard then
                local ok = pcall(function() setclipboard(full) end)
                if ok then copied = true end
            end
            if not copied and toclipboard then
                local ok = pcall(function() toclipboard(full) end)
                if ok then copied = true end
            end
            if not copied and (syn and syn.write_clipboard) then
                local ok = pcall(function() syn.write_clipboard(full) end)
                if ok then copied = true end
            end
        end

        -- always write a copy to disk as fallback.
        -- timestamped so the next scan of the same badge cannot wipe forensics;
        -- *_latest.txt stays stable for quick reopening.
        local path
        if selected then
            path = string.format("BadgeAnalyzer/reports/fulllog_%d_%d.txt",
                selected.id, os.time())
        else
            path = string.format("BadgeAnalyzer/reports/fulllog_%d.txt", os.time())
        end
        pcall(writefile, path, full)
        if selected then
            pcall(writefile, string.format("BadgeAnalyzer/reports/fulllog_%d_latest.txt",
                selected.id), full)
        end
        pcall(writefile, "BadgeAnalyzer/reports/fulllog_latest.txt", full)

        -- rendering 500k chars in a TextLabel can lock the client; show head+tail
        -- so the header and the QIE SOLUTION (at the end) both survive.
        local DISPLAY_CAP = 50000
        local display = full
        if #display > DISPLAY_CAP then
            local head = 28000
            local tail = 18000
            display = full:sub(1, head)
                .. "\n\n… [middle truncated — " .. #full .. " chars total; full report: " .. path .. "] …\n\n"
                .. full:sub(#full - tail + 1)
        end
        detailText.Text = display
            .. string.format("\n\n[📋 %s · %d chars · fallback file: %s]",
                copied and "COPIED TO CLIPBOARD"
                    or (#full > clipboardCap and "clipboard skipped (too large)" or "clipboard unavailable"),
                #full, path)
        analysisRunning = false
        cancelFlag = false
        cancelBtn.Visible = false
        analyzeBtn.Visible = true
    end)


    -- ========================================================================
    -- SUBTLE ESP · Highlight-based outline for quest-matched items
    -- ========================================================================
    local espActive = false
    espBtn.MouseButton1Click:Connect(function()
        if not lastScanContext then
            detailText.Text = "no scan context yet. run 'deep analyze' first."
            return
        end
        espActive = not espActive
        if espActive then
            task.spawn(function()
                local n = applySubtleESP(nil, lastScanContext.hints, lastScanContext.weirdHints, 25)
                espBtn.Text = "🎯 HIDE ESP"
                detailText.Text = string.format("🎯 Subtle-ESP applied to %d objects.", n)
            end)
        else
            local n = clearSubtleESP()
            espBtn.Text = "🎯 SUBTLE ESP"
            detailText.Text = string.format("🎯 ESP cleared (%d highlights removed).", n)
        end
    end)

    -- ========================================================================
    -- REMOTE SCHEMA (READ-ONLY) · inspect discovered remotes without firing
    -- ========================================================================
    fuzzBtn.MouseButton1Click:Connect(function()
        local hits = lastScanContext and lastScanContext.remoteHits or {}
        if not hits or #hits == 0 then
            detailText.Text = "no remote hits in scan context. run 'deep analyze' first, or run net correlator to capture remotes."
            return
        end
        task.spawn(function()
            local out = {}
            local function push(s) table.insert(out, s) end

            push("╔═══════════════════════════════════════════════╗")
            push("║  📋 REMOTE SCHEMA (READ-ONLY INTEL)            ║")
            push("╚═══════════════════════════════════════════════╝")
            push("discovered remotes from the last deep-analyze scan.")
            push("never fires anything — copy paths and args manually.")
            push("")

            -- badge token context for nseq hints
            local badgeName = (selected and selected.name or "")
            local badgeIdStr = tostring(selected and selected.id or "")

            local shown = 0
            for ri, r in ipairs(hits) do
                if ri > 15 then
                    push(string.format("...and %d more remotes (showing first 15)", #hits - 15))
                    break
                end

                local path = r.path or r.name or "?"
                local cls = r.class or "?"
                local token = r.token or "?"
                local tokenCount = r.tokenCount or 0
                local knownPattern = r.knownPattern or ""
                local hasColon = r.hasColonInName and "  [colon-in-name — use FindFirstChild]" or ""

                push(string.format("[%d] %s", ri, path:sub(1, 80)))
                push(string.format("     class: %s · token: %s · tokenCount: %d%s",
                    cls, token, tokenCount, hasColon))
                if knownPattern and knownPattern ~= "" then
                    push(string.format("     ⚠ known-quest-pattern: %s", knownPattern))
                end

                -- nseq hint: does the remote name contain badge name prefix + number?
                local nseqHint = ""
                if badgeName ~= "" and #badgeName >= 3 then
                    local prefix = badgeName:match("^([%a%s]+)%s*%d+") or ""
                    if #prefix >= 3 and path:lower():find(prefix:lower(), 1, true) then
                        nseqHint = "  [nseq match — badge name prefix in remote path]"
                    end
                end
                if badgeIdStr ~= "" and path:find(badgeIdStr, 1, true) then
                    nseqHint = nseqHint .. "  [badge ID referenced in remote path]"
                end
                if nseqHint ~= "" then push("     " .. nseqHint) end

                -- captured arg patterns from script static analysis (read-only)
                local argCalls = {}
                pcall(function()
                    argCalls = _extractRemoteArgs(r.remoteName or path, cachedScripts or {}, function() return false end)
                end)
                if argCalls and #argCalls > 0 then
                    push("     captured arg patterns (from static script scan):")
                    local deduped = {}
                    local dedupCount = 0
                    for _, c in ipairs(argCalls) do
                        if not deduped[c.args] and dedupCount < 4 then
                            deduped[c.args] = true
                            dedupCount = dedupCount + 1
                            local scriptName = (c.script or ""):sub(1, 50)
                            push(string.format("         %s:%s(%s)  ← %s",
                                c.method or "?", path:sub(1, 40), c.args:sub(1, 60), scriptName))
                        end
                    end
                    if #argCalls > 4 then
                        push(string.format("         ...+%d more callsites", #argCalls - 4))
                    end
                else
                    push("     no static callsites found. args unknown until NetCorr captures a fire.")
                end

                -- copy-to-clipboard snippet
                local snippet = string.format("game:GetService(\"ReplicatedStorage\"):FindFirstChild(%q, true)",
                    path:match("([^%.]+)$") or path)
                push("     copy snippet: " .. snippet)
                push("")
                shown = shown + 1
            end

            push("═════════════════════════════════════════════════")
            push("total remotes: " .. #hits .. " · shown: " .. shown)
            push("")
            push("workflow:")
            push("  1. note a remote path + arg pattern above")
            push("  2. open your executor, paste: remote:FireServer(<args>)")
            push("  3. watch Net Correlator / badge poll for a pop")
            push("  4. if it pops, the handshake goes to corpus automatically")
            push("")
            push("read-only · zero remote calls · zero state changes")

            detailText.Text = table.concat(out, "\n")
        end)
    end)

    -- ========================================================================
    -- STATE-CHANGE WATCHER · live property/attribute hook recorder
    -- ========================================================================
    stateBtn.MouseButton1Click:Connect(function()
        if StateWatcher.active then
            StateWatcher.stop()
            stateBtn.Text = "👁 WATCH STATE"
            stateBtn.BackgroundColor3 = C.hidden
            detailText.Text = string.format(
                "👁 STATE WATCHER STOPPED\n──────────────────\n%d events captured.\nhit '📊 DUMP STATE' to view them.",
                #StateWatcher.events)
        else
            StateWatcher.start({})
            stateBtn.Text = "⏹ STOP WATCHING"
            stateBtn.BackgroundColor3 = C.bad
            detailText.Text = ("👁 STATE WATCHER ACTIVE\n──────────────────\n" ..
                "hooked: LocalPlayer, Character/HRP/Humanoid, Workspace, PlayerGui descendants.\n\n" ..
                "now go trigger the quest in-game. the watcher records every property/attribute\n" ..
                "change with a timestamp relative to start.\n\n" ..
                "look for:\n" ..
                "  · ScreenGui.Enabled flips (reward popups, cutscene UI)\n" ..
                "  · HRP.CFrame jumps (hidden teleports)\n" ..
                "  · Attribute flips on LocalPlayer (quest state, phase number)\n" ..
                "  · Humanoid.WalkSpeed changes (cutscene lock)\n\n" ..
                "hit 📊 DUMP STATE any time to view without stopping.")
        end
    end)

    -- v20.11.8: dump state without stopping/clearing
    stateDumpBtn.MouseButton1Click:Connect(function()
        -- v20.11.14: make sure the Overview panel is visible (dump renders there)
        pcall(function() switchTab(tabOverview) end)
        local evs = StateWatcher.dump() or {}
        if #evs == 0 then
            detailText.Text = "📊 no state events captured yet. hit '👁 WATCH STATE' first."
            return
        end
        local out = {}
        table.insert(out, string.format("👁 STATE EVENTS · %d captured (watcher %s)",
            #evs, StateWatcher.active and "ACTIVE" or "stopped"))
        table.insert(out, "──────────────────────────────────────────────")
        local start = math.max(1, #evs - 49)
        for i = start, #evs do
            local e = evs[i]
            table.insert(out, string.format("   [+%.2fs] %s · %s = %s",
                e.t or 0, (e.path or "?"):sub(1, 50), e.prop or "?",
                tostring(e.value or ""):sub(1, 40)))
        end
        detailText.Text = table.concat(out, "\n")
        pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
    end)

    -- ========================================================================
    -- v20.15 · START RECON BUTTON (A-D)
    -- ========================================================================
    reconBtn.MouseButton1Click:Connect(function()
        pcall(function() switchTab(tabOverview) end)
        local badge = lastScanContext and lastScanContext.badge or nil
        if not badge then
            detailText.Text = "🕵 run Deep Analyze on a badge first, then press START RECON."
            return
        end
        if not StartDetector.active then
            local text = buildStartReconText(badge, cachedScripts or {}, cancelled)
            local cands = LastStartCandidates
            if not cands or #cands == 0 then
                cands = scanStartCandidates(cancelled)
                bindStartCandidates(cands, cachedScripts or {}, cancelled)
            end
            StartDetector.arm(cands)
            reconBtn.Text = "🕵 STOP RECON"
            reconBtn.BackgroundColor3 = C.bad
            detailText.Text = text .. "\n🕵 ARMED: interact with a candidate. the first state change is the hidden trigger."
            pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
        else
            StartDetector.disarm()
            reconBtn.Text = "🕵 START RECON"
            reconBtn.BackgroundColor3 = C.good
            local trig = StartDetector.dump()
            local out = { "🕵 START RECON stopped." }
            if #trig == 0 then
                table.insert(out, "no trigger captured. arm again and interact with the top candidates.")
            else
                for i, t in ipairs(trig) do
                    table.insert(out, string.format("[%d] %s · %s", i, tostring(t.cand.kind), tostring(t.cand.name)))
                    for j, ch in ipairs(t.changes) do
                        if j > 8 then break end
                        table.insert(out, "   + " .. ch)
                    end
                end
            end
            detailText.Text = table.concat(out, "\n")
            pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
        end
    end)

    -- ========================================================================
    -- v20.15.2 · SCRIPT SEARCH — find a literal across collected scripts
    -- ========================================================================
    searchBtn.MouseButton1Click:Connect(function()
        pcall(function() switchTab(tabOverview) end)
        local kw = hiddenInput.Text
        if kw == "" then
            detailText.Text = "type a keyword in the input box (e.g. codeDoor, CorrectSound, Input Code), then press SCRIPT SEARCH."
            return
        end
        detailText.Text = "🔎 searching scripts for: " .. kw .. " ..."
        task.spawn(function()
            local list = cachedScripts
            if not list or #list == 0 then
                list = collectScripts(function() end, function() return false end)
                cachedScripts = list
            end
            -- @module:<path> — require a ModuleScript and dump its table.
            -- bypasses unreadable/bytecode scripts (works for ClientDB tables).
            if kw:sub(1, 8) == "@module:" then
                local path = kw:sub(9)
                local cur = game
                for part in path:gmatch("[^%.]+") do
                    if cur == game then
                        local okS, svc = pcall(function() return game:GetService(part) end)
                        if okS and svc then cur = svc else cur = game:FindFirstChild(part) end
                    else
                        cur = cur:FindFirstChild(part)
                    end
                    if not cur then break end
                end
                local out2 = { "📦 MODULE DUMP · " .. path, "──────────────────────────────" }
                if not cur then
                    table.insert(out2, "path not found.")
                elseif not cur:IsA("ModuleScript") then
                    table.insert(out2, "not a ModuleScript: " .. cur.ClassName)
                else
                    local t = safeRequire(cur, 3)
                    if type(t) ~= "table" then
                        table.insert(out2, "require failed or timed out")
                    else
                        local n = 0
                        for k, v in pairs(t) do
                            n = n + 1
                            if n > 80 then table.insert(out2, "..."); break end
                            if type(v) == "table" then
                                local cnt = 0
                                for _ in pairs(v) do cnt = cnt + 1 end
                                table.insert(out2, string.format("%s  [table · %d keys]", tostring(k), cnt))
                                local shown = 0
                                for k2, v2 in pairs(v) do
                                    if shown >= 14 then break end
                                    if type(v2) ~= "table" then
                                        table.insert(out2, string.format("    %s = %s",
                                            tostring(k2), tostring(v2):sub(1, 130)))
                                        shown = shown + 1
                                    end
                                end
                            else
                                table.insert(out2, string.format("%s = %s",
                                    tostring(k), tostring(v):sub(1, 170)))
                            end
                        end
                    end
                end
                detailText.Text = table.concat(out2, "\n")
                pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
                return
            end
            local out = { "🔎 SCRIPT SEARCH · " .. kw, "──────────────────────────────" }
            if kw == "@code" then
                out = { "🔎 8-DIGIT CODE SCAN", "──────────────────────────────" }
                local found = 0
                for _, s in ipairs(list) do
                    local src = safeSource(s)
                    if src and #src > 0 then
                        local init2 = 1
                        while found < 40 do
                            local a, b, num = src:find("(%d%d%d%d%d%d%d%d)", init2)
                            if not a then break end
                            local before = a > 1 and src:sub(a - 1, a - 1) or ""
                            local after = src:sub(b + 1, b + 1)
                            if not before:match("%d") and not after:match("%d") then
                                found = found + 1
                                table.insert(out, string.format("%s  ← %s", num, s:GetFullName():sub(1, 60)))
                            end
                            init2 = b + 1
                        end
                    end
                    if found >= 40 then break end
                end
                if found == 0 then table.insert(out, "no 8-digit literals in collected scripts.") end
                detailText.Text = table.concat(out, "\n")
                pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
                return
            end
            local hits = 0
            for _, s in ipairs(list) do
                local src = safeSource(s)
                if src and #src > 0 then
                    local pos = src:find(kw, 1, true)
                    if pos then
                        hits = hits + 1
                        table.insert(out, string.format("[%d] %s", hits, s:GetFullName():sub(1, 70)))
                        local snip = src:sub(math.max(1, pos - 220), math.min(#src, pos + 420))
                        table.insert(out, "    " .. snip:gsub("\n", " "):sub(1, 640))
                        if hits >= 12 then break end
                    end
                end
            end
            if hits == 0 then table.insert(out, "no script contains that literal.") end
            detailText.Text = table.concat(out, "\n")
            pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
        end)
    end)

    -- ========================================================================
    -- v8: ZERO-KNOWLEDGE NETWORK CORRELATOR · fully separate from Deep Analyze
    -- ========================================================================
    netBtn.MouseButton1Click:Connect(function()
        if NetCorr.active then
            NetCorr.stop()
            netBtn.Text = "🌐 NET CORRELATOR"
            netBtn.BackgroundColor3 = C.hidden
            local log = NetCorr.dump()
            local popCount = 0
            for _ in pairs(NetCorr.badgeHandshakes) do popCount = popCount + 1 end
            if #log == 0 then
                detailText.Text = string.format(
                    "🌐 NET CORRELATOR STOPPED\n──────────────────\n" ..
                    "captured 0 entries.\n%d badge-pop handshakes recorded.", popCount)
            else
                local out = {}
                table.insert(out, string.format("🌐 NET LOG · %d entries · %d handshakes", #log, popCount))
                table.insert(out, "──────────────────────────────────────────────")
                -- show last 15 entries
                local start = math.max(1, #log - 14)
                for i = start, #log do
                    local e = log[i]
                    table.insert(out, string.format("   [%s] %s :%s",
                        e.t or "?", (e.remote or "?"):sub(1, 50), e.method or "?"))
                    -- v20.11.15: args is a preformatted string; handle table too
                    local argsVal = e.args
                    if type(argsVal) == "table" then
                        local parts = {}
                        for ai, av in ipairs(argsVal) do
                            if ai > 6 then break end
                            parts[#parts + 1] = tostring(av):sub(1, 30)
                        end
                        argsVal = table.concat(parts, " ")
                    end
                    if argsVal and #tostring(argsVal) > 0 then
                        table.insert(out, "       args: " .. tostring(argsVal):sub(1, 120))
                    end
                end
                detailText.Text = table.concat(out, "\n")
            end
        else
            -- v16: auto-watch the currently selected + visible badges
            NetCorr.clearWatched()
            NetCorr.badgeHandshakes = {}
            NetCorr.remoteSchemas = {}
            local watchedCount = 0
            if selected and selected.id then
                NetCorr.watchBadge(selected.id)
                watchedCount = 1
            end
            -- v20.11.18: do NOT auto-watch 20 badges by default. That meant
            -- 20 UserHasBadgeAsync calls every poll (network lag / rate limits).
            -- Opt in with _G.BA_WATCH_ALL = true if you really want it.
            if _G.BA_WATCH_ALL then
                for _, b in ipairs(allBadges or {}) do
                    if watchedCount >= 20 then break end
                    if b.id and not NetCorr.watchedBadges[b.id] then
                        NetCorr.watchBadge(b.id)
                        watchedCount = watchedCount + 1
                    end
                end
            end

            detailText.Text = "🌐 starting net correlator + passive watcher + server watchdog..."
            task.spawn(function()
                local pwWired = 0
                pcall(function() pwWired = PassiveWatcher.start() or 0 end)
                local rwWired = 0
                pcall(function()
                    if QIE and QIE.ReplicationWatchdog then
                        rwWired = QIE.ReplicationWatchdog.start() or 0
                    end
                end)
                pcall(function()
                    if QIE and QIE.LogScraper then QIE.LogScraper.start() end
                end)
                local hooked, hookOk = NetCorr.start()
                netBtn.Text = "⏹ STOP NET CORR"
                netBtn.BackgroundColor3 = C.bad
                local lines = {}
                table.insert(lines, "🌐 NET CORRELATOR v16 ACTIVE")
                table.insert(lines, "──────────────────────────────────────────────")
                table.insert(lines, string.format("hooked %d physics anomalies (Touched)", hooked or 0))
                table.insert(lines, string.format("state anchors wired: Backpack, Attributes, PlayerGui"))
                table.insert(lines, string.format("badge-pop poller: %d badges being watched (2s poll)", watchedCount))
                table.insert(lines, string.format("__namecall hook: %s", hookOk and "INSTALLED" or "FAILED (hookmetamethod missing)"))
                table.insert(lines, "")
                table.insert(lines, "runs independently from Deep Analyze. NO badge-id filter on remotes.")
                table.insert(lines, "")
                table.insert(lines, "🎯 ANCHOR SOURCES — any of these retroactively flags recent remotes:")
                table.insert(lines, "  · physics anomaly Touched (1.5s window)")
                table.insert(lines, "  · Backpack.ChildAdded — tool acquired")
                table.insert(lines, "  · LocalPlayer.AttributeChanged — quest state flip")
                table.insert(lines, "  · Character.AttributeChanged")
                table.insert(lines, "  · PlayerGui.ScreenGui.Enabled → true — UI popped")
                table.insert(lines, "  · badge award (10s window — the gold-standard anchor)")
                table.insert(lines, "")
                table.insert(lines, "📐 per-remote ARGUMENT SCHEMA tracked — outliers flagged automatically.")
                table.insert(lines, "📍 every fire tagged with LocalPlayer HRP position.")
                table.insert(lines, "")
                table.insert(lines, "workflow:")
                table.insert(lines, "  1. hit 🌐 — scans + hooks everything right now")
                table.insert(lines, "  2. go play. interact. try stuff. push buttons.")
                table.insert(lines, "  3. when a watched badge awards, Oracle captures the handshake")
                table.insert(lines, "  4. hit 🌐 again to stop")
                table.insert(lines, "  5. hit 📡 DUMP NET LOG — the badge-pop handshake is at the top")
                table.insert(lines, "")
                table.insert(lines, "rolling buffer: 1000 entries.")
                detailText.Text = table.concat(lines, "\n")
            end)
        end
    end)

    -- v20.11.8: dump net log without stopping/clearing
    netDumpBtn.MouseButton1Click:Connect(function()
        -- v20.11.14: make sure the Overview panel is visible (dump renders there)
        pcall(function() switchTab(tabOverview) end)
        local log = NetCorr.dump() or {}
        if #log == 0 then
            detailText.Text = string.format(
                "📡 net log empty. hit '🌐 NET CORRELATOR' and play for a while first.\n" ..
                "   hook installed: %s · getnamecallmethod: %s · hookmetamethod: %s",
                NetCorr.hookInstalled and "yes" or "NO",
                getnamecallmethod and "yes" or "NO",
                hookmetamethod and "yes" or "NO")
            return
        end
        -- kind counts + hook status
        local counts = { REMOTE = 0, STATE_ANCHOR = 0, ANOMALY_TOUCH = 0, BADGE_POP = 0 }
        for _, e in ipairs(log) do
            if e.kind and counts[e.kind] then counts[e.kind] = counts[e.kind] + 1 end
        end
        local out = {}
        table.insert(out, string.format("🌐 NET LOG · %d entries (correlator %s)",
            #log, NetCorr.active and "ACTIVE" or "stopped"))
        table.insert(out, string.format(
            "   hook: %s · getnamecallmethod: %s · REMOTE=%d STATE=%d TOUCH=%d POP=%d · framework-hidden=%d",
            NetCorr.hookInstalled and "INSTALLED" or "FAILED",
            getnamecallmethod and "ok" or "MISSING",
            counts.REMOTE, counts.STATE_ANCHOR, counts.ANOMALY_TOUCH, counts.BADGE_POP,
            NetCorr._suppressedFramework or 0))
        -- v20.11.10 diagnostics: is the hook intercepting, and what methods?
        do
            local mc = NetCorr._methodCounts or {}
            local top = {}
            for m, c in pairs(mc) do table.insert(top, { m = m, c = c }) end
            table.sort(top, function(a, b) return a.c > b.c end)
            local parts = {}
            for i = 1, math.min(6, #top) do
                parts[#parts + 1] = string.format("%s×%d", top[i].m, top[i].c)
            end
            table.insert(out, string.format("   namecalls=%d · methods: %s",
                NetCorr._namecallSeen or 0, table.concat(parts, ", ")))
        end
        if counts.REMOTE == 0 then
            if not NetCorr.hookInstalled or not getnamecallmethod then
                table.insert(out, "   ⚠ REMOTE capture is OFF: your executor lacks hookmetamethod/getnamecallmethod.")
            elseif (NetCorr._suppressedFramework or 0) > 0 then
                table.insert(out, "   ⚠ remotes were fired but filtered as framework. set _G.BA_SHOW_FRAMEWORK = true then restart.")
            else
                table.insert(out, "   ⚠ no remotes fired yet — interact in-game (swing sword / press UI).")
            end
        end
        table.insert(out, "──────────────────────────────────────────────")
        local start = math.max(1, #log - 39)
        for i = start, #log do
            local e = log[i]
            if e.kind == "STATE_ANCHOR" then
                table.insert(out, string.format("   [%s] ⚓ %s = %s",
                    e.t or "?", tostring(e.reason or "?"):sub(1, 28), tostring(e.detail or ""):sub(1, 40)))
            elseif e.kind == "ANOMALY_TOUCH" then
                table.insert(out, string.format("   [%s] ◉ TOUCH %s", e.t or "?", tostring(e.path or "?"):sub(1, 50)))
            elseif e.kind == "BADGE_POP" then
                table.insert(out, string.format("   [%s] 🏆 BADGE %s", e.t or "?", tostring(e.badgeId or "?")))
            else
                table.insert(out, string.format("   [%s] %s :%s",
                    e.t or "?", (e.remote or e.kind or "?"):sub(1, 45), e.method or ""))
                -- v20.11.15: NetCorr.log stores args as a preformatted STRING
                -- (via _argsToString). Handle both string and table safely.
                local argsVal = e.args
                if type(argsVal) == "table" then
                    local parts = {}
                    for ai, av in ipairs(argsVal) do
                        if ai > 6 then break end
                        parts[#parts + 1] = tostring(av):sub(1, 25)
                    end
                    argsVal = table.concat(parts, " ")
                end
                if argsVal and #tostring(argsVal) > 0 then
                    table.insert(out, "       args: " .. tostring(argsVal):sub(1, 120))
                end
            end
        end
        detailText.Text = table.concat(out, "\n")
        pcall(function() detail.CanvasPosition = Vector2.new(0, 0) end)
    end)

    coordBtn.MouseButton1Click:Connect(function()
        -- World // Zero · Heart of Fire (2124728600) coords from last scan
        local wzCoords = {
            -- location anchors (from treasure map / location anchors section)
            Vector3.new(349, 90, 2967),   -- Workspace.Map.Lights.Cabin fire light
            Vector3.new(1121, 73, 3384),  -- Workspace.SecretDungeon.FireParticle.FireParticlePart
            Vector3.new(1093, 70, 2935),  -- Workspace.SecretDungeon.FireParticle.FireParticlePart
            Vector3.new(1432, 58, 4472),  -- Workspace.SecretDungeon.FireParticle.Model.FireParticlePart
            -- invisible triggers / physics anomalies (from treasure map walkthrough)
            Vector3.new(1513, 82, 2195),
            Vector3.new(327, 77, 3227),
            Vector3.new(-59, 62, 1444),
            Vector3.new(1513, 82, 2468),
            Vector3.new(415, 62, 1980),
            Vector3.new(150, 62, 1980),
            Vector3.new(1352, 0, 4012),
            Vector3.new(1430, 0, 4380),
            Vector3.new(1499, 0, 4296),
            Vector3.new(1400, 0, 4042),
            -- zone cluster center
            Vector3.new(1006, 75, 3197),  -- SECRET_ROOM center
        }
        coordEspRun(wzCoords, Color3.fromRGB(255, 0, 255), "WZ")
    end)

    local touchEspActive = false
    local lastTouchFound = {}
    touchBtn.MouseButton1Click:Connect(function()
        if not touchEspActive then
            -- SCAN phase: find anchors, show list only (no ESP yet)
            detailText.Text = "🔍 Scanning for touch anchors..."
            task.spawn(function()
                local ok, found = pcall(function() return scanTouchAnchors(60) end)
                if not ok or type(found) ~= "table" then
                    touchEspActive = false
                    touchBtn.Text = "🔍 TOUCH ANCHORS"
                    detailText.Text = string.format(
                        "🔍 TOUCH ANCHORS · scan errored\n%s\n\ntry again — if it keeps failing, run Net Correlator first.",
                        tostring(found):sub(1, 200))
                    return
                end
                lastTouchFound = found
                local out = {}
                table.insert(out, string.format("🔍 TOUCH ANCHORS · %d found (score = listener/name strength)", #found))
                table.insert(out, "① TouchInterest = server is listening  ② ProximityPrompt/ClickDetector  ③ CanTouch+quest-name")
                table.insert(out, "──────────────────────────────────────────────")
                for i, a in ipairs(found) do
                    if i > 25 then
                        table.insert(out, string.format("...and %d more", #found - 25))
                        break
                    end
                    local p = a.pos
                    local pStr = p and string.format("(%.0f, %.0f, %.0f)", p.X, p.Y, p.Z) or "?"
                    local tag = string.format("[%s·s%d]", a.kind or "?", a.score or 0)
                    table.insert(out, string.format(
                        "   [%d] %s  %s  α=%.2f  @%s",
                        i, a.path:sub(1, 60), tag, a.transparency or 0, pStr))
                end
                table.insert(out, "")
                if #found == 0 then
                    table.insert(out, "no anchors found. this place may be fully server-side or already loaded elsewhere.")
                    detailText.Text = table.concat(out, "\n")
                    touchEspActive = false
                    touchBtn.Text = "🔍 TOUCH ANCHORS"
                else
                    table.insert(out, "hit 🔍 TOUCH ANCHORS again to place ESP markers on the top 15.")
                    detailText.Text = table.concat(out, "\n")
                    touchEspActive = true
                    touchBtn.Text = "📍 PLACE ESP"
                end
            end)
        else
            -- ESP phase: place markers on top 15 only (anti-lag)
            touchEspActive = false
            touchBtn.Text = "🔍 TOUCH ANCHORS"
            touchAnchorEspClear()
            local top = {}
            for i = 1, math.min(15, #lastTouchFound) do
                top[i] = lastTouchFound[i]
            end
            local ok, err = pcall(function()
                touchAnchorEspRun(top, Color3.fromRGB(255, 170, 0))
            end)
            if ok then
                detailText.Text = string.format("📍 ESP placed on top %d anchors (of %d found).\nhit 🔍 TOUCH ANCHORS to re-scan and clear.", #top, #lastTouchFound)
            else
                detailText.Text = "📍 ESP placement errored: " .. tostring(err):sub(1, 200)
            end
        end
    end)

    -- netCorrDumpBtn removed - merged into netBtn toggle above


    detailText.Text = "fetching badges..."
    task.spawn(function()
        allBadges = fetchBadges()
        table.sort(allBadges, function(a, b) return a.awardedCount < b.awardedCount end)
        refresh()
        local pubCount = #allBadges
        detailText.Text = string.format("loaded %d public badges · auto-scanning for hidden...", pubCount)

        -- v20.9.1 FIX #37: auto-discover hidden badges on load
        -- same logic as the DEEP AUTO-DISCOVER button, but silent + background.
        -- opt-out: _G.DISABLE_AUTO_DISCOVER = true
        if not _G.DISABLE_AUTO_DISCOVER then
            local ok, err = pcall(function()
                local known = {}
                for _, b in ipairs(allBadges) do known[b.id] = true end
                local hiddenAdded, foreign = 0, 0
                local function tryAdd(b, mark)
                    if not b or not b.id or known[b.id] then return false end
                    known[b.id] = true
                    b.hiddenDiscovered = mark ~= false
                    if b.awardingUniverseId and b.awardingUniverseId ~= UniverseId then
                        foreign = foreign + 1
                    end
                    if addBadgeToList(b) then
                        hiddenAdded = hiddenAdded + 1
                        return true
                    end
                    return false
                end

                -- 0) the local account's own inventory: a hidden badge you have
                -- already earned is returned here even when the universe list omits it
                local okInv = pcall(function()
                    local mine = fetchUserBadgesForUniverse(LocalPlayer.UserId, UniverseId, 3)
                    for _, b in ipairs(mine) do
                        if not known[b.id] then
                            tryAdd(fetchBadgeInfo(b.id) or b)
                        end
                    end
                end)
                if not okInv then
                    -- inventory scrape is best-effort; never block discovery
                end

                -- 1) literal ids in scripts / instances / module returns
                cachedScripts = cachedScripts or collectScripts(function() end, function() return false end)
                local scriptIds = discoverFromScripts(cachedScripts, function() end, function() return false end)
                local instIds   = discoverFromInstances(function() end, function() return false end)
                local modules = {}
                for _, s in ipairs(cachedScripts) do
                    if s:IsA("ModuleScript") then modules[#modules + 1] = s end
                end
                local modIds = discoverFromModules(modules, function() return false end)
                local all = {}
                for id in pairs(scriptIds) do all[id] = true end
                for id in pairs(instIds)   do all[id] = true end
                for id in pairs(modIds)    do all[id] = true end
                local idList = {}
                for id in pairs(all) do
                    if not known[id] then idList[#idList + 1] = id end
                end

                if #idList > 0 then
                    detailText.Text = string.format("loaded %d · verifying %d script ids...", pubCount, #idList)
                    local verified = fetchBadgesBatch(idList, { max = 100 })
                    for _, b in ipairs(verified) do tryAdd(b) end
                    table.sort(allBadges, function(a, b) return a.awardedCount < b.awardedCount end)
                    refresh()
                end

                -- 2) neighbor sweep: badge ids are sequential, so a hidden badge
                -- from this universe usually sits within a few ids of a known one
                local nbrIds = collectNeighborIds(allBadges, 3, 90, known)
                if #nbrIds > 0 then
                    detailText.Text = string.format(
                        "loaded %d + %d hidden · probing %d neighboring ids...",
                        pubCount, hiddenAdded, #nbrIds)
                    local nbrVerified = fetchBadgesBatch(nbrIds, { max = 90 })
                    for _, b in ipairs(nbrVerified) do
                        if b.awardingUniverseId == UniverseId then tryAdd(b) end
                    end
                end

                table.sort(allBadges, function(a, b) return a.awardedCount < b.awardedCount end)
                refresh()
                detailText.Text = string.format(
                    "loaded %d public + %d hidden (%d foreign) · %d total\n" ..
                    "  🏴 hidden = inventory + script/instance/module + neighbor-id sweep\n" ..
                    "  🌐 foreign = awards from a different universe (crossover)\n" ..
                    "opt-out: _G.DISABLE_AUTO_DISCOVER = true",
                    pubCount, hiddenAdded, foreign, #allBadges)
            end)
            if not ok then
                detailText.Text = string.format(
                    "loaded %d public badges · auto-discover errored: %s\nmanual: hit DEEP AUTO-DISCOVER button",
                    pubCount, tostring(err):sub(1, 100))
            end
        else
            detailText.Text = string.format(
                "loaded %d public badges · auto-discover DISABLED\nmanual: hit DEEP AUTO-DISCOVER",
                pubCount)
        end
    end)
end

buildGui()
