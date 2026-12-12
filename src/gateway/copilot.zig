//! GitHub Copilot speaks several protocols on one account endpoint. Fusion
//! Auto returns a model and a session token that authorize one another.
const std = @import("std");
const client = @import("client.zig");
const transport = @import("configured_transport.zig");
const chat = @import("chat_completions.zig");
const definitions = @import("../core/config/configured_provider.zig");
const Route = @import("../core/config/model_capabilities.zig").CopilotRoute;
const catalog = @import("../core/gateway/model_catalog.zig");
const gateway = @import("../core/gateway/gateway_provider.zig");
const credentials = @import("../core/auth/credentials.zig");
const secret = @import("../core/auth/secret.zig");
const classifier = @import("../core/permissions/auto_classifier.zig");
const streams = @import("../core/agent/stream_provider.zig");
const types = @import("../core/shared/types.zig");
const io = @import("../core/shared/io.zig");
const Allocator = std.mem.Allocator;
const Protocol = definitions.Protocol;
const Value = std.json.Value;
const Cancel = std.atomic.Value(bool);
const Deadline = std.Io.Clock.Timestamp;
const routing_timeout_ms = 15_000;
const max_models = 512;
const max_session_token_bytes = 16 * 1024;
const common_headers = [_]std.http.Header{
    .{ .name = "X-GitHub-Api-Version", .value = "2026-08-01" },
    .{ .name = "Copilot-Integration-Id", .value = "copilot-sdk" },
};

pub const bundle = @import("../core/gateway/provider_set.zig").Bundle{
    .presentation = @import("../core/auth/provider_catalog.zig").find(.copilot),
    .agent_stream = .{ .stream_fn = stream, .project_replay_fn = projectReplay, .binds_reasoning_fn = @import("vercel_model_policy.zig").bindsReasoningAnyForm },
    .permission_reviewer = .{ .review_fn = review },
    .cli_model_catalog = .{ .fetch_fn = fetchCli },
    .model_catalog = .{ .fetch_fn = fetch, .provider_id = .copilot, .refresh_interval_ms = @import("../core/gateway/provider_versions.zig").refresh_interval_ms },
};

fn root(endpoint: Route.Endpoint) []const u8 {
    return switch (endpoint) {
        .public => "https://api.githubcopilot.com",
        .individual => "https://api.individual.githubcopilot.com",
        .business => "https://api.business.githubcopilot.com",
        .enterprise => "https://api.enterprise.githubcopilot.com",
    };
}

fn testRoot() !?[]const u8 {
    const override = io.getenv("FX_TEST_COPILOT_URL") orelse return null;
    if (!client.isLoopbackHttpUrl(override)) return error.InvalidCopilotTestEndpoint;
    return override;
}

fn field(object: Value, key: []const u8) Value {
    return if (object == .object) object.object.get(key) orelse .null else .null;
}

fn str(value: Value) []const u8 {
    return if (value == .string) value.string else "";
}

fn limit(value: Value) u32 {
    return if (value == .integer) std.math.cast(u32, value.integer) orelse 0 else 0;
}

fn yes(value: Value) bool {
    return value == .bool and value.bool;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn parse(arena: Allocator, body: []const u8) !Value {
    if (@import("../core/shared/json_depth.zig").exceeds(body)) return error.MalformedResponse;
    return std.json.parseFromSliceLeaky(Value, arena, body, .{ .allocate = .alloc_always });
}

fn accountEndpoint(value: Value) Route.Endpoint {
    const url = std.mem.trimEnd(u8, str(field(field(value, "endpoints"), "api")), "/");
    for ([_]Route.Endpoint{ .individual, .business, .enterprise }) |endpoint| {
        if (eql(url, root(endpoint))) return endpoint;
    }
    return .public;
}

fn hasEndpoint(list: Value, path: []const u8) bool {
    if (list == .array) for (list.array.items) |item| {
        if (eql(str(item), path)) return true;
    };
    return false;
}

fn protocolFor(model: Value) ?Protocol {
    const list = field(model, "supported_endpoints");
    if (hasEndpoint(list, "/v1/messages")) return .@"anthropic-messages";
    if (hasEndpoint(list, "/responses")) return .@"openai-responses";
    if (hasEndpoint(list, "/chat/completions")) return .@"openai-chat-completions";
    if (list == .array and list.array.items.len > 0) return null;
    // Older catalogs and some Auto replies omit supported_endpoints.
    const id = str(field(model, "id"));
    if ((@import("../core/shared/text_utils.zig").hasMajorVersionAtLeast(id, "gpt-", 5) and !std.mem.startsWith(u8, id, "gpt-5-mini")) or
        std.mem.startsWith(u8, id, "grok-") or std.mem.startsWith(u8, id, "mai-code-")) return .@"openai-responses";
    return .@"openai-chat-completions";
}

fn modelId(model: Value) ?[]const u8 {
    const id = str(field(model, "id"));
    definitions.validate_model_id(id) catch return null;
    if (eql(id, "auto")) return null;
    return id;
}

fn lowerLimit(current: u32, next: u32) u32 {
    if (next == 0) return current;
    return if (current == 0) next else @min(current, next);
}

fn contextLimit(limits: Value) u32 {
    const window = limit(field(limits, "max_context_window_tokens"));
    return if (window > 0) window else limit(field(limits, "max_prompt_tokens"));
}

fn chatModel(model: Value) bool {
    const caps = field(model, "capabilities");
    const kind = str(field(caps, "type"));
    if (kind.len != 0 and !eql(kind, "chat")) return false;
    if (eql(str(field(field(model, "policy"), "state")), "disabled")) return false;
    const streaming = field(field(caps, "supports"), "streaming");
    return streaming != .bool or streaming.bool;
}

fn selectable(model: Value) bool {
    const enabled = field(model, "model_picker_enabled");
    return enabled == .null or yes(enabled);
}

fn entriesFrom(alloc: Allocator, data: Value, endpoint: Route.Endpoint) !std.ArrayList(catalog.ModelCatalogEntry) {
    const list = field(data, "data");
    if (list != .array or list.array.items.len > max_models) return error.MalformedResponse;
    var entries: std.ArrayList(catalog.ModelCatalogEntry) = .empty;
    errdefer catalog.freeModelCatalog(alloc, &entries);
    try entries.ensureTotalCapacity(alloc, list.array.items.len + 1);
    // Some accounts can route via Auto even with no individually selectable models.
    try appendEntry(alloc, &entries, "auto", .{ .endpoint = endpoint }, .null);
    outer: for (list.array.items) |model| {
        const id = modelId(model) orelse continue;
        const caps = field(model, "capabilities");
        if (!chatModel(model)) continue;
        const protocol = protocolFor(model) orelse continue;
        // Auto can select models that the plan does not let the user pick.
        // Budget against the smallest advertised window across its pool.
        if (yes(field(model, "auto")) or field(field(model, "billing"), "auto_discount") != .null) {
            const limits = field(caps, "limits");
            const auto = &entries.items[0];
            auto.context_window = lowerLimit(auto.context_window, contextLimit(limits));
            auto.max_tokens = lowerLimit(auto.max_tokens, limit(field(limits, "max_output_tokens")));
        }
        if (!selectable(model)) continue;
        for (entries.items) |entry| if (eql(entry.id, id)) continue :outer;
        try appendEntry(alloc, &entries, id, .{ .endpoint = endpoint, .protocol = protocol }, caps);
    }
    return entries;
}

fn appendEntry(alloc: Allocator, entries: *std.ArrayList(catalog.ModelCatalogEntry), id: []const u8, route: Route, caps: Value) !void {
    const supports = field(caps, "supports");
    const limits = field(caps, "limits");
    const vision = route.protocol == null or yes(field(supports, "vision"));
    const tools = field(supports, "tool_calls");
    const owned_id = try alloc.dupe(u8, id);
    errdefer alloc.free(owned_id);
    var entry: catalog.ModelCatalogEntry = .{
        .id = owned_id,
        .model_type = try alloc.dupe(u8, "language"),
        .copilot_route = route,
        .has_tool_use = tools == .null or yes(tools),
        .has_vision = vision,
        .has_file_input = vision,
        .context_window = contextLimit(limits),
        .max_tokens = limit(field(limits, "max_output_tokens")),
    };
    errdefer alloc.free(entry.model_type);
    errdefer entry.reasoning_efforts.deinit(alloc);
    const levels = field(supports, "reasoning_effort");
    if (levels == .array and (route.protocol != .@"anthropic-messages" or yes(field(supports, "adaptive_thinking")))) {
        for (levels.array.items) |level| {
            if (entry.reasoning_efforts.items.len == types.ReasoningEffort.max_options) break;
            const effort = types.ReasoningEffort.parse(str(level)) orelse continue;
            try entry.reasoning_efforts.append(alloc, effort);
        }
    }
    entry.has_reasoning = entry.reasoning_efforts.items.len > 0;
    entries.appendAssumeCapacity(entry);
}

fn deadlineFor(caller: ?Deadline) Deadline {
    const local = Deadline.fromNow(io.getIo(), .{ .clock = .awake, .raw = .fromMilliseconds(routing_timeout_ms) });
    if (caller) |deadline| if (Deadline.compare(deadline, .lt, local)) return deadline;
    return local;
}

fn requestJson(alloc: Allocator, token: []const u8, url: []const u8, headers: []const std.http.Header, payload: ?[]const u8, cancel: *Cancel, deadline: Deadline) !transport.JsonResponse {
    if (!credentials.validCopilotToken(token)) return error.InvalidCopilotToken;
    const auth = try secret.allocPrint(alloc, "Bearer {s}", .{token});
    defer secret.zeroAndFree(alloc, auth);
    var op = transport.JsonOperation{ .alloc = alloc, .url = url, .authorization = auth, .headers = headers, .payload = payload };
    return client.runBoundedHttpOperation(transport.JsonResponse, alloc, cancel, deadline, &op);
}

fn discover(alloc: Allocator, token: []const u8, cancel: *Cancel, deadline: Deadline) !Route.Endpoint {
    if (try testRoot() != null) return .public;
    // A fine-grained token can permit inference without this account lookup.
    var response = try requestJson(alloc, token, "https://api.github.com/copilot_internal/user", &.{.{ .name = "X-GitHub-Api-Version", .value = "2025-04-01" }}, null, cancel, deadline);
    defer response.deinit(alloc);
    if (response.status != .ok) return .public;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    return accountEndpoint(try parse(arena.allocator(), response.body));
}

fn fetch(_: ?*anyopaque, alloc: Allocator, input: catalog.FetchInput) Allocator.Error!catalog.ProviderResult {
    if (input.access != .authenticated or input.access.authenticated.source != .copilot_token or !credentials.validCopilotToken(input.access.authenticated.credential)) return .{ .failure = catalog.failureForHttpStatus(.unauthorized) };
    const token = input.access.authenticated.credential;
    var fallback = Cancel.init(false);
    const cancel = input.cancel_flag orelse &fallback;
    const deadline = deadlineFor(null);
    const endpoint = discover(alloc, token, cancel, deadline) catch |err| return fetchFailure(err);
    const base = (testRoot() catch return .{ .failure = .{ .category = .runtime } }) orelse root(endpoint);
    const url = try std.mem.concat(alloc, u8, &.{ base, "/models" });
    defer alloc.free(url);
    var response = requestJson(alloc, token, url, &common_headers, null, cancel, deadline) catch |err| return fetchFailure(err);
    defer response.deinit(alloc);
    if (response.status != .ok) return .{ .failure = catalog.failureForHttpStatus(response.status) };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const data = parse(arena.allocator(), response.body) catch |err| return malformed(err);
    return .{ .catalog = entriesFrom(alloc, data, endpoint) catch |err| return malformed(err) };
}

fn fetchFailure(err: anyerror) Allocator.Error!catalog.ProviderResult {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    return .{ .failure = @import("catalog_fetch_failure.zig").classify(err) };
}

fn malformed(err: anyerror) Allocator.Error!catalog.ProviderResult {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    return .{ .failure = .{ .category = .malformed_response } };
}

fn fetchCli(_: ?*anyopaque, alloc: Allocator, input: gateway.CliModelCatalogInput) gateway.CliModelCatalogResult {
    return switch (catalog.fetchWithPublicFallback(bundle.model_catalog.?, alloc, .{ .access = input.access, .endpoint = input.endpoint, .cancel_flag = input.cancel_flag })) {
        .failed => |failure| .{ .failure = failure },
        .loaded => |loaded| blk: {
            var entries = loaded.catalog;
            const ids = catalog.projectModelIds(alloc, entries.items) catch {
                catalog.freeModelCatalog(alloc, &entries);
                return .{ .failure = .{ .access = loaded.provenance.access, .anonymous_fallback_used = false, .failure = .{ .category = .resource_exhausted } } };
            };
            break :blk .{ .loaded = .{ .ids = ids, .entries = entries, .provenance = loaded.provenance } };
        },
    };
}

const Selection = struct {
    id: []const u8,
    protocol: Protocol,
    session_token: ?[]const u8 = null,
    max_output: u32 = 0,
};

fn autoSelection(value: Value) !Selection {
    const model = field(value, "selected_model");
    if (!chatModel(model)) return error.InvalidCopilotAutoResponse;
    const session = str(field(value, "session_token"));
    if (session.len == 0 or session.len > max_session_token_bytes) return error.InvalidCopilotAutoResponse;
    for (session) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidCopilotAutoResponse;
    return .{
        .id = modelId(model) orelse return error.InvalidCopilotAutoResponse,
        .protocol = protocolFor(model) orelse return error.UnsupportedCopilotProtocol,
        .session_token = session,
        .max_output = limit(field(field(field(model, "capabilities"), "limits"), "max_output_tokens")),
    };
}

fn hasImages(request: streams.ModelRequest) bool {
    if (request.verified_images) |images| if (images.len > 0) return true;
    for (request.messages) |message| if (message.images.len > 0) return true;
    return false;
}

fn autoBody(alloc: Allocator, request: streams.ModelRequest) ![]u8 {
    const index = @import("function_tools.zig").last_user_index(request.messages);
    const prompt = if (index) |i| request.messages[i].content orelse "" else "";
    return std.json.Stringify.valueAlloc(alloc, .{ .prompt = prompt, .has_image = if (hasImages(request)) @as(?bool, true) else null }, .{ .emit_null_optional_fields = false });
}

fn build(alloc: Allocator, protocol: Protocol, request: streams.RequestData) ![]u8 {
    const Fragment = @import("../core/config/request_fragment.zig");
    var fields: [2]Fragment.Field = undefined;
    var buffer: [128]u8 = undefined;
    const level: ?Fragment.Fragment = if (request.provider_options.reasoning) |effort| blk: {
        // ReasoningEffort accepts only letters, digits, dots, hyphens and underscores.
        const label = effort.label();
        fields[0] = switch (protocol) {
            .@"openai-chat-completions" => .{ .key = "reasoning_effort", .value_json = try std.fmt.bufPrint(&buffer, "\"{s}\"", .{label}) },
            .@"openai-responses" => .{ .key = "reasoning", .value_json = try std.fmt.bufPrint(&buffer, "{{\"effort\":\"{s}\"}}", .{label}) },
            .@"anthropic-messages" => .{ .key = "output_config", .value_json = try std.fmt.bufPrint(&buffer, "{{\"effort\":\"{s}\"}}", .{label}) },
        };
        fields[1] = .{ .key = "thinking", .value_json = "{\"type\":\"adaptive\"}" };
        break :blk .{ .fields = fields[0..if (protocol == .@"anthropic-messages") @as(usize, 2) else 1] };
    } else null;
    return switch (protocol) {
        .@"openai-responses" => @import("configured_responses.zig").build_request(alloc, request, .{ .provider = &.copilot, .tool_choice_mode = .send, .effort_fields = level, .include_reasoning = level != null }),
        .@"openai-chat-completions" => @import("chat_completions_protocol.zig").build_request(alloc, request, .{ .provider = &.copilot, .tool_choice_mode = .send, .effort_fields = level }),
        .@"anthropic-messages" => @import("anthropic_messages_protocol.zig").build_request(alloc, request, .{ .provider = &.copilot, .tool_choice_mode = .send, .effort_fields = level }),
    };
}

fn projectReplay(alloc: Allocator, replay: ?types.ProviderReplay, calls: []const types.ToolCall, text: bool, reasoning: bool) !?types.ProviderReplay {
    const value = replay orelse return null;
    // Auto may change models at any step. Never give another model the
    // previous one's signed thinking or encrypted reasoning.
    if (eql(value.source.model, "auto")) return null;
    if (value.parts_json.len > types.ProviderReplay.max_bytes) return error.ProviderStateTooLarge;
    if (@import("../core/shared/json_depth.zig").exceeds(value.parts_json)) return error.InvalidProviderState;
    var parsed = std.json.parseFromSlice(Value, alloc, value.parts_json, .{ .parse_numbers = false }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidProviderState,
    };
    defer parsed.deinit();
    if (parsed.value == .object) return chat.project_replay(alloc, replay, calls, text, reasoning);
    if (parsed.value != .array or parsed.value.array.items.len == 0) return error.InvalidProviderState;
    const kind = str(field(parsed.value.array.items[0], "type"));
    if (eql(kind, "thinking") or eql(kind, "redacted_thinking")) {
        return @import("anthropic_messages_protocol.zig").project_replay(alloc, replay, calls, text, reasoning);
    }
    return @import("responses_protocol.zig").selectReplayParts(alloc, replay, calls, text, reasoning);
}

fn stream(_: ?*anyopaque, alloc: Allocator, request: streams.ModelRequest) !streams.Result {
    if (request.cancel_flag.load(.seq_cst)) return error.Cancelled;
    if (request.credential.credentialSource() != .copilot_token) return error.CopilotTokenRequired;
    const token = request.credential.secret() orelse return error.CopilotTokenRequired;
    if (!credentials.validCopilotToken(token)) return error.InvalidCopilotToken;
    const auto = eql(request.model, "auto");
    const deadline = deadlineFor(request.deadline);
    const route = request.provider_options.copilot_route orelse Route{ .endpoint = try discover(alloc, token, request.cancel_flag, deadline) };
    const base = (try testRoot()) orelse root(route.endpoint);
    var wiping = secret.Wiping.init(alloc);
    var arena = std.heap.ArenaAllocator.init(wiping.allocator());
    defer arena.deinit();
    const scratch = arena.allocator();
    const selection: Selection = if (auto) blk: {
        const url = try std.mem.concat(scratch, u8, &.{ base, "/auto" });
        const body = try autoBody(scratch, request);
        // /auto is the first request that carries user content.
        try request.admission.admit();
        var response = try requestJson(alloc, token, url, &common_headers, body, request.cancel_flag, deadline);
        defer response.deinit(alloc);
        if (response.status != .ok) return .{ .failed = .{ .kind = .fromHttpStatus(response.status), .http_status = response.status, .detail = @constCast("GitHub Copilot could not select a model for Fusion Auto.") } };
        const reply = try parse(scratch, response.body);
        var pick = try autoSelection(reply);
        // Some deployments return only an id. The model's catalog entry,
        // including one hidden from the picker, can still specify its API.
        if (field(field(reply, "selected_model"), "supported_endpoints") == .null) {
            if (try lookupModel(alloc, scratch, base, token, request, deadline, pick.id, true)) |model| {
                pick.protocol = model.protocol;
                pick.max_output = lowerLimit(pick.max_output, model.max_output);
            }
        }
        break :blk pick;
    } else if (route.protocol) |protocol|
        .{ .id = request.model, .protocol = protocol }
    else
        try lookupModel(alloc, scratch, base, token, request, deadline, request.model, false) orelse return error.UnknownCopilotModel;
    var routed = request;
    routed.model = selection.id;
    if (selection.max_output != 0) routed.max_output_tokens = @min(selection.max_output, request.max_output_tokens orelse selection.max_output);
    const payload = try build(alloc, selection.protocol, routed.data());
    defer alloc.free(payload);
    const messages = selection.protocol == .@"anthropic-messages";
    const definition = definitions.Definition{
        .id = "copilot",
        .protocol = selection.protocol,
        .base_url = if (messages) try std.mem.concat(scratch, u8, &.{ base, "/v1" }) else base,
        .auth = .{ .bearer = "COPILOT_GITHUB_TOKEN" },
    };
    var headers: std.ArrayList(std.http.Header) = .empty;
    if (selection.session_token) |session| try headers.append(scratch, .{ .name = "Copilot-Session-Token", .value = session });
    const sensitive = headers.items.len;
    try headers.appendSlice(scratch, &common_headers);
    try headers.appendSlice(scratch, &.{
        .{ .name = "OpenAI-Intent", .value = "conversation-edits" },
        .{ .name = "X-Interaction-Type", .value = switch (request.purpose) {
            .title => "conversation-background",
            .compaction => "conversation-compaction",
            else => if (request.agent_trace != null and request.agent_trace.?.kind == .subagent) "conversation-subagent" else "conversation-agent",
        } },
        .{ .name = "X-Initiator", .value = if (request.starts_user_turn) "user" else "agent" },
    });
    if (messages) try headers.append(scratch, .{ .name = "anthropic-version", .value = "2023-06-01" });
    if (hasImages(request)) try headers.append(scratch, .{ .name = "Copilot-Vision-Request", .value = "true" });
    // The wiping arena owns the session header and its parsed source.
    return transport.postAndClassify(alloc, &definition, routed, token, &.{ .list = headers.items, .owned = sensitive }, payload, chat.consumer(selection.protocol), if (auto) null else request.admission);
}

// A request made before a catalog is available still needs the protocol
// for this account's model, including ids introduced after fx shipped.
fn lookupModel(
    alloc: Allocator,
    scratch: Allocator,
    base: []const u8,
    token: []const u8,
    request: streams.ModelRequest,
    deadline: Deadline,
    id: []const u8,
    auto: bool,
) !?Selection {
    const url = try std.mem.concat(scratch, u8, &.{ base, "/models" });
    var response = try requestJson(alloc, token, url, &common_headers, null, request.cancel_flag, deadline);
    defer response.deinit(alloc);
    if (response.status != .ok) return error.CopilotCatalogUnavailable;
    const list = field(try parse(scratch, response.body), "data");
    if (list != .array or list.array.items.len > max_models) return error.MalformedResponse;
    for (list.array.items) |model| {
        if (!eql(str(field(model, "id")), id)) continue;
        if (!chatModel(model) or (!auto and !selectable(model))) return error.UnknownCopilotModel;
        return .{
            .id = id,
            .protocol = protocolFor(model) orelse return error.UnsupportedCopilotProtocol,
            .max_output = limit(field(field(field(model, "capabilities"), "limits"), "max_output_tokens")),
        };
    }
    return null;
}

// The classifier builds one review packet and may resend it. Keep the
// packet independent of the wire protocol until Auto picks a model. The
// pending action is already in the review text, so omit the assistant call
// and its private reasoning, just as the other chat reviewers do.
const ReviewPacket = struct { policy: []const u8, context: []const u8 };

fn review(_: ?*anyopaque, alloc: Allocator, input: classifier.ProviderInput, request: classifier.ReviewRequest) !classifier.ParseOutcome {
    if (classifier.refusedSignIn(.copilot, input.credential_source)) |refused| return refused;
    if (!credentials.validCopilotToken(input.credential)) return .{ .invalid = .provider_context_missing };
    var state = input;
    return classifier.Reviewer.withTransportModel(.{
        .context = &state,
        .build_fn = buildReview,
        .send_fn = sendReview,
    }, input.cancel_flag, classifier.Reviewer.default_timeout_ms, if (input.reviewer_model.len > 0) input.reviewer_model else request.review_turn.model).review(alloc, request);
}

fn buildReview(
    _: *anyopaque,
    alloc: Allocator,
    _: []const u8,
    _: []const u8,
    instructions: []const types.ChatMessage,
    messages: []const types.ChatMessage,
    follow_up: []const types.ChatMessage,
    target: []const u8,
    deadline: Deadline,
    cancel: *Cancel,
) ![]u8 {
    if (follow_up.len != 0) return error.ReadTurnsUnsupported;
    const context = try @import("vercel_protocol.zig").pendingToolReviewContext(alloc, messages, target, deadline, cancel);
    if (instructions.len != 1 or context.len != 1 or context[0].role != .user) return error.InvalidReviewPacket;
    return std.json.Stringify.valueAlloc(alloc, ReviewPacket{
        .policy = instructions[0].content orelse return error.InvalidReviewPacket,
        .context = context[0].content orelse return error.InvalidReviewPacket,
    }, .{});
}

fn sendReview(raw: *anyopaque, alloc: Allocator, model: []const u8, payload: []const u8, deadline: Deadline, cancel: *Cancel) !classifier.TransportOutcome {
    const input: *const classifier.ProviderInput = @ptrCast(@alignCast(raw));
    const packet = try std.json.parseFromSlice(ReviewPacket, alloc, payload, .{});
    defer packet.deinit();
    var provider = bundle.agent_stream.?;
    provider.trace_name = "copilot";
    return chat.sendReviewRequest(alloc, provider, input.*, model, .{ .prompt = .{
        .instructions = &.{.{ .role = .system, .content = packet.value.policy }},
        .messages = &.{.{ .role = .user, .content = packet.value.context }},
    } }, deadline, cancel);
}

test "Copilot credentials cannot authorize other providers or fall back to public catalogs" {
    const providers = @import("../core/config/model_provider.zig");
    try std.testing.expect(providers.authorizesCredential(.copilot, .copilot_token));
    for ([_]providers.ProviderId{ .gateway, .google, .grok, .codex, providers.parse("custom").? }) |provider| {
        try std.testing.expect(!providers.authorizesCredential(provider, .copilot_token));
    }
    const access = credentials.catalogAccessForCredential(.copilot_token, "test-token", null);
    try std.testing.expect(access.publicFallbackAfterRejection() == null);
    const reply = try fetch(null, std.testing.allocator, .{ .endpoint = "", .access = credentials.catalogAccessForCredential(.ai_gateway_api_key, "unrelated", null) });
    try std.testing.expectEqual(catalog.FailureCategory.authentication, reply.failure.category);
}

test "Copilot discovery accepts only known GitHub API origins" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(Route.Endpoint.business, accountEndpoint(try parse(arena.allocator(),
        \\{"endpoints":{"api":"https://api.business.githubcopilot.com/"}}
    )));
    try std.testing.expectEqual(Route.Endpoint.public, accountEndpoint(try parse(arena.allocator(),
        \\{"endpoints":{"api":"https://api.individual.githubcopilot.com@other.example"}}
    )));
}

test "Copilot preserves catalog limits and protocol and omits duplicate or non-chat entries" {
    const alloc = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const data = try parse(arena.allocator(),
        \\{"data":[{"id":"auto"},{"id":"opaque","supported_endpoints":["/chat/completions","/responses"],"capabilities":{"limits":{"max_context_window_tokens":160000,"max_output_tokens":4096},"supports":{"vision":true,"reasoning_effort":["low","high"]}}},{"id":"opaque"},{"id":"embed","capabilities":{"type":"embeddings"}},{"id":"hidden","model_picker_enabled":false,"auto":true,"capabilities":{"limits":{"max_prompt_tokens":64000,"max_output_tokens":2048}}}]}
    );
    var entries = try entriesFrom(alloc, data, .enterprise);
    defer catalog.freeModelCatalog(alloc, &entries);
    try std.testing.expectEqual(@as(usize, 2), entries.items.len);
    try std.testing.expectEqualStrings("auto", entries.items[0].id);
    try std.testing.expectEqual(@as(u32, 64000), entries.items[0].context_window);
    try std.testing.expectEqual(@as(u32, 2048), entries.items[0].max_tokens);
    const model = entries.items[1];
    try std.testing.expectEqual(Protocol.@"openai-responses", model.copilot_route.?.protocol.?);
    try std.testing.expectEqual(Route.Endpoint.enterprise, model.copilot_route.?.endpoint);
    try std.testing.expect(model.has_vision and model.has_tool_use);
    try std.testing.expectEqual(@as(u32, 160000), model.context_window);
    try std.testing.expectEqual(@as(u32, 4096), model.max_tokens);
    try std.testing.expectEqualStrings("high", model.reasoning_efforts.items[1].label());
}

test "Copilot Auto requires both a safe session token and a concrete model" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        \\{"selected_model":{"id":"gpt-5"}}
        ,
        \\{"session_token":"abc","selected_model":{"id":"auto"}}
        ,
        \\{"session_token":"abc\r\nx: bad","selected_model":{"id":"gpt-5"}}
        ,
    }) |bad| try std.testing.expectError(error.InvalidCopilotAutoResponse, autoSelection(try parse(arena.allocator(), bad)));
}

fn fuzzCopilot(_: void, smith: *std.testing.Smith) !void {
    const alloc = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    var buf: [4096]u8 = undefined;
    const data = parse(arena.allocator(), buf[0..smith.slice(&buf)]) catch return;
    _ = accountEndpoint(data);
    if (autoSelection(data)) |selection| {
        try std.testing.expect(selection.session_token.?.len > 0);
    } else |_| {}
    var entries = entriesFrom(alloc, data, .public) catch |err| switch (err) {
        error.MalformedResponse => return,
        else => return err,
    };
    defer catalog.freeModelCatalog(alloc, &entries);
    try std.testing.expectEqualStrings("auto", entries.items[0].id);
}
test "Copilot parses or rejects fuzzed account, catalog and Auto replies" {
    try std.testing.fuzz({}, fuzzCopilot, .{ .corpus = &(@import("fuzz_corpus").copilot_replies.*) });
}
