-- Built-in connector: local lossless exporter for dotenv, .env.d, .dev.vars, compose, and systemd.
-- Emits a declarative plan consumed by Rust (`local_export.rs`); never touches disk or plaintext.

local format_name = host.params.format or "dotenv"
local scope = host.params.scope or "default"
local dry_run = host.params.dry_run == true

local function validate_scope_segment(value)
    if type(value) ~= "string" or value == "" or value == "." or value == ".." then
        return false
    end
    for i = 1, string.len(value) do
        local b = string.byte(value, i)
        if b < 32 or b == 47 or b == 92 or b == 127 then
            return false
        end
    end
    return true
end

local target_path = host.params.target_path
local dialect

if format_name == "dotenv" then
    dialect = "dotenv16"
    if not target_path or target_path == "" then
        target_path = ".env"
    end
elseif format_name == "env-d" then
    if not validate_scope_segment(scope) then
        error("env-d format requires a valid single-segment `scope`")
    end
    dialect = "envs0"
    if not target_path or target_path == "" then
        target_path = ".env.d/" .. scope
    end
elseif format_name == "dev-vars" then
    dialect = "dotenv16"
    if not target_path or target_path == "" then
        if scope ~= "" and scope ~= "default" then
            if not validate_scope_segment(scope) then
                error("dev-vars format requires a valid single-segment `scope`")
            end
            target_path = ".dev.vars." .. scope
        else
            target_path = ".dev.vars"
        end
    end
elseif format_name == "compose" then
    dialect = "compose"
    if not target_path or target_path == "" then
        target_path = ".env"
    end
elseif format_name == "systemd" then
    dialect = "systemd"
    if not target_path or target_path == "" then
        error("systemd format requires explicit relative `target_path`")
    end
else
    error("unsupported local export format: " .. tostring(format_name))
end

local entries = {}
for _, ref in ipairs(host.list_secrets()) do
    entries[#entries + 1] = {
        name = ref.name,
        version = ref.version,
        digest = ref.digest,
    }
end

return {
    connector = "local",
    target_id = "local:" .. target_path,
    target_path = target_path,
    dialect = dialect,
    scope = scope,
    dry_run = dry_run,
    entries = entries,
}
