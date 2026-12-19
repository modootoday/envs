-- Built-in connector: Cloudflare Workers secrets (bulk & versioned modes).
-- Checks sibling wrangler vars for name collisions before sending any HTTP request.

local account_id = host.params.account_id
local script_name = host.params.script_name
local mode = host.params.mode or "bulk"
local token_secret = host.params.token_secret or "CLOUDFLARE_API_TOKEN"
local api_base = host.params.api_base or "https://api.cloudflare.com"
local dry_run = host.params.dry_run == true

local function is_dot_segment(value)
    return value == "." or value == ".."
end

if type(account_id) ~= "string" or account_id == "" or is_dot_segment(account_id) then
    error("cloudflare-workers connector requires valid non-dot `account_id`")
end
if type(script_name) ~= "string" or script_name == "" or is_dot_segment(script_name) then
    error("cloudflare-workers connector requires valid non-dot `script_name`")
end
if type(api_base) ~= "string" or api_base ~= "https://api.cloudflare.com" then
    error("cloudflare-workers `api_base` must be exact origin `https://api.cloudflare.com`")
end
if mode ~= "bulk" and mode ~= "versioned" then
    error("cloudflare-workers mode must be `bulk` or `versioned`")
end

local wrangler_lookup = {}
local vars = host.params.wrangler_vars
if vars ~= nil then
    if type(vars) ~= "table" then
        error("cloudflare-workers `wrangler_vars` must be an array of strings")
    end
    local n = #vars
    local count = 0
    for k, key_name in pairs(vars) do
        if type(k) ~= "number" or k < 1 or k > n or k % 1 ~= 0 or type(key_name) ~= "string" then
            error("cloudflare-workers `wrangler_vars` must be a contiguous array of strings")
        end
        count = count + 1
        wrangler_lookup[key_name] = true
    end
    if count ~= n then
        error("cloudflare-workers `wrangler_vars` must be a contiguous array of strings")
    end
end

local to_push = {}
local required_names = {}
local collisions = {}
for _, ref in ipairs(host.list_secrets()) do
    if is_dot_segment(ref.name) then
        error("secret name must not be a dot path segment")
    end
    if ref.name ~= token_secret then
        to_push[#to_push + 1] = ref
        required_names[#required_names + 1] = ref.name
        if wrangler_lookup[ref.name] then
            collisions[#collisions + 1] = ref.name
        end
    end
end

if #collisions > 0 then
    error("wrangler vars collision with secret keys: " .. table.concat(collisions, ", "))
end

local acct_enc = host.url_encode(account_id)
local script_enc = host.url_encode(script_name)
local auth_header = "Bearer {secret:" .. token_secret .. "}"

local function post_cloudflare(url, method, payload)
    local resp = host.http({
        url = url,
        method = method,
        headers = {
            Authorization = auth_header,
            Accept = "application/json",
        },
        json = payload,
    })
    if resp.status < 200 or resp.status >= 300 then
        error("cloudflare API failed with HTTP status " .. tostring(resp.status))
    end
    local parsed = host.json_decode(resp.body)
    if type(parsed) ~= "table" or parsed.success ~= true then
        error("cloudflare API response did not confirm success=true")
    end
end

local pushed = {}
if not dry_run then
    if mode == "bulk" then
        local url = api_base
            .. "/client/v4/accounts/"
            .. acct_enc
            .. "/workers/scripts/"
            .. script_enc
            .. "/secrets"
        for _, ref in ipairs(to_push) do
            post_cloudflare(url, "PUT", {
                name = ref.name,
                text = ref,
                type = "secret_text",
            })
            pushed[#pushed + 1] = {
                name = ref.name,
                version = ref.version,
                digest = ref.digest,
            }
        end
    elseif #to_push > 0 then
        local url = api_base
            .. "/client/v4/accounts/"
            .. acct_enc
            .. "/workers/scripts/"
            .. script_enc
            .. "/versions"
        local bindings = {}
        for _, ref in ipairs(to_push) do
            bindings[#bindings + 1] = {
                name = ref.name,
                text = ref,
                type = "secret_text",
            }
            pushed[#pushed + 1] = {
                name = ref.name,
                version = ref.version,
                digest = ref.digest,
            }
        end
        post_cloudflare(url, "POST", {
            bindings = bindings,
        })
    end
end

return {
    connector = "cloudflare-workers",
    target_id = "cf-workers:" .. acct_enc .. "/" .. script_enc,
    scope = mode,
    dry_run = dry_run,
    secrets_required = required_names,
    pushed = pushed,
}
