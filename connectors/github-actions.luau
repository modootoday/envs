-- Built-in connector: GitHub Actions encrypted secrets across repository, environment, and organization scopes.
-- Seals every SecretRef in Rust with host.seal_github_actions using the target's X25519 public key.

local scope = host.params.scope or "repository"
local owner = host.params.owner
local repo = host.params.repo
local environment_name = host.params.environment
local visibility = host.params.visibility or "private"
local token_secret = host.params.token_secret or "GITHUB_TOKEN"
local api_base = host.params.api_base or "https://api.github.com"
local dry_run = host.params.dry_run == true

local function is_dot_segment(value)
    return value == "." or value == ".."
end

if type(owner) ~= "string" or owner == "" or is_dot_segment(owner) then
    error("github-actions connector requires valid non-dot `owner`")
end
if type(api_base) ~= "string" or api_base ~= "https://api.github.com" then
    error("github-actions `api_base` must be exact origin `https://api.github.com`")
end

local owner_enc = host.url_encode(owner)
local base_path
local target_id
if scope == "repository" then
    if type(repo) ~= "string" or repo == "" or is_dot_segment(repo) then
        error("github-actions repository scope requires valid non-dot `repo`")
    end
    local repo_enc = host.url_encode(repo)
    base_path = "/repos/" .. owner_enc .. "/" .. repo_enc .. "/actions/secrets"
    target_id = "github-actions:repo:" .. owner_enc .. "/" .. repo_enc
elseif scope == "environment" then
    if type(repo) ~= "string" or repo == "" or is_dot_segment(repo) then
        error("github-actions environment scope requires valid non-dot `repo`")
    end
    if type(environment_name) ~= "string" or environment_name == "" or is_dot_segment(environment_name) then
        error("github-actions environment scope requires valid non-dot `environment`")
    end
    local repo_enc = host.url_encode(repo)
    local env_enc = host.url_encode(environment_name)
    base_path = "/repos/" .. owner_enc .. "/" .. repo_enc .. "/environments/" .. env_enc .. "/secrets"
    target_id = "github-actions:env:" .. owner_enc .. "/" .. repo_enc .. ":" .. env_enc
elseif scope == "organization" then
    if visibility ~= "all" and visibility ~= "private" and visibility ~= "selected" then
        error("github-actions organization visibility must be all, private, or selected")
    end
    base_path = "/orgs/" .. owner_enc .. "/actions/secrets"
    target_id = "github-actions:org:" .. owner_enc
else
    error("github-actions scope must be repository, environment, or organization")
end

local to_push = {}
for _, ref in ipairs(host.list_secrets()) do
    if is_dot_segment(ref.name) then
        error("secret name must not be a dot path segment")
    end
    if ref.name ~= token_secret then
        to_push[#to_push + 1] = ref
    end
end

local pushed = {}
if not dry_run then
    local auth_header = "Bearer {secret:" .. token_secret .. "}"
    local common_headers = {
        Authorization = auth_header,
        Accept = "application/vnd.github+json",
        ["X-GitHub-Api-Version"] = "2022-11-28",
        ["User-Agent"] = "envs/1.0",
    }

    local key_resp = host.http({
        url = api_base .. base_path .. "/public-key",
        method = "GET",
        headers = common_headers,
    })
    if key_resp.status < 200 or key_resp.status >= 300 then
        error("failed to fetch GitHub Actions public key: HTTP " .. tostring(key_resp.status))
    end
    local key_json = host.json_decode(key_resp.body)
    if type(key_json) ~= "table" or type(key_json.key_id) ~= "string" or type(key_json.key) ~= "string" then
        error("GitHub Actions public-key response missing `key_id` or `key`")
    end

    for _, ref in ipairs(to_push) do
        local encrypted_value = host.seal_github_actions(ref, key_json.key)
        local body = {
            encrypted_value = encrypted_value,
            key_id = key_json.key_id,
        }
        if scope == "organization" then
            body.visibility = visibility
        end

        local put_resp = host.http({
            url = api_base .. base_path .. "/" .. host.url_encode(ref.name),
            method = "PUT",
            headers = common_headers,
            json = body,
        })
        if put_resp.status < 200 or put_resp.status >= 300 then
            error("GitHub Actions secret PUT failed with HTTP " .. tostring(put_resp.status))
        end

        pushed[#pushed + 1] = {
            name = ref.name,
            version = ref.version,
            digest = ref.digest,
        }
    end
end

return {
    connector = "github-actions",
    target_id = target_id,
    scope = scope,
    dry_run = dry_run,
    pushed = pushed,
}
