-- What a pill may pass to the popup: a field's `vault/item#field`, names
-- only. The server sends it; checked again here because it ends up on a
-- command line.
local M = {}

local function name_ok(s)
  if #s < 1 or #s > 256 then
    return false
  end
  -- Printable ASCII, no spaces, `/` or `#`.
  return s:find("[^\33-\126]") == nil and s:find("[/#]") == nil
end

function M.field_path(arg)
  if type(arg) ~= "string" then
    return nil
  end
  local vault, item, field = arg:match("^([^/]*)/([^#]*)#(.*)$")
  if not vault then
    return nil
  end
  if #vault > 64 or not vault:match("^[a-z0-9_][a-z0-9_%-]*$") then
    return nil
  end
  if not name_ok(item) or not name_ok(field) then
    return nil
  end
  return arg
end

return M
