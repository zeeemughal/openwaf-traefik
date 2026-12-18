# SPDX-License-Identifier: Apache-2.0
"""Support files OpenWAF writes next to its rule files in the engine's rules dir (CRS plugins dir). The engine-only
copies in engine/rules/ are identical (tests/test_multipart.py)."""

from __future__ import annotations

MULTIPART_SCRIPT = "openwaf-multipart.lua"

MULTIPART_LUA = r"""-- OpenWAF multipart part check.
-- SecRuleScript of rule 4109022 in openwaf-before.conf (the backend writes the same file). ModSecurity treats
-- every multipart part with a `filename` parameter as a file: its content is neither a field (ARGS) nor
-- inspected by the CRS. Applications disagree for an EMPTY file name: several frameworks read such a part as an
-- ordinary form field. Browsers send an empty file name only for a file input left empty - and then without
-- content. So a file part whose `filename` or `filename*` is empty must be empty.
-- Each part's Content-Disposition line (MULTIPART_PART_HEADERS, in part order) is matched with its size
-- (FILES_SIZES, file parts in part order). Sets tx.openwaf_multipart (the reason) and returns it, or returns
-- nil.

-- the parameters of a Content-Disposition value as ModSecurity reads them: {name, value} pairs, nil if unreadable
local function parameters(value)
  local p = value:match("^form%-data%s*(.*)$")
  if p == nil then return nil end
  local out = {}
  local i, n = 1, #p
  while i <= n do
    if p:sub(i, i) ~= ";" then return nil end
    i = i + 1
    i = p:find("[^ \t]", i) or n + 1
    if i > n then break end
    local name_end = (p:find("[= \t]", i) or n + 1) - 1
    local name = p:sub(i, name_end)
    i = p:find("[^ \t]", name_end + 1) or n + 1
    if p:sub(i, i) ~= "=" then return nil end
    i = p:find("[^ \t]", i + 1) or n + 1
    local v = ""
    local c = p:sub(i, i)
    if name == "filename*" then
      local stop = p:find(";", i, true) or n + 1
      v = p:sub(i, stop - 1)
      i = stop
    elseif c == '"' or c == "'" then
      local buf = {}
      i = i + 1
      while true do
        if i > n then return nil end
        local ch = p:sub(i, i)
        if ch == "\\" and (p:sub(i + 1, i + 1) == c or p:sub(i + 1, i + 1) == "\\") then
          buf[#buf + 1] = p:sub(i + 1, i + 1)
          i = i + 2
        elseif ch == c then
          i = i + 1
          break
        else
          buf[#buf + 1] = ch
          i = i + 1
        end
      end
      v = table.concat(buf)
    else
      local stop = (p:find("[; \t]", i) or n + 1)
      v = p:sub(i, stop - 1)
      i = stop
    end
    out[#out + 1] = {name, v}
    i = p:find("[^ \t]", i) or n + 1
  end
  return out
end

-- The reason is fixed text and numbers only: m.setvar expands %{...} macros in its value, so no text from the
-- request (a part's name, a header) may ever be part of it.
local function flag(reason)
  m.setvar("tx.openwaf_multipart", reason)
  return reason
end

local CD = "content-disposition:"

local function check()
  local sizes = m.getvars("FILES_SIZES", "none")
  if #sizes == 0 then return nil end
  local files = {} -- one entry per part ModSecurity treats as a file: does it have an empty file name?
  for _, header in ipairs(m.getvars("MULTIPART_PART_HEADERS", "none")) do
    -- only Content-Disposition lines are parsed (a plain prefix test: no pattern backtracking on long lines)
    local line = header.value
    if line:sub(1, #CD):lower() == CD then
      local params = parameters(line:sub(line:find("[^ \t]", #CD + 1) or (#line + 1)))
      if params == nil then
        return flag("multipart part with a Content-Disposition header that could not be read")
      end
      local is_file, empty = false, false
      for _, param in ipairs(params) do
        if param[1] == "filename" then
          is_file = true
          if param[2] == "" then empty = true end
        elseif param[1] == "filename*" and (param[2] == "" or param[2]:match("^[^']*'[^']*'$")) then
          -- compared raw: a percent-encoded value that decodes to nothing (%00) counts as not empty here, as
          -- ModSecurity uses `filename`, not `filename*`, to decide what is a file
          empty = true
        end
      end
      if is_file then files[#files + 1] = empty end
    end
  end
  if #files ~= #sizes then
    return flag("multipart file parts could not be matched with their headers")
  end
  for i, empty in ipairs(files) do
    local size = math.tointeger(tonumber(sizes[i].value)) or 1
    if empty and size > 0 then
      return flag(string.format("multipart file part %d has an empty file name and %d bytes of content", i, size))
    end
  end
  return nil
end

-- An error in the check must not let the request through (ModSecurity would treat it as "no match"): refuse.
function main()
  local ok, result = pcall(check)
  if not ok then
    return flag("multipart check failed")
  end
  return result
end
"""

# engine/waf-vhosts.conf's answers (mod_asis: the file's status line is the answer's) to a body the engine could not
# finish parsing: 200 = allowed (monitor mode), 400 = refused; every other 500 of the inner layer stays 500
BODY_PASS = "openwaf-body-pass.asis"
BODY_REFUSED = "openwaf-body-refused.asis"
ENGINE_ERROR = "openwaf-engine-error.asis"
BODY_PASS_ASIS = "Status: 200 OK\nContent-Type: text/plain\n\n"
BODY_REFUSED_ASIS = (
    "Status: 400 Bad Request\nContent-Type: text/plain\n\nBad Request: the request body could not be parsed.\n"
)
ENGINE_ERROR_ASIS = "Status: 500 Internal Server Error\nContent-Type: text/plain\n\nInternal Server Error\n"

# {file name: content}: written before the .conf files that use them
SUPPORT_FILES = {
    MULTIPART_SCRIPT: MULTIPART_LUA,
    BODY_PASS: BODY_PASS_ASIS,
    BODY_REFUSED: BODY_REFUSED_ASIS,
    ENGINE_ERROR: ENGINE_ERROR_ASIS,
}
