-- Headless test: nvim --headless -u NONE -l test/run.lua <skel-lsp> <dir>
-- Starts the real server on a vault file (no skeletald needed) and checks
-- the conceal, the pill's command, and what a click would run.
local server, dir = arg[1], arg[2]
local root = vim.fs.dirname(vim.fs.dirname(debug.getinfo(1, "S").source:sub(2)))
vim.opt.rtp:prepend(root)
vim.cmd("filetype on")

local failures = 0
local function check(ok, what)
  if not ok then
    failures = failures + 1
    io.stderr:write("FAIL: " .. what .. "\n")
  end
end

-- Paths.
local p = require("skeletal.path")
check(p.field_path("personal/github#password") == "personal/github#password", "good path")
for _, bad in ipairs({ 1, "", "personal/github", "-x/a#b", "p/a b#c", "p/a/b#c", "p/a#b#c", "P/a#b",
  "p/a#b\n", "p/#b", "p/a#" }) do
  check(p.field_path(bad) == nil, "bad path " .. tostring(bad))
end

-- A fake popup that records its arguments.
local log = dir .. "/popup.log"
local fake = dir .. "/fake-popup"
local f = assert(io.open(fake, "w"))
f:write('#!/bin/sh\nprintf "%s\\n" "$@" > "' .. log .. '"\n')
f:close()
vim.uv.fs_chmod(fake, 493)

vim.g.skeletal = { server = { server }, popup = fake }
vim.cmd("runtime! plugin/skeletal.lua")

local sealed = "age1:" .. string.rep("Q", 60)
local text = {
  'vault "personal" id="vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c" format=1',
  "",
  'login "github" {',
  '    password (sealed)"' .. sealed .. '"',
  '    username "oz"',
  "}",
}
local file = dir .. "/personal.skel.kdl"
vim.fn.writefile(text, file)
vim.cmd("edit " .. file)
check(vim.bo.filetype == "skeletal", "filetype")

local ns = vim.api.nvim_create_namespace("skeletal")
local marks = {}
vim.wait(5000, function()
  marks = vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, { details = true })
  return #marks > 0
end)
check(#marks == 1, "one concealed range, got " .. #marks)
if marks[1] then
  local _, row, col, d = unpack(marks[1])
  check(row == 3 and col == 21, ("starts at 3:21, got %d:%d"):format(row, col))
  check(d.end_col == #text[4], "ends at the closing quote")
  check(d.conceal == "", "conceal")
end
check(vim.wo.conceallevel == 2 and vim.wo.concealcursor == "", "window conceal options")

-- Without skeletald the pill is plain: nothing on this line opens.
local hints = {}
vim.wait(5000, function()
  hints = vim.lsp.inlay_hint.get({ bufnr = 0 })
  return #hints > 0
end)
check(#hints == 1, "one pill")
check(type(hints[1] and hints[1].inlay_hint.label) == "string", "plain pill offline")
local notes = {}
local notify = vim.notify
vim.notify = function(m)
  table.insert(notes, m)
end
vim.api.nvim_win_set_cursor(0, { 4, 4 })
require("skeletal").open_at_cursor()
vim.wait(300)
check(vim.fn.filereadable(log) == 0, "no popup from a plain pill")
check(notes[1] and notes[1]:match("No sealed value"), "says there's nothing to open")

-- The command a server's pill carries: a field's path opens the popup;
-- anything else never runs it.
local run = vim.lsp.commands["skeletal.openField"]
for _, bad in ipairs({ { 1 }, { "p/a#b; rm -rf ~" }, {}, { "-p/a#b" } }) do
  run({ arguments = bad })
end
vim.wait(300)
check(vim.fn.filereadable(log) == 0, "bad arguments never reach the popup")
run({ arguments = { "personal/github#password" } })
local got
vim.wait(5000, function()
  got = vim.fn.filereadable(log) == 1 and vim.fn.readfile(log) or nil
  return got ~= nil and #got == 2
end)
check(got and got[1] == "--item" and got[2] == "personal/github#password",
  "popup args: " .. vim.inspect(got))

-- A missing popup warns.
notes = {}
require("skeletal").config.popup = dir .. "/no-such-popup"
run({ arguments = { "personal/github#password" } })
vim.wait(2000, function()
  return #notes > 0
end)
check(notes[1] and notes[1]:match("Couldn't open"), "missing popup warns")
vim.notify = notify

-- A failed answer clears the marks instead of leaving stale ones.
local skel = require("skeletal")
skel._on_ranges(0, vim.b.changedtick, { code = -32603, message = "x" }, nil)
check(#vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, {}) == 0, "error clears marks")
vim.cmd("edit!")
vim.wait(5000, function()
  return #vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, {}) == 1
end)
check(#vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, {}) == 1, "marks back after :edit!")

-- Another buffer in the same window keeps its own conceal settings.
local skel_buf = vim.api.nvim_get_current_buf()
vim.cmd("enew")
check(vim.wo.conceallevel == 0, "plain buffer: conceallevel " .. vim.wo.conceallevel)
vim.api.nvim_set_current_buf(skel_buf)
check(vim.wo.conceallevel == 2, "back in the vault file: conceal again")

-- An edit moves the concealed range with it.
vim.api.nvim_buf_set_lines(0, 3, 3, false, { '    url "https://x.example"' })
vim.wait(3000, function()
  local m = vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, {})
  return m[1] and m[1][2] == 4
end)
local m = vim.api.nvim_buf_get_extmarks(0, ns, 0, -1, {})
check(m[1] and m[1][2] == 4, "range follows the edit")

for _, c in ipairs(vim.lsp.get_clients()) do
  c:stop(true)
end
if failures > 0 then
  os.exit(1)
end
print("ok")
os.exit(0)
