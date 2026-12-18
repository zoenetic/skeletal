-- Skeletal for Neovim: starts `skel-lsp` for Skeletal files, conceals each
-- sealed string behind the server's pill (an inlay hint), and opens the
-- popup for the field under the cursor. No secrets and no logic of its own
-- (SPEC-005 §6, E9): pills, sealed ranges and paths come from the server.

local M = {}

local SEALED_RANGES = "skeletal/sealedRanges"
local OPEN = "skeletal.openField"
local ns = vim.api.nvim_create_namespace("skeletal")

M.config = {
  -- The language server and the popup. Plain program names or paths; no
  -- shell.
  server = { "skel-lsp" },
  popup = "skel-popup",
  -- Hide sealed text behind its pill, except on the cursor line.
  conceal = true,
  -- Opens the field under the cursor in the popup. `false` for none.
  keymap = "<leader>so",
}

local NO_POPUP = "Couldn't open Skeletal's popup. Is skel-popup installed?"

-- Runs the popup on a field's path. Returns whether it was started. Its
-- output is never read (nor shown). A missing popup warns, and so does a
-- failed exit, with its code only.
function M.open_field(path)
  path = require("skeletal.path").field_path(path)
  if not path then
    return false
  end
  local ok = pcall(vim.system, { M.config.popup, "--item", path }, {
    detach = true,
    stdin = false,
    stdout = false,
    stderr = false,
  }, function(done)
    if done.code ~= 0 then
      vim.schedule(function()
        vim.notify(("skel-popup stopped with exit code %d."):format(done.code), vim.log.levels.WARN)
      end)
    end
  end)
  if not ok then
    vim.notify(NO_POPUP, vim.log.levels.WARN)
  end
  return ok
end

-- The pill on the cursor's line, nearest the cursor, if it can be opened.
function M.open_at_cursor()
  local buf = vim.api.nvim_get_current_buf()
  local row, col = unpack(vim.api.nvim_win_get_cursor(0))
  local best, dist
  for _, h in ipairs(vim.lsp.inlay_hint.get({ bufnr = buf }) or {}) do
    local hint = h.inlay_hint
    if hint.position.line == row - 1 and type(hint.label) == "table" then
      local part = hint.label[1]
      local cmd = part and part.command
      if cmd and cmd.command == OPEN and cmd.arguments then
        local d = math.abs(hint.position.character - col)
        if not dist or d < dist then
          best, dist = cmd.arguments[1], d
        end
      end
    end
  end
  if best then
    M.open_field(best)
  else
    vim.notify("No sealed value to open on this line.", vim.log.levels.INFO)
  end
end

local function paint(buf, ranges)
  if not vim.api.nvim_buf_is_valid(buf) then
    return
  end
  vim.api.nvim_buf_clear_namespace(buf, ns, 0, -1)
  if not M.config.conceal then
    return
  end
  local last = vim.api.nvim_buf_line_count(buf)
  for _, r in ipairs(ranges or {}) do
    -- Positions are bytes: the client asks for UTF-8 (see below).
    local sl, sc, el, ec = r.start.line, r.start.character, r["end"].line, r["end"].character
    if sl < last and el < last then
      pcall(vim.api.nvim_buf_set_extmark, buf, ns, sl, sc, {
        end_row = el,
        end_col = ec,
        conceal = "",
      })
    end
  end
end

-- A failed answer hides nothing: better the sealed text shows than that
-- stale marks hide what's there now.
-- Returns true when the buffer changed since the request (ask again).
function M._on_ranges(buf, version, err, result)
  if not vim.api.nvim_buf_is_valid(buf) then
    return false
  end
  if err then
    vim.api.nvim_buf_clear_namespace(buf, ns, 0, -1)
    return false
  end
  if vim.b[buf].changedtick ~= version then
    return true
  end
  paint(buf, result)
  return false
end

local function refresh(client, buf, tries)
  tries = tries or 0
  local version = vim.b[buf].changedtick
  local ok = client:request(SEALED_RANGES,
    { textDocument = vim.lsp.util.make_text_document_params(buf) },
    function(err, result)
      -- Changed meanwhile (typing, a reload): ask again, a few times.
      if M._on_ranges(buf, version, err, result) and tries < 5 then
        vim.defer_fn(function()
          if vim.api.nvim_buf_is_valid(buf) then
            refresh(client, buf, tries + 1)
          end
        end, 50)
      end
    end, buf)
  if not ok then
    vim.api.nvim_buf_clear_namespace(buf, ns, 0, -1)
  end
end

-- Conceal for this buffer in this window only (`:setlocal`), so another
-- buffer shown in the window later keeps its own settings.
local function conceal_in(win, buf)
  if vim.api.nvim_win_get_buf(win) ~= buf then
    return
  end
  vim.api.nvim_win_call(win, function()
    vim.wo[0][0].conceallevel = 2
    vim.wo[0][0].concealcursor = ""
  end)
end

local timers = {}

local function attach(client, buf)
  -- Attached again (a reload, a restarted server): one set of autocmds.
  local group = vim.api.nvim_create_augroup("skeletal_buf_" .. buf, { clear = true })
  if timers[buf] then
    timers[buf]:stop()
    timers[buf]:close()
  end
  vim.lsp.inlay_hint.enable(true, { bufnr = buf })
  for _, win in ipairs(vim.fn.win_findbuf(buf)) do
    conceal_in(win, buf)
  end
  vim.api.nvim_create_autocmd("BufWinEnter", {
    group = group,
    buffer = buf,
    callback = function()
      conceal_in(vim.api.nvim_get_current_win(), buf)
    end,
  })
  -- Reloaded from disk (`:edit!`, autoread): marks start over.
  vim.api.nvim_create_autocmd({ "BufReadPost", "FileChangedShellPost" }, {
    group = group,
    buffer = buf,
    callback = function()
      vim.api.nvim_buf_clear_namespace(buf, ns, 0, -1)
      refresh(client, buf)
    end,
  })
  local timer = vim.uv.new_timer()
  timers[buf] = timer
  vim.api.nvim_create_autocmd({ "TextChanged", "TextChangedI" }, {
    group = group,
    buffer = buf,
    callback = function()
      timer:stop()
      timer:start(150, 0, vim.schedule_wrap(function()
        if vim.api.nvim_buf_is_valid(buf) then
          refresh(client, buf)
        end
      end))
    end,
  })
  vim.api.nvim_create_autocmd("BufWipeout", {
    group = group,
    buffer = buf,
    once = true,
    callback = function()
      timer:stop()
      timer:close()
      timers[buf] = nil
    end,
  })
  if M.config.keymap then
    vim.keymap.set("n", M.config.keymap, M.open_at_cursor,
      { buffer = buf, desc = "Open in Skeletal" })
  end
  refresh(client, buf)
end

function M.setup(opts)
  M.config = vim.tbl_deep_extend("force", M.config, opts or {})
  vim.lsp.commands[OPEN] = function(command)
    M.open_field(command.arguments and command.arguments[1])
  end
  vim.api.nvim_create_user_command("SkeletalOpen", M.open_at_cursor,
    { desc = "Open the sealed value on this line in Skeletal" })
  vim.api.nvim_create_autocmd("FileType", {
    pattern = "skeletal",
    callback = function(ev)
      local name = vim.api.nvim_buf_get_name(ev.buf)
      if name == "" or name:match("^%a[%w+.-]*://") then
        return -- files only
      end
      local caps = vim.lsp.protocol.make_client_capabilities()
      caps.general = caps.general or {}
      caps.general.positionEncodings = { "utf-8" }
      local id = vim.lsp.start({
        name = "skeletal",
        cmd = M.config.server,
        root_dir = vim.fs.root(ev.buf, { ".git", "skeletal.kdl" }) or vim.fs.dirname(name),
        capabilities = caps,
        init_options = { pillCommand = OPEN },
        on_attach = attach,
      }, { bufnr = ev.buf })
      if not id then
        vim.notify("Couldn't start skel-lsp.", vim.log.levels.WARN)
      end
    end,
  })
end

return M
