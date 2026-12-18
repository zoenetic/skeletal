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

local function open_field(path)
  path = require("skeletal.path").field_path(path)
  if not path then
    return
  end
  local ok = pcall(vim.system, { M.config.popup, "--item", path }, { detach = true })
  if not ok then
    vim.notify("Couldn't open Skeletal's popup. Is skel-popup installed?", vim.log.levels.WARN)
  end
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
    open_field(best)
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

local function refresh(client, buf)
  local version = vim.b[buf].changedtick
  client:request(SEALED_RANGES, { textDocument = vim.lsp.util.make_text_document_params(buf) },
    function(err, result)
      if err or vim.b[buf].changedtick ~= version then
        return
      end
      paint(buf, result)
    end, buf)
end

local function attach(client, buf)
  vim.lsp.inlay_hint.enable(true, { bufnr = buf })
  for _, win in ipairs(vim.fn.win_findbuf(buf)) do
    vim.wo[win].conceallevel = 2
    vim.wo[win].concealcursor = ""
  end
  vim.api.nvim_create_autocmd("BufWinEnter", {
    buffer = buf,
    callback = function()
      vim.wo.conceallevel = 2
      vim.wo.concealcursor = ""
    end,
  })
  local timer = vim.uv.new_timer()
  vim.api.nvim_create_autocmd({ "TextChanged", "TextChangedI" }, {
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
    buffer = buf,
    once = true,
    callback = function()
      timer:stop()
      timer:close()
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
    open_field(command.arguments and command.arguments[1])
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
