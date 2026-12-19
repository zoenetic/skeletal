if vim.g.loaded_skeletal then
  return
end
vim.g.loaded_skeletal = true
require("skeletal").setup(vim.g.skeletal or {})
