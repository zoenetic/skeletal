vim.filetype.add({
  pattern = { [".*%.skel%.kdl"] = "skeletal" },
  filename = { ["skeletal.kdl"] = "skeletal", ["skeletal.lock.kdl"] = "skeletal" },
})
