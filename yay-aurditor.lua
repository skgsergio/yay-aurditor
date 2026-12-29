-- yay-aurditor: review every AUR package with a local model before it is built.
-- Enable with require("yay-aurditor") in ~/.config/yay/init.lua.
local config = os.getenv("XDG_CONFIG_HOME")
if not config or config == "" then
  config = os.getenv("HOME") .. "/.config"
end
local script = os.getenv("AURDITOR_SCRIPT") or (config .. "/yay/yay-aurditor.py")

local function quote(s)
  return "'" .. s:gsub("'", "'\\''") .. "'"
end

yay.create_autocmd("AURPreInstall", {
  desc = "local AI malware review",
  callback = function(event)
    if os.getenv("AURDITOR_OFF") == "1" then
      yay.log.warn("yay-aurditor: disabled, not reviewing " .. event.match)
      return
    end
    yay.log.info("yay-aurditor: reviewing " .. event.match)
    -- any non-zero exit (risk, or incomplete review) stops the install
    local status = os.execute("python3 -I " .. quote(script) .. " " .. quote(event.data.dir))
    if status ~= 0 then
      -- yay already prefixes the message with the hook and package names
      yay.abort("yay-aurditor aborted the install. " ..
        "Read the report; after checking the files yourself, rerun with AURDITOR_OFF=1.")
    end
  end,
})
